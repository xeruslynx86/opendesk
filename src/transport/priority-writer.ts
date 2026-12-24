import stream from 'node:stream';
import { encodeFrame, MessageType } from '../domain/protocol';

export enum FramePriority {
  InputCritical = 0, // Mouse, Keyboard, Ping/Pong, Disconnect, KeyframeRequest, Locks
  AudioControl = 1,  // AudioChunk, Terminal I/O, Clipboard, Chat, Whiteboard, Display/Quality control
  Video = 2,         // ScreenFrame (droppable non-keyframes under congestion)
  Bulk = 3,          // FileTransfer chunks/ops, TCP Tunnels, RemotePrint, SysInfo
}

interface QueuedPacket {
  type: MessageType;
  buffer: Buffer;
  displayIndex?: number;
  isKeyframe?: boolean;
  onSent?: () => void;
}

export interface PriorityWriterOptions {
  /** Maximum queued video frames before older non-keyframe deltas are dropped. */
  maxQueuedVideoFrames?: number;
  /** Maximum queued video bytes before non-keyframes are dropped. */
  maxQueuedVideoBytes?: number;
  /** Maximum OS/Node socket writableLength bytes before non-keyframes are dropped to prevent TCP bufferbloat. */
  maxSocketVideoBytes?: number;
  /** Maximum total queued bulk bytes before applying soft backpressure. */
  bulkHighWaterBytes?: number;
  /** Called whenever a video frame is dropped due to congestion so the encoder can schedule a keyframe / step down bitrate. */
  onVideoFrameDropped?: (displayIndex: number) => void;
}

export function classifyMessagePriority(type: MessageType): FramePriority {
  switch (type) {
    case MessageType.MouseInput:
    case MessageType.KeyInput:
    case MessageType.SpecialKey:
    case MessageType.Ping:
    case MessageType.Pong:
    case MessageType.Disconnect:
    case MessageType.RemoteInputLock:
    case MessageType.PrivacyMode:
    case MessageType.KeyframeRequest:
    case MessageType.UdpPunchOffer:
    case MessageType.UdpPunchAnswer:
    case MessageType.Hello:
    case MessageType.Challenge:
    case MessageType.AuthRequest:
    case MessageType.AuthResponse:
    case MessageType.SessionReady:
    case MessageType.CapabilitiesUpdate:
    case MessageType.OperatorCursor:
    case MessageType.CursorShape:
      return FramePriority.InputCritical;

    case MessageType.AudioChunk:
    case MessageType.AudioControl:
    case MessageType.TerminalStart:
    case MessageType.TerminalInput:
    case MessageType.TerminalOutput:
    case MessageType.TerminalStop:
    case MessageType.TerminalResize:
    case MessageType.ClipboardText:
    case MessageType.ClipboardImage:
    case MessageType.ChatMessage:
    case MessageType.WhiteboardStroke:
    case MessageType.WhiteboardClear:
    case MessageType.WhiteboardUndo:
    case MessageType.DisplayList:
    case MessageType.SelectDisplay:
    case MessageType.QualityConfig:
    case MessageType.DisplayModeRequest:
    case MessageType.DisplayModeRestore:
    case MessageType.SwitchSidesRequest:
    case MessageType.SwitchSidesAccept:
      return FramePriority.AudioControl;

    case MessageType.ScreenFrame:
      return FramePriority.Video;

    case MessageType.FileListRequest:
    case MessageType.FileListResponse:
    case MessageType.FileMkdirRequest:
    case MessageType.FileRenameRequest:
    case MessageType.FileDeleteRequest:
    case MessageType.FileOpResult:
    case MessageType.FileDownloadRequest:
    case MessageType.FileChunk:
    case MessageType.FileTransferCancel:
    case MessageType.FileTreeRequest:
    case MessageType.FileTreeResponse:
    case MessageType.FileResumeQuery:
    case MessageType.FileResumeReply:
    case MessageType.SysInfoRequest:
    case MessageType.SysInfoResponse:
    case MessageType.DiagTelemetry:
    case MessageType.DiagLogsRequest:
    case MessageType.DiagLogsResponse:
    case MessageType.PowerAction:
    case MessageType.ElevationRequest:
    case MessageType.WolRelayRequest:
    case MessageType.RemotePrintJob:
    case MessageType.TunnelOpen:
    case MessageType.TunnelOpened:
    case MessageType.TunnelData:
    case MessageType.TunnelClose:
    case MessageType.TunnelReverseBind:
      return FramePriority.Bulk;

    default: {
      const _exhaustive: never = type;
      return _exhaustive;
    }
  }
}

/**
 * Priority-multiplexed session socket writer.
 * Prevents large file transfers or TCP tunnels from head-of-line blocking mouse/keyboard input,
 * real-time audio, or video frames, and drops stale non-keyframe video frames when congested.
 */
export class PrioritySocketWriter {
  private readonly socket: stream.Writable & { destroyed: boolean; writableLength: number };
  private readonly lanes: [QueuedPacket[], QueuedPacket[], QueuedPacket[], QueuedPacket[]] = [[], [], [], []];
  private readonly maxQueuedVideoFrames: number;
  private readonly maxQueuedVideoBytes: number;
  private readonly maxSocketVideoBytes: number;
  private readonly bulkHighWaterBytes: number;
  private readonly onVideoFrameDropped?: (displayIndex: number) => void;

  private waitingDrain = false;
  private flushing = false;
  private videoQueuedBytes = 0;
  private bulkQueuedBytes = 0;
  private droppedVideoFrames = 0;
  private closed = false;
  private bulkDrainListeners: Array<() => void> = [];

  private readonly onSocketDrain = () => {
    this.waitingDrain = false;
    this.flush();
  };

  constructor(
    socket: stream.Writable & { destroyed: boolean; writableLength: number },
    options: PriorityWriterOptions = {}
  ) {
    this.socket = socket;
    this.maxQueuedVideoFrames = options.maxQueuedVideoFrames ?? 3;
    this.maxQueuedVideoBytes = options.maxQueuedVideoBytes ?? 450 * 1024;
    this.maxSocketVideoBytes = options.maxSocketVideoBytes ?? 320 * 1024;
    this.bulkHighWaterBytes = options.bulkHighWaterBytes ?? 512 * 1024;
    this.onVideoFrameDropped = options.onVideoFrameDropped;
  }

  enqueue(type: MessageType, meta: object = {}, binary?: Buffer): boolean {
    if (this.closed || this.socket.destroyed) return false;
    const encoded = encodeFrame(type, meta, binary);
    const metaObj = meta as { displayIndex?: number; keyframe?: boolean; isFullFrame?: boolean };
    return this.enqueueEncoded(type, encoded, {
      displayIndex: metaObj.displayIndex,
      isKeyframe: Boolean(metaObj.keyframe || metaObj.isFullFrame),
    });
  }

  enqueueEncoded(
    type: MessageType,
    encoded: Buffer,
    opts?: { displayIndex?: number; isKeyframe?: boolean; onSent?: () => void }
  ): boolean {
    if (this.closed || this.socket.destroyed) return false;

    const prio = classifyMessagePriority(type);

    if (prio === FramePriority.Video) {
      const displayIndex = opts?.displayIndex ?? 0;
      const isKeyframe = Boolean(opts?.isKeyframe);
      const videoLane = this.lanes[FramePriority.Video];

      // Under congestion, evict stale queued non-keyframes for the same display first
      if (
        videoLane.length >= this.maxQueuedVideoFrames ||
        this.videoQueuedBytes + encoded.length > this.maxQueuedVideoBytes ||
        this.socket.writableLength > this.maxSocketVideoBytes
      ) {
        if (!isKeyframe) {
          this.droppedVideoFrames++;
          this.onVideoFrameDropped?.(displayIndex);
          return false;
        }
        // Extreme TCP socket bloat (> 768 KB already stuck in socket): avoid piling more huge keyframes
        if (this.socket.writableLength > 768 * 1024) {
          this.droppedVideoFrames++;
          return false;
        }
        // Keyframe arriving under pressure: drop queued frames for the same display so the fresh keyframe goes out first
        for (let i = videoLane.length - 1; i >= 0; i--) {
          if (videoLane[i].displayIndex === displayIndex) {
            this.videoQueuedBytes = Math.max(0, this.videoQueuedBytes - videoLane[i].buffer.length);
            videoLane.splice(i, 1);
            this.droppedVideoFrames++;
          }
        }
      }

      videoLane.push({
        type,
        buffer: encoded,
        displayIndex,
        isKeyframe,
        onSent: opts?.onSent,
      });
      this.videoQueuedBytes += encoded.length;
    } else if (prio === FramePriority.AudioControl && type === MessageType.AudioChunk) {
      // Cap audio queue to ~12 chunks (~240ms) so stale audio never builds up latency
      const lane = this.lanes[FramePriority.AudioControl];
      let audioCount = 0;
      for (const p of lane) {
        if (p.type === MessageType.AudioChunk) audioCount++;
      }
      if (audioCount >= 12) {
        const dropIdx = lane.findIndex((p) => p.type === MessageType.AudioChunk);
        if (dropIdx >= 0) lane.splice(dropIdx, 1);
      }
      lane.push({ type, buffer: encoded, onSent: opts?.onSent });
    } else {
      this.lanes[prio].push({ type, buffer: encoded, onSent: opts?.onSent });
      if (prio === FramePriority.Bulk) {
        this.bulkQueuedBytes += encoded.length;
      }
    }

    this.flush();
    return prio === FramePriority.Bulk ? this.bulkQueuedBytes < this.bulkHighWaterBytes : true;
  }

  /**
   * Registers a one-shot callback invoked when the Bulk lane drops below its high-water mark.
   * Used by file transfers so bulk uploads/downloads pace themselves without blocking P0/P1/P2!
   */
  onceBulkDrain(listener: () => void): () => void {
    if (this.bulkQueuedBytes < this.bulkHighWaterBytes && !this.waitingDrain) {
      setImmediate(listener);
      return () => {};
    }
    this.bulkDrainListeners.push(listener);
    return () => {
      const idx = this.bulkDrainListeners.indexOf(listener);
      if (idx >= 0) this.bulkDrainListeners.splice(idx, 1);
    };
  }

  getStats(): {
    queuedBytes: number;
    videoQueuedFrames: number;
    bulkQueuedBytes: number;
    droppedVideoFrames: number;
    congested: boolean;
  } {
    let total = 0;
    for (const lane of this.lanes) {
      for (const p of lane) total += p.buffer.length;
    }
    return {
      queuedBytes: total + this.socket.writableLength,
      videoQueuedFrames: this.lanes[FramePriority.Video].length,
      bulkQueuedBytes: this.bulkQueuedBytes,
      droppedVideoFrames: this.droppedVideoFrames,
      congested: this.waitingDrain || this.socket.writableLength > 256 * 1024 || this.videoQueuedBytes > 256 * 1024,
    };
  }

  close(): void {
    this.closed = true;
    this.socket.off('drain', this.onSocketDrain);
    for (const lane of this.lanes) lane.length = 0;
    this.videoQueuedBytes = 0;
    this.bulkQueuedBytes = 0;
    this.bulkDrainListeners = [];
  }

  private nextPacket(): { prio: FramePriority; packet: QueuedPacket } | null {
    for (let p = 0; p < this.lanes.length; p++) {
      const lane = this.lanes[p];
      if (lane.length > 0) {
        return { prio: p as FramePriority, packet: lane.shift()! };
      }
    }
    return null;
  }

  private flush(): void {
    if (this.flushing || this.waitingDrain || this.closed || this.socket.destroyed) return;
    this.flushing = true;
    try {
      while (!this.closed && !this.socket.destroyed) {
        const next = this.nextPacket();
        if (!next) break;

        if (next.prio === FramePriority.Video) {
          this.videoQueuedBytes = Math.max(0, this.videoQueuedBytes - next.packet.buffer.length);
        } else if (next.prio === FramePriority.Bulk) {
          this.bulkQueuedBytes = Math.max(0, this.bulkQueuedBytes - next.packet.buffer.length);
        }

        const ok = this.socket.write(next.packet.buffer);
        next.packet.onSent?.();

        if (!ok) {
          this.waitingDrain = true;
          this.socket.once('drain', this.onSocketDrain);
          break;
        }
      }
    } finally {
      this.flushing = false;
    }

    if (!this.waitingDrain && this.bulkQueuedBytes < this.bulkHighWaterBytes && this.bulkDrainListeners.length > 0) {
      const cbs = this.bulkDrainListeners.splice(0, this.bulkDrainListeners.length);
      for (const cb of cbs) cb();
    }
  }
}
