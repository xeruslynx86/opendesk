/**
 * Binary framed multiplexing protocol for OpenDesk sessions.
 *
 * Wire format per frame:
 *   [4 bytes uint32BE totalPayloadLen]
 *   [1 byte  MessageType]
 *   [4 bytes uint32BE jsonMetaLen]
 *   [jsonMetaLen bytes UTF-8 JSON metadata]
 *   [remaining bytes raw binary payload (optional)]
 *
 * This supports zero-copy binary streaming for screen tiles, audio chunks,
 * file transfer chunks, TCP tunnel data, and session recordings alongside
 * structured JSON control messages over a single TLS 1.3 connection.
 */

export const MAX_FRAME_BYTES = 32 * 1024 * 1024; // 32 MB guard

export enum MessageType {
  Hello = 0x01,
  Challenge = 0x02,
  AuthRequest = 0x03,
  AuthResponse = 0x04,
  SessionReady = 0x05,
  CapabilitiesUpdate = 0x06,
  Ping = 0x07,
  Pong = 0x08,
  Disconnect = 0x09,

  // Media & Display
  DisplayList = 0x10,
  SelectDisplay = 0x11,
  ScreenFrame = 0x12,
  QualityConfig = 0x13,
  AudioChunk = 0x14,
  AudioControl = 0x15,
  KeyframeRequest = 0x16,
  UdpPunchOffer = 0x18,
  UdpPunchAnswer = 0x19,
  DisplayModeRequest = 0x1a,
  DisplayModeRestore = 0x1b,

  // Input & Controls
  MouseInput = 0x20,
  KeyInput = 0x21,
  SpecialKey = 0x22,
  RemoteInputLock = 0x23,
  PrivacyMode = 0x24,
  SwitchSidesRequest = 0x25,
  SwitchSidesAccept = 0x26,
  OperatorCursor = 0x27,
  CursorShape = 0x28,

  // Clipboard & Files
  ClipboardText = 0x30,
  FileListRequest = 0x31,
  FileListResponse = 0x32,
  FileMkdirRequest = 0x33,
  FileRenameRequest = 0x34,
  FileDeleteRequest = 0x35,
  FileOpResult = 0x36,
  FileDownloadRequest = 0x37,
  FileChunk = 0x38,
  FileTransferCancel = 0x39,
  ClipboardImage = 0x3a,
  FileTreeRequest = 0x3b,
  FileTreeResponse = 0x3c,
  FileResumeQuery = 0x3d,
  FileResumeReply = 0x3e,

  // Collaboration & Diagnostics
  ChatMessage = 0x40,
  WhiteboardStroke = 0x41,
  WhiteboardClear = 0x42,
  WhiteboardUndo = 0x43,
  SysInfoRequest = 0x44,
  SysInfoResponse = 0x45,
  PowerAction = 0x46,
  ElevationRequest = 0x47,
  WolRelayRequest = 0x48,
  DiagTelemetry = 0x49,
  DiagLogsRequest = 0x4a,
  DiagLogsResponse = 0x4b,

  // Remote Print (PDF Spool Redirection)
  RemotePrintJob = 0x50,

  // Headless Remote Terminal
  TerminalStart = 0x55,
  TerminalInput = 0x56,
  TerminalOutput = 0x57,
  TerminalStop = 0x58,
  TerminalResize = 0x59,

  // Encrypted TCP Port Forwarding (L4 Tunnel)
  TunnelOpen = 0x60,
  TunnelOpened = 0x61,
  TunnelData = 0x62,
  TunnelClose = 0x63,
  TunnelReverseBind = 0x64,
}

export interface DecodedFrame<TMeta = Record<string, unknown>> {
  type: MessageType;
  meta: TMeta;
  binary: Buffer;
}

export function encodeFrame(
  type: MessageType,
  meta: object = {},
  binary: Buffer = Buffer.alloc(0)
): Buffer {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
  const bodyLen = 1 + 4 + metaBuf.length + binary.length;
  if (bodyLen > MAX_FRAME_BYTES) {
    throw new Error(`Frame exceeds max size (${bodyLen} > ${MAX_FRAME_BYTES})`);
  }
  const header = Buffer.allocUnsafe(9);
  header.writeUInt32BE(bodyLen, 0);
  header.writeUInt8(type, 4);
  header.writeUInt32BE(metaBuf.length, 5);
  return binary.length > 0
    ? Buffer.concat([header, metaBuf, binary])
    : Buffer.concat([header, metaBuf]);
}

export class FrameDecoder {
  private chunks: Buffer[] = [];
  private bufferedBytes = 0;

  push(chunk: Buffer): DecodedFrame[] {
    if (chunk.length === 0) return [];
    this.chunks.push(chunk);
    this.bufferedBytes += chunk.length;

    const frames: DecodedFrame[] = [];
    while (this.bufferedBytes >= 4) {
      const merged = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks);
      this.chunks = [merged];

      const bodyLen = merged.readUInt32BE(0);
      if (bodyLen < 5 || bodyLen > MAX_FRAME_BYTES) {
        this.chunks = [];
        this.bufferedBytes = 0;
        throw new Error(`Invalid OpenDesk frame length: ${bodyLen}`);
      }

      const totalLen = 4 + bodyLen;
      if (merged.length < totalLen) {
        break;
      }

      const type = merged.readUInt8(4) as MessageType;
      const metaLen = merged.readUInt32BE(5);
      if (5 + metaLen > bodyLen) {
        this.chunks = [];
        this.bufferedBytes = 0;
        throw new Error(`Corrupt OpenDesk frame metadata length: ${metaLen}`);
      }

      const metaStart = 9;
      const metaEnd = metaStart + metaLen;
      const metaStr = merged.subarray(metaStart, metaEnd).toString('utf8');
      const meta = metaStr.length > 0 ? (JSON.parse(metaStr) as Record<string, unknown>) : {};
      const binary = Buffer.from(merged.subarray(metaEnd, totalLen));

      frames.push({ type, meta, binary });

      if (merged.length === totalLen) {
        this.chunks = [];
        this.bufferedBytes = 0;
      } else {
        const remainder = merged.subarray(totalLen);
        this.chunks = [remainder];
        this.bufferedBytes = remainder.length;
      }
    }

    return frames;
  }

  reset(): void {
    this.chunks = [];
    this.bufferedBytes = 0;
  }
}
