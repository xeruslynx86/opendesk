import { AudioSilenceGate } from '../domain/audio-jitter';
import { resolveTargetBitrateBps } from '../domain/network-adapt';
import {
  CodecMode,
  FrameHeader,
  QualityPreset,
  SessionDiagEntry,
  TargetBitrateKbps,
  TargetFps,
} from '../domain/types';

interface CaptureDemand {
  needed: boolean;
  displayIndices: number[];
  qualityPreset: QualityPreset;
  targetFps?: TargetFps;
  targetBitrateKbps?: TargetBitrateKbps;
  codecMode?: CodecMode;
  grayscale: boolean;
  audioNeeded: boolean;
  adaptiveBitrateFactor?: number;
}

interface CaptureSourceInfo {
  id: string;
  displayId: string;
  name: string;
  thumbnailDataUrl: string;
}

interface CaptureSourcesResponse {
  displays: Array<{ id: string; index: number; width: number; height: number }>;
  sources: CaptureSourceInfo[];
}

interface DisplayPipeline {
  displayIndex: number;
  sourceId: string | null;
  videoStream: MediaStream | null;
  videoEl: HTMLVideoElement | null;
  canvas: HTMLCanvasElement;
  ctx: CanvasRenderingContext2D;
  videoCanvas: HTMLCanvasElement;
  videoCtx: CanvasRenderingContext2D;
  tileCanvas: HTMLCanvasElement;
  tileCtx: CanvasRenderingContext2D;
  prevImageData: Uint8ClampedArray | null;
  prevWidth: number;
  prevHeight: number;
  framesSinceKeyframe: number;
  inFlight: boolean;

  // WebCodecs VideoEncoder state
  encoder: VideoEncoder | null;
  encoderConfig: VideoEncoderConfig | null;
  encoderFormat: 'h264' | 'hevc' | 'vp9' | 'av1' | null;
  encoderMode: CodecMode | null;
  encoderCodec: string | null;
  encoderWidth: number;
  encoderHeight: number;
  encoderBitrate: number;
  encoderFps: number;
  encoderCreatedAtMs: number;
  lastBitrateReconfigMs: number;
  encoderFailed: boolean;
  forceNextKeyframe: boolean;
}

const api = window.opendesk;

let activeDemand: CaptureDemand = {
  needed: false,
  displayIndices: [],
  qualityPreset: 'balanced',
  targetFps: 30,
  codecMode: 'auto',
  grayscale: false,
  audioNeeded: false,
  adaptiveBitrateFactor: 1,
};

const pipelines = new Map<number, DisplayPipeline>();
let cachedSourcesCache: { res: CaptureSourcesResponse; fetchedAt: number } | null = null;
let lastDisplaySwitchStartMs: number | null = null;
let lastDisplaySwitchTargetIdx: number | null = null;
let lastActiveDisplayKey = '';

// Live host capture/encoder telemetry counters
let diagFramesEncoded = 0;
let diagEncoderDrops = 0;
let diagWindowStartMs = Date.now();
let diagLastReportMs = 0;
let diagLastDropWarnMs = 0;
let diagLastWidth = 0;
let diagLastHeight = 0;
let diagLastCodec = 'auto';
let diagLastBitrateKbps = 0;
let diagLastQueueSize = 0;
let captureTimer: number | null = null;
let audioStream: MediaStream | null = null;
let audioCtx: AudioContext | null = null;
let audioWorkletNode: AudioWorkletNode | null = null;
let audioWorkletBlobUrl: string | null = null;
let audioEncoder: AudioEncoder | null = null;
let audioTimestampUs = 0;
let audioStarting = false;
let audioSessionGen = 0;
let lastOpusDescriptionBase64: string | undefined;
let audioChunkCounter = 0;
const audioSilenceGate = new AudioSilenceGate(0.00015, 30); // ~600ms hangover tail
let adaptiveBitrateFactor = 1;
let capturePaused = false;
let frameSeq = 0;

const AUDIO_WORKLET_CODE = `
class OpenDeskAudioCaptureProcessor extends AudioWorkletProcessor {
  constructor() {
    super();
    this.frameTarget = Math.max(128, Math.round((sampleRate || 48000) * 0.02)); // 20ms at actual sampleRate
    this.bufL = new Float32Array(this.frameTarget);
    this.bufR = new Float32Array(this.frameTarget);
    this.offset = 0;
  }
  process(inputs) {
    const input = inputs[0];
    if (!input || input.length === 0) return true;
    const chL = input[0];
    const chR = input.length > 1 ? input[1] : input[0];
    if (!chL || chL.length === 0) return true;

    let i = 0;
    while (i < chL.length) {
      const space = this.frameTarget - this.offset;
      const copy = Math.min(space, chL.length - i);
      this.bufL.set(chL.subarray(i, i + copy), this.offset);
      this.bufR.set(chR.subarray(i, i + copy), this.offset);
      this.offset += copy;
      i += copy;
      if (this.offset >= this.frameTarget) {
        const outL = new Float32Array(this.bufL);
        const outR = new Float32Array(this.bufR);
        this.port.postMessage({ left: outL, right: outR }, [outL.buffer, outR.buffer]);
        this.offset = 0;
      }
    }
    return true;
  }
}
registerProcessor('opendesk-audio-capture', OpenDeskAudioCaptureProcessor);
`;

function effectiveTargetFps(): number {
  const configured = typeof activeDemand.targetFps === 'number' ? activeDemand.targetFps : 30;
  // WebP software path is capped at 30 FPS to avoid CPU saturation; WebCodecs supports full 15/24/30/60
  return shouldUseWebCodecs() ? configured : Math.min(30, configured);
}

function webpPresetParams(preset: QualityPreset): { jpegQuality: number; maxWidth: number } {
  switch (preset) {
    case 'best':
      return { jpegQuality: 0.88, maxWidth: 1920 };
    case 'balanced':
      return { jpegQuality: 0.72, maxWidth: 1440 };
    case 'fast':
      return { jpegQuality: 0.5, maxWidth: 1024 };
    default: {
      const _exhaustive: never = preset;
      return _exhaustive;
    }
  }
}

function videoPresetParams(preset: QualityPreset): { bitrate: number; maxWidth: number } {
  switch (preset) {
    case 'best':
      return { bitrate: 6_000_000, maxWidth: 1920 };
    case 'balanced':
      return { bitrate: 2_500_000, maxWidth: 1600 };
    case 'fast':
      return { bitrate: 1_200_000, maxWidth: 1280 };
    default: {
      const _exhaustive: never = preset;
      return _exhaustive;
    }
  }
}

function maybeEmitCaptureDiag(
  activeDisplayIndex: number,
  event?: Omit<SessionDiagEntry, 'ts' | 'side'>,
  force = false
): void {
  const now = Date.now();
  const elapsedMs = Math.max(1, now - diagWindowStartMs);
  if (!force && !event && now - diagLastReportMs < 1500) return;

  const captureFps = Math.round((diagFramesEncoded * 1000) / elapsedMs);
  if (now - diagWindowStartMs >= 1500) {
    diagFramesEncoded = 0;
    diagWindowStartMs = now;
  }
  diagLastReportMs = now;

  api.pushCaptureDiag({
    captureFps,
    targetFps: effectiveTargetFps(),
    encodeQueueSize: diagLastQueueSize,
    encoderDroppedFrames: diagEncoderDrops,
    bitrateKbps: diagLastBitrateKbps,
    width: diagLastWidth,
    height: diagLastHeight,
    codec: diagLastCodec,
    activeDisplayIndex,
    event,
  });
}

function shouldUseWebCodecs(): boolean {
  const mode: CodecMode = activeDemand.codecMode ?? 'auto';
  return mode !== 'webp' && !activeDemand.grayscale && typeof VideoEncoder !== 'undefined' && typeof VideoFrame !== 'undefined';
}

function createPipeline(displayIndex: number): DisplayPipeline {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
  // GPU-accelerated canvas (no willReadFrequently) for WebCodecs scaling without GPU->CPU->GPU stalls
  const videoCanvas = document.createElement('canvas');
  const videoCtx = videoCanvas.getContext('2d')!;
  const tileCanvas = document.createElement('canvas');
  const tileCtx = tileCanvas.getContext('2d')!;
  return {
    displayIndex,
    sourceId: null,
    videoStream: null,
    videoEl: null,
    canvas,
    ctx,
    videoCanvas,
    videoCtx,
    tileCanvas,
    tileCtx,
    prevImageData: null,
    prevWidth: 0,
    prevHeight: 0,
    framesSinceKeyframe: 0,
    inFlight: false,
    encoder: null,
    encoderConfig: null,
    encoderFormat: null,
    encoderMode: null,
    encoderCodec: null,
    encoderWidth: 0,
    encoderHeight: 0,
    encoderBitrate: 0,
    encoderFps: 0,
    encoderCreatedAtMs: 0,
    lastBitrateReconfigMs: 0,
    encoderFailed: false,
    forceNextKeyframe: true,
  };
}

function closePipelineEncoder(p: DisplayPipeline): void {
  if (p.encoder) {
    try {
      if (p.encoder.state !== 'closed') p.encoder.close();
    } catch {
      // ignore
    }
    p.encoder = null;
  }
  p.encoderConfig = null;
  p.encoderFormat = null;
  p.encoderMode = null;
  p.encoderCodec = null;
  p.encoderWidth = 0;
  p.encoderHeight = 0;
  p.encoderBitrate = 0;
  p.encoderFps = 0;
}

function destroyPipeline(p: DisplayPipeline): void {
  closePipelineEncoder(p);
  if (p.videoStream) {
    for (const t of p.videoStream.getTracks()) t.stop();
    p.videoStream = null;
  }
  p.videoEl = null;
  p.sourceId = null;
  p.prevImageData = null;
}

async function ensureStreamForPipeline(p: DisplayPipeline, cachedSources?: CaptureSourcesResponse): Promise<boolean> {
  if (p.videoStream && p.videoEl && p.sourceId) {
    return true;
  }
  const { displays, sources } = cachedSources ?? ((await api.getCaptureSources()) as CaptureSourcesResponse);
  const targetDisplay = displays[p.displayIndex] ?? displays[0];
  const matchedSource =
    sources.find((s) => targetDisplay && s.displayId === targetDisplay.id) ??
    sources[p.displayIndex] ??
    sources[0];

  if (!matchedSource) return false;
  if (p.sourceId === matchedSource.id && p.videoStream && p.videoEl) {
    return true;
  }

  destroyPipeline(p);
  p.sourceId = matchedSource.id;
  p.encoderFailed = false;
  p.forceNextKeyframe = true;

  try {
    // Prefer getDisplayMedia({ cursor: 'never' }) so the remote host OS cursor is NOT baked into
    // the video stream — the controller renders its own native zero-latency OS cursor with synced shapes!
    let acquiredViaDisplayMedia = false;
    if (typeof navigator.mediaDevices.getDisplayMedia === 'function') {
      try {
        await api.setPendingDisplayMediaSource(matchedSource.id);
        const dmConstraints = {
          audio: false,
          video: {
            cursor: 'never',
            frameRate: { ideal: 60, max: 60 },
          },
        } as unknown as MediaStreamConstraints;
        p.videoStream = await navigator.mediaDevices.getDisplayMedia(dmConstraints);
        acquiredViaDisplayMedia = true;
        const vTrack = p.videoStream.getVideoTracks()[0];
        const tSettings = vTrack?.getSettings?.() as Record<string, unknown> | undefined;
        maybeEmitCaptureDiag(
          p.displayIndex,
          {
            level: 'info',
            category: 'display',
            message: `Display ${p.displayIndex + 1} stream via getDisplayMedia (cursor=${String(tSettings?.cursor ?? 'never')})`,
          },
          true
        );
      } catch {
        p.videoStream = null;
      }
    }

    if (!p.videoStream) {
      const constraints = {
        audio: false,
        video: {
          mandatory: {
            chromeMediaSource: 'desktop',
            chromeMediaSourceId: matchedSource.id,
            maxFrameRate: 60,
          },
        },
      } as unknown as MediaStreamConstraints;
      p.videoStream = await navigator.mediaDevices.getUserMedia(constraints);
      if (!acquiredViaDisplayMedia) {
        maybeEmitCaptureDiag(
          p.displayIndex,
          {
            level: 'info',
            category: 'display',
            message: `Display ${p.displayIndex + 1} stream via legacy desktop getUserMedia fallback`,
          },
          true
        );
      }
    }
    p.videoEl = document.createElement('video');
    p.videoEl.srcObject = p.videoStream;
    p.videoEl.muted = true;
    await p.videoEl.play();
    // Wait briefly for the first decoded video frame so we don't fall back to slow thumbnail capture
    if (p.videoEl.readyState < 2 || p.videoEl.videoWidth <= 0) {
      await new Promise<void>((resolve) => {
        const vid = p.videoEl;
        if (!vid) return resolve();
        const done = () => {
          vid.removeEventListener('loadeddata', done);
          window.clearTimeout(timer);
          resolve();
        };
        const timer = window.setTimeout(done, 350);
        vid.addEventListener('loadeddata', done, { once: true });
      });
    }
    return true;
  } catch {
    p.videoStream = null;
    p.videoEl = null;
    return false;
  }
}

function formatEncoderLabel(format: 'h264' | 'hevc' | 'vp9' | 'av1' | null, codec: string | null): string {
  switch (format) {
    case 'hevc':
      return 'HEVC';
    case 'av1':
      return 'AV1';
    case 'vp9':
      return 'VP9';
    case 'h264':
      if (codec?.startsWith('avc1.64')) return 'H.264 High';
      if (codec?.startsWith('avc1.4d')) return 'H.264 Main';
      return 'H.264';
    case null:
      return 'WebP';
    default: {
      const _exhaustive: never = format;
      return _exhaustive;
    }
  }
}

async function ensureVideoEncoder(
  p: DisplayPipeline,
  width: number,
  height: number,
  bitrate: number,
  fps: number,
  mode: CodecMode
): Promise<boolean> {
  if (p.encoderFailed && p.encoderMode === mode) return false;
  if (p.encoderMode !== mode) {
    p.encoderFailed = false;
  }

  if (
    p.encoder &&
    p.encoder.state === 'configured' &&
    p.encoderWidth === width &&
    p.encoderHeight === height &&
    p.encoderFps === fps &&
    p.encoderMode === mode
  ) {
    // Dynamic on-the-fly bitrate reconfiguration with hysteresis + cooldown
    // so hardware encoders don't flush/keyframe-burst and trigger sawtooth oscillation.
    const deltaBps = Math.abs(p.encoderBitrate - bitrate);
    const minDeltaBps = Math.max(400_000, Math.round(p.encoderBitrate * 0.15));
    const now = Date.now();
    if (p.encoderConfig && deltaBps >= minDeltaBps && now - p.lastBitrateReconfigMs >= 4000) {
      try {
        const updatedConfig: VideoEncoderConfig = { ...p.encoderConfig, bitrate };
        p.encoder.configure(updatedConfig);
        p.encoderConfig = updatedConfig;
        p.encoderBitrate = bitrate;
        p.lastBitrateReconfigMs = now;
      } catch {
        // if driver rejects dynamic reconfigure, keep existing config
      }
    }
    return true;
  }

  closePipelineEncoder(p);

  type Candidate = {
    format: 'h264' | 'hevc' | 'vp9' | 'av1';
    codec: string;
    label: string;
    config: VideoEncoderConfig;
  };

  const hevcCandidates: Candidate[] = [
    {
      format: 'hevc',
      codec: 'hev1.1.6.L120.90',
      label: 'HEVC (HW)',
      config: {
        codec: 'hev1.1.6.L120.90',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
        hevc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
    {
      format: 'hevc',
      codec: 'hvc1.1.6.L120.90',
      label: 'HEVC (HW)',
      config: {
        codec: 'hvc1.1.6.L120.90',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
        hevc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
    {
      format: 'hevc',
      codec: 'hev1.1.6.L120.90',
      label: 'HEVC',
      config: {
        codec: 'hev1.1.6.L120.90',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'no-preference',
        hevc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
  ];

  const h264HighCandidates: Candidate[] = [
    {
      format: 'h264',
      codec: 'avc1.640032',
      label: 'H.264 High L5.0 (HW)',
      config: {
        codec: 'avc1.640032',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
        avc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
    {
      format: 'h264',
      codec: 'avc1.640028',
      label: 'H.264 High L4.0 (HW)',
      config: {
        codec: 'avc1.640028',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
        avc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
    {
      format: 'h264',
      codec: 'avc1.4d4028',
      label: 'H.264 Main L4.0 (HW)',
      config: {
        codec: 'avc1.4d4028',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
        avc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
    {
      format: 'h264',
      codec: 'avc1.640028',
      label: 'H.264 High',
      config: {
        codec: 'avc1.640028',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'no-preference',
        avc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
  ];

  const h264BaseCandidates: Candidate[] = [
    {
      format: 'h264',
      codec: 'avc1.42e028',
      label: 'H.264 Baseline (HW)',
      config: {
        codec: 'avc1.42e028',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
        avc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
    {
      format: 'h264',
      codec: 'avc1.42001f',
      label: 'H.264 Baseline',
      config: {
        codec: 'avc1.42001f',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'no-preference',
        avc: { format: 'annexb' },
      } as VideoEncoderConfig,
    },
  ];

  const av1Candidates: Candidate[] = [
    {
      format: 'av1',
      codec: 'av01.0.08M.08',
      label: 'AV1 (HW)',
      config: {
        codec: 'av01.0.08M.08',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
      },
    },
    {
      format: 'av1',
      codec: 'av01.0.04M.08',
      label: 'AV1 (HW)',
      config: {
        codec: 'av01.0.04M.08',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
      },
    },
    {
      format: 'av1',
      codec: 'av01.0.04M.08',
      label: 'AV1',
      config: {
        codec: 'av01.0.04M.08',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'no-preference',
      },
    },
  ];

  const vp9Candidates: Candidate[] = [
    {
      format: 'vp9',
      codec: 'vp09.00.10.08',
      label: 'VP9 (HW)',
      config: {
        codec: 'vp09.00.10.08',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'prefer-hardware',
      },
    },
    {
      format: 'vp9',
      codec: 'vp09.00.10.08',
      label: 'VP9',
      config: {
        codec: 'vp09.00.10.08',
        width,
        height,
        bitrate,
        framerate: fps,
        latencyMode: 'realtime',
        hardwareAcceleration: 'no-preference',
      },
    },
  ];

  let candidates: Candidate[];
  switch (mode) {
    case 'hevc':
      candidates = [...hevcCandidates, ...h264HighCandidates, ...h264BaseCandidates, ...vp9Candidates];
      break;
    case 'h264-high':
      candidates = [...h264HighCandidates, ...h264BaseCandidates, ...vp9Candidates];
      break;
    case 'av1':
      candidates = [...av1Candidates, ...h264HighCandidates, ...h264BaseCandidates, ...vp9Candidates];
      break;
    case 'vp9':
      candidates = [...vp9Candidates, ...h264HighCandidates, ...h264BaseCandidates];
      break;
    case 'h264':
      candidates = [...h264BaseCandidates, ...h264HighCandidates];
      break;
    case 'auto':
      candidates = [...h264HighCandidates, ...h264BaseCandidates, ...vp9Candidates, ...av1Candidates];
      break;
    case 'webp':
      return false;
    default: {
      const _exhaustive: never = mode;
      return _exhaustive;
    }
  }

  let selected: Candidate | null = null;
  for (const cand of candidates) {
    try {
      const support = await VideoEncoder.isConfigSupported(cand.config);
      if (support.supported) {
        selected = cand;
        break;
      }
    } catch {
      // try next candidate
    }
  }

  if (!selected) {
    p.encoderFailed = true;
    p.encoderMode = mode;
    return false;
  }

  const chosen = selected;
  try {
    const encoder = new VideoEncoder({
      output: (chunk) => {
        const bytes = new Uint8Array(chunk.byteLength);
        chunk.copyTo(bytes);
        const isKey = chunk.type === 'key';
        const header: FrameHeader = {
          displayIndex: p.displayIndex,
          width,
          height,
          tileX: 0,
          tileY: 0,
          tileWidth: width,
          tileHeight: height,
          isFullFrame: isKey,
          format: chosen.format,
          codec: chosen.codec,
          keyframe: isKey,
          timestampMs: Date.now(),
          seq: ++frameSeq,
        };
        api.pushCapturedFrame(header, bytes);
      },
      error: () => {
        p.encoderFailed = true;
        closePipelineEncoder(p);
      },
    });
    encoder.configure(chosen.config);
    p.encoder = encoder;
    p.encoderConfig = { ...chosen.config };
    p.encoderFormat = chosen.format;
    p.encoderMode = mode;
    p.encoderCodec = chosen.codec;
    p.encoderWidth = width;
    p.encoderHeight = height;
    p.encoderBitrate = bitrate;
    p.encoderFps = fps;
    p.encoderCreatedAtMs = Date.now();
    p.forceNextKeyframe = true;
    p.framesSinceKeyframe = 0;

    const fellBack =
      (mode === 'hevc' && chosen.format !== 'hevc') ||
      (mode === 'av1' && chosen.format !== 'av1') ||
      (mode === 'vp9' && chosen.format !== 'vp9') ||
      (mode === 'h264-high' && !chosen.codec.startsWith('avc1.64'));
    maybeEmitCaptureDiag(
      p.displayIndex,
      {
        level: fellBack ? 'warn' : 'info',
        category: 'encoder',
        message: fellBack
          ? `Requested ${mode.toUpperCase()} unavailable on host GPU — using ${chosen.label} (${chosen.codec}) at ${width}×${height}`
          : `Host encoder ready: ${chosen.label} (${chosen.codec}) at ${width}×${height} @ ${fps} FPS`,
      },
      true
    );
    return true;
  } catch {
    p.encoderFailed = true;
    p.encoderMode = mode;
    closePipelineEncoder(p);
    return false;
  }
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

async function ensureAudioLoopback(enabled: boolean): Promise<void> {
  if (!enabled) {
    stopAudioStream();
    return;
  }
  if (audioStream || audioStarting) return;
  audioStarting = true;
  const myGen = ++audioSessionGen;
  let localStream: MediaStream | null = null;
  let localCtx: AudioContext | null = null;
  let localEncoder: AudioEncoder | null = null;
  let localWorkletNode: AudioWorkletNode | null = null;
  let localBlobUrl: string | null = null;

  const abortLocal = () => {
    try {
      if (localWorkletNode) {
        localWorkletNode.port.onmessage = null;
        localWorkletNode.disconnect();
      }
    } catch {
      // ignore
    }
    try {
      if (localEncoder && localEncoder.state !== 'closed') localEncoder.close();
    } catch {
      // ignore
    }
    if (localBlobUrl) URL.revokeObjectURL(localBlobUrl);
    if (localCtx) void localCtx.close();
    if (localStream) {
      for (const t of localStream.getTracks()) t.stop();
    }
  };

  try {
    const constraints = {
      audio: {
        mandatory: {
          chromeMediaSource: 'desktop',
        },
      },
      video: {
        mandatory: {
          chromeMediaSource: 'desktop',
        },
      },
    } as unknown as MediaStreamConstraints;
    localStream = await navigator.mediaDevices.getUserMedia(constraints);
    // Stop extra video track immediately; we only want system loopback audio
    for (const vt of localStream.getVideoTracks()) vt.stop();
    if (myGen !== audioSessionGen || !activeDemand.needed || !activeDemand.audioNeeded || localStream.getAudioTracks().length === 0) {
      abortLocal();
      return;
    }

    localCtx = new AudioContext({ sampleRate: 48000, latencyHint: 'interactive' });
    if (localCtx.state === 'suspended') {
      await localCtx.resume();
    }
    if (myGen !== audioSessionGen || !activeDemand.needed || !activeDemand.audioNeeded) {
      abortLocal();
      return;
    }

    const sampleRate = localCtx.sampleRate;
    const src = localCtx.createMediaStreamSource(localStream);

    // Try WebCodecs Opus encoder (48kHz stereo @ 96 kbps, 20ms frames)
    let useOpus = false;
    lastOpusDescriptionBase64 = undefined;
    audioChunkCounter = 0;
    audioSilenceGate.reset();

    if (typeof AudioEncoder !== 'undefined' && typeof AudioData !== 'undefined') {
      const candidateConfigs: AudioEncoderConfig[] = [
        {
          codec: 'opus',
          sampleRate,
          numberOfChannels: 2,
          bitrate: 96_000,
          opus: { frameDuration: 20_000 },
        } as AudioEncoderConfig,
        {
          codec: 'opus',
          sampleRate,
          numberOfChannels: 2,
          bitrate: 96_000,
        },
      ];
      for (const opusCfg of candidateConfigs) {
        try {
          const sup = await AudioEncoder.isConfigSupported(opusCfg);
          if (myGen !== audioSessionGen) {
            abortLocal();
            return;
          }
          if (sup.supported) {
            localEncoder = new AudioEncoder({
              output: (chunk, metadata) => {
                if (myGen !== audioSessionGen) return;
                const bytes = new Uint8Array(chunk.byteLength);
                chunk.copyTo(bytes);
                const desc = metadata?.decoderConfig?.description;
                if (desc) {
                  const view =
                    desc instanceof ArrayBuffer
                      ? new Uint8Array(desc)
                      : new Uint8Array(
                          (desc as ArrayBufferView).buffer,
                          (desc as ArrayBufferView).byteOffset,
                          (desc as ArrayBufferView).byteLength
                        );
                  lastOpusDescriptionBase64 = uint8ToBase64(view);
                }
                // Re-attach OpusHead periodically (~every 2s) so late unmuters or decoder resets always have config
                const attachDesc = audioChunkCounter === 0 || audioChunkCounter % 100 === 0;
                audioChunkCounter++;
                api.pushCapturedAudio(
                  {
                    sampleRate,
                    channels: 2,
                    format: 'opus',
                    timestampMs: Math.max(0, Math.round(chunk.timestamp / 1000)),
                    descriptionBase64: attachDesc ? lastOpusDescriptionBase64 : undefined,
                  },
                  bytes
                );
              },
              error: () => {
                try {
                  if (localEncoder && localEncoder.state !== 'closed') localEncoder.close();
                } catch {
                  // ignore
                }
                if (audioEncoder === localEncoder) audioEncoder = null;
                localEncoder = null;
              },
            });
            localEncoder.configure(opusCfg);
            useOpus = true;
            break;
          }
        } catch {
          localEncoder = null;
        }
      }
    }

    const blob = new Blob([AUDIO_WORKLET_CODE], { type: 'application/javascript' });
    localBlobUrl = URL.createObjectURL(blob);
    await localCtx.audioWorklet.addModule(localBlobUrl);
    if (myGen !== audioSessionGen || !activeDemand.needed || !activeDemand.audioNeeded) {
      abortLocal();
      return;
    }

    localWorkletNode = new AudioWorkletNode(localCtx, 'opendesk-audio-capture', {
      numberOfInputs: 1,
      numberOfOutputs: 0,
      channelCount: 2,
    });
    audioTimestampUs = 0;

    localWorkletNode.port.onmessage = (ev: MessageEvent<{ left: Float32Array; right: Float32Array }>) => {
      if (myGen !== audioSessionGen || !activeDemand.needed || !activeDemand.audioNeeded) return;
      const { left, right } = ev.data;
      const frames = left.length;
      const frameDurationUs = Math.round((frames / sampleRate) * 1_000_000);

      // Hangover silence gate (~600ms tail): never chops mid-word or soft reverb tails
      if (!audioSilenceGate.shouldTransmit(left, right)) {
        audioTimestampUs += frameDurationUs;
        return;
      }

      if (useOpus && localEncoder && localEncoder.state === 'configured') {
        if (localEncoder.encodeQueueSize >= 8) {
          // Drop single overloaded chunk cleanly rather than injecting mismatched mono PCM16 into an Opus stream
          audioTimestampUs += frameDurationUs;
          return;
        }
        try {
          const planar = new Float32Array(frames * 2);
          planar.set(left, 0);
          planar.set(right, frames);
          const audioData = new AudioData({
            format: 'f32-planar',
            sampleRate,
            numberOfFrames: frames,
            numberOfChannels: 2,
            timestamp: audioTimestampUs,
            data: planar,
          });
          audioTimestampUs += frameDurationUs;
          localEncoder.encode(audioData);
          audioData.close();
          return;
        } catch {
          // fall through only if encoder threw synchronously
        }
      }

      // PCM16 fallback via AudioWorklet (used only if WebCodecs Opus is unavailable)
      const pcm16 = new Int16Array(frames);
      for (let i = 0; i < frames; i++) {
        const mono = Math.max(-1, Math.min(1, (left[i] + right[i]) * 0.5));
        pcm16[i] = mono < 0 ? mono * 0x8000 : mono * 0x7fff;
      }
      const tsMs = Math.round(audioTimestampUs / 1000);
      audioTimestampUs += frameDurationUs;
      api.pushCapturedAudio(
        {
          sampleRate,
          channels: 1,
          format: 'pcm16',
          timestampMs: tsMs,
        },
        new Uint8Array(pcm16.buffer)
      );
    };

    src.connect(localWorkletNode);

    // Commit initialized resources
    audioStream = localStream;
    audioCtx = localCtx;
    audioEncoder = localEncoder;
    audioWorkletNode = localWorkletNode;
    audioWorkletBlobUrl = localBlobUrl;

    const primaryDisplay = activeDemand.displayIndices[0] ?? 0;
    maybeEmitCaptureDiag(
      primaryDisplay,
      {
        level: 'info',
        category: 'encoder',
        message: useOpus
          ? `Host audio capture ready: Opus ${sampleRate}Hz 2ch @ 96 kbps`
          : `Host audio capture ready: PCM16 fallback ${sampleRate}Hz 1ch`,
      },
      true
    );
  } catch {
    abortLocal();
    if (myGen === audioSessionGen) {
      stopAudioStream();
    }
  } finally {
    if (myGen === audioSessionGen) {
      audioStarting = false;
    }
  }
}

function stopAudioStream(): void {
  audioSessionGen++;
  audioStarting = false;
  lastOpusDescriptionBase64 = undefined;
  audioChunkCounter = 0;
  audioSilenceGate.reset();
  if (audioWorkletNode) {
    try {
      audioWorkletNode.port.onmessage = null;
      audioWorkletNode.disconnect();
    } catch {
      // ignore
    }
    audioWorkletNode = null;
  }
  if (audioEncoder) {
    try {
      if (audioEncoder.state !== 'closed') audioEncoder.close();
    } catch {
      // ignore
    }
    audioEncoder = null;
  }
  if (audioWorkletBlobUrl) {
    URL.revokeObjectURL(audioWorkletBlobUrl);
    audioWorkletBlobUrl = null;
  }
  if (audioCtx) {
    void audioCtx.close();
    audioCtx = null;
  }
  if (audioStream) {
    for (const t of audioStream.getTracks()) t.stop();
    audioStream = null;
  }
}

/**
 * Computes the tight dirty bounding box between previous and current RGBA frames
 * so static text/IDE screens only transmit changed regions (dirty-rectangle delta encoding).
 */
function computeDirtyRect(
  prev: Uint8ClampedArray,
  curr: Uint8ClampedArray,
  w: number,
  h: number
): { x: number; y: number; width: number; height: number } | null {
  let minX = w;
  let minY = h;
  let maxX = -1;
  let maxY = -1;

  // Stride by 4 pixels for ultra-fast scan (<1.5ms on 1080p)
  const step = 4;
  for (let y = 0; y < h; y += step) {
    const rowOff = y * w * 4;
    for (let x = 0; x < w; x += step) {
      const i = rowOff + x * 4;
      const diff =
        Math.abs(curr[i] - prev[i]) +
        Math.abs(curr[i + 1] - prev[i + 1]) +
        Math.abs(curr[i + 2] - prev[i + 2]);
      if (diff > 18) {
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }

  if (maxX < minX || maxY < minY) return null;
  const pad = 16;
  const rx = Math.max(0, minX - pad);
  const ry = Math.max(0, minY - pad);
  const rw = Math.min(w - rx, maxX - rx + pad * 2);
  const rh = Math.min(h - ry, maxY - ry + pad * 2);
  return { x: rx, y: ry, width: rw, height: rh };
}

async function encodeCanvasBytes(
  targetCanvas: HTMLCanvasElement,
  format: 'webp' | 'jpeg',
  quality: number
): Promise<Uint8Array> {
  const mime = format === 'webp' ? 'image/webp' : 'image/jpeg';
  const blob = await new Promise<Blob | null>((resolve) => targetCanvas.toBlob(resolve, mime, quality));
  if (!blob) return new Uint8Array(0);
  const buf = await blob.arrayBuffer();
  return new Uint8Array(buf);
}

async function captureDisplayWebCodecs(p: DisplayPipeline): Promise<boolean> {
  if (!p.videoEl || p.videoEl.readyState < 2 || p.videoEl.videoWidth <= 0) return false;
  const fps = effectiveTargetFps();
  const { maxWidth } = videoPresetParams(activeDemand.qualityPreset);
  const effectiveBitrate = resolveTargetBitrateBps(
    activeDemand.qualityPreset,
    activeDemand.targetBitrateKbps,
    true,
    adaptiveBitrateFactor
  );
  const scale = Math.min(1, maxWidth / p.videoEl.videoWidth);
  // H.264 / VP9 YUV420 requires even dimensions
  const w = Math.max(2, Math.round(p.videoEl.videoWidth * scale) & ~1);
  const h = Math.max(2, Math.round(p.videoEl.videoHeight * scale) & ~1);

  const ready = await ensureVideoEncoder(p, w, h, effectiveBitrate, fps, activeDemand.codecMode ?? 'auto');
  if (!ready || !p.encoder || p.encoder.state !== 'configured') {
    return false;
  }

  diagLastQueueSize = p.encoder.encodeQueueSize;
  diagLastWidth = w;
  diagLastHeight = h;
  diagLastCodec = formatEncoderLabel(p.encoderFormat, p.encoderCodec);
  diagLastBitrateKbps = Math.round(effectiveBitrate / 1000);

  // Drop frame under encoder backpressure so latency never builds up
  if (p.encoder.encodeQueueSize > 3) {
    diagEncoderDrops++;
    const now = Date.now();
    // Skip logging normal 1-frame GPU hardware pipeline warm-up during the first 600ms after encoder init
    if (now - p.encoderCreatedAtMs >= 600 && now - diagLastDropWarnMs >= 3000) {
      diagLastDropWarnMs = now;
      maybeEmitCaptureDiag(
        p.displayIndex,
        {
          level: 'warn',
          category: 'encoder',
          message: `Host ${diagLastCodec} encoder backpressure (queue=${p.encoder.encodeQueueSize}, skipped frame at ${w}×${h} @ ${fps} FPS)`,
        },
        true
      );
    }
    return true;
  }

  const timestampUs = Math.round(performance.now() * 1000);
  let frame: VideoFrame;
  if (w === p.videoEl.videoWidth && h === p.videoEl.videoHeight) {
    // Zero-copy GPU-direct VideoFrame directly from the hardware MediaStream video element
    frame = new VideoFrame(p.videoEl, { timestamp: timestampUs });
  } else {
    if (p.videoCanvas.width !== w || p.videoCanvas.height !== h) {
      p.videoCanvas.width = w;
      p.videoCanvas.height = h;
      p.forceNextKeyframe = true;
    }
    p.videoCtx.drawImage(p.videoEl, 0, 0, w, h);
    frame = new VideoFrame(p.videoCanvas, { timestamp: timestampUs });
  }
  try {
    p.framesSinceKeyframe++;
    const keyframeInterval = Math.max(120, fps * 4);
    const keyFrame = p.forceNextKeyframe || p.framesSinceKeyframe >= keyframeInterval;
    if (keyFrame) {
      p.forceNextKeyframe = false;
      p.framesSinceKeyframe = 0;
    }
    p.encoder.encode(frame, { keyFrame });
    diagFramesEncoded++;

    if (lastDisplaySwitchStartMs !== null && lastDisplaySwitchTargetIdx === p.displayIndex) {
      const switchMs = Math.round(performance.now() - lastDisplaySwitchStartMs);
      lastDisplaySwitchStartMs = null;
      lastDisplaySwitchTargetIdx = null;
      maybeEmitCaptureDiag(
        p.displayIndex,
        {
          level: switchMs > 400 ? 'warn' : 'info',
          category: 'display',
          message: `Switched capture to Display ${p.displayIndex + 1} (${w}×${h} ${diagLastCodec}) in ${switchMs} ms`,
        },
        true
      );
    } else {
      maybeEmitCaptureDiag(p.displayIndex);
    }
  } finally {
    frame.close();
  }
  return true;
}

async function captureDisplayWebP(p: DisplayPipeline): Promise<void> {
  const { jpegQuality, maxWidth } = webpPresetParams(activeDemand.qualityPreset);

  if (p.videoEl && p.videoEl.readyState >= 2 && p.videoEl.videoWidth > 0) {
    const scale = Math.min(1, maxWidth / p.videoEl.videoWidth);
    const w = Math.max(2, Math.round(p.videoEl.videoWidth * scale));
    const h = Math.max(2, Math.round(p.videoEl.videoHeight * scale));

    if (p.canvas.width !== w || p.canvas.height !== h) {
      p.canvas.width = w;
      p.canvas.height = h;
      p.prevImageData = null;
    }

    p.ctx.filter = activeDemand.grayscale ? 'grayscale(100%)' : 'none';
    p.ctx.drawImage(p.videoEl, 0, 0, w, h);
    const currentData = p.ctx.getImageData(0, 0, w, h).data;

    p.framesSinceKeyframe++;
    const forceFull =
      !p.prevImageData || p.prevWidth !== w || p.prevHeight !== h || p.framesSinceKeyframe >= 60;

    if (forceFull) {
      p.framesSinceKeyframe = 0;
      const bytes = await encodeCanvasBytes(p.canvas, 'webp', jpegQuality);
      if (bytes.length > 0) {
        const header: FrameHeader = {
          displayIndex: p.displayIndex,
          width: w,
          height: h,
          tileX: 0,
          tileY: 0,
          tileWidth: w,
          tileHeight: h,
          isFullFrame: true,
          format: 'webp',
          timestampMs: Date.now(),
          seq: ++frameSeq,
        };
        api.pushCapturedFrame(header, bytes);
      }
    } else if (p.prevImageData) {
      const dirty = computeDirtyRect(p.prevImageData, currentData, w, h);
      if (dirty) {
        const areaRatio = (dirty.width * dirty.height) / (w * h);
        if (areaRatio > 0.65) {
          const bytes = await encodeCanvasBytes(p.canvas, 'webp', jpegQuality);
          if (bytes.length > 0) {
            api.pushCapturedFrame(
              {
                displayIndex: p.displayIndex,
                width: w,
                height: h,
                tileX: 0,
                tileY: 0,
                tileWidth: w,
                tileHeight: h,
                isFullFrame: true,
                format: 'webp',
                timestampMs: Date.now(),
                seq: ++frameSeq,
              } satisfies FrameHeader,
              bytes
            );
          }
        } else {
          p.tileCanvas.width = dirty.width;
          p.tileCanvas.height = dirty.height;
          p.tileCtx.drawImage(
            p.canvas,
            dirty.x,
            dirty.y,
            dirty.width,
            dirty.height,
            0,
            0,
            dirty.width,
            dirty.height
          );
          const bytes = await encodeCanvasBytes(p.tileCanvas, 'webp', jpegQuality);
          if (bytes.length > 0) {
            api.pushCapturedFrame(
              {
                displayIndex: p.displayIndex,
                width: w,
                height: h,
                tileX: dirty.x,
                tileY: dirty.y,
                tileWidth: dirty.width,
                tileHeight: dirty.height,
                isFullFrame: false,
                format: 'webp',
                timestampMs: Date.now(),
                seq: ++frameSeq,
              } satisfies FrameHeader,
              bytes
            );
          }
        }
      }
    }

    p.prevImageData = new Uint8ClampedArray(currentData);
    p.prevWidth = w;
    p.prevHeight = h;
    diagFramesEncoded++;
    diagLastWidth = w;
    diagLastHeight = h;
    diagLastCodec = 'WebP';
    diagLastQueueSize = 0;
    if (lastDisplaySwitchStartMs !== null && lastDisplaySwitchTargetIdx === p.displayIndex) {
      const switchMs = Math.round(performance.now() - lastDisplaySwitchStartMs);
      lastDisplaySwitchStartMs = null;
      lastDisplaySwitchTargetIdx = null;
      maybeEmitCaptureDiag(
        p.displayIndex,
        {
          level: switchMs > 400 ? 'warn' : 'info',
          category: 'display',
          message: `Switched capture to Display ${p.displayIndex + 1} (${w}×${h} WebP) in ${switchMs} ms`,
        },
        true
      );
    } else {
      maybeEmitCaptureDiag(p.displayIndex);
    }
  } else {
    // Fallback: desktopCapturer thumbnail snapshot
    const { sources } = (await api.getCaptureSources(true)) as CaptureSourcesResponse;
    const src = sources[p.displayIndex] ?? sources[0];
    if (src?.thumbnailDataUrl) {
      const b64 = src.thumbnailDataUrl.split(',')[1] || '';
      const binStr = atob(b64);
      const bytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
      api.pushCapturedFrame(
        {
          displayIndex: p.displayIndex,
          width: 1280,
          height: 720,
          tileX: 0,
          tileY: 0,
          tileWidth: 1280,
          tileHeight: 720,
          isFullFrame: true,
          format: 'png',
          timestampMs: Date.now(),
          seq: ++frameSeq,
        } satisfies FrameHeader,
        bytes
      );
    }
  }
}

async function capturePipelineTick(p: DisplayPipeline, cachedSources?: CaptureSourcesResponse): Promise<void> {
  if (!activeDemand.needed || p.inFlight) return;
  p.inFlight = true;
  try {
    if (!p.videoEl) {
      await ensureStreamForPipeline(p, cachedSources);
    }

    if (shouldUseWebCodecs() && p.videoEl && p.videoEl.readyState >= 2) {
      const encoded = await captureDisplayWebCodecs(p);
      if (encoded) return;
    } else if (p.encoder) {
      closePipelineEncoder(p);
    }

    await captureDisplayWebP(p);
  } finally {
    p.inFlight = false;
  }
}

async function captureAllDisplaysTick(): Promise<void> {
  if (!activeDemand.needed || capturePaused) return;
  const targets = activeDemand.displayIndices.length > 0 ? activeDemand.displayIndices : [0];

  // Fetch lightweight capture sources (no thumbnails) once per tick if any pipeline needs initialization
  let cachedSources: CaptureSourcesResponse | undefined;
  const needsInit = targets.some((idx) => !pipelines.get(idx)?.videoEl);
  if (needsInit) {
    const now = Date.now();
    if (cachedSourcesCache && now - cachedSourcesCache.fetchedAt < 10_000) {
      cachedSources = cachedSourcesCache.res;
    } else {
      try {
        const res = (await api.getCaptureSources(false)) as CaptureSourcesResponse;
        cachedSourcesCache = { res, fetchedAt: now };
        cachedSources = res;
      } catch {
        cachedSources = undefined;
      }
    }
  }

  await Promise.all(
    targets.map((idx) => {
      let p = pipelines.get(idx);
      if (!p) {
        p = createPipeline(idx);
        pipelines.set(idx, p);
      }
      return capturePipelineTick(p, cachedSources);
    })
  );
}

function reconfigureLoop(): void {
  if (captureTimer !== null) {
    window.clearInterval(captureTimer);
    captureTimer = null;
  }
  if (!activeDemand.needed) {
    capturePaused = false;
    for (const p of pipelines.values()) destroyPipeline(p);
    pipelines.clear();
    cachedSourcesCache = null;
    lastActiveDisplayKey = '';
    stopAudioStream();
    return;
  }

  const targets = activeDemand.displayIndices.length > 0 ? activeDemand.displayIndices : [0];
  const displayKey = targets.join(',');
  const displayChanged = lastActiveDisplayKey !== '' && lastActiveDisplayKey !== displayKey;
  lastActiveDisplayKey = displayKey;

  if (displayChanged) {
    lastDisplaySwitchStartMs = performance.now();
    lastDisplaySwitchTargetIdx = targets[0];
  }

  const wanted = new Set(targets);
  // Keep inactive monitor pipelines WARM (do not destroy MediaStream/VideoEncoder)
  // so switching back and forth between M1/M2 is near-instant (<50 ms) with zero idle CPU cost.
  for (const [idx, p] of pipelines.entries()) {
    if (wanted.has(idx)) {
      p.prevImageData = null;
      p.forceNextKeyframe = true;
      p.encoderFailed = false;
    }
  }

  const fps = effectiveTargetFps();

  void ensureAudioLoopback(activeDemand.audioNeeded);
  // Fire an immediate tick so monitor switches and quality changes render without waiting a full frame interval
  void captureAllDisplaysTick();
  captureTimer = window.setInterval(() => {
    void captureAllDisplaysTick();
  }, Math.max(16, Math.round(1000 / fps)));
}

api.on('opendesk:capture-demand', (demand: unknown) => {
  activeDemand = demand as CaptureDemand;
  if (typeof activeDemand.adaptiveBitrateFactor === 'number') {
    adaptiveBitrateFactor = Math.max(0.12, Math.min(1, activeDemand.adaptiveBitrateFactor));
  }
  reconfigureLoop();
});

api.on('opendesk:capture-bitrate', (payload: unknown) => {
  const p = payload as { factor?: number; paused?: boolean };
  if (typeof p.factor === 'number') {
    adaptiveBitrateFactor = Math.max(0.12, Math.min(1, p.factor));
  }
  if (typeof p.paused === 'boolean' && p.paused !== capturePaused) {
    capturePaused = p.paused;
    if (!capturePaused && activeDemand.needed) {
      for (const pipe of pipelines.values()) pipe.forceNextKeyframe = true;
      void captureAllDisplaysTick();
    }
  }
});

api.on('opendesk:force-keyframe', (payload: unknown) => {
  const p = payload as { displayIndex?: number };
  if (typeof p.displayIndex === 'number') {
    const pipe = pipelines.get(p.displayIndex);
    if (pipe) pipe.forceNextKeyframe = true;
  } else {
    for (const pipe of pipelines.values()) {
      pipe.forceNextKeyframe = true;
    }
  }
});
