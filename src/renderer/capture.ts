import { FrameHeader, QualityPreset } from '../domain/types';

interface CaptureDemand {
  needed: boolean;
  displayIndices: number[];
  qualityPreset: QualityPreset;
  grayscale: boolean;
  audioNeeded: boolean;
}

interface CaptureSourceInfo {
  id: string;
  displayId: string;
  name: string;
  thumbnailDataUrl: string;
}

const api = window.opendesk;

let activeDemand: CaptureDemand = {
  needed: false,
  displayIndices: [],
  qualityPreset: 'balanced',
  grayscale: false,
  audioNeeded: false,
};

let captureTimer: number | null = null;
let videoStream: MediaStream | null = null;
let videoEl: HTMLVideoElement | null = null;
let audioStream: MediaStream | null = null;
let audioCtx: AudioContext | null = null;
let audioProcessor: ScriptProcessorNode | null = null;
let currentSourceId: string | null = null;
let currentDisplayIndex = 0;
let frameSeq = 0;
let prevImageData: Uint8ClampedArray | null = null;
let prevWidth = 0;
let prevHeight = 0;
let framesSinceKeyframe = 0;

const canvas = document.createElement('canvas');
const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
const tileCanvas = document.createElement('canvas');
const tileCtx = tileCanvas.getContext('2d')!;

function presetParams(preset: QualityPreset): { fps: number; jpegQuality: number; maxWidth: number } {
  switch (preset) {
    case 'best':
      return { fps: 30, jpegQuality: 0.86, maxWidth: 1920 };
    case 'balanced':
      return { fps: 20, jpegQuality: 0.68, maxWidth: 1440 };
    case 'fast':
      return { fps: 15, jpegQuality: 0.45, maxWidth: 1024 };
    default: {
      const _exhaustive: never = preset;
      return _exhaustive;
    }
  }
}

async function ensureStreamForDisplay(displayIndex: number): Promise<boolean> {
  const { displays, sources } = (await api.getCaptureSources()) as {
    displays: Array<{ id: string; index: number; width: number; height: number }>;
    sources: CaptureSourceInfo[];
  };
  const targetDisplay = displays[displayIndex] ?? displays[0];
  const matchedSource =
    sources.find((s) => targetDisplay && s.displayId === targetDisplay.id) ??
    sources[displayIndex] ??
    sources[0];

  if (!matchedSource) return false;
  if (currentSourceId === matchedSource.id && videoStream && videoEl) {
    return true;
  }

  stopVideoStream();
  currentSourceId = matchedSource.id;
  currentDisplayIndex = displayIndex;
  prevImageData = null;

  try {
    const constraints = {
      audio: false,
      video: {
        mandatory: {
          chromeMediaSource: 'desktop',
          chromeMediaSourceId: matchedSource.id,
          maxFrameRate: 30,
        },
      },
    } as unknown as MediaStreamConstraints;

    videoStream = await navigator.mediaDevices.getUserMedia(constraints);
    videoEl = document.createElement('video');
    videoEl.srcObject = videoStream;
    videoEl.muted = true;
    await videoEl.play();
    return true;
  } catch {
    // Fallback to desktopCapturer thumbnail polling if WebRTC capture fails on headless VM
    videoStream = null;
    videoEl = null;
    return false;
  }
}

async function ensureAudioLoopback(enabled: boolean): Promise<void> {
  if (!enabled) {
    stopAudioStream();
    return;
  }
  if (audioStream) return;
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
    audioStream = await navigator.mediaDevices.getUserMedia(constraints);
    // Stop extra video track immediately; we only want system loopback audio
    for (const vt of audioStream.getVideoTracks()) vt.stop();
    if (audioStream.getAudioTracks().length === 0) {
      stopAudioStream();
      return;
    }

    audioCtx = new AudioContext({ sampleRate: 24000 });
    const src = audioCtx.createMediaStreamSource(audioStream);
    audioProcessor = audioCtx.createScriptProcessor(2048, 1, 1);
    audioProcessor.onaudioprocess = (ev) => {
      if (!activeDemand.needed || !activeDemand.audioNeeded) return;
      const input = ev.inputBuffer.getChannelData(0);
      const pcm16 = new Int16Array(input.length);
      let energy = 0;
      for (let i = 0; i < input.length; i++) {
        const s = Math.max(-1, Math.min(1, input[i]));
        pcm16[i] = s < 0 ? s * 0x8000 : s * 0x7fff;
        energy += Math.abs(s);
      }
      // Skip pure silence to conserve bandwidth
      if (energy / input.length < 0.0005) return;
      api.pushCapturedAudio(
        {
          sampleRate: 24000,
          channels: 1,
          format: 'pcm16',
          timestampMs: Date.now(),
        },
        new Uint8Array(pcm16.buffer)
      );
    };
    src.connect(audioProcessor);
    audioProcessor.connect(audioCtx.destination);
  } catch {
    stopAudioStream();
  }
}

function stopVideoStream(): void {
  if (videoStream) {
    for (const t of videoStream.getTracks()) t.stop();
    videoStream = null;
  }
  videoEl = null;
  currentSourceId = null;
  prevImageData = null;
}

function stopAudioStream(): void {
  if (audioProcessor) {
    audioProcessor.disconnect();
    audioProcessor = null;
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

let captureInFlight = false;

async function captureTick(): Promise<void> {
  if (!activeDemand.needed || captureInFlight) return;
  captureInFlight = true;
  try {
    const targetDisplay = activeDemand.displayIndices[0] ?? 0;
    const { jpegQuality, maxWidth } = presetParams(activeDemand.qualityPreset);

    if (currentDisplayIndex !== targetDisplay || !videoEl) {
      await ensureStreamForDisplay(targetDisplay);
    }

    if (videoEl && videoEl.readyState >= 2 && videoEl.videoWidth > 0) {
      const scale = Math.min(1, maxWidth / videoEl.videoWidth);
      const w = Math.max(2, Math.round(videoEl.videoWidth * scale));
      const h = Math.max(2, Math.round(videoEl.videoHeight * scale));

      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        prevImageData = null;
      }

      ctx.filter = activeDemand.grayscale ? 'grayscale(100%)' : 'none';
      ctx.drawImage(videoEl, 0, 0, w, h);
      const currentData = ctx.getImageData(0, 0, w, h).data;

      framesSinceKeyframe++;
      const forceFull = !prevImageData || prevWidth !== w || prevHeight !== h || framesSinceKeyframe >= 60;

      if (forceFull) {
        framesSinceKeyframe = 0;
        const bytes = await encodeCanvasBytes(canvas, 'webp', jpegQuality);
        if (bytes.length > 0) {
          const header: FrameHeader = {
            displayIndex: targetDisplay,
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
      } else if (prevImageData) {
        const dirty = computeDirtyRect(prevImageData, currentData, w, h);
        if (dirty) {
          const areaRatio = (dirty.width * dirty.height) / (w * h);
          if (areaRatio > 0.65) {
            const bytes = await encodeCanvasBytes(canvas, 'webp', jpegQuality);
            if (bytes.length > 0) {
              api.pushCapturedFrame(
                {
                  displayIndex: targetDisplay,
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
            tileCanvas.width = dirty.width;
            tileCanvas.height = dirty.height;
            tileCtx.drawImage(
              canvas,
              dirty.x,
              dirty.y,
              dirty.width,
              dirty.height,
              0,
              0,
              dirty.width,
              dirty.height
            );
            const bytes = await encodeCanvasBytes(tileCanvas, 'webp', jpegQuality);
            if (bytes.length > 0) {
              api.pushCapturedFrame(
                {
                  displayIndex: targetDisplay,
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

      prevImageData = new Uint8ClampedArray(currentData);
      prevWidth = w;
      prevHeight = h;
    } else {
      // Fallback: desktopCapturer thumbnail snapshot
      const { sources } = (await api.getCaptureSources()) as { sources: CaptureSourceInfo[] };
      const src = sources[targetDisplay] ?? sources[0];
      if (src?.thumbnailDataUrl) {
        const b64 = src.thumbnailDataUrl.split(',')[1] || '';
        const binStr = atob(b64);
        const bytes = new Uint8Array(binStr.length);
        for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
        api.pushCapturedFrame(
          {
            displayIndex: targetDisplay,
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
  } finally {
    captureInFlight = false;
  }
}

function reconfigureLoop(): void {
  if (captureTimer !== null) {
    window.clearInterval(captureTimer);
    captureTimer = null;
  }
  if (!activeDemand.needed) {
    stopVideoStream();
    stopAudioStream();
    return;
  }
  const { fps } = presetParams(activeDemand.qualityPreset);
  void ensureAudioLoopback(activeDemand.audioNeeded);
  captureTimer = window.setInterval(() => {
    void captureTick();
  }, Math.max(16, Math.round(1000 / fps)));
}

api.on('opendesk:capture-demand', (demand: unknown) => {
  activeDemand = demand as CaptureDemand;
  prevImageData = null; // Force fresh keyframe on display/quality change
  reconfigureLoop();
});
