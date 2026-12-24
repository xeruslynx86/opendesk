/**
 * Pure domain logic for smooth remote audio playback and capture gating.
 *
 * - `AudioJitterBuffer`: Stereo Float32 ring buffer with adaptive pre-buffering,
 *   5ms click-free fade ramps on startup/underrun, and gentle 1.03x linear
 *   resampling catch-up so TCP jitter and clock skew never cause audible chops,
 *   clicks, or overlapping AudioBufferSourceNode stutters.
 * - `AudioSilenceGate`: Hangover-based silence gate (~600ms tail) so quiet
 *   syllables, reverb tails, and soft music passages are never chopped mid-phrase.
 * - `buildAudioPlaybackWorkletSource`: Generates the self-contained
 *   `AudioWorkletProcessor` script executing the exact same jitter-buffer engine
 *   on the OS real-time audio thread (immune to main-thread video/DOM stalls).
 */

export interface AudioJitterConfig {
  sampleRate?: number;
  baseTargetMs?: number;
  maxTargetMs?: number;
  highWaterExtraMs?: number;
  maxBufferMs?: number;
  fadeMs?: number;
  catchUpRate?: number;
  relaxAfterCleanMs?: number;
}

export interface AudioJitterStats {
  bufferedMs: number;
  targetMs: number;
  priming: boolean;
  catchingUp: boolean;
  underrunCount: number;
  overflowTrimCount: number;
}

export class AudioJitterBuffer {
  private readonly sampleRate: number;
  private readonly capacity: number;
  private readonly bufL: Float32Array;
  private readonly bufR: Float32Array;

  private readonly baseTargetFrames: number;
  private readonly maxTargetFrames: number;
  private readonly highWaterExtraFrames: number;
  private readonly maxBufferFrames: number;
  private readonly fadeFrames: number;
  private readonly catchUpRate: number;
  private readonly relaxAfterCleanFrames: number;

  private targetFrames: number;
  private readPos = 0;
  private writePos = 0;
  private available = 0;

  private priming = true;
  private catchingUp = false;
  private fadeInRemaining = 0;
  private lastL = 0;
  private lastR = 0;
  private cleanFramesSinceUnderrun = 0;

  private underrunCount = 0;
  private overflowTrimCount = 0;

  constructor(config: AudioJitterConfig = {}) {
    this.sampleRate = Math.max(8000, Math.round(config.sampleRate ?? 48000));
    this.capacity = this.sampleRate; // 1.0s stereo ring buffer
    this.bufL = new Float32Array(this.capacity);
    this.bufR = new Float32Array(this.capacity);

    const baseTargetMs = config.baseTargetMs ?? 85;
    const maxTargetMs = Math.max(baseTargetMs, config.maxTargetMs ?? 170);
    const highWaterExtraMs = config.highWaterExtraMs ?? 90;
    const maxBufferMs = Math.max(maxTargetMs + highWaterExtraMs + 60, config.maxBufferMs ?? 380);
    const fadeMs = config.fadeMs ?? 5;

    this.baseTargetFrames = Math.round((this.sampleRate * baseTargetMs) / 1000);
    this.maxTargetFrames = Math.round((this.sampleRate * maxTargetMs) / 1000);
    this.highWaterExtraFrames = Math.round((this.sampleRate * highWaterExtraMs) / 1000);
    this.maxBufferFrames = Math.min(this.capacity - 256, Math.round((this.sampleRate * maxBufferMs) / 1000));
    this.fadeFrames = Math.max(16, Math.round((this.sampleRate * fadeMs) / 1000));
    this.catchUpRate = config.catchUpRate ?? 1.03;
    this.relaxAfterCleanFrames = Math.round((this.sampleRate * (config.relaxAfterCleanMs ?? 15000)) / 1000);

    this.targetFrames = this.baseTargetFrames;
  }

  reset(): void {
    this.readPos = 0;
    this.writePos = 0;
    this.available = 0;
    this.priming = true;
    this.catchingUp = false;
    this.fadeInRemaining = 0;
    this.lastL = 0;
    this.lastR = 0;
    this.cleanFramesSinceUnderrun = 0;
    this.targetFrames = this.baseTargetFrames;
  }

  push(left: Float32Array, right?: Float32Array): void {
    const frames = left.length;
    if (frames === 0) return;
    const srcR = right && right.length === frames ? right : left;

    // Guard against absurdly huge chunks exceeding capacity
    const startOffset = frames > this.maxBufferFrames ? frames - this.targetFrames : 0;
    const toWrite = frames - startOffset;

    // If a multi-second stall suddenly releases a massive backlog, trim cleanly to target cushion
    if (this.available + toWrite > this.maxBufferFrames) {
      const desiredKeep = Math.max(0, this.targetFrames - toWrite);
      const drop = Math.max(0, this.available - desiredKeep);
      if (drop > 0) {
        this.readPos = (this.readPos + drop) % this.capacity;
        this.available = Math.max(0, this.available - drop);
        this.fadeInRemaining = this.fadeFrames;
        this.overflowTrimCount++;
      }
    }

    let wp = this.writePos;
    const cap = this.capacity;
    for (let i = startOffset; i < frames; i++) {
      this.bufL[wp] = left[i];
      this.bufR[wp] = srcR[i];
      wp++;
      if (wp >= cap) wp = 0;
    }
    this.writePos = wp;
    this.available += toWrite;
  }

  pull(outL: Float32Array, outR: Float32Array): void {
    const n = outL.length;
    if (this.priming) {
      if (this.available < this.targetFrames) {
        outL.fill(0);
        outR.fill(0);
        return;
      }
      this.priming = false;
      this.catchingUp = false;
      this.fadeInRemaining = this.fadeFrames;
    }

    // Gentle drift / burst catch-up hysteresis
    const highWater = this.targetFrames + this.highWaterExtraFrames;
    const catchUpRelease = this.targetFrames + Math.round(this.sampleRate * 0.02);
    if (!this.catchingUp && this.available > highWater) {
      this.catchingUp = true;
    } else if (this.catchingUp && this.available <= catchUpRelease) {
      this.catchingUp = false;
    }

    const step = this.catchingUp ? this.catchUpRate : 1.0;
    const cap = this.capacity;

    for (let i = 0; i < n; i++) {
      if (this.available < step + 1) {
        // Underrun: smoothly ramp remaining quantum samples to zero to prevent clicks/pops
        const rem = n - i;
        const rampLen = Math.min(rem, this.fadeFrames);
        for (let k = 0; k < rem; k++) {
          const factor = k < rampLen ? 1 - (k + 1) / rampLen : 0;
          outL[i + k] = this.lastL * factor;
          outR[i + k] = this.lastR * factor;
        }
        this.lastL = 0;
        this.lastR = 0;
        this.priming = true;
        this.catchingUp = false;
        this.underrunCount++;
        this.cleanFramesSinceUnderrun = 0;
        // Adaptively widen cushion by +25ms (up to maxTargetFrames) so jittery links stabilize
        this.targetFrames = Math.min(
          this.maxTargetFrames,
          this.targetFrames + Math.round(this.sampleRate * 0.025)
        );
        return;
      }

      const idx0 = Math.floor(this.readPos) % cap;
      const idx1 = idx0 + 1 >= cap ? 0 : idx0 + 1;
      const frac = this.readPos - Math.floor(this.readPos);

      let sL = this.bufL[idx0] + (this.bufL[idx1] - this.bufL[idx0]) * frac;
      let sR = this.bufR[idx0] + (this.bufR[idx1] - this.bufR[idx0]) * frac;

      if (this.fadeInRemaining > 0) {
        const gain = 1 - this.fadeInRemaining / this.fadeFrames;
        sL *= gain;
        sR *= gain;
        this.fadeInRemaining--;
      }

      outL[i] = sL;
      outR[i] = sR;
      this.lastL = sL;
      this.lastR = sR;

      this.readPos += step;
      if (this.readPos >= cap) this.readPos -= cap;
      this.available -= step;
    }

    this.cleanFramesSinceUnderrun += n;
    if (
      this.targetFrames > this.baseTargetFrames &&
      this.cleanFramesSinceUnderrun >= this.relaxAfterCleanFrames
    ) {
      this.targetFrames = Math.max(
        this.baseTargetFrames,
        this.targetFrames - Math.round(this.sampleRate * 0.01)
      );
      this.cleanFramesSinceUnderrun = 0;
    }
  }

  getStats(): AudioJitterStats {
    return {
      bufferedMs: (this.available / this.sampleRate) * 1000,
      targetMs: (this.targetFrames / this.sampleRate) * 1000,
      priming: this.priming,
      catchingUp: this.catchingUp,
      underrunCount: this.underrunCount,
      overflowTrimCount: this.overflowTrimCount,
    };
  }
}

export class AudioSilenceGate {
  private readonly threshold: number;
  private readonly hangoverChunks: number;
  private hangoverRemaining = 0;

  constructor(threshold = 0.00015, hangoverChunks = 30) {
    this.threshold = threshold;
    this.hangoverChunks = Math.max(0, hangoverChunks);
  }

  reset(): void {
    this.hangoverRemaining = 0;
  }

  shouldTransmit(left: Float32Array, right?: Float32Array): boolean {
    const frames = left.length;
    if (frames === 0) return false;
    const srcR = right && right.length === frames ? right : left;
    let sum = 0;
    let count = 0;
    for (let i = 0; i < frames; i += 4) {
      sum += Math.abs(left[i]) + Math.abs(srcR[i]);
      count += 2;
    }
    const avg = count > 0 ? sum / count : 0;
    if (avg >= this.threshold) {
      this.hangoverRemaining = this.hangoverChunks;
      return true;
    }
    if (this.hangoverRemaining > 0) {
      this.hangoverRemaining--;
      return true;
    }
    return false;
  }
}

/**
 * Self-contained AudioWorkletProcessor source string for the browser renderer.
 * Mirrors `AudioJitterBuffer` directly on the real-time audio thread.
 */
export function buildAudioPlaybackWorkletSource(): string {
  return `
class OpenDeskAudioPlaybackProcessor extends AudioWorkletProcessor {
  constructor() {
    super();
    this.sr = sampleRate || 48000;
    this.cap = this.sr;
    this.bufL = new Float32Array(this.cap);
    this.bufR = new Float32Array(this.cap);
    this.baseTargetFrames = Math.round(this.sr * 0.085);
    this.maxTargetFrames = Math.round(this.sr * 0.17);
    this.highWaterExtraFrames = Math.round(this.sr * 0.09);
    this.maxBufferFrames = Math.min(this.cap - 256, Math.round(this.sr * 0.38));
    this.fadeFrames = Math.max(16, Math.round(this.sr * 0.005));
    this.catchUpRate = 1.03;
    this.relaxAfterCleanFrames = Math.round(this.sr * 15);
    this.resetState();

    this.port.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg) return;
      if (msg.type === 'reset') {
        this.resetState();
        return;
      }
      if (msg.type === 'pcm' && msg.left) {
        this.pushPcm(msg.left, msg.right || msg.left);
      }
    };
  }

  resetState() {
    this.targetFrames = this.baseTargetFrames;
    this.readPos = 0;
    this.writePos = 0;
    this.available = 0;
    this.priming = true;
    this.catchingUp = false;
    this.fadeInRemaining = 0;
    this.lastL = 0;
    this.lastR = 0;
    this.cleanFramesSinceUnderrun = 0;
  }

  pushPcm(left, right) {
    const frames = left.length;
    if (!frames) return;
    const startOffset = frames > this.maxBufferFrames ? frames - this.targetFrames : 0;
    const toWrite = frames - startOffset;

    if (this.available + toWrite > this.maxBufferFrames) {
      const desiredKeep = Math.max(0, this.targetFrames - toWrite);
      const drop = Math.max(0, this.available - desiredKeep);
      if (drop > 0) {
        this.readPos = (this.readPos + drop) % this.cap;
        this.available = Math.max(0, this.available - drop);
        this.fadeInRemaining = this.fadeFrames;
      }
    }

    let wp = this.writePos;
    const cap = this.cap;
    for (let i = startOffset; i < frames; i++) {
      this.bufL[wp] = left[i];
      this.bufR[wp] = right[i];
      wp++;
      if (wp >= cap) wp = 0;
    }
    this.writePos = wp;
    this.available += toWrite;
  }

  process(_inputs, outputs) {
    const output = outputs[0];
    if (!output || output.length === 0) return true;
    const outL = output[0];
    const outR = output.length > 1 ? output[1] : null;
    const n = outL.length;

    if (this.priming) {
      if (this.available < this.targetFrames) {
        outL.fill(0);
        if (outR) outR.fill(0);
        return true;
      }
      this.priming = false;
      this.catchingUp = false;
      this.fadeInRemaining = this.fadeFrames;
    }

    const highWater = this.targetFrames + this.highWaterExtraFrames;
    const catchUpRelease = this.targetFrames + Math.round(this.sr * 0.02);
    if (!this.catchingUp && this.available > highWater) {
      this.catchingUp = true;
    } else if (this.catchingUp && this.available <= catchUpRelease) {
      this.catchingUp = false;
    }

    const step = this.catchingUp ? this.catchUpRate : 1.0;
    const cap = this.cap;

    for (let i = 0; i < n; i++) {
      if (this.available < step + 1) {
        const rem = n - i;
        const rampLen = Math.min(rem, this.fadeFrames);
        for (let k = 0; k < rem; k++) {
          const factor = k < rampLen ? 1 - (k + 1) / rampLen : 0;
          outL[i + k] = this.lastL * factor;
          if (outR) outR[i + k] = this.lastR * factor;
        }
        this.lastL = 0;
        this.lastR = 0;
        this.priming = true;
        this.catchingUp = false;
        this.cleanFramesSinceUnderrun = 0;
        this.targetFrames = Math.min(
          this.maxTargetFrames,
          this.targetFrames + Math.round(this.sr * 0.025)
        );
        return true;
      }

      const idx0 = Math.floor(this.readPos) % cap;
      const idx1 = idx0 + 1 >= cap ? 0 : idx0 + 1;
      const frac = this.readPos - Math.floor(this.readPos);

      let sL = this.bufL[idx0] + (this.bufL[idx1] - this.bufL[idx0]) * frac;
      let sR = this.bufR[idx0] + (this.bufR[idx1] - this.bufR[idx0]) * frac;

      if (this.fadeInRemaining > 0) {
        const gain = 1 - this.fadeInRemaining / this.fadeFrames;
        sL *= gain;
        sR *= gain;
        this.fadeInRemaining--;
      }

      outL[i] = sL;
      if (outR) outR[i] = sR;
      this.lastL = sL;
      this.lastR = sR;

      this.readPos += step;
      if (this.readPos >= cap) this.readPos -= cap;
      this.available -= step;
    }

    this.cleanFramesSinceUnderrun += n;
    if (
      this.targetFrames > this.baseTargetFrames &&
      this.cleanFramesSinceUnderrun >= this.relaxAfterCleanFrames
    ) {
      this.targetFrames = Math.max(
        this.baseTargetFrames,
        this.targetFrames - Math.round(this.sr * 0.01)
      );
      this.cleanFramesSinceUnderrun = 0;
    }

    return true;
  }
}
registerProcessor('opendesk-audio-playback', OpenDeskAudioPlaybackProcessor);
`;
}
