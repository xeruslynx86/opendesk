import {
  CodecMode,
  NetworkSpeedTier,
  QualityPreset,
  TargetBitrateKbps,
  TargetFps,
  TransportPreference,
} from './types';

export const VALID_TARGET_BITRATES_KBPS: ReadonlyArray<TargetBitrateKbps> = [
  'auto',
  1000,
  2000,
  3500,
  6000,
  10000,
  15000,
] as const;

export function normalizeTargetBitrateKbps(raw: unknown): TargetBitrateKbps {
  if (raw === 'auto' || raw === undefined || raw === null) return 'auto';
  const num = Number(raw);
  if (num === 1000 || num === 2000 || num === 3500 || num === 6000 || num === 10000 || num === 15000) {
    return num;
  }
  return 'auto';
}

export function normalizeTransportPreference(raw: unknown): TransportPreference {
  if (raw === 'auto' || raw === 'udp-p2p' || raw === 'tcp') return raw;
  return 'auto';
}

export function baseBitrateForPresetBps(preset: QualityPreset): number {
  switch (preset) {
    case 'best':
      return 6_000_000;
    case 'balanced':
      return 2_500_000;
    case 'fast':
      return 1_200_000;
    default: {
      const _exhaustive: never = preset;
      return _exhaustive;
    }
  }
}

export function resolveTargetBitrateBps(
  preset: QualityPreset,
  targetBitrateKbps: TargetBitrateKbps | undefined,
  autoBitrate: boolean,
  bitrateFactor: number
): number {
  if (typeof targetBitrateKbps === 'number' && targetBitrateKbps > 0) {
    return targetBitrateKbps * 1000;
  }
  const base = baseBitrateForPresetBps(preset);
  if (!autoBitrate) return base;
  return Math.max(300_000, Math.round(base * Math.max(0.12, Math.min(1, bitrateFactor))));
}

export function formatBitrateKbps(kbps: number | undefined): string {
  if (!kbps || kbps <= 0 || !Number.isFinite(kbps)) return '-- kbps';
  if (kbps >= 1000) {
    return `${(kbps / 1000).toFixed(1)} Mbps`;
  }
  return `${Math.round(kbps)} kbps`;
}

export function formatTransportModeLabel(mode: 'tcp' | 'udp-p2p'): string {
  switch (mode) {
    case 'udp-p2p':
      return 'UDP P2P';
    case 'tcp':
      return 'TCP';
    default: {
      const _exhaustive: never = mode;
      return _exhaustive;
    }
  }
}

export interface NetworkAdaptState {
  tier: NetworkSpeedTier;
  bitrateFactor: number;
  effectiveFps: 15 | 24 | 30 | 60;
  effectiveCodec: CodecMode;
  degradedStreak: number;
  healthyStreak: number;
  congestionBackoffCount: number;
  lastChangeMs: number;
}

export interface NetworkAdaptInput {
  nowMs: number;
  rttMs: number;
  congested: boolean;
  socketQueueBytes: number;
  droppedFrames: boolean;
  qualityPreset: QualityPreset;
  targetFps: TargetFps;
  codecMode: CodecMode;
  autoBitrate: boolean;
}

export interface NetworkAdaptResult {
  nextState: NetworkAdaptState;
  bitrateChanged: boolean;
  demandChanged: boolean;
  tierChanged: boolean;
  reason: string;
}

const TIER_RANK: Record<NetworkSpeedTier, number> = {
  constrained: 0,
  moderate: 1,
  good: 2,
  excellent: 3,
};

export function resolveNumericFps(targetFps: TargetFps | undefined, autoFallback: 15 | 24 | 30 | 60 = 30): 15 | 24 | 30 | 60 {
  if (targetFps === 15 || targetFps === 24 || targetFps === 30 || targetFps === 60) {
    return targetFps;
  }
  return autoFallback;
}

export function fpsForTier(tier: NetworkSpeedTier): 15 | 24 | 30 | 60 {
  switch (tier) {
    case 'excellent':
      return 60;
    case 'good':
      return 30;
    case 'moderate':
      return 24;
    case 'constrained':
      return 15;
    default: {
      const _exhaustive: never = tier;
      return _exhaustive;
    }
  }
}

export function codecForTier(tier: NetworkSpeedTier): CodecMode {
  switch (tier) {
    case 'excellent':
      return 'h264-high';
    case 'good':
      return 'h264-high';
    case 'moderate':
      return 'hevc';
    case 'constrained':
      // Stay on hardware-accelerated HEVC instead of tearing down to CPU VP9 during brief dips
      return 'hevc';
    default: {
      const _exhaustive: never = tier;
      return _exhaustive;
    }
  }
}

export function bitrateFactorForTier(tier: NetworkSpeedTier, preset: QualityPreset, rttMs = 0): number {
  const floor = preset === 'best' ? 0.2 : preset === 'balanced' ? 0.25 : 0.3;
  switch (tier) {
    case 'excellent':
      return 1.0;
    case 'good':
      return 0.85;
    case 'moderate':
      return Math.max(floor, 0.55);
    case 'constrained':
      // During severe TCP bufferbloat stalls (RTT >= 500ms), squeeze bitrate extra low so the pipe drains fast
      if (rttMs >= 500) {
        return preset === 'best' ? 0.14 : preset === 'balanced' ? 0.18 : 0.25;
      }
      return floor;
    default: {
      const _exhaustive: never = tier;
      return _exhaustive;
    }
  }
}

export function classifyNetworkTier(
  rttMs: number,
  congested: boolean,
  socketQueueBytes: number,
  droppedFrames: boolean
): NetworkSpeedTier {
  if (droppedFrames || congested || rttMs > 180 || socketQueueBytes >= 320 * 1024) {
    return 'constrained';
  }
  if (rttMs > 95 || socketQueueBytes >= 140 * 1024) {
    return 'moderate';
  }
  if (rttMs > 0 && rttMs <= 45 && socketQueueBytes < 64 * 1024) {
    return 'excellent';
  }
  // rttMs === 0 (before first RTT probe completes) or 46..95ms
  return 'good';
}

export function createInitialNetworkAdaptState(
  targetFps: TargetFps,
  codecMode: CodecMode,
  nowMs = Date.now()
): NetworkAdaptState {
  const initialTier: NetworkSpeedTier = 'good';
  return {
    tier: initialTier,
    bitrateFactor: 1.0,
    effectiveFps: targetFps === 'auto' ? fpsForTier(initialTier) : resolveNumericFps(targetFps, 30),
    effectiveCodec: codecMode === 'auto' ? codecForTier(initialTier) : codecMode,
    degradedStreak: 0,
    healthyStreak: 0,
    congestionBackoffCount: 0,
    lastChangeMs: nowMs,
  };
}

const UPGRADE_BACKOFF_COOLDOWNS_MS = [6000, 14000, 24000, 36000, 48000];

/**
 * Hysteresis-guarded network speed adaptation for Auto Bitrate, Auto FPS, and Auto Codec.
 * - Steps down 1 tier on isolated frame drops / mild congestion; jumps straight to constrained only on acute RTT/queue stalls.
 * - Uses exponential backoff cooldowns after congestion events to eliminate 6-second sawtooth oscillation into a link ceiling.
 * - Strictly honors explicit user overrides when targetFps !== 'auto', codecMode !== 'auto', or autoBitrate === false.
 */
export function stepNetworkAdaptation(
  prev: NetworkAdaptState,
  input: NetworkAdaptInput
): NetworkAdaptResult {
  let measuredTier = classifyNetworkTier(
    input.rttMs,
    input.congested,
    input.socketQueueBytes,
    input.droppedFrames
  );

  // Schmitt-trigger RTT hysteresis: prevent normal Tailscale/WAN RTT jitter (30-60ms)
  // from flapping excellent <-> good and forcing repeated hardware encoder reconfigurations.
  if (
    prev.tier === 'excellent' &&
    measuredTier === 'good' &&
    !input.congested &&
    !input.droppedFrames &&
    input.rttMs <= 62 &&
    input.socketQueueBytes < 96 * 1024
  ) {
    measuredTier = 'excellent';
  } else if (
    prev.tier === 'good' &&
    measuredTier === 'moderate' &&
    !input.congested &&
    !input.droppedFrames &&
    input.rttMs <= 115 &&
    input.socketQueueBytes < 160 * 1024
  ) {
    measuredTier = 'good';
  }

  const prevRank = TIER_RANK[prev.tier];
  const measuredRank = TIER_RANK[measuredTier];
  const elapsed = input.nowMs - prev.lastChangeMs;

  let nextTier = prev.tier;
  let degradedStreak = prev.degradedStreak;
  let healthyStreak = prev.healthyStreak;
  let congestionBackoffCount = prev.congestionBackoffCount ?? 0;
  let lastChangeMs = prev.lastChangeMs;
  let reason = '';

  if (measuredRank < prevRank) {
    degradedStreak += 1;
    healthyStreak = 0;
    const acuteStall = input.rttMs > 240 || input.socketQueueBytes >= 512 * 1024;
    const dropOrCongested = input.droppedFrames || input.congested;
    const cooldownMs = acuteStall ? 2000 : dropOrCongested ? 2500 : 4000;
    if ((acuteStall || dropOrCongested || degradedStreak >= 2) && elapsed >= cooldownMs) {
      // Jump straight to constrained only on acute high-RTT / deep-queue stalls;
      // otherwise step down smoothly 1 tier at a time to avoid abrupt 60→15 FPS cliffs.
      const targetRank = acuteStall ? measuredRank : Math.max(measuredRank, prevRank - 1);
      nextTier = (Object.keys(TIER_RANK) as NetworkSpeedTier[]).find((k) => TIER_RANK[k] === targetRank) ?? measuredTier;
      degradedStreak = 0;
      if (dropOrCongested || acuteStall) {
        congestionBackoffCount = Math.min(UPGRADE_BACKOFF_COOLDOWNS_MS.length - 1, congestionBackoffCount + 1);
      }
      lastChangeMs = input.nowMs;
      reason = input.droppedFrames
        ? `frame drop / socket backpressure (RTT ${Math.round(input.rttMs)} ms)`
        : input.congested
          ? `socket congestion (queue ${Math.round(input.socketQueueBytes / 1024)} KB, RTT ${Math.round(input.rttMs)} ms)`
          : `elevated RTT (${Math.round(input.rttMs)} ms)`;
    }
  } else if (measuredRank > prevRank) {
    healthyStreak += 1;
    degradedStreak = 0;
    const upgradeCooldownMs =
      UPGRADE_BACKOFF_COOLDOWNS_MS[Math.min(congestionBackoffCount, UPGRADE_BACKOFF_COOLDOWNS_MS.length - 1)];
    if (healthyStreak >= 3 && elapsed >= upgradeCooldownMs) {
      // Step up one tier at a time for smooth, glitch-free recovery
      const targetRank = Math.min(measuredRank, prevRank + 1);
      nextTier = (Object.keys(TIER_RANK) as NetworkSpeedTier[]).find((k) => TIER_RANK[k] === targetRank) ?? measuredTier;
      healthyStreak = 0;
      congestionBackoffCount = Math.max(0, congestionBackoffCount - 1);
      lastChangeMs = input.nowMs;
      reason = `link improved (RTT ${Math.round(input.rttMs)} ms)`;
    }
  } else {
    degradedStreak = 0;
    healthyStreak = 0;
    if (congestionBackoffCount > 0 && elapsed >= 45000) {
      congestionBackoffCount -= 1;
      lastChangeMs = input.nowMs;
    }
  }

  const desiredBitrateFactor = input.autoBitrate
    ? bitrateFactorForTier(nextTier, input.qualityPreset, input.rttMs)
    : 1.0;
  const desiredFps: 15 | 24 | 30 | 60 =
    input.targetFps === 'auto' ? fpsForTier(nextTier) : resolveNumericFps(input.targetFps, 30);
  const desiredCodec: CodecMode =
    input.codecMode === 'auto' ? codecForTier(nextTier) : input.codecMode;

  const tierChanged = nextTier !== prev.tier;
  const bitrateChanged = desiredBitrateFactor !== prev.bitrateFactor;
  const demandChanged = desiredFps !== prev.effectiveFps || desiredCodec !== prev.effectiveCodec;

  const nextState: NetworkAdaptState = {
    tier: nextTier,
    bitrateFactor: desiredBitrateFactor,
    effectiveFps: desiredFps,
    effectiveCodec: desiredCodec,
    degradedStreak,
    healthyStreak,
    congestionBackoffCount,
    lastChangeMs: tierChanged ? input.nowMs : lastChangeMs,
  };

  if (!reason && (bitrateChanged || demandChanged)) {
    reason = `network tier ${nextTier} (RTT ${Math.round(input.rttMs)} ms)`;
  }

  return {
    nextState,
    bitrateChanged,
    demandChanged,
    tierChanged,
    reason,
  };
}
