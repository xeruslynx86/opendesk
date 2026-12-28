import { buildAudioPlaybackWorkletSource } from '../domain/audio-jitter';
import {
  formatBitrateKbps,
  formatTransportModeLabel,
  normalizeTargetBitrateKbps,
  normalizeTransportPreference,
} from '../domain/network-adapt';
import {
  ALL_CAPABILITY_KEYS,
  AudioChunkHeader,
  CapabilityFlags,
  CodecMode,
  FrameHeader,
  HostDiagStats,
  SessionDiagEntry,
  SpecialKeyAction,
  TargetBitrateKbps,
  TargetFps,
  TransportPreference,
  WhiteboardStroke,
} from '../domain/types';
import { renderDiagGraphsHtml } from './diag-graphs';
import { icon, monitorIcon } from './icons';
import { AppState, CAPABILITY_LABELS, SessionUiState } from './state';
import { encodeTerminalKeyEvent, renderAnsiToHtml } from './terminal-renderer';
import { escapeHtml, formatBytes, formatDuration, showToast } from './utils';

interface SessionVideoDecoder {
  decoder: VideoDecoder;
  codec: string;
  width: number;
  height: number;
  waitingForKey: boolean;
  waitingKeyStartedMs: number;
  lastSeq: number;
  lastKeyframeReqMs: number;
  droppedWhileWaitingKey: number;
  lastWaitingLogMs: number;
  lastOutOfOrderLogMs: number;
  lastDecodeQueueLogMs: number;
}

interface SessionAudioDecoder {
  decoder: AudioDecoder;
  sampleRate: number;
  channels: number;
  lastDescriptionBase64?: string;
}

interface SessionAudioPlayer {
  ctx: AudioContext;
  sampleRate: number;
  workletNode: AudioWorkletNode | null;
  workletBlobUrl: string | null;
  workletReady: boolean;
  workletFailed: boolean;
  pendingPcm: Array<{ left: Float32Array<ArrayBuffer>; right: Float32Array<ArrayBuffer> | null }>;
  fallbackNextTime: number;
  closed: boolean;
}

const liveCanvases = new Map<string, HTMLCanvasElement>();
const liveWbCanvases = new Map<string, HTMLCanvasElement>();
const liveViewportObservers = new Map<string, ResizeObserver>();
const liveDecoders = new Map<string, SessionVideoDecoder>();
const liveAudioDecoders = new Map<string, SessionAudioDecoder>();
const liveAudioPlayers = new Map<string, SessionAudioPlayer>();
const hudHideTimers = new Map<string, ReturnType<typeof setTimeout>>();

// Active controller session binding for global keyboard capture & fullscreen sync
let activeControllerCtx: {
  session: SessionUiState;
  state: AppState;
  canvas: HTMLCanvasElement;
  rerender: () => void;
} | null = null;
let globalListenersInstalled = false;

function isLocalEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.closest('.term-screen')) return true;
  return false;
}

function isEffectiveToolbarPinned(session: SessionUiState): boolean {
  return session.isFullscreen ? session.toolbarPinnedFullscreen : session.toolbarPinned;
}

/** Toggle HUD bar visibility in-place without rerender() so CSS slide transitions run smoothly. */
function setHudCollapsedDom(container: HTMLElement | Document, session: SessionUiState, collapsed: boolean): void {
  const sid = session.summary.sessionId;
  session.toolbarCollapsed = collapsed;
  const bar = container.querySelector<HTMLElement>(`#hud-bar-${sid}`);
  const pill = container.querySelector<HTMLElement>(`#hud-expand-pill-${sid}`);
  const zone = container.querySelector<HTMLElement>(`#hud-hover-zone-${sid}`);
  bar?.classList.toggle('is-collapsed', collapsed);
  pill?.classList.toggle('is-visible', collapsed);
  zone?.classList.toggle('is-inactive', !collapsed);
}

function clearHudHideTimer(sid: string): void {
  const t = hudHideTimers.get(sid);
  if (t) {
    clearTimeout(t);
    hudHideTimers.delete(sid);
  }
}

function formatDiagTime(ts: number): string {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

function effectiveSessionTargetFps(session: SessionUiState): number {
  if (typeof session.targetFps === 'number') return session.targetFps;
  return session.hostDiag?.targetFps || 30;
}

function formatTargetFpsLabel(session: SessionUiState): string {
  if (session.targetFps === 'auto') {
    const live = session.hostDiag?.targetFps;
    return live ? `Auto (${live})` : 'Auto';
  }
  return String(session.targetFps);
}

export function classifyStreamHealth(session: SessionUiState): {
  level: 'ok' | 'warn' | 'err';
  label: string;
  detail: string;
} {
  const host = session.hostDiag;
  const rtt = session.rttMs;
  const congested = session.congested || Boolean(host?.congested);
  const hostQKb = Math.round(((host?.socketQueueBytes ?? session.socketQueueBytes) || 0) / 1024);

  if (rtt > 200 || (congested && rtt > 100)) {
    return {
      level: 'err',
      label: 'Network / Connection Bottleneck',
      detail: `High RTT (${rtt} ms) or congested socket (${hostQKb} KB queued, ${host?.droppedVideoFrames ?? session.droppedVideoFrames} dropped). Likely internet/Tailscale link.`,
    };
  }
  if (congested || rtt > 130) {
    return {
      level: 'warn',
      label: 'Network Latency / Backpressure',
      detail: `RTT ${rtt} ms · Socket queue ${hostQKb} KB · Transport ${session.transportMode.toUpperCase()}.`,
    };
  }
  const expectedFps = effectiveSessionTargetFps(session);
  if (host && (host.encodeQueueSize > 2 || (host.captureFps > 0 && host.captureFps < expectedFps * 0.65))) {
    return {
      level: 'warn',
      label: 'Host Capture / Encoder Lag',
      detail: `Host capturing ${host.captureFps}/${expectedFps} FPS (encode queue ${host.encodeQueueSize}, ${host.encoderDroppedFrames} skipped). Host CPU/GPU is saturated.`,
    };
  }
  if (session.decodeQueueSize > 3 || session.maxFrameGapMs > 380) {
    return {
      level: 'warn',
      label: 'Local Decode / Frame Stall',
      detail: `Max frame gap ${Math.round(session.maxFrameGapMs)} ms · Decoder queue ${session.decodeQueueSize}.`,
    };
  }
  return {
    level: 'ok',
    label: 'Stream Healthy',
    detail: `Local ${session.fps} FPS · Host ${host ? host.captureFps : '—'} FPS · Target ${formatTargetFpsLabel(session)} FPS · RTT ${rtt || '—'} ms (${session.transportMode.toUpperCase()}${host?.networkTier ? ` · ${host.networkTier}` : ''})`,
  };
}

function buildLocalSessionDiagReport(session: SessionUiState): string {
  const health = classifyStreamHealth(session);
  const host = session.hostDiag;
  return [
    `Peer: ${session.summary.peerAlias} (${session.summary.peerId}) · Role: ${session.summary.role} · PeerOS: ${session.summary.peerOs} · LocalOS: ${activeControllerCtx?.state.platform ?? 'unknown'}`,
    `Input Settings: swapCmdCtrl=${session.swapCmdCtrl} mode=${session.keyboardMode} controlInput=${session.summary.capabilities.controlInput} cursorShape=${session.remoteCursorShape}`,
    `Status: ${health.label} — ${health.detail}`,
    `Local: ${session.fps}/${formatTargetFpsLabel(session)} FPS, RTT ${session.rttMs} ms, Link ${session.transportMode}, Quality ${session.qualityPreset}, AutoBitrate=${session.autoBitrate}, Codec ${session.activeCodecLabel || session.codecMode}, MaxGap ${Math.round(session.maxFrameGapMs)} ms, DecQueue ${session.decodeQueueSize}`,
    host
      ? `Host: ${host.captureFps}/${host.targetFps} FPS, ${host.width}x${host.height} ${host.codec}, Bitrate ${host.bitrateKbps} kbps (${Math.round(host.adaptiveFactor * 100)}%), Tier ${host.networkTier ?? 'unknown'}, EncQueue ${host.encodeQueueSize} (${host.encoderDroppedFrames} skip), SocketQueue ${Math.round(host.socketQueueBytes / 1024)} KB, NetDrops ${host.droppedVideoFrames}`
      : 'Host: telemetry not received yet',
    '--- Live Dual-End Session Events ---',
    ...session.diagLogs.map(
      (e) => `[${formatDiagTime(e.ts)}] [${e.side.toUpperCase()}] [${e.level.toUpperCase()}][${e.category}] ${e.message}`
    ),
  ].join('\n');
}

async function copyEndToEndSessionLogs(session: SessionUiState): Promise<void> {
  const sid = session.summary.sessionId;
  const uiReport = buildLocalSessionDiagReport(session);
  try {
    const res = await window.opendesk.collectEndToEndLogs(sid, uiReport);
    try {
      await navigator.clipboard.writeText(res.bundle);
    } catch {
      // Main process already wrote to OS clipboard
    }
    showToast(
      res.remoteIncluded
        ? 'Copied End-to-End logs (Controller + Remote) to clipboard'
        : 'Copied local logs (remote peer did not respond with E2E logs)',
      res.remoteIncluded ? 'success' : 'info'
    );
  } catch {
    try {
      await navigator.clipboard.writeText(uiReport);
      showToast('Copied local session logs to clipboard', 'info');
    } catch {
      showToast('Failed to copy End-to-End logs', 'error');
    }
  }
}

export function appendSessionDiag(
  session: SessionUiState,
  entry: Omit<SessionDiagEntry, 'ts'> & { ts?: number }
): void {
  session.diagLogs.push({
    ts: entry.ts ?? Date.now(),
    side: entry.side,
    level: entry.level,
    category: entry.category,
    message: entry.message,
  });
  if (session.diagLogs.length > 400) {
    session.diagLogs.splice(0, session.diagLogs.length - 400);
  }
  if (entry.side === 'local') {
    window.opendesk.logDiag({
      side: 'local',
      level: entry.level,
      category: entry.category,
      message: entry.message,
    });
  }
  updateDiagDrawerDom(session);
}

export function applyRemoteDiagTelemetry(
  session: SessionUiState,
  hostStats?: HostDiagStats,
  events?: SessionDiagEntry[]
): void {
  if (hostStats) {
    session.hostDiag = hostStats;
    session.socketQueueBytes = hostStats.socketQueueBytes;
    session.congested = hostStats.congested;
    if (hostStats.width > 0 && hostStats.height > 0) {
      session.streamWidth = hostStats.width;
      session.streamHeight = hostStats.height;
    }
    updateTelemetryDom(session, hostStats.width, hostStats.height);
  }
  if (events && events.length > 0) {
    for (const ev of events) {
      session.diagLogs.push(ev);
    }
    if (session.diagLogs.length > 400) {
      session.diagLogs.splice(0, session.diagLogs.length - 400);
    }
  }
  updateDiagDrawerDom(session);
}

function renderDiagMetricsInnerHtml(session: SessionUiState): string {
  const health = classifyStreamHealth(session);
  const host = session.hostDiag;
  return `
    <div class="diag-verdict is-${health.level}">
      <div>
        <strong>${escapeHtml(health.label)}</strong>
        <div class="muted" style="font-size:11px;margin-top:2px;">${escapeHtml(health.detail)}</div>
      </div>
      <span class="status-pill ${health.level === 'ok' ? 'status-ok' : health.level === 'warn' ? 'status-warn' : 'status-err'}">${health.level === 'ok' ? 'OK' : health.level === 'warn' ? 'WARN' : 'LAG'}</span>
    </div>
    <div class="diag-cards">
      <div class="diag-card">
        <div class="diag-card__title">This End (Local)</div>
        <div class="diag-kv"><span class="muted">Render FPS</span><span class="mono">${session.fps} / ${formatTargetFpsLabel(session)}</span></div>
        <div class="diag-kv"><span class="muted">Max Frame Gap</span><span class="mono">${Math.round(session.maxFrameGapMs)} ms</span></div>
        <div class="diag-kv"><span class="muted">Decode Queue</span><span class="mono">${session.decodeQueueSize}</span></div>
        <div class="diag-kv"><span class="muted">RTT / Link</span><span class="mono">${session.rttMs} ms · ${session.transportMode === 'udp-p2p' ? 'UDP' : 'TCP'}${host?.networkTier ? ` · ${host.networkTier}` : ''}</span></div>
        <div class="diag-kv"><span class="muted">Quality / Codec</span><span class="mono">${session.qualityPreset} · ${escapeHtml(session.activeCodecLabel || session.codecMode)}</span></div>
      </div>
      <div class="diag-card">
        <div class="diag-card__title">Remote Host</div>
        <div class="diag-kv"><span class="muted">Capture FPS</span><span class="mono">${host ? `${host.captureFps} / ${host.targetFps}` : 'Waiting…'}</span></div>
        <div class="diag-kv"><span class="muted">Bitrate (${session.autoBitrate ? 'Auto' : 'Fixed'})</span><span class="mono">${host ? `${host.bitrateKbps} kbps (${Math.round(host.adaptiveFactor * 100)}%)` : `${session.adaptiveBitrateKbps ?? '—'} kbps`}</span></div>
        <div class="diag-kv"><span class="muted">Encode Queue</span><span class="mono">${host ? `${host.encodeQueueSize} (${host.encoderDroppedFrames} skip)` : '—'}</span></div>
        <div class="diag-kv"><span class="muted">Socket Queue</span><span class="mono">${host ? `${Math.round(host.socketQueueBytes / 1024)} KB${host.congested ? ' (BUSY)' : ''}` : `${Math.round(session.socketQueueBytes / 1024)} KB`}</span></div>
        <div class="diag-kv"><span class="muted">Net Drops</span><span class="mono">${(host?.droppedVideoFrames ?? 0) + session.droppedVideoFrames} frames</span></div>
      </div>
    </div>
  `;
}

function renderDiagLogRowsHtml(session: SessionUiState): string {
  const filtered = session.diagLogs.filter((e) => {
    if (session.diagFilter === 'local') return e.side === 'local';
    if (session.diagFilter === 'remote') return e.side === 'remote';
    if (session.diagFilter === 'input') return e.category === 'input';
    if (session.diagFilter === 'warn') return e.level === 'warn' || e.level === 'error';
    return true;
  });
  if (filtered.length === 0) {
    return '<div class="muted" style="padding:12px;text-align:center;">No diagnostic events yet. FPS drops, RTT spikes, display switches, and encoder events from both ends appear here live.</div>';
  }
  return filtered
    .slice(-160)
    .reverse()
    .map(
      (e) => `
      <div class="diag-row lvl-${e.level}">
        <span class="muted">${formatDiagTime(e.ts)}</span>
        <span class="diag-badge diag-badge--${e.side}">${e.side === 'local' ? 'LOCAL' : 'HOST'}</span>
        <span>${escapeHtml(e.message)}</span>
      </div>
    `
    )
    .join('');
}

export function recordTelemetrySample(session: SessionUiState): void {
  const now = Date.now();
  const prev = session.diagHistory[session.diagHistory.length - 1];
  // Avoid double-sampling faster than 750ms
  if (prev && now - prev.ts < 750) return;

  const host = session.hostDiag;
  const totalDrops = (host?.droppedVideoFrames ?? 0) + session.droppedVideoFrames;
  const droppedDelta = Math.max(0, totalDrops - session.lastSampleDroppedFrames);
  session.lastSampleDroppedFrames = totalDrops;

  const bitrateKbps =
    host?.bitrateKbps ||
    session.adaptiveBitrateKbps ||
    session.rxBitrateKbps ||
    0;

  session.diagHistory.push({
    ts: now,
    fps: session.fps,
    hostCaptureFps: host?.captureFps ?? 0,
    targetFps: effectiveSessionTargetFps(session),
    rttMs: Math.max(0, Math.round(session.rttMs)),
    bitrateKbps: Math.max(0, Math.round(bitrateKbps)),
    rxBitrateKbps: Math.max(0, Math.round(session.rxBitrateKbps)),
    socketQueueKb: Math.round(((host?.socketQueueBytes ?? session.socketQueueBytes) || 0) / 1024),
    droppedFramesDelta: droppedDelta,
    transportMode: session.transportMode,
    networkTier: host?.networkTier ?? (session.congested || session.rttMs > 180 ? 'constrained' : session.rttMs > 95 ? 'moderate' : session.rttMs > 45 ? 'good' : 'excellent'),
    congested: Boolean(session.congested || host?.congested),
  });
  if (session.diagHistory.length > 180) {
    session.diagHistory.splice(0, session.diagHistory.length - 180);
  }
}

export function updateDiagDrawerDom(session: SessionUiState): void {
  if (session.drawer !== 'diag') return;
  const sid = session.summary.sessionId;
  const metricsEl = document.getElementById(`diag-metrics-${sid}`);
  if (metricsEl) metricsEl.innerHTML = renderDiagMetricsInnerHtml(session);
  const graphsEl = document.getElementById(`diag-graphs-${sid}`);
  if (graphsEl && session.diagTab === 'graphs') {
    graphsEl.innerHTML = renderDiagGraphsHtml(session);
  }
  const logsEl = document.getElementById(`diag-logs-${sid}`);
  if (logsEl && session.diagTab === 'logs') {
    logsEl.innerHTML = renderDiagLogRowsHtml(session);
  }
}

function installGlobalSessionListeners(): void {
  if (globalListenersInstalled) return;
  globalListenersInstalled = true;

  // Keep fullscreen icon + auto-collapse HUD perfectly in sync with native fullscreen state
  document.addEventListener('fullscreenchange', () => {
    const isFs = Boolean(document.fullscreenElement);
    document.body.classList.toggle('in-session-fullscreen', isFs);
    if (!activeControllerCtx) return;
    const { session, rerender } = activeControllerCtx;
    if (session.isFullscreen === isFs) return;
    session.isFullscreen = isFs;
    if (isFs) {
      // Auto-collapse top bar when entering fullscreen unless user pinned it in fullscreen
      if (!session.toolbarPinnedFullscreen) {
        session.toolbarCollapsed = true;
        session.openPopover = 'none';
      }
    } else {
      session.toolbarCollapsed = false;
    }
    rerender();
  });

  const describeEl = (el: EventTarget | null): string => {
    if (!(el instanceof HTMLElement)) return String(el);
    return `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}`;
  };

  // Global keyboard forwarding while viewing an active remote desktop session:
  // Clicking toolbar buttons (M1/M2, Quality, Pin, etc.) will NEVER hijack typing into app shortcuts!
  const handleGlobalKey = (kind: 'down' | 'up') => (ev: KeyboardEvent) => {
    const ctx = activeControllerCtx;
    if (!ctx) {
      if (kind === 'down') {
        window.opendesk.logDiag({
          side: 'local',
          level: 'warn',
          category: 'input',
          message: `Key ${kind} ${ev.code} dropped: activeControllerCtx is null`,
        });
      }
      return;
    }
    if (!ctx.canvas.isConnected) {
      if (kind === 'down') {
        appendSessionDiag(ctx.session, {
          side: 'local',
          level: 'warn',
          category: 'input',
          message: `Key ${kind} ${ev.code} dropped: canvas disconnected from DOM`,
        });
      }
      return;
    }
    if (ctx.session.summary.role !== 'controller' || ctx.session.summary.mode !== 'desktop') return;
    if (isLocalEditableTarget(ev.target) || isLocalEditableTarget(document.activeElement)) {
      if (kind === 'down') {
        appendSessionDiag(ctx.session, {
          side: 'local',
          level: 'info',
          category: 'input',
          message: `Key ${kind} ${ev.code} passed to local input (target=${describeEl(ev.target)} active=${describeEl(document.activeElement)})`,
        });
      }
      return;
    }

    // Never hijack typing into an actively open modal dialog (consent, password prompt, etc.)
    if (document.querySelector('.modal-backdrop:not(.hidden)')) {
      if (kind === 'down') {
        appendSessionDiag(ctx.session, {
          side: 'local',
          level: 'info',
          category: 'input',
          message: `Key ${kind} ${ev.code} passed to open modal`,
        });
      }
      return;
    }

    // If a toolbar button happened to hold focus, blur it and focus the canvas cleanly
    const activeEl = document.activeElement;
    if (activeEl instanceof HTMLElement && activeEl !== ctx.canvas) {
      activeEl.blur();
      ctx.canvas.focus({ preventScroll: true });
    }

    ev.preventDefault();
    ev.stopPropagation();

    // Atomic virtual desktop switching (Win+Ctrl+Arrow / Cmd+Ctrl+Arrow):
    // Executed atomically on the host with clean modifier release so rapid desktop switching
    // works reliably and can never leave Win/Ctrl stuck held down.
    if (
      ev.ctrlKey &&
      ev.metaKey &&
      !ev.altKey &&
      !ev.shiftKey &&
      (ev.code === 'ArrowLeft' || ev.code === 'ArrowRight')
    ) {
      if (kind === 'down' && !ev.repeat) {
        const act = ev.code === 'ArrowLeft' ? 'desktop-left' : 'desktop-right';
        appendSessionDiag(ctx.session, {
          side: 'local',
          level: 'info',
          category: 'input',
          message: `UI atomic shortcut ${ev.code} (ctrl=1 meta=1) -> special:${act}`,
        });
        void window.opendesk.sendSpecialKey(ctx.session.summary.sessionId, act);
      }
      return;
    }

    if (kind === 'down' || ev.code.startsWith('Meta') || ev.code.startsWith('Control') || ev.code.startsWith('Alt') || ev.code.startsWith('Shift')) {
      appendSessionDiag(ctx.session, {
        side: 'local',
        level: 'info',
        category: 'input',
        message: `UI key ${kind} code=${ev.code} key=${ev.key} ctrl=${ev.ctrlKey ? 1 : 0} alt=${ev.altKey ? 1 : 0} shift=${ev.shiftKey ? 1 : 0} meta=${ev.metaKey ? 1 : 0} swap=${ctx.session.swapCmdCtrl ? 1 : 0} mode=${ctx.session.keyboardMode}`,
      });
    }

    window.opendesk.sendKey(ctx.session.summary.sessionId, {
      kind,
      mode: ctx.session.keyboardMode,
      key: ev.key,
      code: ev.code,
      ctrl: ev.ctrlKey,
      alt: ev.altKey,
      shift: ev.shiftKey,
      meta: ev.metaKey,
      sourceOs: ctx.state.platform,
      swapCmdCtrl: ctx.session.swapCmdCtrl,
    });
  };

  const releaseRemoteKeys = (reason: string) => {
    const ctx = activeControllerCtx;
    if (!ctx || !ctx.canvas.isConnected) return;
    if (ctx.session.summary.role !== 'controller' || ctx.session.summary.mode !== 'desktop') return;
    appendSessionDiag(ctx.session, {
      side: 'local',
      level: 'info',
      category: 'input',
      message: `UI ${reason} -> sendSpecialKey(release-keys)`,
    });
    void window.opendesk.sendSpecialKey(ctx.session.summary.sessionId, 'release-keys');
  };

  window.addEventListener('keydown', handleGlobalKey('down'), true);
  window.addEventListener('keyup', handleGlobalKey('up'), true);
  window.addEventListener('blur', () => releaseRemoteKeys('window.blur'));
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) releaseRemoteKeys('document.hidden');
  });
}

function base64ToUint8(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function closeSessionAudioPlayer(sessionId: string): void {
  const player = liveAudioPlayers.get(sessionId);
  if (!player) return;
  player.closed = true;
  player.pendingPcm = [];
  if (player.workletNode) {
    try {
      player.workletNode.disconnect();
    } catch {
      // ignore
    }
    player.workletNode = null;
  }
  if (player.workletBlobUrl) {
    URL.revokeObjectURL(player.workletBlobUrl);
    player.workletBlobUrl = null;
  }
  try {
    if (player.ctx.state !== 'closed') {
      void player.ctx.close();
    }
  } catch {
    // ignore
  }
  liveAudioPlayers.delete(sessionId);
}

function resetSessionAudioPlayback(sessionId: string): void {
  const player = liveAudioPlayers.get(sessionId);
  if (!player || player.closed) return;
  player.pendingPcm = [];
  player.fallbackNextTime = 0;
  if (player.workletReady && player.workletNode) {
    player.workletNode.port.postMessage({ type: 'reset' });
  }
}

function scheduleFallbackAudioPcm(
  player: SessionAudioPlayer,
  left: Float32Array<ArrayBuffer>,
  right: Float32Array<ArrayBuffer> | null
): void {
  if (player.closed || player.ctx.state === 'closed') return;
  if (player.ctx.state === 'suspended') {
    void player.ctx.resume();
  }
  const numCh = right ? 2 : 1;
  const audioBuf = player.ctx.createBuffer(numCh, left.length, player.sampleRate);
  audioBuf.copyToChannel(left, 0);
  if (right) audioBuf.copyToChannel(right, 1);

  const src = player.ctx.createBufferSource();
  src.buffer = audioBuf;
  src.connect(player.ctx.destination);
  const now = player.ctx.currentTime;
  // Smooth 90ms jitter cushion on fallback path; never overlap already-scheduled buffers
  if (player.fallbackNextTime < now + 0.01) {
    player.fallbackNextTime = now + 0.09;
  } else if (player.fallbackNextTime > now + 0.35) {
    // Drop excess stale chunk instead of overlapping on top of active playback
    return;
  }
  src.start(player.fallbackNextTime);
  player.fallbackNextTime += audioBuf.duration;
}

function postPcmToPlayer(
  player: SessionAudioPlayer,
  left: Float32Array<ArrayBuffer>,
  right: Float32Array<ArrayBuffer> | null
): void {
  if (player.closed || player.ctx.state === 'closed') return;
  if (player.ctx.state === 'suspended') {
    void player.ctx.resume();
  }
  if (player.workletReady && player.workletNode) {
    const transfer: Transferable[] = [left.buffer];
    if (right) transfer.push(right.buffer);
    player.workletNode.port.postMessage({ type: 'pcm', left, right }, transfer);
    return;
  }
  if (player.workletFailed) {
    scheduleFallbackAudioPcm(player, left, right);
    return;
  }
  // Buffer briefly (~5-15ms) while AudioWorklet module finishes initializing
  if (player.pendingPcm.length >= 20) {
    player.pendingPcm.shift();
  }
  player.pendingPcm.push({ left, right });
}

function getOrCreateAudioPlayer(sessionId: string, sampleRate: number): SessionAudioPlayer {
  const existing = liveAudioPlayers.get(sessionId);
  if (existing && !existing.closed && existing.ctx.state !== 'closed' && existing.sampleRate === sampleRate) {
    return existing;
  }
  closeSessionAudioPlayer(sessionId);

  const ctx = new AudioContext({ sampleRate, latencyHint: 'interactive' });
  const player: SessionAudioPlayer = {
    ctx,
    sampleRate,
    workletNode: null,
    workletBlobUrl: null,
    workletReady: false,
    workletFailed: false,
    pendingPcm: [],
    fallbackNextTime: 0,
    closed: false,
  };
  liveAudioPlayers.set(sessionId, player);

  if (typeof AudioWorkletNode !== 'undefined' && ctx.audioWorklet) {
    const blob = new Blob([buildAudioPlaybackWorkletSource()], { type: 'application/javascript' });
    const blobUrl = URL.createObjectURL(blob);
    player.workletBlobUrl = blobUrl;
    ctx.audioWorklet
      .addModule(blobUrl)
      .then(() => {
        if (player.closed || ctx.state === 'closed') return;
        const node = new AudioWorkletNode(ctx, 'opendesk-audio-playback', {
          numberOfInputs: 0,
          numberOfOutputs: 1,
          outputChannelCount: [2],
        });
        node.connect(ctx.destination);
        player.workletNode = node;
        player.workletReady = true;
        // Flush any chunks decoded during async module startup
        for (const item of player.pendingPcm) {
          const transfer: Transferable[] = [item.left.buffer];
          if (item.right) transfer.push(item.right.buffer);
          node.port.postMessage({ type: 'pcm', left: item.left, right: item.right }, transfer);
        }
        player.pendingPcm = [];
      })
      .catch(() => {
        if (player.closed) return;
        player.workletFailed = true;
        for (const item of player.pendingPcm) {
          scheduleFallbackAudioPcm(player, item.left, item.right);
        }
        player.pendingPcm = [];
      });
  } else {
    player.workletFailed = true;
  }

  return player;
}

function closeSessionAudioDecoder(sessionId: string): void {
  const entry = liveAudioDecoders.get(sessionId);
  if (entry) {
    try {
      if (entry.decoder.state !== 'closed') entry.decoder.close();
    } catch {
      // ignore
    }
    liveAudioDecoders.delete(sessionId);
  }
}

export function playAudioChunk(session: SessionUiState, header: AudioChunkHeader, bytes: Uint8Array): void {
  if (session.audioMuted) return;
  const sid = session.summary.sessionId;
  try {
    const sampleRate = header.sampleRate || 48000;
    const channels = Math.max(1, Math.min(2, header.channels || 1));
    const player = getOrCreateAudioPlayer(sid, sampleRate);

    if (header.format === 'opus') {
      if (typeof AudioDecoder === 'undefined' || typeof EncodedAudioChunk === 'undefined') return;
      let entry = liveAudioDecoders.get(sid);
      if (
        !entry ||
        entry.decoder.state === 'closed' ||
        entry.sampleRate !== sampleRate ||
        entry.channels !== channels
      ) {
        const cachedDesc = header.descriptionBase64 ?? entry?.lastDescriptionBase64;
        closeSessionAudioDecoder(sid);
        const decoder = new AudioDecoder({
          output: (audioData) => {
            try {
              const activePlayer = liveAudioPlayers.get(sid);
              if (!activePlayer || activePlayer.closed) return;
              const numCh = Math.max(1, audioData.numberOfChannels);
              const numFrames = audioData.numberOfFrames;
              if (numFrames <= 0) return;
              const left = new Float32Array(numFrames);
              audioData.copyTo(left, { planeIndex: 0, format: 'f32-planar' });
              let right: Float32Array<ArrayBuffer> | null = null;
              if (numCh > 1) {
                right = new Float32Array(numFrames);
                audioData.copyTo(right, { planeIndex: 1, format: 'f32-planar' });
              }
              postPcmToPlayer(activePlayer, left, right);
            } catch {
              // ignore playback scheduling error
            } finally {
              audioData.close();
            }
          },
          error: () => {
            closeSessionAudioDecoder(sid);
          },
        });
        const cfg: AudioDecoderConfig = {
          codec: 'opus',
          sampleRate,
          numberOfChannels: channels,
        };
        if (cachedDesc) {
          cfg.description = base64ToUint8(cachedDesc);
        }
        decoder.configure(cfg);
        entry = { decoder, sampleRate, channels, lastDescriptionBase64: cachedDesc };
        liveAudioDecoders.set(sid, entry);
      } else if (header.descriptionBase64) {
        entry.lastDescriptionBase64 = header.descriptionBase64;
      }

      if (entry.decoder.state === 'configured' && entry.decoder.decodeQueueSize < 16) {
        const chunk = new EncodedAudioChunk({
          type: 'key',
          timestamp: Math.max(0, header.timestampMs) * 1000,
          data: bytes,
        });
        entry.decoder.decode(chunk);
      }
      return;
    }

    if (header.format !== 'pcm16') return;
    const int16 = new Int16Array(bytes.buffer, bytes.byteOffset, Math.floor(bytes.byteLength / 2));
    const float32 = new Float32Array(int16.length);
    for (let i = 0; i < int16.length; i++) {
      float32[i] = int16[i] / 0x8000;
    }
    postPcmToPlayer(player, float32, null);
  } catch {
    // ignore audio decode error
  }
}

function closeSessionDecoder(sessionId: string): void {
  const entry = liveDecoders.get(sessionId);
  if (entry) {
    try {
      if (entry.decoder.state !== 'closed') entry.decoder.close();
    } catch {
      // ignore
    }
    liveDecoders.delete(sessionId);
  }
}

function defaultCodecStringForFormat(format: FrameHeader['format']): string {
  switch (format) {
    case 'hevc':
      return 'hev1.1.6.L120.90';
    case 'h264':
      return 'avc1.640028';
    case 'vp9':
      return 'vp09.00.10.08';
    case 'av1':
      return 'av01.0.04M.08';
    case 'jpeg':
    case 'webp':
    case 'png':
      return '';
    default: {
      const _exhaustive: never = format;
      return _exhaustive;
    }
  }
}

function formatIncomingCodecLabel(header: FrameHeader): string {
  switch (header.format) {
    case 'hevc':
      return 'HEVC';
    case 'av1':
      return 'AV1';
    case 'vp9':
      return 'VP9';
    case 'h264':
      if (header.codec?.startsWith('avc1.64')) return 'H.264 High';
      if (header.codec?.startsWith('avc1.4d')) return 'H.264 Main';
      return 'H.264';
    case 'webp':
      return 'WEBP';
    case 'jpeg':
      return 'JPEG';
    case 'png':
      return 'PNG';
    default: {
      const _exhaustive: never = header.format;
      return _exhaustive;
    }
  }
}

function formatCodecModeShort(mode: CodecMode): string {
  switch (mode) {
    case 'auto':
      return 'Auto GPU';
    case 'h264-high':
      return 'H.264 High';
    case 'hevc':
      return 'HEVC';
    case 'av1':
      return 'AV1';
    case 'h264':
      return 'H.264';
    case 'vp9':
      return 'VP9';
    case 'webp':
      return 'WebP';
    default: {
      const _exhaustive: never = mode;
      return _exhaustive;
    }
  }
}

function resolveSessionDisplayResolution(
  session: SessionUiState,
  width?: number,
  height?: number
): { width: number; height: number } {
  const w =
    (width && width > 0 ? width : 0) ||
    session.streamWidth ||
    session.hostDiag?.width ||
    session.canvasWidth ||
    session.summary.displays[session.summary.activeDisplayIndex]?.width ||
    0;
  const h =
    (height && height > 0 ? height : 0) ||
    session.streamHeight ||
    session.hostDiag?.height ||
    session.canvasHeight ||
    session.summary.displays[session.summary.activeDisplayIndex]?.height ||
    0;
  return { width: w, height: h };
}

function resolveDisplayBitrateKbps(session: SessionUiState): number {
  if (session.hostDiag?.bitrateKbps && session.hostDiag.bitrateKbps > 0) {
    return session.hostDiag.bitrateKbps;
  }
  if (session.rxBitrateKbps > 0) {
    return session.rxBitrateKbps;
  }
  if (session.adaptiveBitrateKbps && session.adaptiveBitrateKbps > 0) {
    return session.adaptiveBitrateKbps;
  }
  return 0;
}

export function formatTelemetryLabel(session: SessionUiState, width?: number, height?: number): string {
  const res = resolveSessionDisplayResolution(session, width, height);
  const resText = res.width > 0 && res.height > 0 ? `${res.width}×${res.height}` : '—×—';
  const codecText = session.activeCodecLabel || formatCodecModeShort(session.codecMode);
  const bitrateText = formatBitrateKbps(resolveDisplayBitrateKbps(session));
  const modeText = formatTransportModeLabel(session.transportMode);
  const rttText = session.rttMs > 0 ? `${session.rttMs} ms` : '-- ms';
  return `${session.fps} FPS · ${codecText} · ${resText} · ${bitrateText} · ${modeText} · ${rttText}`;
}

function renderTelemetrySlotsHtml(session: SessionUiState, width?: number, height?: number): string {
  const res = resolveSessionDisplayResolution(session, width, height);
  const resText = res.width > 0 && res.height > 0 ? `${res.width}×${res.height}` : '—×—';
  const codecText = session.activeCodecLabel || formatCodecModeShort(session.codecMode);
  const bitrateText = formatBitrateKbps(resolveDisplayBitrateKbps(session));
  const modeText = formatTransportModeLabel(session.transportMode);
  const rttText = session.rttMs > 0 ? `${session.rttMs} ms` : '-- ms';
  const rttClass = session.rttMs > 150 ? 'is-rtt-bad' : session.rttMs > 75 ? 'is-rtt-warn' : '';
  const modeClass = session.transportMode === 'udp-p2p' ? 'is-mode-udp' : 'is-mode-tcp';

  return `
    <span class="hud-stat hud-stat--fps">${session.fps} FPS</span>
    <span class="hud-stat-dot">·</span>
    <span class="hud-stat hud-stat--codec">${escapeHtml(codecText)}</span>
    <span class="hud-stat-dot">·</span>
    <span class="hud-stat hud-stat--res">${escapeHtml(resText)}</span>
    <span class="hud-stat-dot">·</span>
    <span class="hud-stat hud-stat--br">${escapeHtml(bitrateText)}</span>
    <span class="hud-stat-dot">·</span>
    <span class="hud-stat hud-stat--mode ${modeClass}">${escapeHtml(modeText)}</span>
    <span class="hud-stat-dot">·</span>
    <span class="hud-stat hud-stat--rtt ${rttClass}">${escapeHtml(rttText)}</span>
  `;
}

export function updateTelemetryDom(session: SessionUiState, width?: number, height?: number): void {
  if (width && width > 0 && height && height > 0) {
    session.streamWidth = width;
    session.streamHeight = height;
  }
  const sid = session.summary.sessionId;
  const fpsEl = document.getElementById(`fps-${sid}`);
  if (fpsEl) fpsEl.innerHTML = renderTelemetrySlotsHtml(session, width, height);
  const pillEl = document.getElementById(`fps-pill-${sid}`);
  if (pillEl) {
    const br = formatBitrateKbps(resolveDisplayBitrateKbps(session));
    const rtt = session.rttMs > 0 ? `${session.rttMs} ms` : '-- ms';
    pillEl.textContent = `${session.fps} FPS · ${br} · ${formatTransportModeLabel(session.transportMode)} · ${rtt}`;
  }
  updateDiagDrawerDom(session);
}

export function drawIncomingScreenFrame(session: SessionUiState, header: FrameHeader, bytes: Uint8Array): void {
  const sid = session.summary.sessionId;
  const canvas = liveCanvases.get(sid);
  const now = performance.now();
  session.activeCodecLabel = formatIncomingCodecLabel(header);
  if (header.width > 0 && header.height > 0) {
    session.streamWidth = header.width;
    session.streamHeight = header.height;
  }
  session.rxBytesWindow += bytes.byteLength;

  // Measure inter-frame arrival gap to diagnose network stalls vs local/host lag
  if (session.lastFrameRecvMs > 0) {
    const gapMs = now - session.lastFrameRecvMs;
    if (gapMs > session.maxFrameGapMs) session.maxFrameGapMs = gapMs;
    if (gapMs > 380 && now - session.lastFpsDropLogMs >= 3000) {
      session.lastFpsDropLogMs = now;
      const host = session.hostDiag;
      const hint =
        session.rttMs > 150 || session.congested || host?.congested
          ? `likely network lag (RTT ${session.rttMs} ms, socket queue ${Math.round(((host?.socketQueueBytes ?? session.socketQueueBytes) || 0) / 1024)} KB)`
          : host && host.encodeQueueSize > 2
            ? `likely host encoder lag (queue ${host.encodeQueueSize})`
            : `no frame received for ${Math.round(gapMs)} ms (Host ${host ? host.captureFps : '?'} FPS, RTT ${session.rttMs} ms)`;
      appendSessionDiag(session, {
        side: 'local',
        level: 'warn',
        category: 'fps',
        message: `Frame stall ${Math.round(gapMs)} ms — ${hint}`,
      });
    }
  }
  session.lastFrameRecvMs = now;

  const sampleElapsedMs = now - session.lastFpsSampleMs;
  if (sampleElapsedMs >= 1000) {
    session.fps = session.frameCountWindow;
    session.rxBitrateKbps = Math.round((session.rxBytesWindow * 8) / (sampleElapsedMs / 1000) / 1000);
    session.frameCountWindow = 0;
    session.rxBytesWindow = 0;
    session.lastFpsSampleMs = now;
    const expectedFps = effectiveSessionTargetFps(session);
    const dropThreshold = Math.max(8, Math.round(expectedFps * 0.6));
    if (session.fps < dropThreshold && now - session.lastFpsDropLogMs >= 5000) {
      session.lastFpsDropLogMs = now;
      const host = session.hostDiag;
      const cause =
        session.rttMs > 150 || session.congested || host?.congested
          ? `network congestion (RTT ${session.rttMs} ms, drops ${host?.droppedVideoFrames ?? session.droppedVideoFrames})`
          : host && host.captureFps < dropThreshold
            ? `host capture slow (${host.captureFps}/${expectedFps} FPS, encQueue ${host.encodeQueueSize})`
            : `packet loss / decode wait (Host ${host ? host.captureFps : '?'} FPS, RTT ${session.rttMs} ms, decQueue ${session.decodeQueueSize})`;
      appendSessionDiag(session, {
        side: 'local',
        level: 'warn',
        category: 'fps',
        message: `Rendered FPS dropped to ${session.fps}/${expectedFps} — ${cause}`,
      });
    }
    updateTelemetryDom(session, header.width, header.height);
    // Decay maxFrameGapMs slowly each second so the live readout reflects recent health
    session.maxFrameGapMs = Math.round(session.maxFrameGapMs * 0.6);
  }

  if (!canvas) return;

  if (header.format === 'h264' || header.format === 'hevc' || header.format === 'vp9' || header.format === 'av1') {
    if (typeof VideoDecoder === 'undefined' || typeof EncodedVideoChunk === 'undefined') {
      return;
    }
    const codec = header.codec || defaultCodecStringForFormat(header.format);
    let entry = liveDecoders.get(sid);

    if (
      !entry ||
      entry.decoder.state === 'closed' ||
      entry.codec !== codec ||
      entry.width !== header.width ||
      entry.height !== header.height
    ) {
      closeSessionDecoder(sid);
      const decoder = new VideoDecoder({
        output: (videoFrame) => {
          try {
            const targetCanvas = liveCanvases.get(sid);
            if (!targetCanvas) return;
            const fw = videoFrame.displayWidth || header.width;
            const fh = videoFrame.displayHeight || header.height;
            if (targetCanvas.width !== fw || targetCanvas.height !== fh) {
              targetCanvas.width = fw;
              targetCanvas.height = fh;
              session.canvasWidth = fw;
              session.canvasHeight = fh;
              applyCanvasScaling(targetCanvas, session);
              syncWhiteboardDimensions(session);
            }
            const ctx = targetCanvas.getContext('2d');
            if (ctx) {
              ctx.drawImage(videoFrame, 0, 0, targetCanvas.width, targetCanvas.height);
              // Count actual rendered frames so HUD FPS & Graphs always reflect true smoothness
              session.frameCountWindow++;
            }
          } finally {
            videoFrame.close();
          }
        },
        error: (err) => {
          appendSessionDiag(session, {
            side: 'local',
            level: 'warn',
            category: 'encoder',
            message: `WebCodecs ${formatIncomingCodecLabel(header)} decoder error (${err?.message || 'decode failure'}) — resetting decoder & requesting keyframe`,
          });
          closeSessionDecoder(sid);
          window.opendesk.requestKeyframe(sid, header.displayIndex);
        },
      });
      try {
        decoder.configure({
          codec,
          codedWidth: header.width,
          codedHeight: header.height,
          hardwareAcceleration: 'prefer-hardware',
          optimizeForLatency: true,
        });
      } catch {
        try {
          decoder.close();
        } catch {
          // ignore
        }
        // If local controller lacks decoder support for e.g. HEVC/AV1, cleanly fall back to H.264 High
        if (header.format === 'hevc' || header.format === 'av1') {
          appendSessionDiag(session, {
            side: 'local',
            level: 'warn',
            category: 'encoder',
            message: `Local decoder does not support ${formatIncomingCodecLabel(header)} (${codec}) — switching stream to H.264 High`,
          });
          session.codecMode = 'h264-high';
          void window.opendesk.setQuality(
            sid,
            session.qualityPreset,
            32,
            session.grayscale,
            'h264-high',
            session.targetFps,
            session.autoBitrate,
            session.targetBitrateKbps,
            session.transportPreference
          );
        }
        return;
      }
      entry = {
        decoder,
        codec,
        width: header.width,
        height: header.height,
        waitingForKey: true,
        waitingKeyStartedMs: now,
        lastSeq: 0,
        lastKeyframeReqMs: 0,
        droppedWhileWaitingKey: 0,
        lastWaitingLogMs: 0,
        lastOutOfOrderLogMs: 0,
        lastDecodeQueueLogMs: 0,
      };
      liveDecoders.set(sid, entry);
    }

    const requestKeyIfNeeded = () => {
      if (!entry) return;
      if (now - entry.lastKeyframeReqMs > 250) {
        entry.lastKeyframeReqMs = now;
        window.opendesk.requestKeyframe(sid, header.displayIndex);
      }
    };

    const transportTag = session.transportMode === 'udp-p2p' ? 'UDP' : 'TCP';
    const isKey = Boolean(header.keyframe || header.isFullFrame);
    // Ignore stale out-of-order delta arriving after a newer frame was already decoded
    if (!isKey && entry.lastSeq > 0 && header.seq <= entry.lastSeq) {
      if (now - entry.lastOutOfOrderLogMs >= 5000) {
        entry.lastOutOfOrderLogMs = now;
        appendSessionDiag(session, {
          side: 'local',
          level: 'warn',
          category: 'network',
          message: `Ignored out-of-order video frame (seq ${header.seq} <= ${entry.lastSeq} on ${transportTag})`,
        });
      }
      return;
    }
    if (!isKey && entry.lastSeq > 0 && header.seq > entry.lastSeq + 1) {
      const gap = header.seq - entry.lastSeq - 1;
      if (!entry.waitingForKey) {
        entry.waitingKeyStartedMs = now;
      }
      entry.waitingForKey = true;
      entry.droppedWhileWaitingKey += gap;
      if (now - entry.lastWaitingLogMs >= 4000) {
        entry.lastWaitingLogMs = now;
        appendSessionDiag(session, {
          side: 'local',
          level: 'warn',
          category: 'network',
          message: `Video seq gap ${entry.lastSeq}→${header.seq} (${gap} missing frame${gap > 1 ? 's' : ''} on ${transportTag}) — pausing decode & requesting fast keyframe`,
        });
      }
      requestKeyIfNeeded();
      return;
    }

    if (entry.waitingForKey) {
      if (!isKey) {
        entry.droppedWhileWaitingKey++;
        requestKeyIfNeeded();
        return;
      }
      if (entry.droppedWhileWaitingKey > 0 && entry.lastSeq > 0) {
        const stallMs = Math.max(0, Math.round(now - entry.waitingKeyStartedMs));
        appendSessionDiag(session, {
          side: 'local',
          level: 'info',
          category: 'network',
          message: `Keyframe arrived after ${stallMs} ms decode pause (${entry.droppedWhileWaitingKey} delta frame${entry.droppedWhileWaitingKey > 1 ? 's' : ''} skipped on ${transportTag}) — playback resumed`,
        });
      }
      entry.waitingForKey = false;
      entry.droppedWhileWaitingKey = 0;
    }

    entry.lastSeq = header.seq;
    session.decodeQueueSize = entry.decoder.decodeQueueSize;

    if (entry.decoder.state === 'configured' && entry.decoder.decodeQueueSize <= 6) {
      try {
        const chunk = new EncodedVideoChunk({
          type: isKey ? 'key' : 'delta',
          timestamp: header.timestampMs * 1000,
          data: bytes,
        });
        entry.decoder.decode(chunk);
      } catch (err) {
        if (!entry.waitingForKey) {
          entry.waitingKeyStartedMs = now;
        }
        entry.waitingForKey = true;
        if (now - entry.lastWaitingLogMs >= 4000) {
          entry.lastWaitingLogMs = now;
          appendSessionDiag(session, {
            side: 'local',
            level: 'warn',
            category: 'encoder',
            message: `WebCodecs decode() failed (${err instanceof Error ? err.message : String(err)}) — waiting for next keyframe`,
          });
        }
        requestKeyIfNeeded();
      }
    } else if (entry.decoder.state === 'configured' && entry.decoder.decodeQueueSize > 6) {
      if (now - entry.lastDecodeQueueLogMs >= 4000) {
        entry.lastDecodeQueueLogMs = now;
        appendSessionDiag(session, {
          side: 'local',
          level: 'warn',
          category: 'fps',
          message: `Local decoder queue full (${entry.decoder.decodeQueueSize}) — skipped frame to keep latency low`,
        });
      }
    }
    return;
  }

  if (liveDecoders.has(sid)) {
    closeSessionDecoder(sid);
  }
  const mime =
    header.format === 'png' ? 'image/png' : header.format === 'webp' ? 'image/webp' : 'image/jpeg';
  const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
    type: mime,
  });

  void createImageBitmap(blob)
    .then((bmp) => {
      if (canvas.width !== header.width || canvas.height !== header.height) {
        canvas.width = header.width;
        canvas.height = header.height;
        session.canvasWidth = header.width;
        session.canvasHeight = header.height;
        applyCanvasScaling(canvas, session);
        syncWhiteboardDimensions(session);
      }
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.drawImage(bmp, header.tileX, header.tileY, header.tileWidth, header.tileHeight);
        session.frameCountWindow++;
      }
      bmp.close();
    })
    .catch(() => {
      // ignore invalid frame
    });
}

function applyCanvasScaling(canvas: HTMLCanvasElement, session: SessionUiState): void {
  if (session.scalingMode === 'original') {
    canvas.style.width = `${canvas.width}px`;
    canvas.style.height = `${canvas.height}px`;
    canvas.style.maxWidth = 'none';
    canvas.style.maxHeight = 'none';
  } else if (session.scalingMode === 'stretch') {
    const vp = document.getElementById(`vp-${session.summary.sessionId}`);
    if (vp && vp.clientWidth > 0 && vp.clientHeight > 0) {
      canvas.style.width = `${vp.clientWidth}px`;
      canvas.style.height = `${vp.clientHeight}px`;
    } else {
      canvas.style.width = '100%';
      canvas.style.height = '100%';
    }
    canvas.style.maxWidth = '100%';
    canvas.style.maxHeight = '100%';
  } else {
    // Fit Window: preserve exact aspect ratio inside the viewport so canvas.getBoundingClientRect()
    // always matches the rendered remote screen 1:1 with zero scrollbars or distortion.
    const vp = document.getElementById(`vp-${session.summary.sessionId}`);
    if (vp && vp.clientWidth > 0 && vp.clientHeight > 0 && canvas.width > 0 && canvas.height > 0) {
      const scale = Math.min(vp.clientWidth / canvas.width, vp.clientHeight / canvas.height);
      const fitW = Math.max(1, Math.floor(canvas.width * scale));
      const fitH = Math.max(1, Math.floor(canvas.height * scale));
      canvas.style.width = `${fitW}px`;
      canvas.style.height = `${fitH}px`;
      canvas.style.maxWidth = '100%';
      canvas.style.maxHeight = '100%';
    } else {
      canvas.style.width = 'auto';
      canvas.style.height = 'auto';
      canvas.style.maxWidth = '100%';
      canvas.style.maxHeight = '100%';
    }
  }
}

export function redrawWhiteboard(session: SessionUiState): void {
  const wb = liveWbCanvases.get(session.summary.sessionId);
  if (!wb) return;
  const ctx = wb.getContext('2d');
  if (!ctx) return;
  ctx.clearRect(0, 0, wb.width, wb.height);

  for (const s of session.strokes) {
    if (s.points.length === 0) continue;
    ctx.strokeStyle = s.color;
    ctx.lineWidth = s.width;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';

    const p0 = s.points[0];
    const pLast = s.points[s.points.length - 1];
    const x0 = p0.x * wb.width;
    const y0 = p0.y * wb.height;
    const x1 = pLast.x * wb.width;
    const y1 = pLast.y * wb.height;

    ctx.beginPath();
    if (s.tool === 'pen') {
      ctx.moveTo(x0, y0);
      for (let i = 1; i < s.points.length; i++) {
        ctx.lineTo(s.points[i].x * wb.width, s.points[i].y * wb.height);
      }
      ctx.stroke();
    } else if (s.tool === 'line') {
      ctx.moveTo(x0, y0);
      ctx.lineTo(x1, y1);
      ctx.stroke();
    } else if (s.tool === 'rect') {
      ctx.strokeRect(x0, y0, x1 - x0, y1 - y0);
    } else if (s.tool === 'arrow') {
      ctx.moveTo(x0, y0);
      ctx.lineTo(x1, y1);
      ctx.stroke();
      const angle = Math.atan2(y1 - y0, x1 - x0);
      const head = 14;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x1 - head * Math.cos(angle - Math.PI / 6), y1 - head * Math.sin(angle - Math.PI / 6));
      ctx.moveTo(x1, y1);
      ctx.lineTo(x1 - head * Math.cos(angle + Math.PI / 6), y1 - head * Math.sin(angle + Math.PI / 6));
      ctx.stroke();
    }
  }
}

function syncWhiteboardDimensions(session: SessionUiState): void {
  const wb = liveWbCanvases.get(session.summary.sessionId);
  const rc = liveCanvases.get(session.summary.sessionId);
  if (wb && rc && rc.width > 0 && rc.height > 0) {
    wb.width = rc.width;
    wb.height = rc.height;
    redrawWhiteboard(session);
  }
}

function renderSwitch(id: string, label: string, on: boolean, disabled = false): string {
  return `
    <div id="${id}" class="fx-switch ${on ? 'is-on' : ''}" data-disabled="${disabled ? '1' : '0'}" style="${disabled ? 'opacity:0.42;pointer-events:none;' : ''}">
      <span>${escapeHtml(label)}</span>
      <span class="fx-switch__track"><span class="fx-switch__knob"></span></span>
    </div>
  `;
}

function renderDrawerContent(session: SessionUiState, state: AppState, rerender: () => void): string {
  const sid = session.summary.sessionId;
  if (session.drawer === 'chat') {
    return `
      <div class="side-drawer">
        <div class="drawer-header">
          <span>Session Chat</span>
          <button class="iconbtn drawer-close" title="Close">${icon('close', 14)}</button>
        </div>
        <div class="drawer-body">
          <div class="chat-messages" id="chat-list-${sid}">
            ${
              session.chat.length === 0
                ? '<div class="muted">End-to-end encrypted session chat. Messages remain inside this TLS tunnel.</div>'
                : session.chat
                    .map(
                      (m) => `
                  <div class="chat-bubble">
                    <div class="chat-meta"><strong>${escapeHtml(m.senderAlias)}</strong><span>${new Date(m.timestamp).toLocaleTimeString()}</span></div>
                    <div>${escapeHtml(m.text)}</div>
                  </div>
                `
                    )
                    .join('')
            }
          </div>
          <div style="display:flex;gap:6px;">
            <input id="chat-input-${sid}" placeholder="Type message…" style="flex:1;" />
            <button id="chat-send-${sid}" class="btn-primary btn-sm">Send</button>
          </div>
        </div>
      </div>
    `;
  }

  if (session.drawer === 'sysinfo') {
    const info = session.sysInfo;
    return `
      <div class="side-drawer">
        <div class="drawer-header">
          <span>Remote System Info</span>
          <div style="display:flex;gap:5px;">
            <button id="sysinfo-refresh-${sid}" class="iconbtn" title="Refresh">${icon('refresh', 14)}</button>
            <button class="iconbtn drawer-close" title="Close">${icon('close', 14)}</button>
          </div>
        </div>
        <div class="drawer-body">
          ${
            !info
              ? '<div class="muted">Querying remote host diagnostics…</div>'
              : `
                <div class="kv-list" style="margin-top:0;">
                  <div class="kv-row"><span>Hostname</span><strong class="mono">${escapeHtml(info.hostname)}</strong></div>
                  <div class="kv-row"><span>OS</span><span>${escapeHtml(info.osPlatform)} · ${escapeHtml(info.osVersion)}</span></div>
                  <div class="kv-row"><span>CPU</span><span>${escapeHtml(info.cpuModel)} (${info.cpuCores} cores, ${info.arch})</span></div>
                  <div class="kv-row"><span>Memory</span><span class="mono">${formatBytes(info.totalMemoryBytes - info.freeMemoryBytes)} / ${formatBytes(info.totalMemoryBytes)}</span></div>
                  <div class="kv-row"><span>Uptime</span><span class="mono">${formatDuration(info.uptimeSeconds)}</span></div>
                  <div class="kv-row"><span>Mode</span><span>${info.serviceMode} · ${info.elevated ? 'Elevated' : 'Standard'}</span></div>
                  ${
                    info.tccPermissions
                      ? `<div class="kv-row"><span>macOS TCC</span><span class="mono">FDA: ${info.tccPermissions.fullDiskAccess}</span></div>`
                      : ''
                  }
                </div>
                <span class="eyebrow" style="margin-top:10px;">Disk Volumes</span>
                ${info.disks
                  .map(
                    (d) =>
                      `<div class="kv-row"><span class="mono">${escapeHtml(d.mount)}</span><span class="mono">${formatBytes(d.freeBytes)} free / ${formatBytes(d.sizeBytes)}</span></div>`
                  )
                  .join('')}
                <span class="eyebrow" style="margin-top:10px;">Network Interfaces</span>
                ${info.networkInterfaces
                  .filter((n) => !n.internal)
                  .slice(0, 8)
                  .map(
                    (n) =>
                      `<div class="kv-row"><span>${escapeHtml(n.name)}</span><span class="mono">${escapeHtml(n.address)}</span></div>`
                  )
                  .join('')}
              `
          }
        </div>
      </div>
    `;
  }

  if (session.drawer === 'diag') {
    const drawerWidth = session.diagExpanded ? '720px' : '490px';
    return `
      <div class="side-drawer wide" style="width:${drawerWidth};max-width:85vw;">
        <div class="drawer-header">
          <span>${icon('activity', 14)} Live Diagnostics</span>
          <div style="display:flex;gap:4px;align-items:center;">
            <button tabindex="-1" id="diag-expand-${sid}" class="iconbtn" title="${session.diagExpanded ? 'Compact width' : 'Expand graphs panel'}">${icon(session.diagExpanded ? 'minimize' : 'maximize', 13)}</button>
            <button tabindex="-1" id="diag-open-logs-${sid}" class="btn-sm" title="Open opendesk-diag.log folder">Log File</button>
            <button tabindex="-1" id="diag-copy-${sid}" class="btn-sm btn-primary" title="Autonomously pull &amp; copy logs from both controller and remote device">${icon('copy', 12)} Copy E2E</button>
            <button tabindex="-1" id="diag-clear-${sid}" class="btn-sm" title="Clear log and graph history">Clear</button>
            <button tabindex="-1" class="iconbtn drawer-close" title="Close">${icon('close', 14)}</button>
          </div>
        </div>
        <div class="drawer-body" style="gap:10px;">
          <div class="diag-tab-bar">
            <button tabindex="-1" id="diag-tab-graphs-${sid}" class="diag-tab-btn ${session.diagTab === 'graphs' ? 'is-on' : ''}">
              ${icon('activity', 13)} Live Graphs
            </button>
            <button tabindex="-1" id="diag-tab-logs-${sid}" class="diag-tab-btn ${session.diagTab === 'logs' ? 'is-on' : ''}">
              Raw Logs (${session.diagLogs.length})
            </button>
          </div>
          <div id="diag-metrics-${sid}" style="display:flex;flex-direction:column;gap:8px;">
            ${renderDiagMetricsInnerHtml(session)}
          </div>
          ${
            session.diagTab === 'graphs'
              ? `<div id="diag-graphs-${sid}" class="diag-graphs-wrap">
                  ${renderDiagGraphsHtml(session)}
                </div>`
              : `<div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                  <span class="eyebrow">Event Log (Both Ends)</span>
                  <div style="display:flex;gap:4px;flex-wrap:wrap;">
                    <button tabindex="-1" class="chip diag-filter-chip ${session.diagFilter === 'all' ? 'is-on' : ''}" data-filter="all">All</button>
                    <button tabindex="-1" class="chip diag-filter-chip ${session.diagFilter === 'input' ? 'is-on' : ''}" data-filter="input">Input</button>
                    <button tabindex="-1" class="chip diag-filter-chip ${session.diagFilter === 'local' ? 'is-on' : ''}" data-filter="local">Local</button>
                    <button tabindex="-1" class="chip diag-filter-chip ${session.diagFilter === 'remote' ? 'is-on' : ''}" data-filter="remote">Host</button>
                    <button tabindex="-1" class="chip diag-filter-chip ${session.diagFilter === 'warn' ? 'is-on' : ''}" data-filter="warn">Warn</button>
                  </div>
                </div>
                <div id="diag-logs-${sid}" class="diag-log-list">
                  ${renderDiagLogRowsHtml(session)}
                </div>`
          }
        </div>
      </div>
    `;
  }

  if (session.drawer === 'terminal') {
    const termHtml = session.terminalText
      ? renderAnsiToHtml(session.terminalText)
      : escapeHtml(
          'Click "Start PTY Shell" to open an interactive ConPTY / openpty terminal (arrow keys, Ctrl+C, ANSI colors, vim, htop, ssh).'
        );
    return `
      <div class="side-drawer wide">
        <div class="drawer-header">
          <span>Remote PTY Shell</span>
          <div style="display:flex;gap:5px;">
            <button id="term-start-${sid}" class="btn-sm btn-primary">${session.terminalStarted ? 'Restart PTY' : 'Start PTY Shell'}</button>
            <button id="term-ctrlc-${sid}" class="btn-sm" title="Send Ctrl+C (SIGINT)">^C</button>
            <button id="term-clear-${sid}" class="btn-sm" title="Clear buffer">Clear</button>
            <button class="iconbtn drawer-close" title="Close">${icon('close', 14)}</button>
          </div>
        </div>
        <div class="drawer-body">
          <div id="term-out-${sid}" class="terminal-output" tabindex="0" title="Click here and type directly — full arrow keys, Tab, Esc &amp; Ctrl+C supported">${termHtml}</div>
          <div style="display:flex;gap:6px;">
            <input id="term-in-${sid}" class="mono" placeholder="Type command and press Enter…" style="flex:1;" />
            <button id="term-send-${sid}" class="btn-primary btn-sm">Run</button>
          </div>
        </div>
      </div>
    `;
  }

  if (session.drawer === 'tunnels') {
    return `
      <div class="side-drawer wide">
        <div class="drawer-header">
          <span>Encrypted L4 TCP Tunnels</span>
          <button class="iconbtn drawer-close" title="Close">${icon('close', 14)}</button>
        </div>
        <div class="drawer-body">
          <p class="muted" style="margin:0;">Tunnel internal services (SSH, HTTP, SQL, RDP, SMB) over this TLS 1.3 session with zero firewall rules.</p>
          <div class="form-grid">
            <div class="field"><label>Direction</label>
              <select id="tun-dir-${sid}">
                <option value="forward">Forward (Local → Remote)</option>
                <option value="reverse">Reverse (Remote → Local)</option>
              </select>
            </div>
            <div class="field"><label>Local Port</label><input id="tun-lport-${sid}" type="number" value="8080" /></div>
            <div class="field"><label>Remote Host</label><input id="tun-rhost-${sid}" value="127.0.0.1" /></div>
            <div class="field"><label>Remote Port</label><input id="tun-rport-${sid}" type="number" value="80" /></div>
          </div>
          <button id="tun-add-${sid}" class="btn-primary btn-sm" style="align-self:flex-start;">${icon('plus', 13)} Open Tunnel</button>

          <table class="data-table">
            <thead><tr><th>Dir</th><th>Local</th><th>Remote</th><th>Traffic</th><th></th></tr></thead>
            <tbody>
              ${
                session.tunnels.length === 0
                  ? '<tr><td colspan="5" class="muted">No active TCP tunnels in this session.</td></tr>'
                  : session.tunnels
                      .map(
                        (t) => `
                    <tr>
                      <td><span class="tag">${escapeHtml(t.direction)}</span></td>
                      <td class="mono">${escapeHtml(t.localHost)}:${t.localPort}</td>
                      <td class="mono">${escapeHtml(t.remoteHost)}:${t.remotePort}</td>
                      <td class="mono muted">↓${formatBytes(t.bytesIn)} ↑${formatBytes(t.bytesOut)}</td>
                      <td><button class="btn-sm btn-danger tun-del" data-rule="${escapeHtml(t.id)}">Close</button></td>
                    </tr>
                  `
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  if (session.drawer === 'files') {
    const transfers = Array.from(session.transfers.values()).slice(-6);
    return `
      <div class="side-drawer wide" style="width:760px;">
        <div class="drawer-header">
          <span>Dual-Pane File Manager</span>
          <button class="iconbtn drawer-close" title="Close">${icon('close', 14)}</button>
        </div>
        <div class="drawer-body">
          ${renderDualPaneFileManagerHtml(session)}
          ${
            transfers.length > 0
              ? `<div style="border-top:1px solid var(--line);padding-top:8px;display:flex;flex-direction:column;gap:4px;">
                  <span class="eyebrow">Transfer Queue (Resumable .odpart)</span>
                  ${transfers
                    .map((tr) => {
                      const pct = tr.total > 0 ? Math.min(100, Math.round((tr.transferred / tr.total) * 100)) : 100;
                      return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:11.5px;">
                        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${tr.direction === 'upload' ? '↑' : '↓'} ${escapeHtml(tr.fileName)}</span>
                        <span style="display:flex;align-items:center;gap:6px;">
                          <span class="mono">${pct}% (${formatBytes(tr.transferred)} / ${formatBytes(tr.total)}) ${tr.done ? '✓' : ''}</span>
                          ${!tr.done ? `<button class="iconbtn is-danger fm-cancel-tr" data-tid="${escapeHtml(tr.transferId)}" title="Cancel Transfer">${icon('close', 12)}</button>` : ''}
                        </span>
                      </div>`;
                    })
                    .join('')}
                </div>`
              : ''
          }
        </div>
      </div>
    `;
  }

  void state;
  void rerender;
  return '';
}

function renderDualPaneFileManagerHtml(session: SessionUiState): string {
  const sid = session.summary.sessionId;
  return `
    <div class="fm-split">
      <div class="fm-pane">
        <div class="fm-bar">
          <button class="btn-sm" id="fm-local-up-${sid}" title="Parent Folder">↑</button>
          <input id="fm-local-path-${sid}" class="mono" value="${escapeHtml(session.localDir)}" style="flex:1;padding:4px 7px;" />
          <button class="btn-sm" id="fm-local-mkdir-${sid}" title="New Folder">+Dir</button>
          ${
            session.selectedLocalPaths.size > 0
              ? `<button class="btn-sm btn-primary" id="fm-upload-sel-${sid}" title="Upload selected">→ ${session.selectedLocalPaths.size}</button>`
              : ''
          }
        </div>
        <div class="fm-list">
          ${session.localEntries
            .map(
              (e) => `
            <div class="fm-row fm-local-item" data-path="${escapeHtml(e.path)}" data-dir="${e.isDirectory}">
              <span style="display:flex;align-items:center;gap:7px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                <input type="checkbox" class="fm-local-chk" data-path="${escapeHtml(e.path)}" ${session.selectedLocalPaths.has(e.path) ? 'checked' : ''} />
                <span class="muted" style="display:inline-grid;place-items:center;">${e.isDirectory ? icon('folder', 13) : ''}</span>
                <span style="overflow:hidden;text-overflow:ellipsis;">${escapeHtml(e.name)}</span>
              </span>
              <span class="mono muted">${e.isDirectory ? 'DIR' : formatBytes(e.size)}</span>
              <span style="display:flex;gap:4px;justify-content:flex-end;">
                <button class="iconbtn fm-upload" data-path="${escapeHtml(e.path)}" title="Upload to Remote">→</button>
                <button class="iconbtn fm-local-del" data-path="${escapeHtml(e.path)}" title="Delete">${icon('trash', 13)}</button>
              </span>
            </div>
          `
            )
            .join('')}
        </div>
      </div>

      <div class="fm-pane">
        <div class="fm-bar">
          <button class="btn-sm" id="fm-remote-up-${sid}" title="Parent Folder">↑</button>
          <input id="fm-remote-path-${sid}" class="mono" value="${escapeHtml(session.remoteDir)}" style="flex:1;padding:4px 7px;" />
          <button class="btn-sm" id="fm-remote-mkdir-${sid}" title="New Folder">+Dir</button>
          ${
            session.selectedRemotePaths.size > 0
              ? `<button class="btn-sm btn-primary" id="fm-download-sel-${sid}" title="Download selected">← ${session.selectedRemotePaths.size}</button>`
              : ''
          }
        </div>
        <div class="fm-list">
          ${session.remoteEntries
            .map(
              (e) => `
            <div class="fm-row fm-remote-item" data-path="${escapeHtml(e.path)}" data-dir="${e.isDirectory}">
              <span style="display:flex;align-items:center;gap:7px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                <input type="checkbox" class="fm-remote-chk" data-path="${escapeHtml(e.path)}" data-dir="${e.isDirectory}" ${session.selectedRemotePaths.has(e.path) ? 'checked' : ''} />
                <span class="muted" style="display:inline-grid;place-items:center;">${e.isDirectory ? icon('folder', 13) : ''}</span>
                <span style="overflow:hidden;text-overflow:ellipsis;">${escapeHtml(e.name)}</span>
              </span>
              <span class="mono muted">${e.isDirectory ? 'DIR' : formatBytes(e.size)}</span>
              <span style="display:flex;gap:4px;justify-content:flex-end;">
                <button class="iconbtn fm-download" data-path="${escapeHtml(e.path)}" data-dir="${e.isDirectory}" title="Download to Local">←</button>
                <button class="iconbtn fm-remote-del" data-path="${escapeHtml(e.path)}" title="Delete">${icon('trash', 13)}</button>
              </span>
            </div>
          `
            )
            .join('')}
        </div>
      </div>
    </div>
  `;
}

export function renderSessionView(
  container: HTMLElement,
  session: SessionUiState,
  state: AppState,
  rerender: () => void,
  onRequestSwitchSides?: (session: SessionUiState) => void
): void {
  const s = session.summary;
  const sid = s.sessionId;
  const isController = s.role === 'controller';

  // Standalone File Transfer Mode
  if (s.mode === 'file-transfer') {
    container.innerHTML = `
      <div class="session-view">
        <div class="sess-hud">
          <strong>File Transfer · ${escapeHtml(s.peerAlias)} (${escapeHtml(s.peerId)})</strong>
          <span class="status-pill status-ok">TLS 1.3 · Ed25519</span>
          <div style="flex:1;"></div>
          <button id="fm-refresh-both-${sid}" class="btn-sm">${icon('refresh', 13)} Refresh</button>
          <button id="sess-disconnect-${sid}" class="btn-sm btn-danger">Disconnect</button>
        </div>
        <div style="flex:1;padding:12px;display:flex;flex-direction:column;gap:10px;overflow:hidden;">
          ${renderDualPaneFileManagerHtml(session)}
        </div>
      </div>
    `;
    wireFileManagerEvents(container, session, rerender);
    container.querySelector(`#fm-refresh-both-${sid}`)?.addEventListener('click', () => {
      void loadLocalFiles(session, session.localDir, rerender);
      void window.opendesk.requestRemoteFiles(sid, session.remoteDir);
    });
    container.querySelector(`#sess-disconnect-${sid}`)?.addEventListener('click', () => {
      void window.opendesk.disconnect(sid);
    });
    return;
  }

  // Host View (incoming session being served from this machine)
  if (!isController) {
    const hostStats = session.hostDiag;
    container.innerHTML = `
      <div class="session-view">
        <div class="sess-hud">
          <span class="status-pill status-warn">Hosting Operator</span>
          <strong>${escapeHtml(s.peerAlias)} (${escapeHtml(s.peerId)})</strong>
          <span class="muted mono" style="font-size:12px;">${escapeHtml(s.peerAddress)}</span>
          <div style="flex:1;"></div>
          <button id="host-copy-e2e-${sid}" class="btn-sm" title="Autonomously pull &amp; copy logs from both devices">${icon('copy', 13)} Copy E2E Logs</button>
          <button id="sess-diag-${sid}" class="btn-sm ${session.drawer === 'diag' ? 'btn-active' : ''}">${icon('activity', 13)} Logs</button>
          <button id="sess-switch-${sid}" class="btn-sm">${icon('swap', 13)} Switch Sides</button>
          <button id="sess-chat-${sid}" class="btn-sm ${session.drawer === 'chat' ? 'btn-active' : ''}">${icon('chat', 13)} Chat</button>
          <button id="sess-rec-${sid}" class="btn-sm ${s.recording ? 'btn-danger' : ''}">${s.recording ? icon('stop', 12) + ' Stop Rec' : icon('record', 12) + ' Record'}</button>
          <button id="sess-disconnect-${sid}" class="btn-sm btn-danger">Terminate</button>
        </div>
        <div class="session-body">
          <div class="host-view-wrap">
            <div class="host-grid">
              <div class="card">
                <h3 class="card-title" style="margin-bottom:6px;">Active Incoming Session</h3>
                <p class="muted" style="margin-top:0;font-size:12.5px;">Operator <strong>${escapeHtml(s.peerAlias)}</strong> is connected over TLS 1.3 (${escapeHtml(s.transportMode === 'udp-p2p' ? 'UDP P2P' : 'TCP')}).</p>

                <div style="margin-top:12px;">
                  <span class="eyebrow">Peer Ed25519 Fingerprint</span>
                  <div class="host-fp-box">
                    <span class="host-fp-box__val">${escapeHtml(s.peerFingerprint)}</span>
                    <button id="host-copy-fp-${sid}" class="iconbtn" title="Copy fingerprint" style="flex-shrink:0;">${icon('copy', 13)}</button>
                  </div>
                </div>

                <div class="host-stat-strip">
                  <div class="host-stat-tile">
                    <span class="host-stat-tile__lbl">Transport / RTT</span>
                    <span class="host-stat-tile__val">${s.transportMode === 'udp-p2p' ? 'UDP P2P' : 'TLS TCP'} · ${session.rttMs || '—'} ms</span>
                  </div>
                  <div class="host-stat-tile">
                    <span class="host-stat-tile__lbl">Stream / Codec</span>
                    <span class="host-stat-tile__val">${hostStats ? `${hostStats.captureFps}/${hostStats.targetFps} FPS · ${escapeHtml(hostStats.codec)}` : 'Active'}</span>
                  </div>
                  <div class="host-stat-tile">
                    <span class="host-stat-tile__lbl">Bitrate / Link</span>
                    <span class="host-stat-tile__val">${hostStats ? `${hostStats.bitrateKbps} kbps${hostStats.networkTier ? ` · ${hostStats.networkTier}` : ''}` : 'Adaptive'}</span>
                  </div>
                </div>

                <div class="kv-list" style="margin-top:14px;">
                  <div class="kv-row"><span>Operator Address</span><span class="mono">${escapeHtml(s.peerAddress)}</span></div>
                  <div class="kv-row"><span>Privacy Curtain</span><span>${s.privacyMode ? 'ACTIVE' : 'Off'}</span></div>
                  <div class="kv-row"><span>Local Input Lock</span><span>${s.remoteInputLocked ? 'LOCKED' : 'Unlocked'}</span></div>
                </div>
              </div>

              <div class="card">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;">
                  <div>
                    <h3 class="card-title" style="margin:0;">Live Session Capabilities</h3>
                    <p class="muted" style="margin:4px 0 0;font-size:12px;">Changes take effect immediately without disconnecting.</p>
                  </div>
                  <div style="display:flex;gap:6px;flex-shrink:0;">
                    <button id="host-caps-all-${sid}" class="btn-sm">Allow All</button>
                    <button id="host-caps-view-${sid}" class="btn-sm">View Only</button>
                  </div>
                </div>
                <div class="cap-grid" style="margin-top:12px;">
                  ${ALL_CAPABILITY_KEYS.map(
                    (key) => `
                    <label class="checkbox-row">
                      <input type="checkbox" class="host-live-cap" data-cap="${key}" ${s.capabilities[key] ? 'checked' : ''} />
                      ${CAPABILITY_LABELS[key]}
                    </label>
                  `
                  ).join('')}
                </div>
              </div>
            </div>
          </div>
          ${renderDrawerContent(session, state, rerender)}
        </div>
      </div>
    `;
    const applyCaps = (nextCaps: CapabilityFlags) => {
      s.capabilities = nextCaps;
      void window.opendesk.updateSessionCapabilities(sid, nextCaps);
      showToast('Updated live session permissions', 'info');
      rerender();
    };
    container.querySelectorAll<HTMLInputElement>('.host-live-cap').forEach((cb) => {
      cb.addEventListener('change', () => {
        const nextCaps: CapabilityFlags = { ...s.capabilities };
        container.querySelectorAll<HTMLInputElement>('.host-live-cap').forEach((el) => {
          nextCaps[el.dataset.cap as keyof CapabilityFlags] = el.checked;
        });
        s.capabilities = nextCaps;
        void window.opendesk.updateSessionCapabilities(sid, nextCaps);
        showToast('Updated live session permissions', 'info');
      });
    });
    container.querySelector(`#host-caps-all-${sid}`)?.addEventListener('click', () => {
      const nextCaps: CapabilityFlags = { ...s.capabilities };
      for (const k of ALL_CAPABILITY_KEYS) nextCaps[k] = true;
      applyCaps(nextCaps);
    });
    container.querySelector(`#host-caps-view-${sid}`)?.addEventListener('click', () => {
      const nextCaps: CapabilityFlags = { ...s.capabilities };
      for (const k of ALL_CAPABILITY_KEYS) nextCaps[k] = false;
      applyCaps(nextCaps);
    });
    container.querySelector(`#host-copy-fp-${sid}`)?.addEventListener('click', () => {
      void navigator.clipboard.writeText(s.peerFingerprint).then(
        () => showToast('Copied peer Ed25519 fingerprint', 'success'),
        () => showToast('Failed to copy fingerprint', 'error')
      );
    });
    container.querySelector(`#host-copy-e2e-${sid}`)?.addEventListener('click', () => {
      void copyEndToEndSessionLogs(session);
    });
    container.querySelector(`#sess-switch-${sid}`)?.addEventListener('click', () => {
      if (onRequestSwitchSides) {
        onRequestSwitchSides(session);
      } else {
        void window.opendesk.switchSides(sid);
        showToast('Sent Switch Sides request — waiting for peer consent…', 'info');
      }
    });
    container.querySelector(`#sess-diag-${sid}`)?.addEventListener('click', () => {
      session.drawer = session.drawer === 'diag' ? 'none' : 'diag';
      rerender();
    });
    container.querySelector(`#sess-chat-${sid}`)?.addEventListener('click', () => {
      session.drawer = session.drawer === 'chat' ? 'none' : 'chat';
      rerender();
    });
    container.querySelector(`#sess-rec-${sid}`)?.addEventListener('click', () =>
      void window.opendesk.toggleRecording(sid, !s.recording)
    );
    container.querySelector(`#sess-disconnect-${sid}`)?.addEventListener('click', () => void window.opendesk.disconnect(sid));
    wireDrawerEvents(container, session, rerender);
    return;
  }

  // Controller View (Clean, Collapsible HUD Top Controls)
  const displays =
    s.displays.length > 0
      ? s.displays
      : [{ id: '0', index: 0, name: 'Display 1', width: 1920, height: 1080, scaleFactor: 1, x: 0, y: 0, isPrimary: true }];

  const scaleShort = session.scalingMode === 'shrink' ? 'Fit' : session.scalingMode === 'original' ? '1:1' : 'Stretch';
  const codecShort = formatCodecModeShort(session.codecMode);
  const isPinnedNow = isEffectiveToolbarPinned(session);
  const currentDisplayIdx = state.popoutSessionId ? state.popoutDisplayIndex : s.activeDisplayIndex;
  const nextPopoutDisplayIdx =
    displays.find((d) => d.index !== currentDisplayIdx)?.index ?? currentDisplayIdx;

  container.innerHTML = `
    <div class="session-view" id="session-root-${sid}">
      <div class="sess-hud-wrap ${!isPinnedNow ? 'is-autohide' : ''}" id="hud-wrap-${sid}">
        <!-- Full-width top-edge hover reveal trigger when collapsed in Auto-Hide mode -->
        <div
          id="hud-hover-zone-${sid}"
          class="sess-hud-hover-zone ${session.toolbarCollapsed ? '' : 'is-inactive'}"
          aria-hidden="true"
        ></div>

        <!-- Collapsed Top-Center Indicator Pill -->
        <button
          id="hud-expand-pill-${sid}"
          tabindex="-1"
          class="sess-hud-pill ${session.toolbarCollapsed ? 'is-visible' : ''}"
          title="Hover anywhere along the top edge or click to expand session controls"
        >
          <span class="tab-dot"></span>
          <strong>${escapeHtml(s.peerAlias || s.peerId)}</strong>
          <span id="fps-pill-${sid}" class="mono">${session.fps} FPS · ${escapeHtml(formatBitrateKbps(resolveDisplayBitrateKbps(session)))} · ${escapeHtml(formatTransportModeLabel(session.transportMode))} · ${session.rttMs > 0 ? `${session.rttMs} ms` : '-- ms'}</span>
          ${icon('chevron-down', 12)}
        </button>

        <!-- Clean Single-Row Collapsible HUD Bar -->
        <div id="hud-bar-${sid}" class="sess-hud ${session.toolbarCollapsed ? 'is-collapsed' : ''}">
          ${
            displays.length > 1
              ? `<div class="sess-hud__group">
                  ${displays
                    .map(
                      (d) =>
                        `<button tabindex="-1" class="iconbtn mon-btn ${currentDisplayIdx === d.index ? 'is-on' : ''}" data-idx="${d.index}" title="Monitor ${d.index + 1}: ${escapeHtml(d.name)} (${d.width}×${d.height})">${monitorIcon(d.index + 1, 17)}</button>`
                    )
                    .join('')}
                  ${
                    !state.popoutSessionId
                      ? `<button tabindex="-1" id="btn-popout-hud-${sid}" class="iconbtn" title="Pop out Monitor ${nextPopoutDisplayIdx + 1} in a separate window (view both monitors simultaneously)">${icon('external', 14)}</button>`
                      : ''
                  }
                </div>
                <span class="toolbar-sep"></span>`
              : ''
          }

          <!-- Display & Stream Popover (Icon-Only in same spot) -->
          <div class="pop-anchor">
            <button tabindex="-1" id="pop-btn-display-${sid}" class="iconbtn ${session.openPopover === 'display' ? 'is-on' : ''}" title="Display & Stream (${scaleShort} · ${formatTargetFpsLabel(session)} FPS · ${codecShort})">
              ${icon('sliders', 14)}
            </button>
            ${
              session.openPopover === 'display'
                ? `<div class="popcard" id="pop-display-${sid}">
                    ${
                      displays.length > 1
                        ? `<div class="popcard__sec">
                            <span class="popcard__lbl">Monitors</span>
                            <div class="popcard__chips">
                              ${displays
                                .map(
                                  (d) =>
                                    `<button tabindex="-1" class="chip mon-btn ${currentDisplayIdx === d.index ? 'is-on' : ''}" data-idx="${d.index}">${monitorIcon(d.index + 1, 14)} Display ${d.index + 1} (${d.width}×${d.height})</button>`
                                )
                                .join('')}
                              ${
                                !state.popoutSessionId
                                  ? `<button tabindex="-1" id="btn-popout-${sid}" class="chip">${icon('external', 12)} Popout Monitor ${nextPopoutDisplayIdx + 1}</button>`
                                  : ''
                              }
                            </div>
                          </div>`
                        : ''
                    }
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Viewport Scaling</span>
                      <div class="popcard__chips">
                        <button tabindex="-1" class="chip scale-chip ${session.scalingMode === 'shrink' ? 'is-on' : ''}" data-scale="shrink">Fit Window</button>
                        <button tabindex="-1" class="chip scale-chip ${session.scalingMode === 'original' ? 'is-on' : ''}" data-scale="original">Original 1:1</button>
                        <button tabindex="-1" class="chip scale-chip ${session.scalingMode === 'stretch' ? 'is-on' : ''}" data-scale="stretch">Stretch</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Image Quality</span>
                      <div class="popcard__chips">
                        <button tabindex="-1" class="chip qual-chip ${session.qualityPreset === 'best' ? 'is-on' : ''}" data-qual="best">Best</button>
                        <button tabindex="-1" class="chip qual-chip ${session.qualityPreset === 'balanced' ? 'is-on' : ''}" data-qual="balanced">Balanced</button>
                        <button tabindex="-1" class="chip qual-chip ${session.qualityPreset === 'fast' ? 'is-on' : ''}" data-qual="fast">Fast</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Target Frame Rate (FPS)</span>
                      <div class="popcard__chips">
                        <button tabindex="-1" class="chip fps-chip ${session.targetFps === 'auto' ? 'is-on' : ''}" data-fps="auto" title="Auto-adjusts 15 / 24 / 30 / 60 FPS based on live internet speed">Auto</button>
                        <button tabindex="-1" class="chip fps-chip ${session.targetFps === 15 ? 'is-on' : ''}" data-fps="15">15 FPS</button>
                        <button tabindex="-1" class="chip fps-chip ${session.targetFps === 24 ? 'is-on' : ''}" data-fps="24">24 FPS</button>
                        <button tabindex="-1" class="chip fps-chip ${session.targetFps === 30 ? 'is-on' : ''}" data-fps="30">30 FPS</button>
                        <button tabindex="-1" class="chip fps-chip ${session.targetFps === 60 ? 'is-on' : ''}" data-fps="60">60 FPS</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Target Bitrate</span>
                      <div class="popcard__chips">
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 'auto' ? 'is-on' : ''}" data-bitrate="auto" title="Auto: dynamically adapts bitrate to live internet speed">Auto</button>
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 1000 ? 'is-on' : ''}" data-bitrate="1000">1M</button>
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 2000 ? 'is-on' : ''}" data-bitrate="2000">2M</button>
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 3500 ? 'is-on' : ''}" data-bitrate="3500">3.5M</button>
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 6000 ? 'is-on' : ''}" data-bitrate="6000">6M</button>
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 10000 ? 'is-on' : ''}" data-bitrate="10000">10M</button>
                        <button tabindex="-1" class="chip bitrate-chip ${session.targetBitrateKbps === 15000 ? 'is-on' : ''}" data-bitrate="15000">15M</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Connection Mode (Transport)</span>
                      <div class="popcard__chips">
                        <button tabindex="-1" class="chip transport-chip ${session.transportPreference === 'auto' ? 'is-on' : ''}" data-transport="auto" title="Auto: negotiates encrypted UDP P2P directly or via relay, falling back seamlessly to TCP if blocked">Auto</button>
                        <button tabindex="-1" class="chip transport-chip ${session.transportPreference === 'udp-p2p' ? 'is-on' : ''}" data-transport="udp-p2p" title="Encrypted UDP P2P: avoids TCP head-of-line stalls on lossy Wi-Fi / Tailscale / WAN links">UDP P2P</button>
                        <button tabindex="-1" class="chip transport-chip ${session.transportPreference === 'tcp' ? 'is-on' : ''}" data-transport="tcp" title="Pure TLS 1.3 over TCP (reliable ordered stream)">TCP</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Video Codec</span>
                      <div class="popcard__chips">
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'auto' ? 'is-on' : ''}" data-codec="auto" title="Auto: picks H.264 High / HEVC / VP9 dynamically based on live internet speed &amp; GPU">Auto</button>
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'h264-high' ? 'is-on' : ''}" data-codec="h264-high" title="H.264 High Profile (sharp hardware GPU video)">H.264 High</button>
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'hevc' ? 'is-on' : ''}" data-codec="hevc" title="HEVC / H.265 (falls back to H.264 High if unsupported)">HEVC</button>
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'av1' ? 'is-on' : ''}" data-codec="av1" title="AV1 next-gen compression">AV1</button>
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'h264' ? 'is-on' : ''}" data-codec="h264" title="H.264 Baseline (maximum compatibility)">H.264</button>
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'vp9' ? 'is-on' : ''}" data-codec="vp9" title="VP9 WebCodecs video">VP9</button>
                        <button tabindex="-1" class="chip codec-chip ${session.codecMode === 'webp' ? 'is-on' : ''}" data-codec="webp" title="WebP Dirty-Rect (sharp text)">WebP Text</button>
                      </div>
                    </div>
                    <div class="popcard__sec" style="display:flex;flex-direction:column;gap:8px;">
                      ${renderSwitch(`sw-autobitrate-${sid}`, 'Auto Bitrate (Adapt to Internet Speed)', session.autoBitrate)}
                      ${renderSwitch(`sw-autores-${sid}`, 'Auto-Adapt Remote Resolution', session.autoAdaptResolution)}
                    </div>
                  </div>`
                : ''
            }
          </div>

          <!-- Input & System Actions Popover (Icon-only, slides right on hover) -->
          <div class="pop-anchor">
            <button tabindex="-1" id="pop-btn-actions-${sid}" class="hud-reveal-btn ${session.openPopover === 'actions' || s.remoteInputLocked || s.privacyMode ? 'is-on' : ''}" title="Keyboard, Security & System Actions">
              <span class="hud-reveal-btn__ico">${icon('bolt', 14)}</span>
              <span class="hud-reveal-btn__lbl">Actions</span>
            </button>
            ${
              session.openPopover === 'actions'
                ? `<div class="popcard" id="pop-actions-${sid}" style="width:336px;">
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Keyboard Mapping</span>
                      <div class="popcard__chips">
                        <button class="chip kb-chip ${session.keyboardMode === 'translate' ? 'is-on' : ''}" data-kb="translate">Auto Translate</button>
                        <button class="chip kb-chip ${session.keyboardMode === 'scancode' ? 'is-on' : ''}" data-kb="scancode">1:1 Scancode</button>
                      </div>
                      <div style="margin-top:4px;display:flex;flex-direction:column;gap:8px;">
                        ${renderSwitch(`sw-swapcmd-${sid}`, 'Swap Cmd ↔ Ctrl (off: Cmd=Win, Ctrl=Ctrl)', session.swapCmdCtrl)}
                        ${renderSwitch(`sw-lockinput-${sid}`, 'Lock Remote Mouse & Keyboard', s.remoteInputLocked, !s.capabilities.lockRemoteInput)}
                        ${renderSwitch(`sw-privacy-${sid}`, 'Privacy Curtain (Black Remote Screen)', s.privacyMode, !s.capabilities.enablePrivacyMode)}
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">System & Privileged Keys</span>
                      <div class="popcard__menu-grid">
                        <button id="btn-sync-clip-${sid}" class="popcard__action" ${!s.capabilities.accessClipboard ? 'disabled' : ''}>${icon('copy', 13)} ${s.capabilities.accessClipboard ? 'Sync Clipboard (2-Way)' : 'Clipboard Disabled'}</button>
                        <button id="btn-copy-e2e-${sid}" class="popcard__action">${icon('activity', 13)} Copy End-to-End Logs</button>
                        <button class="popcard__action sys-act" data-act="ctrl-alt-del">Ctrl + Alt + Del</button>
                        <button class="popcard__action sys-act" data-act="task-manager">Task Manager</button>
                        <button class="popcard__action sys-act" data-act="desktop-left">Desktop ← (Win+Ctrl+←)</button>
                        <button class="popcard__action sys-act" data-act="desktop-right">Desktop → (Win+Ctrl+→)</button>
                        <button class="popcard__action sys-act" data-act="release-keys">Release Stuck Keys</button>
                        <button class="popcard__action sys-act" data-act="alt-tab">Alt + Tab</button>
                        <button class="popcard__action sys-act" data-act="win-cmd">Win / Cmd Key</button>
                        <button class="popcard__action sys-act" data-act="lock-screen">Lock Screen</button>
                        <button class="popcard__action sys-act" data-act="print-screen">PrintScreen</button>
                        <button class="popcard__action sys-act" data-act="uac-elevate">UAC Elevate</button>
                        <button id="btn-print-${sid}" class="popcard__action" ${!s.capabilities.useRemotePrint ? 'disabled' : ''}>${icon('printer', 13)} Remote Print</button>
                        <button class="popcard__action sys-act btn-danger" data-act="restart" ${!s.capabilities.triggerRestart ? 'disabled' : ''}>Restart Host</button>
                        <button class="popcard__action sys-act btn-danger" data-act="restart-safemode" ${!s.capabilities.triggerRestart ? 'disabled' : ''}>Safe Mode Reboot</button>
                      </div>
                    </div>
                  </div>`
                : ''
            }
          </div>

          <span class="toolbar-sep"></span>

          <!-- Compact Icon Tools -->
          <div class="sess-hud__group">
            <button tabindex="-1" id="btn-fs-${sid}" class="iconbtn ${session.isFullscreen ? 'is-on' : ''}" title="${session.isFullscreen ? 'Exit Fullscreen' : 'Enter Fullscreen'}">${icon(session.isFullscreen ? 'minimize' : 'maximize', 14)}</button>
            <button tabindex="-1" id="btn-audio-${sid}" class="iconbtn ${!session.audioMuted ? 'is-on' : ''}" title="${session.audioMuted ? 'Unmute Remote Audio' : 'Mute Remote Audio'}">${icon(session.audioMuted ? 'volume-mute' : 'volume', 14)}</button>
            <button tabindex="-1" id="btn-wb-${sid}" class="iconbtn ${session.whiteboardEnabled ? 'is-on' : ''}" ${!s.capabilities.useWhiteboard ? 'disabled' : ''} title="Whiteboard Annotation">${icon('pencil', 14)}</button>
            <button tabindex="-1" id="btn-shot-${sid}" class="iconbtn" title="Save PNG Screenshot">${icon('camera', 14)}</button>
            <button tabindex="-1" id="btn-rec-${sid}" class="iconbtn ${s.recording ? 'is-danger' : ''}" ${!s.capabilities.recordSession ? 'disabled' : ''} title="${s.recording ? 'Stop Recording' : 'Record Session'}">${icon(s.recording ? 'stop' : 'record', 13)}</button>
            <button tabindex="-1" id="btn-switch-${sid}" class="iconbtn" title="Switch Sides (Role Reversal)">${icon('swap', 14)}</button>
          </div>

          <span class="toolbar-sep"></span>

          <!-- Workspace Drawers (Icon-only by default, smooth slide-right name reveal on hover) -->
          <div class="sess-hud__group">
            <button tabindex="-1" id="btn-files-${sid}" class="hud-reveal-btn ${session.drawer === 'files' ? 'is-on' : ''}" ${!s.capabilities.useFileManager ? 'disabled' : ''} title="Files">
              <span class="hud-reveal-btn__ico">${icon('folder', 14)}</span>
              <span class="hud-reveal-btn__lbl">Files</span>
            </button>
            <button tabindex="-1" id="btn-term-${sid}" class="hud-reveal-btn ${session.drawer === 'terminal' ? 'is-on' : ''}" title="Shell">
              <span class="hud-reveal-btn__ico">${icon('terminal', 14)}</span>
              <span class="hud-reveal-btn__lbl">Shell</span>
            </button>
            <button tabindex="-1" id="btn-tunnels-${sid}" class="hud-reveal-btn ${session.drawer === 'tunnels' ? 'is-on' : ''}" ${!s.capabilities.createTcpTunnels ? 'disabled' : ''} title="Tunnels">
              <span class="hud-reveal-btn__ico">${icon('tunnels', 14)}</span>
              <span class="hud-reveal-btn__lbl">Tunnels</span>
            </button>
            <button tabindex="-1" id="btn-chat-${sid}" class="hud-reveal-btn ${session.drawer === 'chat' ? 'is-on' : ''}" title="Chat">
              <span class="hud-reveal-btn__ico">${icon('chat', 14)}</span>
              <span class="hud-reveal-btn__lbl">Chat</span>
            </button>
            <button tabindex="-1" id="btn-sysinfo-${sid}" class="hud-reveal-btn ${session.drawer === 'sysinfo' ? 'is-on' : ''}" ${!s.capabilities.querySysInfo ? 'disabled' : ''} title="System Info">
              <span class="hud-reveal-btn__ico">${icon('sysinfo', 14)}</span>
              <span class="hud-reveal-btn__lbl">Info</span>
            </button>
            <button tabindex="-1" id="btn-diag-${sid}" class="hud-reveal-btn ${session.drawer === 'diag' ? 'is-on' : ''}" title="Live Performance Graphs &amp; Dual-End Diagnostics Logs">
              <span class="hud-reveal-btn__ico">${icon('activity', 14)}</span>
              <span class="hud-reveal-btn__lbl">Graphs</span>
            </button>
          </div>

          <div style="flex:1;"></div>

          <!-- Fixed-Slot Telemetry + Pin (Icon-Only) + Collapse + Disconnect -->
          <button tabindex="-1" id="fps-${sid}" class="fps-diag-btn ${session.drawer === 'diag' ? 'is-on' : ''}" title="Click to open live FPS, Bitrate, RTT &amp; Connection Graphs">${renderTelemetrySlotsHtml(session)}</button>
          <button tabindex="-1" id="hud-pin-${sid}" class="iconbtn hud-pin-btn ${isPinnedNow ? 'is-on' : ''}" title="${isPinnedNow ? 'Top bar pinned (click for Auto-Hide)' : 'Top bar Auto-Hide active (click to pin)'}">${icon('pin', 14)}</button>
          <button tabindex="-1" id="hud-collapse-${sid}" class="iconbtn" title="Hide Top Controls">${icon('chevron-up', 15)}</button>
          <button tabindex="-1" id="sess-disconnect-${sid}" class="btn-sm btn-danger">Disconnect</button>
        </div>
      </div>

      <div class="session-body">
        <div class="viewport-wrap" id="vp-${sid}">
          <div class="canvas-stage">
            <canvas id="canvas-${sid}" class="remote-canvas" tabindex="0" width="${session.canvasWidth || 1280}" height="${session.canvasHeight || 720}" style="cursor:${session.whiteboardEnabled ? 'crosshair' : session.remoteCursorShape};"></canvas>
            <canvas id="wb-${sid}" class="whiteboard-canvas ${session.whiteboardEnabled ? 'drawing' : ''}" width="${session.canvasWidth || 1280}" height="${session.canvasHeight || 720}"></canvas>
          </div>
          ${
            session.whiteboardEnabled
              ? `<div class="wb-bar">
                   <button class="chip wb-tool ${session.whiteboardTool === 'pen' ? 'is-on' : ''}" data-tool="pen">Pen</button>
                   <button class="chip wb-tool ${session.whiteboardTool === 'arrow' ? 'is-on' : ''}" data-tool="arrow">Arrow</button>
                   <button class="chip wb-tool ${session.whiteboardTool === 'line' ? 'is-on' : ''}" data-tool="line">Line</button>
                   <button class="chip wb-tool ${session.whiteboardTool === 'rect' ? 'is-on' : ''}" data-tool="rect">Rect</button>
                   <input id="wb-color-${sid}" type="color" value="${session.whiteboardColor}" style="width:28px;height:26px;padding:0;border:1px solid var(--line);" />
                   <button id="wb-undo-${sid}" class="btn-sm">Undo</button>
                   <button id="wb-clear-${sid}" class="btn-sm btn-danger">Clear</button>
                 </div>`
              : ''
          }
        </div>
        ${renderDrawerContent(session, state, rerender)}
      </div>
    </div>
  `;

  // Preserve canvas pixels across rerenders
  const newCanvas = container.querySelector<HTMLCanvasElement>(`#canvas-${sid}`)!;
  const prevCanvas = liveCanvases.get(sid);
  if (prevCanvas && prevCanvas !== newCanvas && prevCanvas.width > 0) {
    newCanvas.width = prevCanvas.width;
    newCanvas.height = prevCanvas.height;
    newCanvas.getContext('2d')?.drawImage(prevCanvas, 0, 0);
  }
  liveCanvases.set(sid, newCanvas);
  applyCanvasScaling(newCanvas, session);

  // Sync fullscreen state & bind global keyboard forwarding so toolbar clicks never hijack typing
  session.isFullscreen = Boolean(document.fullscreenElement);
  document.body.classList.toggle('in-session-fullscreen', session.isFullscreen);
  installGlobalSessionListeners();
  activeControllerCtx = { session, state, canvas: newCanvas, rerender };
  if (!isLocalEditableTarget(document.activeElement) && !document.querySelector('.modal-backdrop:not(.hidden)')) {
    newCanvas.focus({ preventScroll: true });
  }

  // Keep canvas fitted accurately whenever the viewport resizes (window resize, drawer open/close)
  liveViewportObservers.get(sid)?.disconnect();
  const vpEl = container.querySelector<HTMLElement>(`#vp-${sid}`);
  if (vpEl && typeof ResizeObserver !== 'undefined') {
    const ro = new ResizeObserver(() => {
      const c = liveCanvases.get(sid);
      if (c) applyCanvasScaling(c, session);
    });
    ro.observe(vpEl);
    liveViewportObservers.set(sid, ro);
  }

  const wbCanvas = container.querySelector<HTMLCanvasElement>(`#wb-${sid}`)!;
  liveWbCanvases.set(sid, wbCanvas);
  syncWhiteboardDimensions(session);

  wireRemoteInputHandlers(newCanvas, session, state, rerender);
  wireWhiteboardDrawing(wbCanvas, session, state);
  wireToolbarHandlers(container, newCanvas, session, state, rerender, onRequestSwitchSides);
  wireDrawerEvents(container, session, rerender);
}

function wireRemoteInputHandlers(
  canvas: HTMLCanvasElement,
  session: SessionUiState,
  state: AppState,
  rerender: () => void
): void {
  const sid = session.summary.sessionId;
  let lastMoveSent = 0;

  const targetDisplayIndex = () =>
    state.popoutSessionId ? state.popoutDisplayIndex : session.summary.activeDisplayIndex;

  const normCoords = (ev: MouseEvent) => {
    const rect = canvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(1, (ev.clientX - rect.left) / Math.max(1, rect.width)));
    const y = Math.max(0, Math.min(1, (ev.clientY - rect.top) / Math.max(1, rect.height)));
    return { x, y };
  };

  const mapButton = (btn: number): 'left' | 'right' | 'middle' | 'back' | 'forward' => {
    if (btn === 2) return 'right';
    if (btn === 1) return 'middle';
    if (btn === 3) return 'back';
    if (btn === 4) return 'forward';
    return 'left';
  };

  canvas.addEventListener('contextmenu', (e) => e.preventDefault());

  canvas.addEventListener('mousemove', (ev) => {
    // In Auto-Hide mode, pushing pointer anywhere near the top edge smoothly slides the top bar down
    if (!isEffectiveToolbarPinned(session) && session.toolbarCollapsed) {
      const rootEl = canvas.closest('.session-view');
      const topOffset = rootEl ? ev.clientY - rootEl.getBoundingClientRect().top : ev.clientY;
      if (topOffset <= 12) {
        clearHudHideTimer(sid);
        setHudCollapsedDom(document, session, false);
        return;
      }
    }
    const now = performance.now();
    if (now - lastMoveSent < 16) return;
    lastMoveSent = now;
    const { x, y } = normCoords(ev);
    window.opendesk.sendMouse(sid, { kind: 'move', x, y, displayIndex: targetDisplayIndex() });
  });

  canvas.addEventListener('mousedown', (ev) => {
    if (session.openPopover !== 'none') {
      session.openPopover = 'none';
      if (!isEffectiveToolbarPinned(session)) {
        session.toolbarCollapsed = true;
      }
      rerender();
      return;
    }
    ev.preventDefault();
    canvas.focus();
    const { x, y } = normCoords(ev);
    window.opendesk.sendMouse(sid, {
      kind: 'down',
      x,
      y,
      displayIndex: targetDisplayIndex(),
      button: mapButton(ev.button),
    });
  });

  canvas.addEventListener('mouseup', (ev) => {
    ev.preventDefault();
    const { x, y } = normCoords(ev);
    window.opendesk.sendMouse(sid, {
      kind: 'up',
      x,
      y,
      displayIndex: targetDisplayIndex(),
      button: mapButton(ev.button),
    });
  });

  canvas.addEventListener(
    'wheel',
    (ev) => {
      ev.preventDefault();
      const { x, y } = normCoords(ev);
      if (Math.abs(ev.deltaY) >= Math.abs(ev.deltaX)) {
        window.opendesk.sendMouse(sid, {
          kind: 'wheel',
          x,
          y,
          displayIndex: targetDisplayIndex(),
          deltaY: ev.deltaY,
        });
      } else {
        window.opendesk.sendMouse(sid, {
          kind: 'hwheel',
          x,
          y,
          displayIndex: targetDisplayIndex(),
          deltaX: ev.deltaX,
        });
      }
    },
    { passive: false }
  );

  // Keyboard events are captured globally by installGlobalSessionListeners() so
  // clicking outside the canvas (e.g. M1/M2 buttons) never hijacks typing into app shortcuts.

  canvas.addEventListener('dragover', (e) => e.preventDefault());
  canvas.addEventListener('drop', (e) => {
    e.preventDefault();
    const files = e.dataTransfer?.files;
    if (!files || files.length === 0) return;
    const remoteDir = session.remoteDir || '.';
    for (const f of Array.from(files)) {
      const filePath = (f as File & { path?: string }).path;
      if (filePath) {
        void window.opendesk.uploadFile(sid, filePath, remoteDir);
        showToast(`Uploading ${f.name} to remote peer…`, 'info');
      }
    }
  });
}

function wireWhiteboardDrawing(wb: HTMLCanvasElement, session: SessionUiState, state: AppState): void {
  const sid = session.summary.sessionId;
  let activeStroke: WhiteboardStroke | null = null;

  const normPt = (ev: MouseEvent) => {
    const rect = wb.getBoundingClientRect();
    return {
      x: Math.max(0, Math.min(1, (ev.clientX - rect.left) / Math.max(1, rect.width))),
      y: Math.max(0, Math.min(1, (ev.clientY - rect.top) / Math.max(1, rect.height))),
    };
  };

  wb.addEventListener('mousedown', (ev) => {
    if (!session.whiteboardEnabled) return;
    activeStroke = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      tool: session.whiteboardTool,
      color: session.whiteboardColor,
      width: 3,
      points: [normPt(ev)],
      authorId: state.identity?.numericId || 'local',
    };
    session.strokes.push(activeStroke);
    redrawWhiteboard(session);
  });

  wb.addEventListener('mousemove', (ev) => {
    if (!activeStroke) return;
    if (activeStroke.tool === 'pen') {
      activeStroke.points.push(normPt(ev));
    } else {
      activeStroke.points = [activeStroke.points[0], normPt(ev)];
    }
    redrawWhiteboard(session);
  });

  const finishStroke = () => {
    if (!activeStroke) return;
    window.opendesk.sendWhiteboardStroke(sid, activeStroke);
    activeStroke = null;
  };
  wb.addEventListener('mouseup', finishStroke);
  wb.addEventListener('mouseleave', finishStroke);
}

function wireToolbarHandlers(
  container: HTMLElement,
  canvas: HTMLCanvasElement,
  session: SessionUiState,
  state: AppState,
  rerender: () => void,
  onRequestSwitchSides?: (session: SessionUiState) => void
): void {
  const sid = session.summary.sessionId;

  const focusCanvas = () => {
    if (document.activeElement instanceof HTMLElement && document.activeElement !== canvas) {
      document.activeElement.blur();
    }
    canvas.focus({ preventScroll: true });
  };

  // Smooth Collapse / Expand / Full-Width Top-Edge Auto-Hide HUD (DOM class toggles — no rerender jump!)
  const hudWrap = container.querySelector<HTMLElement>(`#hud-wrap-${sid}`);
  const hudBar = container.querySelector<HTMLElement>(`#hud-bar-${sid}`);
  const hoverZone = container.querySelector<HTMLElement>(`#hud-hover-zone-${sid}`);
  const expandPill = container.querySelector<HTMLElement>(`#hud-expand-pill-${sid}`);

  const revealHudSmooth = () => {
    clearHudHideTimer(sid);
    if (session.toolbarCollapsed) {
      setHudCollapsedDom(container, session, false);
    }
  };

  const scheduleHideHudSmooth = () => {
    if (isEffectiveToolbarPinned(session) || session.openPopover !== 'none') return;
    clearHudHideTimer(sid);
    const t = setTimeout(() => {
      hudHideTimers.delete(sid);
      if (!isEffectiveToolbarPinned(session) && session.openPopover === 'none') {
        setHudCollapsedDom(container, session, true);
      }
    }, 220);
    hudHideTimers.set(sid, t);
  };

  hoverZone?.addEventListener('mouseenter', () => {
    if (!isEffectiveToolbarPinned(session) && session.toolbarCollapsed) {
      revealHudSmooth();
    }
  });
  expandPill?.addEventListener('click', () => {
    revealHudSmooth();
  });
  expandPill?.addEventListener('mouseenter', () => {
    if (!isEffectiveToolbarPinned(session) && session.toolbarCollapsed) {
      revealHudSmooth();
    }
  });
  hudBar?.addEventListener('mouseenter', () => {
    clearHudHideTimer(sid);
  });
  hudWrap?.addEventListener('mouseleave', () => {
    scheduleHideHudSmooth();
  });

  container.querySelector(`#hud-collapse-${sid}`)?.addEventListener('click', () => {
    clearHudHideTimer(sid);
    if (session.openPopover !== 'none') {
      session.openPopover = 'none';
      session.toolbarCollapsed = true;
      rerender();
    } else {
      setHudCollapsedDom(container, session, true);
    }
    focusCanvas();
  });

  container.querySelector(`#hud-pin-${sid}`)?.addEventListener('click', () => {
    clearHudHideTimer(sid);
    if (session.isFullscreen) {
      session.toolbarPinnedFullscreen = !session.toolbarPinnedFullscreen;
      if (session.toolbarPinnedFullscreen) session.toolbarCollapsed = false;
      showToast(
        session.toolbarPinnedFullscreen
          ? 'Fullscreen top bar pinned open'
          : 'Fullscreen top bar set to Auto-Hide',
        'info'
      );
    } else {
      session.toolbarPinned = !session.toolbarPinned;
      if (session.toolbarPinned) session.toolbarCollapsed = false;
      showToast(
        session.toolbarPinned
          ? 'Top controls pinned open'
          : 'Top controls set to Auto-Hide — hover anywhere along the top edge to reveal',
        'info'
      );
    }
    rerender();
    focusCanvas();
  });

  // Popover toggles
  container.querySelector(`#pop-btn-display-${sid}`)?.addEventListener('click', (e) => {
    e.stopPropagation();
    session.openPopover = session.openPopover === 'display' ? 'none' : 'display';
    rerender();
  });
  container.querySelector(`#pop-btn-actions-${sid}`)?.addEventListener('click', (e) => {
    e.stopPropagation();
    session.openPopover = session.openPopover === 'actions' ? 'none' : 'actions';
    rerender();
  });

  // Monitor & Popout — immediately return keyboard focus to the remote canvas!
  container.querySelectorAll<HTMLButtonElement>('.mon-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.idx);
      session.openPopover = 'none';
      if (state.popoutSessionId) {
        // Independent monitor switch ONLY for this popout window — leaves main window untouched!
        const prevIdx = state.popoutDisplayIndex;
        if (idx !== prevIdx) {
          state.popoutDisplayIndex = idx;
          closeSessionDecoder(sid);
          appendSessionDiag(session, {
            side: 'local',
            level: 'info',
            category: 'display',
            message: `Popout window switched display independently: M${prevIdx + 1} → M${idx + 1}`,
          });
          void window.opendesk.setPopoutDisplay(sid, prevIdx, idx);
          rerender();
        }
        focusCanvas();
        return;
      }
      const prevIdx = session.summary.activeDisplayIndex;
      if (idx !== prevIdx) {
        appendSessionDiag(session, {
          side: 'local',
          level: 'info',
          category: 'display',
          message: `Switching active display: M${prevIdx + 1} → M${idx + 1}`,
        });
      }
      void window.opendesk.selectDisplay(sid, idx);
      focusCanvas();
    });
  });

  const openSmartPopout = () => {
    session.openPopover = 'none';
    const currentIdx = state.popoutSessionId ? state.popoutDisplayIndex : session.summary.activeDisplayIndex;
    const otherDisplay = session.summary.displays.find((d) => d.index !== currentIdx);
    const targetIdx = otherDisplay ? otherDisplay.index : currentIdx;
    void window.opendesk.openMonitorPopout(sid, targetIdx);
    rerender();
    focusCanvas();
  };
  container.querySelector(`#btn-popout-${sid}`)?.addEventListener('click', openSmartPopout);
  container.querySelector(`#btn-popout-hud-${sid}`)?.addEventListener('click', openSmartPopout);
  container.querySelector(`#btn-copy-e2e-${sid}`)?.addEventListener('click', () => {
    session.openPopover = 'none';
    void copyEndToEndSessionLogs(session);
    rerender();
    focusCanvas();
  });

  // Scaling, Image Quality, Target FPS, Bitrate, Transport Mode, Codec, Keyboard chips inside popcards (persisted automatically!)
  const syncLocalQualitySettings = () => {
    if (!state.settings) return;
    state.settings = {
      ...state.settings,
      scalingMode: session.scalingMode,
      qualityPreset: session.qualityPreset,
      targetFps: session.targetFps,
      targetBitrateKbps: session.targetBitrateKbps,
      transportPreference: session.transportPreference,
      codecMode: session.codecMode,
      autoBitrate: session.autoBitrate,
      grayscale: session.grayscale,
    };
  };

  const pushQualityToHost = () => {
    syncLocalQualitySettings();
    void window.opendesk.setQuality(
      sid,
      session.qualityPreset,
      32,
      session.grayscale,
      session.codecMode,
      session.targetFps,
      session.autoBitrate,
      session.targetBitrateKbps,
      session.transportPreference
    );
  };

  container.querySelectorAll<HTMLButtonElement>('.scale-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.scalingMode = btn.dataset.scale as SessionUiState['scalingMode'];
      syncLocalQualitySettings();
      void window.opendesk.updateSettings({ scalingMode: session.scalingMode });
      applyCanvasScaling(canvas, session);
      rerender();
      focusCanvas();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.qual-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.qualityPreset = btn.dataset.qual as SessionUiState['qualityPreset'];
      pushQualityToHost();
      appendSessionDiag(session, {
        side: 'local',
        level: 'info',
        category: 'encoder',
        message: `Image quality changed to ${session.qualityPreset} (saved as default; Target FPS stays ${formatTargetFpsLabel(session)})`,
      });
      rerender();
      focusCanvas();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.fps-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      const raw = btn.dataset.fps;
      const fps: TargetFps = raw === 'auto' ? 'auto' : ((Number(raw) || 30) as 15 | 24 | 30 | 60);
      session.targetFps = fps;
      pushQualityToHost();
      appendSessionDiag(session, {
        side: 'local',
        level: 'info',
        category: 'fps',
        message: `Target FPS changed to ${fps === 'auto' ? 'Auto (network-adaptive)' : `${fps} FPS`} (saved as default; Image quality stays ${session.qualityPreset})`,
      });
      rerender();
      focusCanvas();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.bitrate-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      const br: TargetBitrateKbps = normalizeTargetBitrateKbps(btn.dataset.bitrate);
      session.targetBitrateKbps = br;
      session.autoBitrate = br === 'auto';
      pushQualityToHost();
      appendSessionDiag(session, {
        side: 'local',
        level: 'info',
        category: 'network',
        message: `Target bitrate changed to ${br === 'auto' ? 'Auto (adaptive)' : formatBitrateKbps(br)} (saved as default)`,
      });
      rerender();
      focusCanvas();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.transport-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      const pref: TransportPreference = normalizeTransportPreference(btn.dataset.transport);
      session.transportPreference = pref;
      pushQualityToHost();
      const label = pref === 'auto' ? 'Auto (UDP P2P with TCP fallback)' : pref === 'udp-p2p' ? 'UDP P2P' : 'TCP';
      appendSessionDiag(session, {
        side: 'local',
        level: 'info',
        category: 'network',
        message: `Connection mode set to ${label} (saved as default)`,
      });
      showToast(`Connection mode: ${label}`, 'info');
      rerender();
      focusCanvas();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.codec-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.codecMode = btn.dataset.codec as CodecMode;
      pushQualityToHost();
      appendSessionDiag(session, {
        side: 'local',
        level: 'info',
        category: 'encoder',
        message: `Requested video codec: ${formatCodecModeShort(session.codecMode)} (saved as default)`,
      });
      rerender();
      focusCanvas();
    });
  });

  container.querySelector(`#sw-autobitrate-${sid}`)?.addEventListener('click', () => {
    session.autoBitrate = !session.autoBitrate;
    if (session.autoBitrate) {
      session.targetBitrateKbps = 'auto';
    }
    pushQualityToHost();
    appendSessionDiag(session, {
      side: 'local',
      level: 'info',
      category: 'network',
      message: `Auto Bitrate ${session.autoBitrate ? 'enabled (adapts to internet speed)' : 'disabled (fixed bitrate)'} (saved as default)`,
    });
    rerender();
    focusCanvas();
  });

  container.querySelectorAll<HTMLButtonElement>('.kb-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.keyboardMode = btn.dataset.kb as 'translate' | 'scancode';
      rerender();
    });
  });

  // Switches inside popcards
  container.querySelector(`#sw-swapcmd-${sid}`)?.addEventListener('click', () => {
    session.swapCmdCtrl = !session.swapCmdCtrl;
    showToast(session.swapCmdCtrl ? 'Cmd ↔ Ctrl shortcut swap enabled' : 'Cmd ↔ Ctrl swap disabled', 'info');
    rerender();
  });

  container.querySelector(`#sw-autores-${sid}`)?.addEventListener('click', () => {
    session.autoAdaptResolution = !session.autoAdaptResolution;
    if (session.autoAdaptResolution) {
      const vp = container.querySelector<HTMLElement>(`#vp-${sid}`);
      const w = Math.max(1024, Math.round((vp?.clientWidth || window.innerWidth) * window.devicePixelRatio));
      const h = Math.max(640, Math.round((vp?.clientHeight || window.innerHeight) * window.devicePixelRatio));
      void window.opendesk.requestDisplayResolution(sid, session.summary.activeDisplayIndex, w, h);
      showToast(`Adapting remote display to ${w}×${h}…`, 'info');
    } else {
      void window.opendesk.restoreDisplayResolution(sid);
      showToast('Restoring original remote display resolution…', 'info');
    }
    rerender();
  });

  container.querySelector(`#sw-lockinput-${sid}`)?.addEventListener('click', () => {
    void window.opendesk.setRemoteInputLock(sid, !session.summary.remoteInputLocked);
  });

  container.querySelector(`#sw-privacy-${sid}`)?.addEventListener('click', () => {
    void window.opendesk.setPrivacyMode(sid, !session.summary.privacyMode);
  });

  container.querySelector(`#btn-sync-clip-${sid}`)?.addEventListener('click', async () => {
    const pushed = await window.opendesk.syncClipboardNow(sid);
    session.openPopover = 'none';
    rerender();
    showToast(
      pushed ? 'Clipboard synced to remote device' : 'Clipboard is empty (live 2-way sync is active)',
      pushed ? 'success' : 'info'
    );
  });

  // System & Privileged Actions
  container.querySelectorAll<HTMLButtonElement>('.sys-act').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const v = btn.dataset.act || '';
      session.openPopover = 'none';
      rerender();
      if (!v) return;
      if (v === 'restart' || v === 'restart-safemode') {
        if (window.confirm(`Send ${v} command to ${session.summary.peerAlias}?`)) {
          await window.opendesk.sendPowerAction(sid, v);
          showToast(`Sent ${v} request`, 'info');
        }
      } else if (v === 'uac-elevate') {
        await window.opendesk.requestElevation(sid);
        showToast('Sent UAC elevation request to remote host', 'info');
      } else {
        await window.opendesk.sendSpecialKey(sid, v as SpecialKeyAction);
      }
    });
  });

  container.querySelector(`#btn-fs-${sid}`)?.addEventListener('click', () => {
    if (!document.fullscreenElement) {
      void document.documentElement.requestFullscreen().catch(() => {
        const root = container.querySelector<HTMLElement>(`#session-root-${sid}`);
        void root?.requestFullscreen();
      });
    } else {
      void document.exitFullscreen();
    }
    focusCanvas();
  });

  container.querySelector(`#btn-audio-${sid}`)?.addEventListener('click', () => {
    session.audioMuted = !session.audioMuted;
    resetSessionAudioPlayback(sid);
    void window.opendesk.setAudioEnabled(sid, !session.audioMuted);
    rerender();
  });

  container.querySelector(`#btn-wb-${sid}`)?.addEventListener('click', () => {
    session.whiteboardEnabled = !session.whiteboardEnabled;
    rerender();
  });

  container.querySelectorAll<HTMLButtonElement>('.wb-tool').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.whiteboardTool = btn.dataset.tool as SessionUiState['whiteboardTool'];
      rerender();
    });
  });

  container.querySelector(`#wb-color-${sid}`)?.addEventListener('input', (ev) => {
    session.whiteboardColor = (ev.target as HTMLInputElement).value;
  });

  container.querySelector(`#wb-undo-${sid}`)?.addEventListener('click', () => {
    session.strokes.pop();
    redrawWhiteboard(session);
    void window.opendesk.undoWhiteboard(sid);
  });

  container.querySelector(`#wb-clear-${sid}`)?.addEventListener('click', () => {
    session.strokes = [];
    redrawWhiteboard(session);
    void window.opendesk.clearWhiteboard(sid);
  });

  container.querySelector(`#btn-shot-${sid}`)?.addEventListener('click', async () => {
    const dataUrl = canvas.toDataURL('image/png');
    const res = (await window.opendesk.saveScreenshot(
      dataUrl,
      `opendesk-${session.summary.peerAlias}-${Date.now()}.png`
    )) as { saved: boolean; filePath?: string };
    if (res.saved) showToast(`Screenshot saved to ${res.filePath}`, 'success');
  });

  container.querySelector(`#btn-rec-${sid}`)?.addEventListener('click', async () => {
    try {
      const res = (await window.opendesk.toggleRecording(sid, !session.summary.recording)) as {
        recording: boolean;
        filePath?: string;
      };
      showToast(res.recording ? 'Session recording started' : `Saved recording: ${res.filePath}`, 'success');
    } catch (err) {
      showToast((err as Error).message, 'error');
    }
  });

  container.querySelector(`#btn-switch-${sid}`)?.addEventListener('click', () => {
    session.openPopover = 'none';
    if (onRequestSwitchSides) {
      onRequestSwitchSides(session);
    } else {
      void window.opendesk.switchSides(sid);
      showToast('Sent Switch Sides request — waiting for remote user consent…', 'info');
    }
  });

  container.querySelector(`#btn-print-${sid}`)?.addEventListener('click', async () => {
    session.openPopover = 'none';
    rerender();
    const res = (await window.opendesk.sendRemotePrint(sid)) as { sent: boolean; fileName?: string };
    if (res.sent) showToast(`Sent "${res.fileName}" to Remote Print`, 'success');
  });

  const toggleDrawer = (target: SessionUiState['drawer']) => {
    session.openPopover = 'none';
    session.drawer = session.drawer === target ? 'none' : target;
    if (session.drawer === 'sysinfo') void window.opendesk.requestSysInfo(sid);
    if (session.drawer === 'files') {
      void loadLocalFiles(session, session.localDir, rerender);
      void window.opendesk.requestRemoteFiles(sid, session.remoteDir);
    }
    if (session.drawer === 'tunnels') {
      void window.opendesk.getTunnels(sid).then((rules) => {
        session.tunnels = rules as SessionUiState['tunnels'];
        rerender();
      });
    }
    rerender();
  };

  container.querySelector(`#btn-files-${sid}`)?.addEventListener('click', () => toggleDrawer('files'));
  container.querySelector(`#btn-tunnels-${sid}`)?.addEventListener('click', () => toggleDrawer('tunnels'));
  container.querySelector(`#btn-term-${sid}`)?.addEventListener('click', () => toggleDrawer('terminal'));
  container.querySelector(`#btn-sysinfo-${sid}`)?.addEventListener('click', () => toggleDrawer('sysinfo'));
  container.querySelector(`#btn-chat-${sid}`)?.addEventListener('click', () => toggleDrawer('chat'));
  container.querySelector(`#btn-diag-${sid}`)?.addEventListener('click', () => toggleDrawer('diag'));
  container.querySelector(`#fps-${sid}`)?.addEventListener('click', () => toggleDrawer('diag'));

  container.querySelector(`#sess-disconnect-${sid}`)?.addEventListener('click', () => {
    void window.opendesk.disconnect(sid);
  });
}

function wireDrawerEvents(container: HTMLElement, session: SessionUiState, rerender: () => void): void {
  const sid = session.summary.sessionId;
  container.querySelector('.drawer-close')?.addEventListener('click', () => {
    session.drawer = 'none';
    rerender();
  });

  const sendChat = () => {
    const inp = container.querySelector<HTMLInputElement>(`#chat-input-${sid}`);
    if (!inp || !inp.value.trim()) return;
    void window.opendesk.sendChat(sid, inp.value.trim());
    inp.value = '';
  };
  container.querySelector(`#chat-send-${sid}`)?.addEventListener('click', sendChat);
  container.querySelector(`#chat-input-${sid}`)?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') sendChat();
  });

  container.querySelector(`#sysinfo-refresh-${sid}`)?.addEventListener('click', () => {
    void window.opendesk.requestSysInfo(sid);
  });

  // Live Diagnostics drawer controls (Live Graphs / Raw Logs tabs + Expand)
  container.querySelector(`#diag-tab-graphs-${sid}`)?.addEventListener('click', () => {
    session.diagTab = 'graphs';
    rerender();
  });

  container.querySelector(`#diag-tab-logs-${sid}`)?.addEventListener('click', () => {
    session.diagTab = 'logs';
    rerender();
  });

  container.querySelector(`#diag-expand-${sid}`)?.addEventListener('click', () => {
    session.diagExpanded = !session.diagExpanded;
    rerender();
  });

  container.querySelectorAll<HTMLButtonElement>('.diag-filter-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.diagFilter = (btn.dataset.filter || 'all') as SessionUiState['diagFilter'];
      rerender();
    });
  });

  container.querySelector(`#diag-open-logs-${sid}`)?.addEventListener('click', async () => {
    const res = await window.opendesk.openLogsDir();
    showToast(`Opened logs: ${res.logPath}`, 'info');
  });

  container.querySelector(`#diag-clear-${sid}`)?.addEventListener('click', () => {
    session.diagLogs = [];
    session.diagHistory = [];
    updateDiagDrawerDom(session);
  });

  container.querySelector(`#diag-copy-${sid}`)?.addEventListener('click', () => {
    void copyEndToEndSessionLogs(session);
  });

  const measureTermSize = (): { cols: number; rows: number } => {
    const outEl = container.querySelector<HTMLElement>(`#term-out-${sid}`);
    if (!outEl) return { cols: 100, rows: 30 };
    const cols = Math.max(40, Math.min(240, Math.floor(outEl.clientWidth / 7.5)));
    const rows = Math.max(12, Math.min(100, Math.floor(outEl.clientHeight / 17)));
    return { cols, rows };
  };

  container.querySelector(`#term-start-${sid}`)?.addEventListener('click', () => {
    session.terminalStarted = true;
    session.terminalText = '';
    const { cols, rows } = measureTermSize();
    void window.opendesk.startTerminal(sid, cols, rows);
    rerender();
  });
  container.querySelector(`#term-ctrlc-${sid}`)?.addEventListener('click', () => {
    window.opendesk.sendTerminalInput(sid, '\x03');
  });
  container.querySelector(`#term-clear-${sid}`)?.addEventListener('click', () => {
    session.terminalText = '';
    rerender();
  });

  const termOutEl = container.querySelector<HTMLElement>(`#term-out-${sid}`);
  if (termOutEl) {
    termOutEl.scrollTop = termOutEl.scrollHeight;
    termOutEl.addEventListener('keydown', (e) => {
      const seq = encodeTerminalKeyEvent(e as KeyboardEvent);
      if (seq !== null) {
        e.preventDefault();
        if (!session.terminalStarted) {
          session.terminalStarted = true;
          const { cols, rows } = measureTermSize();
          void window.opendesk.startTerminal(sid, cols, rows);
        }
        window.opendesk.sendTerminalInput(sid, seq);
      }
    });
    termOutEl.addEventListener('paste', (e) => {
      const text = (e as ClipboardEvent).clipboardData?.getData('text');
      if (text) {
        e.preventDefault();
        window.opendesk.sendTerminalInput(sid, text);
      }
    });
  }

  const sendTerm = () => {
    const inp = container.querySelector<HTMLInputElement>(`#term-in-${sid}`);
    if (!inp) return;
    if (!session.terminalStarted) {
      session.terminalStarted = true;
      const { cols, rows } = measureTermSize();
      void window.opendesk.startTerminal(sid, cols, rows);
    }
    window.opendesk.sendTerminalInput(sid, `${inp.value}\r`);
    inp.value = '';
  };
  container.querySelector(`#term-send-${sid}`)?.addEventListener('click', sendTerm);
  container.querySelector(`#term-in-${sid}`)?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') sendTerm();
  });

  container.querySelector(`#tun-add-${sid}`)?.addEventListener('click', async () => {
    const dir = (container.querySelector(`#tun-dir-${sid}`) as HTMLSelectElement).value;
    const lport = Number((container.querySelector(`#tun-lport-${sid}`) as HTMLInputElement).value);
    const rhost = (container.querySelector(`#tun-rhost-${sid}`) as HTMLInputElement).value.trim() || '127.0.0.1';
    const rport = Number((container.querySelector(`#tun-rport-${sid}`) as HTMLInputElement).value);
    try {
      if (dir === 'forward') {
        await window.opendesk.addForwardTunnel(sid, '127.0.0.1', lport, rhost, rport);
        showToast(`Opened forward tunnel 127.0.0.1:${lport} → ${rhost}:${rport}`, 'success');
      } else {
        await window.opendesk.addReverseTunnel(sid, rport, '127.0.0.1', lport);
        showToast(`Requested reverse tunnel remote:${rport} → local:${lport}`, 'success');
      }
      session.tunnels = (await window.opendesk.getTunnels(sid)) as SessionUiState['tunnels'];
      rerender();
    } catch (err) {
      showToast((err as Error).message, 'error');
    }
  });

  container.querySelectorAll<HTMLButtonElement>('.tun-del').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await window.opendesk.removeTunnel(sid, btn.dataset.rule!);
      session.tunnels = (await window.opendesk.getTunnels(sid)) as SessionUiState['tunnels'];
      rerender();
    });
  });

  if (session.drawer === 'files') {
    wireFileManagerEvents(container, session, rerender);
  }
}

export async function loadLocalFiles(session: SessionUiState, dirPath: string, rerender: () => void): Promise<void> {
  try {
    const res = (await window.opendesk.listLocalFiles(dirPath)) as {
      dirPath: string;
      parentPath: string;
      entries: SessionUiState['localEntries'];
    };
    session.localDir = res.dirPath;
    session.localEntries = res.entries;
    rerender();
  } catch (err) {
    showToast(`Local folder error: ${(err as Error).message}`, 'error');
  }
}

function wireFileManagerEvents(container: HTMLElement, session: SessionUiState, rerender: () => void): void {
  const sid = session.summary.sessionId;

  container.querySelector(`#fm-local-up-${sid}`)?.addEventListener('click', () => {
    const sep = session.localDir.includes('\\') ? '\\' : '/';
    const parts = session.localDir.replace(/[\\/]+$/, '').split(/[\\/]/);
    if (parts.length > 1) {
      parts.pop();
      const parent = parts.join(sep) || sep;
      void loadLocalFiles(session, parent.endsWith(':') ? `${parent}\\` : parent, rerender);
    }
  });

  container.querySelector(`#fm-local-path-${sid}`)?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') {
      void loadLocalFiles(session, (e.target as HTMLInputElement).value, rerender);
    }
  });

  container.querySelector(`#fm-local-mkdir-${sid}`)?.addEventListener('click', async () => {
    const name = window.prompt('New local folder name:');
    if (!name?.trim()) return;
    const sep = session.localDir.includes('\\') ? '\\' : '/';
    await window.opendesk.localMkdir(`${session.localDir.replace(/[\\/]+$/, '')}${sep}${name.trim()}`);
    void loadLocalFiles(session, session.localDir, rerender);
  });

  container.querySelectorAll<HTMLElement>('.fm-local-item').forEach((row) => {
    row.addEventListener('dblclick', () => {
      if (row.dataset.dir === 'true') {
        void loadLocalFiles(session, row.dataset.path!, rerender);
      }
    });
  });

  container.querySelectorAll<HTMLInputElement>('.fm-local-chk').forEach((cb) => {
    cb.addEventListener('click', (e) => e.stopPropagation());
    cb.addEventListener('change', () => {
      const p = cb.dataset.path!;
      if (cb.checked) session.selectedLocalPaths.add(p);
      else session.selectedLocalPaths.delete(p);
      rerender();
    });
  });

  container.querySelector(`#fm-upload-sel-${sid}`)?.addEventListener('click', () => {
    const paths = Array.from(session.selectedLocalPaths);
    for (const p of paths) {
      void window.opendesk.uploadFile(sid, p, session.remoteDir);
    }
    session.selectedLocalPaths.clear();
    showToast(`Queued ${paths.length} item(s) for upload…`, 'info');
    rerender();
  });

  container.querySelectorAll<HTMLButtonElement>('.fm-upload').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      void window.opendesk.uploadFile(sid, btn.dataset.path!, session.remoteDir);
      showToast('Queued upload…', 'info');
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.fm-local-del').forEach((btn) => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!window.confirm(`Delete local item?\n${btn.dataset.path}`)) return;
      await window.opendesk.localDelete(btn.dataset.path!);
      void loadLocalFiles(session, session.localDir, rerender);
    });
  });

  container.querySelector(`#fm-remote-up-${sid}`)?.addEventListener('click', () => {
    const sep = session.remoteDir.includes('\\') ? '\\' : '/';
    const parts = session.remoteDir.replace(/[\\/]+$/, '').split(/[\\/]/);
    if (parts.length > 1) {
      parts.pop();
      const parent = parts.join(sep) || sep;
      void window.opendesk.requestRemoteFiles(sid, parent.endsWith(':') ? `${parent}\\` : parent);
    }
  });

  container.querySelector(`#fm-remote-path-${sid}`)?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') {
      void window.opendesk.requestRemoteFiles(sid, (e.target as HTMLInputElement).value);
    }
  });

  container.querySelector(`#fm-remote-mkdir-${sid}`)?.addEventListener('click', async () => {
    const name = window.prompt('New remote folder name:');
    if (!name?.trim()) return;
    const sep = session.remoteDir.includes('\\') ? '\\' : '/';
    await window.opendesk.remoteMkdir(sid, `${session.remoteDir.replace(/[\\/]+$/, '')}${sep}${name.trim()}`);
    void window.opendesk.requestRemoteFiles(sid, session.remoteDir);
  });

  container.querySelectorAll<HTMLElement>('.fm-remote-item').forEach((row) => {
    row.addEventListener('dblclick', () => {
      if (row.dataset.dir === 'true') {
        session.selectedRemotePaths.clear();
        void window.opendesk.requestRemoteFiles(sid, row.dataset.path!);
      }
    });
  });

  container.querySelectorAll<HTMLInputElement>('.fm-remote-chk').forEach((cb) => {
    cb.addEventListener('click', (e) => e.stopPropagation());
    cb.addEventListener('change', () => {
      const p = cb.dataset.path!;
      if (cb.checked) session.selectedRemotePaths.add(p);
      else session.selectedRemotePaths.delete(p);
      rerender();
    });
  });

  container.querySelector(`#fm-download-sel-${sid}`)?.addEventListener('click', () => {
    const paths = Array.from(session.selectedRemotePaths);
    for (const p of paths) {
      const entry = session.remoteEntries.find((e) => e.path === p);
      void window.opendesk.downloadFile(sid, p, session.localDir, Boolean(entry?.isDirectory));
    }
    session.selectedRemotePaths.clear();
    showToast(`Queued ${paths.length} item(s) for download…`, 'info');
    rerender();
  });

  container.querySelectorAll<HTMLButtonElement>('.fm-download').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const isDir = btn.dataset.dir === 'true';
      void window.opendesk.downloadFile(sid, btn.dataset.path!, session.localDir, isDir);
      showToast(isDir ? 'Downloading folder recursively…' : 'Downloading file (resumable)…', 'info');
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.fm-cancel-tr').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      void window.opendesk.cancelTransfer(sid, btn.dataset.tid!);
      showToast('Cancelled file transfer', 'info');
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.fm-remote-del').forEach((btn) => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!window.confirm(`Delete remote item?\n${btn.dataset.path}`)) return;
      await window.opendesk.remoteDelete(sid, btn.dataset.path!);
      void window.opendesk.requestRemoteFiles(sid, session.remoteDir);
    });
  });
}

export function disposeSessionCanvases(sessionId: string): void {
  clearHudHideTimer(sessionId);
  closeSessionDecoder(sessionId);
  closeSessionAudioDecoder(sessionId);
  closeSessionAudioPlayer(sessionId);
  liveViewportObservers.get(sessionId)?.disconnect();
  liveViewportObservers.delete(sessionId);
  liveCanvases.delete(sessionId);
  liveWbCanvases.delete(sessionId);
  if (activeControllerCtx?.session.summary.sessionId === sessionId) {
    activeControllerCtx = null;
    if (document.fullscreenElement) {
      void document.exitFullscreen().catch(() => {});
    }
    document.body.classList.remove('in-session-fullscreen');
  }
}
