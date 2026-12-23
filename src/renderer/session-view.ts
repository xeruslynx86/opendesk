import {
  ALL_CAPABILITY_KEYS,
  AudioChunkHeader,
  CapabilityFlags,
  CodecMode,
  FrameHeader,
  SpecialKeyAction,
  WhiteboardStroke,
} from '../domain/types';
import { icon } from './icons';
import { AppState, CAPABILITY_LABELS, SessionUiState } from './state';
import { encodeTerminalKeyEvent, renderAnsiToHtml } from './terminal-renderer';
import { escapeHtml, formatBytes, formatDuration, showToast } from './utils';

interface SessionVideoDecoder {
  decoder: VideoDecoder;
  codec: string;
  width: number;
  height: number;
  waitingForKey: boolean;
  lastSeq: number;
  lastKeyframeReqMs: number;
}

interface SessionAudioDecoder {
  decoder: AudioDecoder;
  sampleRate: number;
  channels: number;
}

const liveCanvases = new Map<string, HTMLCanvasElement>();
const liveWbCanvases = new Map<string, HTMLCanvasElement>();
const liveViewportObservers = new Map<string, ResizeObserver>();
const liveDecoders = new Map<string, SessionVideoDecoder>();
const liveAudioDecoders = new Map<string, SessionAudioDecoder>();
let playbackAudioCtx: AudioContext | null = null;
let nextAudioTime = 0;

function base64ToUint8(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function scheduleAudioBuffer(audioBuf: AudioBuffer): void {
  if (!playbackAudioCtx) return;
  if (playbackAudioCtx.state === 'suspended') {
    void playbackAudioCtx.resume();
  }
  const src = playbackAudioCtx.createBufferSource();
  src.buffer = audioBuf;
  src.connect(playbackAudioCtx.destination);
  const now = playbackAudioCtx.currentTime;
  if (nextAudioTime < now || nextAudioTime > now + 0.22) {
    nextAudioTime = now + 0.02;
  }
  src.start(nextAudioTime);
  nextAudioTime += audioBuf.duration;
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

    if (!playbackAudioCtx || playbackAudioCtx.state === 'closed') {
      playbackAudioCtx = new AudioContext({ sampleRate, latencyHint: 'interactive' });
      nextAudioTime = playbackAudioCtx.currentTime;
    }

    if (header.format === 'opus') {
      if (typeof AudioDecoder === 'undefined' || typeof EncodedAudioChunk === 'undefined') return;
      let entry = liveAudioDecoders.get(sid);
      if (
        !entry ||
        entry.decoder.state === 'closed' ||
        entry.sampleRate !== sampleRate ||
        entry.channels !== channels
      ) {
        closeSessionAudioDecoder(sid);
        const decoder = new AudioDecoder({
          output: (audioData) => {
            try {
              if (!playbackAudioCtx) return;
              const numCh = Math.max(1, audioData.numberOfChannels);
              const numFrames = audioData.numberOfFrames;
              const audioBuf = playbackAudioCtx.createBuffer(numCh, numFrames, audioData.sampleRate);
              for (let ch = 0; ch < numCh; ch++) {
                const plane = new Float32Array(numFrames);
                audioData.copyTo(plane, { planeIndex: ch, format: 'f32-planar' });
                audioBuf.copyToChannel(plane, ch);
              }
              scheduleAudioBuffer(audioBuf);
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
        if (header.descriptionBase64) {
          cfg.description = base64ToUint8(header.descriptionBase64);
        }
        decoder.configure(cfg);
        entry = { decoder, sampleRate, channels };
        liveAudioDecoders.set(sid, entry);
      }

      if (entry.decoder.state === 'configured' && entry.decoder.decodeQueueSize < 10) {
        const chunk = new EncodedAudioChunk({
          type: 'key',
          timestamp: header.timestampMs * 1000,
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
    const audioBuf = playbackAudioCtx.createBuffer(1, float32.length, header.sampleRate || 24000);
    audioBuf.copyToChannel(float32, 0);
    scheduleAudioBuffer(audioBuf);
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
    case 'h264':
      return 'avc1.42e028';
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

export function formatTelemetryLabel(session: SessionUiState, width?: number, height?: number): string {
  const parts = [`${session.fps} FPS`];
  if (session.activeCodecLabel) parts.push(session.activeCodecLabel);
  if (width && height) parts.push(`${width}×${height}`);
  parts.push(session.transportMode === 'udp-p2p' ? 'UDP' : 'TCP');
  if (session.rttMs > 0) parts.push(`${session.rttMs} ms`);
  return parts.join(' · ');
}

export function updateTelemetryDom(session: SessionUiState, width?: number, height?: number): void {
  const sid = session.summary.sessionId;
  const label = formatTelemetryLabel(session, width, height);
  const fpsEl = document.getElementById(`fps-${sid}`);
  if (fpsEl) fpsEl.textContent = label;
  const pillEl = document.getElementById(`fps-pill-${sid}`);
  if (pillEl) {
    pillEl.textContent = `${session.fps} FPS${session.rttMs > 0 ? ` · ${session.rttMs} ms` : ''}`;
  }
}

export function drawIncomingScreenFrame(session: SessionUiState, header: FrameHeader, bytes: Uint8Array): void {
  const sid = session.summary.sessionId;
  const canvas = liveCanvases.get(sid);
  const now = performance.now();
  session.activeCodecLabel = header.format.toUpperCase();
  session.frameCountWindow++;
  if (now - session.lastFpsSampleMs >= 1000) {
    session.fps = session.frameCountWindow;
    session.frameCountWindow = 0;
    session.lastFpsSampleMs = now;
    updateTelemetryDom(session, header.width, header.height);
  }

  if (!canvas) return;

  if (header.format === 'h264' || header.format === 'vp9' || header.format === 'av1') {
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
            }
          } finally {
            videoFrame.close();
          }
        },
        error: () => {
          closeSessionDecoder(sid);
          window.opendesk.requestKeyframe(sid, header.displayIndex);
        },
      });
      try {
        decoder.configure({
          codec,
          codedWidth: header.width,
          codedHeight: header.height,
          optimizeForLatency: true,
        });
      } catch {
        try {
          decoder.close();
        } catch {
          // ignore
        }
        return;
      }
      entry = {
        decoder,
        codec,
        width: header.width,
        height: header.height,
        waitingForKey: true,
        lastSeq: 0,
        lastKeyframeReqMs: 0,
      };
      liveDecoders.set(sid, entry);
    }

    const requestKeyIfNeeded = () => {
      if (!entry) return;
      if (now - entry.lastKeyframeReqMs > 900) {
        entry.lastKeyframeReqMs = now;
        window.opendesk.requestKeyframe(sid, header.displayIndex);
      }
    };

    const isKey = Boolean(header.keyframe || header.isFullFrame);
    if (!isKey && entry.lastSeq > 0 && header.seq > entry.lastSeq + 1) {
      entry.waitingForKey = true;
      requestKeyIfNeeded();
      return;
    }

    if (entry.waitingForKey) {
      if (!isKey) {
        requestKeyIfNeeded();
        return;
      }
      entry.waitingForKey = false;
    }

    entry.lastSeq = header.seq;

    if (entry.decoder.state === 'configured' && entry.decoder.decodeQueueSize <= 6) {
      try {
        const chunk = new EncodedVideoChunk({
          type: isKey ? 'key' : 'delta',
          timestamp: header.timestampMs * 1000,
          data: bytes,
        });
        entry.decoder.decode(chunk);
      } catch {
        entry.waitingForKey = true;
        requestKeyIfNeeded();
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
    container.innerHTML = `
      <div class="session-view">
        <div class="sess-hud">
          <span class="status-pill status-warn">Hosting Operator</span>
          <strong>${escapeHtml(s.peerAlias)} (${escapeHtml(s.peerId)})</strong>
          <span class="muted mono" style="font-size:12px;">${escapeHtml(s.peerAddress)}</span>
          <div style="flex:1;"></div>
          <button id="sess-switch-${sid}" class="btn-sm">${icon('swap', 13)} Switch Sides</button>
          <button id="sess-chat-${sid}" class="btn-sm ${session.drawer === 'chat' ? 'btn-active' : ''}">${icon('chat', 13)} Chat</button>
          <button id="sess-rec-${sid}" class="btn-sm ${s.recording ? 'btn-danger' : ''}">${s.recording ? icon('stop', 12) + ' Stop Rec' : icon('record', 12) + ' Record'}</button>
          <button id="sess-disconnect-${sid}" class="btn-sm btn-danger">Terminate</button>
        </div>
        <div class="session-body">
          <div class="dashboard" style="flex:1;">
            <div class="card" style="max-width:720px;">
              <h3 class="card-title" style="margin-bottom:8px;">Active Incoming Session Controls</h3>
              <p class="muted" style="margin-top:0;">Operator <strong>${escapeHtml(s.peerAlias)}</strong> is connected over TLS 1.3. Toggle permissions live below.</p>
              <div class="kv-list">
                <div class="kv-row"><span>Peer Ed25519 Fingerprint</span><span class="mono">${escapeHtml(s.peerFingerprint)}</span></div>
                <div class="kv-row"><span>Privacy Curtain</span><span>${s.privacyMode ? 'ACTIVE' : 'Off'}</span></div>
                <div class="kv-row"><span>Local Input Lock</span><span>${s.remoteInputLocked ? 'LOCKED' : 'Unlocked'}</span></div>
              </div>
              <div style="margin-top:16px;">
                <span class="eyebrow">Live Session Capabilities</span>
                <div class="cap-grid" style="margin-top:8px;">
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
    container.querySelector(`#sess-switch-${sid}`)?.addEventListener('click', () => {
      if (onRequestSwitchSides) {
        onRequestSwitchSides(session);
      } else {
        void window.opendesk.switchSides(sid);
        showToast('Sent Switch Sides request — waiting for peer consent…', 'info');
      }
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
  const codecShort = session.codecMode === 'auto' ? 'Auto' : session.codecMode.toUpperCase();

  container.innerHTML = `
    <div class="session-view" id="session-root-${sid}">
      <div class="sess-hud-wrap" id="hud-wrap-${sid}">
        <!-- Collapsed Top-Center Handle Pill -->
        <button
          id="hud-expand-pill-${sid}"
          class="sess-hud-pill ${session.toolbarCollapsed ? '' : 'hidden'}"
          title="Expand Session Controls"
        >
          <span class="tab-dot"></span>
          <strong>${escapeHtml(s.peerAlias || s.peerId)}</strong>
          <span id="fps-pill-${sid}" class="mono">${session.fps} FPS${session.rttMs > 0 ? ` · ${session.rttMs} ms` : ''}</span>
          ${icon('chevron-down', 13)}
        </button>

        <!-- Clean Single-Row Collapsible HUD Bar -->
        <div id="hud-bar-${sid}" class="sess-hud ${session.toolbarCollapsed ? 'is-collapsed' : ''}">
          ${
            displays.length > 1
              ? `<div class="sess-hud__group">
                  ${displays
                    .map(
                      (d) =>
                        `<button class="chip mon-btn ${s.activeDisplayIndex === d.index ? 'is-on' : ''}" data-idx="${d.index}" title="${escapeHtml(d.name)} (${d.width}×${d.height})">M${d.index + 1}</button>`
                    )
                    .join('')}
                </div>
                <span class="toolbar-sep"></span>`
              : ''
          }

          <!-- Display & Stream Popover -->
          <div class="pop-anchor">
            <button id="pop-btn-display-${sid}" class="btn-sm ${session.openPopover === 'display' ? 'btn-active' : ''}" title="Display, Scaling & Video Codec">
              ${icon('sliders', 13)}
              <span>${scaleShort} · ${codecShort}</span>
              ${icon('chevron-down', 12)}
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
                                    `<button class="chip mon-btn ${s.activeDisplayIndex === d.index ? 'is-on' : ''}" data-idx="${d.index}">Display ${d.index + 1} (${d.width}×${d.height})</button>`
                                )
                                .join('')}
                              <button id="btn-popout-${sid}" class="chip">${icon('external', 12)} Popout</button>
                            </div>
                          </div>`
                        : ''
                    }
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Viewport Scaling</span>
                      <div class="popcard__chips">
                        <button class="chip scale-chip ${session.scalingMode === 'shrink' ? 'is-on' : ''}" data-scale="shrink">Fit Window</button>
                        <button class="chip scale-chip ${session.scalingMode === 'original' ? 'is-on' : ''}" data-scale="original">Original 1:1</button>
                        <button class="chip scale-chip ${session.scalingMode === 'stretch' ? 'is-on' : ''}" data-scale="stretch">Stretch</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Quality Preset</span>
                      <div class="popcard__chips">
                        <button class="chip qual-chip ${session.qualityPreset === 'best' ? 'is-on' : ''}" data-qual="best">Best</button>
                        <button class="chip qual-chip ${session.qualityPreset === 'balanced' ? 'is-on' : ''}" data-qual="balanced">Balanced</button>
                        <button class="chip qual-chip ${session.qualityPreset === 'fast' ? 'is-on' : ''}" data-qual="fast">Fast</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">Video Codec</span>
                      <div class="popcard__chips">
                        <button class="chip codec-chip ${session.codecMode === 'auto' ? 'is-on' : ''}" data-codec="auto">Auto GPU</button>
                        <button class="chip codec-chip ${session.codecMode === 'h264' ? 'is-on' : ''}" data-codec="h264">H.264</button>
                        <button class="chip codec-chip ${session.codecMode === 'vp9' ? 'is-on' : ''}" data-codec="vp9">VP9</button>
                        <button class="chip codec-chip ${session.codecMode === 'webp' ? 'is-on' : ''}" data-codec="webp">WebP Text</button>
                      </div>
                    </div>
                    <div class="popcard__sec">
                      ${renderSwitch(`sw-autores-${sid}`, 'Auto-Adapt Remote Resolution', session.autoAdaptResolution)}
                    </div>
                  </div>`
                : ''
            }
          </div>

          <!-- Input & System Actions Popover -->
          <div class="pop-anchor">
            <button id="pop-btn-actions-${sid}" class="btn-sm ${session.openPopover === 'actions' || session.swapCmdCtrl || s.remoteInputLocked || s.privacyMode ? 'btn-active' : ''}" title="Keyboard, Security & System Actions">
              ${icon('bolt', 13)}
              <span>Actions</span>
              ${icon('chevron-down', 12)}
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
                        ${renderSwitch(`sw-swapcmd-${sid}`, 'Swap Cmd ↔ Ctrl (Mac/Win)', session.swapCmdCtrl)}
                        ${renderSwitch(`sw-lockinput-${sid}`, 'Lock Remote Mouse & Keyboard', s.remoteInputLocked, !s.capabilities.lockRemoteInput)}
                        ${renderSwitch(`sw-privacy-${sid}`, 'Privacy Curtain (Black Remote Screen)', s.privacyMode, !s.capabilities.enablePrivacyMode)}
                      </div>
                    </div>
                    <div class="popcard__sec">
                      <span class="popcard__lbl">System & Privileged Keys</span>
                      <div class="popcard__menu-grid">
                        <button id="btn-sync-clip-${sid}" class="popcard__action" ${!s.capabilities.accessClipboard ? 'disabled' : ''}>${icon('copy', 13)} ${s.capabilities.accessClipboard ? 'Sync Clipboard (2-Way)' : 'Clipboard Disabled'}</button>
                        <button class="popcard__action sys-act" data-act="ctrl-alt-del">Ctrl + Alt + Del</button>
                        <button class="popcard__action sys-act" data-act="task-manager">Task Manager</button>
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
            <button id="btn-fs-${sid}" class="iconbtn" title="Toggle Fullscreen">${icon('maximize', 14)}</button>
            <button id="btn-audio-${sid}" class="iconbtn ${!session.audioMuted ? 'is-on' : ''}" title="${session.audioMuted ? 'Unmute Remote Audio' : 'Mute Remote Audio'}">${icon(session.audioMuted ? 'volume-mute' : 'volume', 14)}</button>
            <button id="btn-wb-${sid}" class="iconbtn ${session.whiteboardEnabled ? 'is-on' : ''}" ${!s.capabilities.useWhiteboard ? 'disabled' : ''} title="Whiteboard Annotation">${icon('pencil', 14)}</button>
            <button id="btn-shot-${sid}" class="iconbtn" title="Save PNG Screenshot">${icon('camera', 14)}</button>
            <button id="btn-rec-${sid}" class="iconbtn ${s.recording ? 'is-danger' : ''}" ${!s.capabilities.recordSession ? 'disabled' : ''} title="${s.recording ? 'Stop Recording' : 'Record Session'}">${icon(s.recording ? 'stop' : 'record', 13)}</button>
            <button id="btn-switch-${sid}" class="iconbtn" title="Switch Sides (Role Reversal)">${icon('swap', 14)}</button>
          </div>

          <span class="toolbar-sep"></span>

          <!-- Workspace Drawers -->
          <div class="sess-hud__group">
            <button id="btn-files-${sid}" class="chip ${session.drawer === 'files' ? 'is-on' : ''}" ${!s.capabilities.useFileManager ? 'disabled' : ''}>${icon('folder', 13)} Files</button>
            <button id="btn-term-${sid}" class="chip ${session.drawer === 'terminal' ? 'is-on' : ''}">${icon('terminal', 13)} Shell</button>
            <button id="btn-tunnels-${sid}" class="chip ${session.drawer === 'tunnels' ? 'is-on' : ''}" ${!s.capabilities.createTcpTunnels ? 'disabled' : ''}>${icon('tunnels', 13)} Tunnels</button>
            <button id="btn-chat-${sid}" class="chip ${session.drawer === 'chat' ? 'is-on' : ''}">${icon('chat', 13)} Chat</button>
            <button id="btn-sysinfo-${sid}" class="chip ${session.drawer === 'sysinfo' ? 'is-on' : ''}" ${!s.capabilities.querySysInfo ? 'disabled' : ''}>${icon('sysinfo', 13)} Info</button>
          </div>

          <div style="flex:1;"></div>

          <!-- Telemetry + Pin/Collapse + Disconnect -->
          <span id="fps-${sid}" class="mono muted" style="font-size:11.5px;">${escapeHtml(formatTelemetryLabel(session))}</span>
          <button id="hud-pin-${sid}" class="iconbtn ${session.toolbarPinned ? 'is-on' : ''}" title="${session.toolbarPinned ? 'Pinned (click to auto-hide when controlling screen)' : 'Auto-hide active (click to pin bar open)'}">${icon('pin', 13)}</button>
          <button id="hud-collapse-${sid}" class="iconbtn" title="Collapse Top Controls">${icon('chevron-up', 15)}</button>
          <button id="sess-disconnect-${sid}" class="btn-sm btn-danger">Disconnect</button>
        </div>
      </div>

      <div class="session-body">
        <div class="viewport-wrap" id="vp-${sid}">
          <div class="canvas-stage">
            <canvas id="canvas-${sid}" class="remote-canvas" tabindex="0" width="${session.canvasWidth || 1280}" height="${session.canvasHeight || 720}"></canvas>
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
  wireToolbarHandlers(container, newCanvas, session, rerender, onRequestSwitchSides);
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

  canvas.addEventListener('mouseenter', () => {
    if (!session.toolbarPinned && !session.toolbarCollapsed && session.openPopover === 'none') {
      session.toolbarCollapsed = true;
      rerender();
    }
  });

  canvas.addEventListener('mousemove', (ev) => {
    const now = performance.now();
    if (now - lastMoveSent < 16) return;
    lastMoveSent = now;
    const { x, y } = normCoords(ev);
    window.opendesk.sendMouse(sid, { kind: 'move', x, y, displayIndex: targetDisplayIndex() });
  });

  canvas.addEventListener('mousedown', (ev) => {
    if (session.openPopover !== 'none') {
      session.openPopover = 'none';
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

  const handleKey = (kind: 'down' | 'up') => (ev: KeyboardEvent) => {
    ev.preventDefault();
    window.opendesk.sendKey(sid, {
      kind,
      mode: session.keyboardMode,
      key: ev.key,
      code: ev.code,
      ctrl: ev.ctrlKey,
      alt: ev.altKey,
      shift: ev.shiftKey,
      meta: ev.metaKey,
      sourceOs: state.platform,
      swapCmdCtrl: session.swapCmdCtrl,
    });
  };
  canvas.addEventListener('keydown', handleKey('down'));
  canvas.addEventListener('keyup', handleKey('up'));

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
  rerender: () => void,
  onRequestSwitchSides?: (session: SessionUiState) => void
): void {
  const sid = session.summary.sessionId;

  // Collapse / Expand / Pin HUD
  const expandPill = container.querySelector<HTMLElement>(`#hud-expand-pill-${sid}`);
  expandPill?.addEventListener('click', () => {
    session.toolbarCollapsed = false;
    rerender();
  });
  expandPill?.addEventListener('mouseenter', () => {
    if (!session.toolbarPinned && session.toolbarCollapsed) {
      session.toolbarCollapsed = false;
      rerender();
    }
  });

  container.querySelector(`#hud-collapse-${sid}`)?.addEventListener('click', () => {
    session.openPopover = 'none';
    session.toolbarCollapsed = true;
    rerender();
  });

  container.querySelector(`#hud-pin-${sid}`)?.addEventListener('click', () => {
    session.toolbarPinned = !session.toolbarPinned;
    showToast(
      session.toolbarPinned ? 'Top controls pinned open' : 'Top controls set to auto-collapse on cursor move',
      'info'
    );
    rerender();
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

  // Monitor & Popout
  container.querySelectorAll<HTMLButtonElement>('.mon-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.idx);
      session.openPopover = 'none';
      void window.opendesk.selectDisplay(sid, idx);
    });
  });

  container.querySelector(`#btn-popout-${sid}`)?.addEventListener('click', () => {
    session.openPopover = 'none';
    void window.opendesk.openMonitorPopout(sid, session.summary.activeDisplayIndex);
    rerender();
  });

  // Scaling, Quality, Codec, Keyboard chips inside popcards
  container.querySelectorAll<HTMLButtonElement>('.scale-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.scalingMode = btn.dataset.scale as SessionUiState['scalingMode'];
      applyCanvasScaling(canvas, session);
      rerender();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.qual-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.qualityPreset = btn.dataset.qual as SessionUiState['qualityPreset'];
      void window.opendesk.setQuality(sid, session.qualityPreset, 32, session.grayscale, session.codecMode);
      rerender();
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.codec-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      session.codecMode = btn.dataset.codec as CodecMode;
      void window.opendesk.setQuality(sid, session.qualityPreset, 32, session.grayscale, session.codecMode);
      rerender();
    });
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
    const root = container.querySelector<HTMLElement>(`#session-root-${sid}`);
    if (!document.fullscreenElement) void root?.requestFullscreen();
    else void document.exitFullscreen();
  });

  container.querySelector(`#btn-audio-${sid}`)?.addEventListener('click', () => {
    session.audioMuted = !session.audioMuted;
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
  closeSessionDecoder(sessionId);
  closeSessionAudioDecoder(sessionId);
  liveViewportObservers.get(sessionId)?.disconnect();
  liveViewportObservers.delete(sessionId);
  liveCanvases.delete(sessionId);
  liveWbCanvases.delete(sessionId);
}
