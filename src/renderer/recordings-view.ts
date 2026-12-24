import { FrameHeader, RecordingMetadata } from '../domain/types';
import { AppState } from './state';
import { escapeHtml, formatBytes, formatDuration, showToast } from './utils';

interface LoadedRecordingData {
  metadata: RecordingMetadata;
  frames: Array<{ offsetMs: number; header: FrameHeader; dataUrl: string }>;
}

let loaded: LoadedRecordingData | null = null;
let playing = false;
let currentFrameIdx = 0;
let speed = 1;
let playTimer: number | null = null;

function stopPlayback(): void {
  playing = false;
  if (playTimer !== null) {
    window.clearTimeout(playTimer);
    playTimer = null;
  }
}

function base64DataUrlToBytes(dataUrl: string): Uint8Array {
  const b64 = dataUrl.slice(dataUrl.indexOf(',') + 1);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function drawRecordingFrame(canvas: HTMLCanvasElement, idx: number): void {
  if (!loaded || loaded.frames.length === 0) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  // Find latest keyframe / full frame at or before idx so delta tiles or video P-frames render cleanly when scrubbing
  let startIdx = idx;
  while (startIdx > 0 && !loaded.frames[startIdx].header.isFullFrame && !loaded.frames[startIdx].header.keyframe) {
    startIdx--;
  }

  const targetFmt = loaded.frames[idx].header.format;
  if (
    (targetFmt === 'h264' || targetFmt === 'hevc' || targetFmt === 'vp9' || targetFmt === 'av1') &&
    typeof VideoDecoder !== 'undefined' &&
    typeof EncodedVideoChunk !== 'undefined'
  ) {
    const first = loaded.frames[startIdx];
    const codec =
      first.header.codec ||
      (targetFmt === 'hevc'
        ? 'hev1.1.6.L120.90'
        : targetFmt === 'h264'
          ? 'avc1.640028'
          : targetFmt === 'vp9'
            ? 'vp09.00.10.08'
            : 'av01.0.04M.08');
    let latestFrame: VideoFrame | null = null;
    const decoder = new VideoDecoder({
      output: (vf) => {
        if (latestFrame) latestFrame.close();
        latestFrame = vf;
      },
      error: () => {
        // ignore decode error
      },
    });
    try {
      decoder.configure({
        codec,
        codedWidth: first.header.width,
        codedHeight: first.header.height,
        optimizeForLatency: true,
      });
      for (let i = startIdx; i <= idx; i++) {
        const f = loaded.frames[i];
        const isKey = Boolean(f.header.keyframe || f.header.isFullFrame);
        decoder.decode(
          new EncodedVideoChunk({
            type: isKey ? 'key' : 'delta',
            timestamp: f.offsetMs * 1000,
            data: base64DataUrlToBytes(f.dataUrl),
          })
        );
      }
      void decoder.flush().then(() => {
        if (latestFrame) {
          const fw = latestFrame.displayWidth || first.header.width;
          const fh = latestFrame.displayHeight || first.header.height;
          if (canvas.width !== fw || canvas.height !== fh) {
            canvas.width = fw;
            canvas.height = fh;
          }
          ctx.drawImage(latestFrame, 0, 0, canvas.width, canvas.height);
          latestFrame.close();
          latestFrame = null;
        }
        if (decoder.state !== 'closed') decoder.close();
      });
    } catch {
      if (decoder.state !== 'closed') decoder.close();
    }
    return;
  }

  const drawSeq = (i: number) => {
    if (!loaded || i > idx) return;
    const f = loaded.frames[i];
    const img = new Image();
    img.onload = () => {
      if (f.header.isFullFrame && (canvas.width !== f.header.width || canvas.height !== f.header.height)) {
        canvas.width = f.header.width;
        canvas.height = f.header.height;
      }
      ctx.drawImage(img, f.header.tileX, f.header.tileY, f.header.tileWidth, f.header.tileHeight);
      if (i < idx) drawSeq(i + 1);
    };
    img.src = f.dataUrl;
  };
  drawSeq(startIdx);
}

export function renderRecordingsView(container: HTMLElement, state: AppState, rerender: () => void): void {
  container.innerHTML = `
    <div class="settings-layout">
      <div class="settings-nav" style="width: 310px; padding: 12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
          <strong style="font-size:12px;text-transform:uppercase;color:var(--text-muted)">Recordings (${state.recordings.length})</strong>
          <button id="rec-refresh" class="btn-sm">Refresh</button>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px;overflow-y:auto;">
          ${
            state.recordings.length === 0
              ? '<div class="muted" style="padding:12px;">No .odrec session recordings yet. Toggle <strong>Record</strong> inside any session or enable Auto-Record in Settings.</div>'
              : state.recordings
                  .map(
                    (r) => `
                  <div class="device-card ${loaded?.metadata.filePath === r.filePath ? 'btn-active' : ''}" style="padding:10px;">
                    <div class="device-top">
                      <span class="device-name">${escapeHtml(r.peerAlias || r.peerId)}</span>
                      <span class="tag">${escapeHtml(r.direction)}</span>
                    </div>
                    <div class="muted" style="font-size:11.5px;">
                      ${new Date(r.startedAt).toLocaleString()}<br/>
                      ${formatDuration(r.durationMs / 1000)} · ${r.frameCount} frames · ${formatBytes(r.sizeBytes)}
                    </div>
                    <div style="display:flex;gap:6px;">
                      <button class="btn-sm btn-primary rec-open" data-path="${escapeHtml(r.filePath)}">Open Player</button>
                      <button class="btn-sm btn-danger rec-del" data-path="${escapeHtml(r.filePath)}">Delete</button>
                    </div>
                  </div>
                `
                  )
                  .join('')
          }
        </div>
      </div>

      <div style="display:flex;flex-direction:column;overflow:hidden;padding:16px;gap:12px;">
        ${
          !loaded
            ? `<div class="card" style="margin:auto;max-width:460px;text-align:center;">
                 <h3 style="margin:0 0 8px;">OpenDesk Integrated Recording Player</h3>
                 <p class="muted" style="margin:0;">Select a recorded <code>.odrec</code> session from the left panel to play back with timeline scrubbing.</p>
               </div>`
            : `
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <div>
                  <strong>${escapeHtml(loaded.metadata.peerAlias || loaded.metadata.peerId)}</strong>
                  <span class="muted mono" style="margin-left:8px;">${escapeHtml(loaded.metadata.fileName)}</span>
                </div>
                <div style="display:flex;gap:6px;align-items:center;">
                  <button id="rec-play" class="btn-sm btn-primary">${playing ? 'Pause' : 'Play'}</button>
                  <select id="rec-speed">
                    <option value="0.5" ${speed === 0.5 ? 'selected' : ''}>0.5x</option>
                    <option value="1" ${speed === 1 ? 'selected' : ''}>1x</option>
                    <option value="2" ${speed === 2 ? 'selected' : ''}>2x</option>
                    <option value="4" ${speed === 4 ? 'selected' : ''}>4x</option>
                  </select>
                </div>
              </div>
              <div style="flex:1;background:#0a0d12;border:1px solid var(--line);display:flex;align-items:center;justify-content:center;overflow:hidden;">
                <canvas id="rec-canvas" style="max-width:100%;max-height:100%;object-fit:contain;"></canvas>
              </div>
              <div style="display:flex;align-items:center;gap:10px;">
                <span id="rec-time" class="mono muted" style="min-width:90px;">0m 00s</span>
                <input id="rec-scrub" type="range" min="0" max="${Math.max(0, loaded.frames.length - 1)}" value="${currentFrameIdx}" style="flex:1;" />
                <span class="mono muted">${formatDuration(loaded.metadata.durationMs / 1000)}</span>
              </div>
            `
        }
      </div>
    </div>
  `;

  container.querySelector('#rec-refresh')?.addEventListener('click', async () => {
    state.recordings = (await window.opendesk.listRecordings()) as RecordingMetadata[];
    rerender();
  });

  container.querySelectorAll<HTMLButtonElement>('.rec-open').forEach((btn) => {
    btn.addEventListener('click', async () => {
      stopPlayback();
      const filePath = btn.dataset.path!;
      try {
        loaded = (await window.opendesk.loadRecording(filePath)) as LoadedRecordingData;
        currentFrameIdx = 0;
        rerender();
      } catch (err) {
        showToast(`Failed to open recording: ${(err as Error).message}`, 'error');
      }
    });
  });

  container.querySelectorAll<HTMLButtonElement>('.rec-del').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const filePath = btn.dataset.path!;
      if (loaded?.metadata.filePath === filePath) {
        stopPlayback();
        loaded = null;
      }
      state.recordings = (await window.opendesk.deleteRecording(filePath)) as RecordingMetadata[];
      showToast('Recording deleted', 'info');
      rerender();
    });
  });

  if (loaded) {
    const canvas = container.querySelector<HTMLCanvasElement>('#rec-canvas');
    const scrub = container.querySelector<HTMLInputElement>('#rec-scrub');
    const timeLabel = container.querySelector<HTMLElement>('#rec-time');
    const playBtn = container.querySelector<HTMLButtonElement>('#rec-play');
    const speedSel = container.querySelector<HTMLSelectElement>('#rec-speed');

    const updateFrame = (idx: number) => {
      if (!loaded || !canvas) return;
      currentFrameIdx = Math.max(0, Math.min(loaded.frames.length - 1, idx));
      drawRecordingFrame(canvas, currentFrameIdx);
      if (scrub) scrub.value = String(currentFrameIdx);
      if (timeLabel && loaded.frames[currentFrameIdx]) {
        timeLabel.textContent = formatDuration(loaded.frames[currentFrameIdx].offsetMs / 1000);
      }
    };

    const scheduleNext = () => {
      if (!playing || !loaded) return;
      if (currentFrameIdx >= loaded.frames.length - 1) {
        stopPlayback();
        if (playBtn) playBtn.textContent = 'Play';
        return;
      }
      const curMs = loaded.frames[currentFrameIdx].offsetMs;
      const nextMs = loaded.frames[currentFrameIdx + 1].offsetMs;
      const delay = Math.max(16, Math.min(1000, Math.round((nextMs - curMs) / speed)));
      playTimer = window.setTimeout(() => {
        updateFrame(currentFrameIdx + 1);
        scheduleNext();
      }, delay);
    };

    updateFrame(currentFrameIdx);

    playBtn?.addEventListener('click', () => {
      if (!loaded || loaded.frames.length === 0) return;
      if (playing) {
        stopPlayback();
        playBtn.textContent = 'Play';
      } else {
        if (currentFrameIdx >= loaded.frames.length - 1) currentFrameIdx = 0;
        playing = true;
        playBtn.textContent = 'Pause';
        scheduleNext();
      }
    });

    scrub?.addEventListener('input', () => {
      stopPlayback();
      if (playBtn) playBtn.textContent = 'Play';
      updateFrame(Number(scrub.value));
    });

    speedSel?.addEventListener('change', () => {
      speed = Number(speedSel.value) || 1;
    });
  }
}
