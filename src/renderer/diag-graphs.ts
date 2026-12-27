import { formatBitrateKbps, formatTransportModeLabel } from '../domain/network-adapt';
import { TelemetrySample } from '../domain/types';
import { SessionUiState } from './state';
import { escapeHtml } from './utils';

interface SeriesSpec {
  values: number[];
  color: string;
  fill?: string;
  dashed?: boolean;
  label: string;
}

interface GraphCardOptions {
  title: string;
  currentText: string;
  metaText: string;
  maxY: number;
  minY?: number;
  unit: string;
  series: SeriesSpec[];
  referenceLines?: Array<{ y: number; color: string; label?: string }>;
  bars?: { values: number[]; color: string; maxVal?: number };
  samplesCount: number;
}

function formatClockRange(samples: TelemetrySample[]): string {
  if (samples.length === 0) return 'Waiting for live samples…';
  const spanSec = Math.max(1, Math.round((samples[samples.length - 1].ts - samples[0].ts) / 1000));
  if (spanSec < 60) return `Last ${spanSec}s (${samples.length} pts)`;
  const m = Math.floor(spanSec / 60);
  const s = spanSec % 60;
  return `Last ${m}m ${s}s (${samples.length} pts)`;
}

function buildPolylinePath(
  values: number[],
  width: number,
  height: number,
  padLeft: number,
  padRight: number,
  padTop: number,
  padBottom: number,
  minY: number,
  maxY: number
): { linePoints: string; areaPoints: string } {
  const plotW = Math.max(1, width - padLeft - padRight);
  const plotH = Math.max(1, height - padTop - padBottom);
  const spanY = Math.max(0.001, maxY - minY);
  const count = values.length;
  if (count === 0) return { linePoints: '', areaPoints: '' };

  const coords: Array<{ x: number; y: number }> = [];
  for (let i = 0; i < count; i++) {
    const x = count === 1 ? padLeft + plotW : padLeft + (i / (count - 1)) * plotW;
    const clamped = Math.max(minY, Math.min(maxY, values[i]));
    const y = padTop + plotH - ((clamped - minY) / spanY) * plotH;
    coords.push({ x, y });
  }

  const linePoints = coords.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const baseY = (padTop + plotH).toFixed(1);
  const firstX = coords[0].x.toFixed(1);
  const lastX = coords[coords.length - 1].x.toFixed(1);
  const areaPoints = `${firstX},${baseY} ${linePoints} ${lastX},${baseY}`;
  return { linePoints, areaPoints };
}

function renderSvgChartCard(opts: GraphCardOptions): string {
  const W = 420;
  const H = 104;
  const padL = 36;
  const padR = 8;
  const padT = 8;
  const padB = 16;
  const minY = opts.minY ?? 0;
  const maxY = Math.max(minY + 1, opts.maxY);
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const yTicks = [maxY, minY + (maxY - minY) * 0.5, minY];
  const gridLines = yTicks
    .map((val, idx) => {
      const y = padT + (idx / 2) * plotH;
      const lbl =
        opts.unit === 'Mbps'
          ? (val / 1000).toFixed(1)
          : val >= 1000
            ? `${(val / 1000).toFixed(1)}k`
            : `${Math.round(val)}`;
      return `
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" class="diag-svg-grid" />
        <text x="${padL - 5}" y="${(y + 3).toFixed(1)}" text-anchor="end" class="diag-svg-axis">${escapeHtml(lbl)}</text>
      `;
    })
    .join('');

  const refLines = (opts.referenceLines ?? [])
    .filter((r) => r.y >= minY && r.y <= maxY)
    .map((r) => {
      const y = padT + plotH - ((r.y - minY) / (maxY - minY)) * plotH;
      return `
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="${r.color}" stroke-width="1" stroke-dasharray="3 3" opacity="0.7" />
        ${r.label ? `<text x="${W - padR - 2}" y="${Math.max(padT + 8, y - 3).toFixed(1)}" text-anchor="end" fill="${r.color}" class="diag-svg-axis">${escapeHtml(r.label)}</text>` : ''}
      `;
    })
    .join('');

  let barsSvg = '';
  if (opts.bars && opts.bars.values.length > 0) {
    const bMax = Math.max(1, opts.bars.maxVal ?? Math.max(...opts.bars.values));
    const n = opts.bars.values.length;
    const barW = Math.max(2, Math.min(8, plotW / Math.max(1, n) - 1));
    barsSvg = opts.bars.values
      .map((v, i) => {
        if (v <= 0) return '';
        const x = n === 1 ? padL + plotW - barW : padL + (i / (n - 1)) * plotW - barW / 2;
        const h = Math.max(2, Math.min(plotH, (v / bMax) * plotH));
        const y = padT + plotH - h;
        return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" fill="${opts.bars!.color}" opacity="0.65" rx="1" />`;
      })
      .join('');
  }

  const seriesSvg = opts.series
    .map((s) => {
      const { linePoints, areaPoints } = buildPolylinePath(
        s.values,
        W,
        H,
        padL,
        padR,
        padT,
        padB,
        minY,
        maxY
      );
      if (!linePoints) return '';
      return `
        ${s.fill ? `<polygon points="${areaPoints}" fill="${s.fill}" />` : ''}
        <polyline points="${linePoints}" fill="none" stroke="${s.color}" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round" ${s.dashed ? 'stroke-dasharray="4 3"' : ''} />
      `;
    })
    .join('');

  const legend = opts.series
    .map(
      (s) =>
        `<span class="diag-graph-legend-item"><span class="diag-graph-swatch" style="background:${s.color};"></span>${escapeHtml(s.label)}</span>`
    )
    .join('');

  return `
    <div class="diag-graph-card">
      <div class="diag-graph-head">
        <div class="diag-graph-title-wrap">
          <span class="diag-graph-title">${escapeHtml(opts.title)}</span>
          <span class="diag-graph-meta mono">${escapeHtml(opts.metaText)}</span>
        </div>
        <strong class="diag-graph-val mono">${escapeHtml(opts.currentText)}</strong>
      </div>
      <div class="diag-graph-body">
        ${
          opts.samplesCount < 2
            ? `<div class="diag-graph-empty muted">Collecting live telemetry… (${opts.samplesCount}/2s)</div>`
            : `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" class="diag-svg">
                ${gridLines}
                ${refLines}
                ${barsSvg}
                ${seriesSvg}
              </svg>`
        }
      </div>
      <div class="diag-graph-foot">
        <div class="diag-graph-legend">${legend}</div>
        <span class="muted mono" style="font-size:10px;">${escapeHtml(opts.unit)}</span>
      </div>
    </div>
  `;
}

function renderConnectionRibbonHtml(samples: TelemetrySample[]): string {
  if (samples.length === 0) {
    return '<div class="muted" style="font-size:11px;">No connection timeline samples yet.</div>';
  }
  const udpCount = samples.filter((s) => s.transportMode === 'udp-p2p').length;
  const congestedCount = samples.filter((s) => s.congested || s.rttMs > 150 || s.droppedFramesDelta > 0).length;
  const udpPct = Math.round((udpCount / samples.length) * 100);

  const segments = samples
    .map((s) => {
      const cls =
        s.congested || s.rttMs > 180 || s.droppedFramesDelta > 0
          ? 'is-lag'
          : s.transportMode === 'udp-p2p'
            ? 'is-udp'
            : 'is-tcp';
      const title = `${new Date(s.ts).toLocaleTimeString()} · ${formatTransportModeLabel(s.transportMode)} · ${s.rttMs}ms · ${s.networkTier}${s.droppedFramesDelta > 0 ? ` · ${s.droppedFramesDelta} drop` : ''}`;
      return `<span class="diag-ribbon-seg ${cls}" title="${escapeHtml(title)}"></span>`;
    })
    .join('');

  return `
    <div class="diag-ribbon-wrap">
      <div class="diag-graph-head" style="margin-bottom:5px;">
        <span class="diag-graph-title">Connection Path &amp; Stability Timeline</span>
        <span class="diag-graph-meta mono">${udpPct}% UDP P2P · ${congestedCount}s spike/drop</span>
      </div>
      <div class="diag-ribbon">${segments}</div>
      <div class="diag-graph-foot" style="margin-top:5px;">
        <div class="diag-graph-legend">
          <span class="diag-graph-legend-item"><span class="diag-graph-swatch" style="background:#10b981;"></span>UDP P2P</span>
          <span class="diag-graph-legend-item"><span class="diag-graph-swatch" style="background:#3b82f6;"></span>TCP TLS</span>
          <span class="diag-graph-legend-item"><span class="diag-graph-swatch" style="background:#ef4444;"></span>Spike / Drop</span>
        </div>
        <span class="muted mono" style="font-size:10px;">${escapeHtml(formatClockRange(samples))}</span>
      </div>
    </div>
  `;
}

export function renderDiagGraphsHtml(session: SessionUiState): string {
  const samples = session.diagHistory;
  const latest = samples.length > 0 ? samples[samples.length - 1] : null;

  const fpsSeries = samples.map((s) => s.fps);
  const hostFpsSeries = samples.map((s) => s.hostCaptureFps);
  const rttSeries = samples.map((s) => s.rttMs);
  const targetBitrateSeries = samples.map((s) => s.bitrateKbps);
  const rxBitrateSeries = samples.map((s) => s.rxBitrateKbps);
  const queueSeries = samples.map((s) => s.socketQueueKb);
  const dropBars = samples.map((s) => s.droppedFramesDelta);

  const avg = (arr: number[]): number =>
    arr.length === 0 ? 0 : arr.reduce((a, b) => a + b, 0) / arr.length;
  const max = (arr: number[]): number => (arr.length === 0 ? 0 : Math.max(...arr));

  const targetFpsGuide = latest?.targetFps || 30;
  const fpsMaxY = Math.max(60, targetFpsGuide, max(fpsSeries), max(hostFpsSeries));
  const rttPeak = max(rttSeries);
  const rttMaxY = Math.max(100, Math.ceil((rttPeak * 1.15) / 50) * 50);
  const bitratePeak = Math.max(max(targetBitrateSeries), max(rxBitrateSeries), 1500);
  const bitrateMaxY = Math.max(2000, Math.ceil((bitratePeak * 1.15) / 1000) * 1000);
  const queuePeak = max(queueSeries);
  const queueMaxY = Math.max(128, Math.ceil((queuePeak * 1.2) / 64) * 64);
  const totalWindowDrops = dropBars.reduce((a, b) => a + b, 0);

  const curBitrateKbps =
    latest?.bitrateKbps ||
    session.hostDiag?.bitrateKbps ||
    session.adaptiveBitrateKbps ||
    session.rxBitrateKbps ||
    0;

  return `
    <div class="diag-graphs-grid">
      ${renderSvgChartCard({
        title: 'Frame Rate',
        currentText: `${latest ? latest.fps : session.fps} FPS`,
        metaText: `Avg ${Math.round(avg(fpsSeries))} · Host ${latest ? latest.hostCaptureFps : session.hostDiag?.captureFps ?? 0}`,
        maxY: fpsMaxY,
        unit: 'FPS',
        samplesCount: samples.length,
        referenceLines: [{ y: targetFpsGuide, color: '#94a3b8', label: `Target ${targetFpsGuide}` }],
        series: [
          {
            values: hostFpsSeries,
            color: '#10b981',
            dashed: true,
            label: 'Host Capture',
          },
          {
            values: fpsSeries,
            color: '#3b82f6',
            fill: 'rgba(59, 130, 246, 0.16)',
            label: 'Local Render',
          },
        ],
      })}

      ${renderSvgChartCard({
        title: 'Network Latency (RTT)',
        currentText: `${latest ? latest.rttMs : session.rttMs} ms`,
        metaText: `Avg ${Math.round(avg(rttSeries))} ms · Peak ${Math.round(rttPeak)} ms`,
        maxY: rttMaxY,
        unit: 'ms',
        samplesCount: samples.length,
        referenceLines: [
          { y: 60, color: '#10b981', label: '60ms' },
          { y: 150, color: '#f59e0b', label: '150ms' },
        ],
        series: [
          {
            values: rttSeries,
            color: rttPeak > 150 ? '#ef4444' : '#f59e0b',
            fill: rttPeak > 150 ? 'rgba(239, 68, 68, 0.16)' : 'rgba(245, 158, 11, 0.16)',
            label: 'Round-Trip Time',
          },
        ],
      })}

      ${renderSvgChartCard({
        title: 'Stream Bitrate',
        currentText: formatBitrateKbps(curBitrateKbps),
        metaText: `Rx ${formatBitrateKbps(latest?.rxBitrateKbps ?? session.rxBitrateKbps)} · Peak ${formatBitrateKbps(bitratePeak)}`,
        maxY: bitrateMaxY,
        unit: 'Mbps',
        samplesCount: samples.length,
        series: [
          {
            values: targetBitrateSeries,
            color: '#8b5cf6',
            fill: 'rgba(139, 92, 246, 0.15)',
            label: session.targetBitrateKbps === 'auto' ? 'Target (Auto)' : 'Target (Fixed)',
          },
          {
            values: rxBitrateSeries,
            color: '#06b6d4',
            dashed: true,
            label: 'Actual Received',
          },
        ],
      })}

      ${renderSvgChartCard({
        title: 'Socket Queue & Frame Drops',
        currentText: `${Math.round(latest?.socketQueueKb ?? session.socketQueueBytes / 1024)} KB`,
        metaText: `Peak ${Math.round(queuePeak)} KB · ${totalWindowDrops} drops`,
        maxY: queueMaxY,
        unit: 'KB / drops',
        samplesCount: samples.length,
        referenceLines: [{ y: 256, color: '#ef4444', label: 'Congested' }],
        bars: {
          values: dropBars,
          color: '#ef4444',
          maxVal: Math.max(5, max(dropBars)),
        },
        series: [
          {
            values: queueSeries,
            color: '#f97316',
            fill: 'rgba(249, 115, 22, 0.15)',
            label: 'Host Socket Queue',
          },
        ],
      })}
    </div>

    ${renderConnectionRibbonHtml(samples)}
  `;
}
