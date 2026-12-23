import {
  ActiveSessionSummary,
  AddressBookEntry,
  ALL_CAPABILITY_KEYS,
  AudioChunkHeader,
  CapabilityFlags,
  ChatMessage,
  ConnectRequest,
  DiscoveredPeer,
  FileEntry,
  FrameHeader,
  IncomingConsentRequest,
  RecordingMetadata,
  SessionMode,
  SessionStatsUpdate,
  SwitchSidesConsentRequest,
  SystemInfoSnapshot,
  TailscalePeer,
  TailscaleStatusSnapshot,
  TcpTunnelRule,
  WhiteboardStroke,
} from '../domain/types';
import { AppState, CAPABILITY_LABELS, createInitialState, SessionUiState } from './state';
import {
  disposeSessionCanvases,
  drawIncomingScreenFrame,
  formatTelemetryLabel,
  loadLocalFiles,
  playAudioChunk,
  redrawWhiteboard,
  renderSessionView,
} from './session-view';
import { renderSettingsView } from './settings-view';
import { renderRecordingsView } from './recordings-view';
import { renderAnsiToHtml } from './terminal-renderer';
import { escapeHtml, formatId, shortFingerprint, showToast } from './utils';

const state: AppState = createInitialState();

function applyTheme(): void {
  const pref = state.settings?.theme ?? 'dark';
  const resolved =
    pref === 'system'
      ? window.matchMedia('(prefers-color-scheme: light)').matches
        ? 'light'
        : 'dark'
      : pref;
  document.documentElement.setAttribute('data-theme', resolved);
}

function createSessionUi(summary: ActiveSessionSummary): SessionUiState {
  return {
    summary,
    scalingMode: state.settings?.scalingMode ?? 'shrink',
    keyboardMode: state.settings?.keyboardMode ?? 'translate',
    swapCmdCtrl: state.settings?.swapCmdCtrl ?? false,
    autoAdaptResolution: state.settings?.autoAdaptResolution ?? false,
    qualityPreset: state.settings?.qualityPreset ?? 'balanced',
    codecMode: state.settings?.codecMode ?? 'auto',
    activeCodecLabel: '',
    grayscale: state.settings?.grayscale ?? false,
    audioMuted: false,
    whiteboardEnabled: false,
    whiteboardTool: 'pen',
    whiteboardColor: '#38bdf8',
    strokes: [],
    drawer: summary.mode === 'terminal' ? 'terminal' : 'none',
    chat: [],
    terminalText: '',
    terminalStarted: false,
    tunnels: [],
    localDir: '',
    localEntries: [],
    remoteDir: '',
    remoteEntries: [],
    selectedLocalPaths: new Set(),
    selectedRemotePaths: new Set(),
    transfers: new Map(),
    fps: 0,
    frameCountWindow: 0,
    lastFpsSampleMs: performance.now(),
    rttMs: summary.rttMs ?? 0,
    transportMode: summary.transportMode ?? 'tcp',
    adaptiveBitrateKbps: summary.adaptiveBitrateKbps,
    canvasWidth: 1280,
    canvasHeight: 720,
  };
}

function renderTabs(): void {
  const strip = document.getElementById('tab-strip')!;
  if (state.popoutSessionId) {
    strip.innerHTML = `<span class="tab-btn active">Monitor ${state.popoutDisplayIndex + 1} Popout</span>`;
    return;
  }

  const tabs: Array<{ id: string; label: string; closable?: boolean; sessionId?: string }> = [
    { id: 'dashboard', label: 'Dashboard' },
  ];

  for (const s of state.sessions.values()) {
    const icon = s.summary.role === 'host' ? '⇄ Host:' : s.summary.mode === 'file-transfer' ? '📁' : '🖥';
    tabs.push({
      id: `session:${s.summary.sessionId}`,
      label: `${icon} ${s.summary.peerAlias || s.summary.peerId}`,
      closable: true,
      sessionId: s.summary.sessionId,
    });
  }

  tabs.push({ id: 'recordings', label: 'Recordings' });
  tabs.push({ id: 'settings', label: 'Settings' });

  strip.innerHTML = tabs
    .map(
      (t) => `
      <button class="tab-btn ${state.activeTab === t.id ? 'active' : ''}" data-tab="${escapeHtml(t.id)}">
        ${t.sessionId ? '<span class="tab-dot"></span>' : ''}
        <span>${escapeHtml(t.label)}</span>
        ${t.closable ? `<span class="tab-close" data-close-sid="${escapeHtml(t.sessionId!)}">×</span>` : ''}
      </button>
    `
    )
    .join('');

  strip.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.activeTab = btn.dataset.tab!;
      if (state.activeTab === 'recordings') {
        state.recordings = (await window.opendesk.listRecordings()) as RecordingMetadata[];
      }
      render();
    });
  });

  strip.querySelectorAll<HTMLElement>('[data-close-sid]').forEach((x) => {
    x.addEventListener('click', (e) => {
      e.stopPropagation();
      void window.opendesk.disconnect(x.dataset.closeSid!);
    });
  });

  const relayPill = document.getElementById('relay-pill');
  if (relayPill) {
    if (state.tailscale?.running && state.tailscale.selfIp) {
      relayPill.textContent = `Tailscale: ${state.tailscale.selfIp}`;
      relayPill.className = 'status-pill status-ok';
    } else if (state.settings?.relay.enabled && state.settings.relay.host) {
      relayPill.textContent = state.relayConnected ? `Relay: ${state.relayHost}` : `Relay Offline`;
      relayPill.className = `status-pill ${state.relayConnected ? 'status-ok' : 'status-warn'}`;
    } else {
      relayPill.textContent = 'Direct IP / LAN';
      relayPill.className = 'status-pill status-muted';
    }
  }

  const incomingPill = document.getElementById('incoming-pill');
  if (incomingPill) {
    incomingPill.textContent = `TLS :${state.listenPort}`;
  }
}

function renderDashboard(root: HTMLElement): void {
  const id = state.identity;
  if (!id) {
    root.innerHTML = '<div class="dashboard"><div class="card">Initializing cryptographic identity…</div></div>';
    return;
  }

  const allTags = Array.from(new Set(state.addressBook.flatMap((e) => e.tags))).sort();
  const filteredBook = state.addressBook.filter((e) => {
    const q = state.searchQuery.toLowerCase();
    const matchText =
      !q ||
      e.name.toLowerCase().includes(q) ||
      e.host.toLowerCase().includes(q) ||
      (e.alias || '').toLowerCase().includes(q) ||
      e.notes.toLowerCase().includes(q);
    const matchTag = !state.tagFilter || e.tags.includes(state.tagFilter);
    return matchText && matchTag;
  });

  root.innerHTML = `
    <div class="dashboard">
      <!-- Quick Connect Bar -->
      <section class="connect-banner">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong style="font-size:13.5px;">Connect to Remote Desk</strong>
          <span class="muted" style="font-size:12px;">Direct IP / WireGuard (<code>10.8.0.5:47690</code>), <code>opendesk://</code> URI, or 9-digit ID via your self-hosted relay</span>
        </div>
        <div class="connect-row">
          <input id="connect-target" class="connect-input" placeholder="192.168.1.50  or  10.8.0.2:47690  or  482910345" />
          <select id="connect-mode">
            <option value="desktop">Remote Desktop</option>
            <option value="file-transfer">File Transfer Only</option>
            <option value="terminal">Headless Shell</option>
          </select>
          <input id="connect-pass" type="password" placeholder="Unattended password (optional)" style="width:210px;" />
          <input id="connect-totp" class="mono" placeholder="2FA Code" maxlength="6" style="width:96px;" />
          <button id="btn-connect" class="btn-primary">Connect</button>
        </div>
      </section>

      <div class="dash-grid">
        <!-- Left Column: Local Identity & Security Status -->
        <div style="display:flex;flex-direction:column;gap:14px;">
          <section class="card">
            <div class="card-header">
              <h3 class="card-title">This Desk Identity</h3>
              <span class="status-pill status-ok">Ed25519 + TLS 1.3</span>
            </div>
            <div class="id-display">${escapeHtml(formatId(id.numericId))}</div>
            <div style="display:flex;gap:6px;margin-bottom:10px;">
              <input id="alias-input" value="${escapeHtml(id.alias)}" style="flex:1;" title="Device Alias (name@namespace)" />
              <button id="btn-save-alias" class="btn-sm">Save</button>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              ${
                state.tailscale?.running && state.tailscale.selfIp
                  ? `<button id="btn-copy-ts" class="btn-sm btn-primary">Copy Tailscale IP</button>`
                  : ''
              }
              <button id="btn-copy-ip" class="btn-sm ${state.tailscale?.running ? '' : 'btn-primary'}">Copy Direct IP:Port</button>
              <button id="btn-copy-id" class="btn-sm">Copy ID</button>
              <button id="btn-copy-fp" class="btn-sm">Copy Key Fingerprint</button>
            </div>
            <div class="kv-list">
              ${
                state.tailscale?.running && state.tailscale.selfIp
                  ? `<div class="kv-row"><span>Tailscale Address</span><span class="mono" style="color:var(--ok)">${escapeHtml(state.tailscale.selfIp)}:${state.listenPort}${state.tailscale.selfDnsName ? ` (${escapeHtml(state.tailscale.selfDnsName)})` : ''}</span></div>`
                  : ''
              }
              <div class="kv-row"><span>Direct Address(es)</span><span class="mono">${escapeHtml(state.localIps.map((ip) => `${ip}:${state.listenPort}`).join(', ') || `127.0.0.1:${state.listenPort}`)}</span></div>
              <div class="kv-row"><span>Ed25519 Fingerprint</span><span class="mono" title="${escapeHtml(id.fingerprint)}">${escapeHtml(shortFingerprint(id.fingerprint))}</span></div>
              <div class="kv-row"><span>2FA (TOTP)</span><span>${state.settings?.totp.enabled ? '<strong style="color:var(--ok)">Enabled</strong>' : 'Off'}</span></div>
              <div class="kv-row"><span>ACL Filter</span><span>${state.settings?.aclEnabled ? '<strong style="color:var(--ok)">Enforced</strong>' : 'Open (Consent Required)'}</span></div>
              <div class="kv-row"><span>Execution Mode</span><span>${state.settings?.portableMode ? 'Portable (No Writes)' : 'Standard / Service'}</span></div>
            </div>
          </section>

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Wake-on-LAN (LAN Subnet)</h3>
            </div>
            <div style="display:flex;gap:6px;">
              <input id="wol-mac" class="mono" placeholder="AA:BB:CC:DD:EE:FF" style="flex:1;" />
              <button id="btn-wol" class="btn-sm">Wake</button>
            </div>
          </section>
        </div>

        <!-- Right Column: Tailscale Tailnet Peers, LAN Discovered Peers & Address Book -->
        <div style="display:flex;flex-direction:column;gap:14px;">
          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Tailscale / Tailnet Peers (${state.tailscale?.peers.length ?? 0})</h3>
              <div style="display:flex;gap:6px;align-items:center;">
                ${
                  state.tailscale?.running
                    ? `<button id="ts-acl-btn" class="btn-sm" title="Allow only Tailscale 100.64.0.0/10 peers in ACL">Tailscale-Only ACL</button>`
                    : ''
                }
                <button id="ts-refresh-btn" class="btn-sm">Refresh</button>
              </div>
            </div>
            ${
              !state.tailscale?.installed
                ? '<div class="muted">Tailscale was not detected on this device. Install Tailscale (or Headscale) on your Mac and Windows PC to auto-discover and connect across different networks with zero port forwarding.</div>'
                : !state.tailscale.running
                  ? `<div class="muted">Tailscale is installed (state: <code>${escapeHtml(state.tailscale.backendState)}</code>). Connect Tailscale to see your Tailnet devices here.</div>`
                  : state.tailscale.peers.length === 0
                    ? '<div class="muted">Tailscale is connected, but no other peers were found in your Tailnet yet.</div>'
                    : `<div class="device-grid">
                        ${state.tailscale.peers
                          .map(
                            (p) => `
                          <div class="device-card">
                            <div class="device-top">
                              <span class="device-name">${escapeHtml(p.hostname)}</span>
                              <span class="status-pill ${p.openDeskReachable ? 'status-ok' : p.online ? 'status-warn' : 'status-muted'}">
                                ${p.openDeskReachable ? 'OpenDesk Ready' : p.online ? 'Online' : 'Offline'} · ${escapeHtml(p.os)}
                              </span>
                            </div>
                            <div class="mono muted" style="font-size:12px;">${escapeHtml(p.ip)}:${p.port}${p.dnsName ? `<br/>${escapeHtml(p.dnsName)}` : ''}</div>
                            <div style="display:flex;gap:6px;margin-top:2px;flex-wrap:wrap;">
                              <button class="btn-sm btn-primary ts-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-mode="desktop">Connect</button>
                              <button class="btn-sm ts-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-mode="file-transfer">Files</button>
                              <button class="btn-sm ts-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-mode="terminal">Shell</button>
                              <button class="btn-sm ts-save" data-peer="${escapeHtml(JSON.stringify(p))}">+ Save</button>
                            </div>
                          </div>
                        `
                          )
                          .join('')}
                      </div>`
            }
          </section>

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Discovered on LAN (${state.discoveredPeers.length})</h3>
              <span class="muted" style="font-size:11.5px;">Direct subnet UDP discovery · zero servers</span>
            </div>
            ${
              state.discoveredPeers.length === 0
                ? '<div class="muted">No other OpenDesk peers detected on the local broadcast subnet yet. Launch OpenDesk on another Windows or macOS machine on this LAN to see it automatically.</div>'
                : `<div class="device-grid">
                    ${state.discoveredPeers
                      .map(
                        (p) => `
                      <div class="device-card">
                        <div class="device-top">
                          <span class="device-name">${escapeHtml(p.hostname)}</span>
                          <span class="status-pill status-ok">LAN · ${escapeHtml(p.os)}</span>
                        </div>
                        <div class="mono muted" style="font-size:12px;">${escapeHtml(p.ip)}:${p.port} · ${escapeHtml(formatId(p.numericId))}</div>
                        <div style="display:flex;gap:6px;margin-top:2px;">
                          <button class="btn-sm btn-primary lan-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-mode="desktop" data-fp="${escapeHtml(p.fingerprint)}">Connect</button>
                          <button class="btn-sm lan-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-mode="file-transfer" data-fp="${escapeHtml(p.fingerprint)}">Files</button>
                          <button class="btn-sm lan-save" data-peer="${escapeHtml(JSON.stringify(p))}">+ Save</button>
                        </div>
                      </div>
                    `
                      )
                      .join('')}
                  </div>`
            }
          </section>

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Address Book (${state.addressBook.length})</h3>
              <div style="display:flex;gap:6px;">
                <input id="ab-search" placeholder="Search devices…" value="${escapeHtml(state.searchQuery)}" style="width:170px;padding:4px 8px;" />
                ${
                  allTags.length > 0
                    ? `<select id="ab-tag" style="padding:4px 8px;">
                         <option value="">All Tags</option>
                         ${allTags.map((t) => `<option value="${escapeHtml(t)}" ${state.tagFilter === t ? 'selected' : ''}>${escapeHtml(t)}</option>`).join('')}
                       </select>`
                    : ''
                }
                <button id="ab-probe-all" class="btn-sm">Probe Online</button>
                <button id="ab-add" class="btn-sm btn-primary">+ Add Device</button>
              </div>
            </div>

            ${
              filteredBook.length === 0
                ? '<div class="muted">No saved devices yet. Add your LAN, WireGuard, Tailscale, or self-hosted relay endpoints here for 1-click access and shortcut export.</div>'
                : `<div class="device-grid">
                    ${filteredBook
                      .map((d) => {
                        const probe = state.probeStatus.get(d.id);
                        const badge =
                          probe === 'online'
                            ? '<span class="status-pill status-ok">Online</span>'
                            : probe === 'offline'
                              ? '<span class="status-pill status-warn">Offline</span>'
                              : probe === 'checking'
                                ? '<span class="status-pill status-muted">Probing…</span>'
                                : '';
                        return `
                        <div class="device-card">
                          <div class="device-top">
                            <span class="device-name">${d.favorite ? '★ ' : ''}${escapeHtml(d.name)}</span>
                            ${badge}
                          </div>
                          <div class="mono muted" style="font-size:12px;">${escapeHtml(d.host)}:${d.port}${d.useRelay ? ' (Relay)' : ''}</div>
                          ${d.tags.length > 0 ? `<div class="tag-row">${d.tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join('')}</div>` : ''}
                          <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">
                            <button class="btn-sm btn-primary ab-conn" data-id="${escapeHtml(d.id)}" data-mode="desktop">Connect</button>
                            <button class="btn-sm ab-conn" data-id="${escapeHtml(d.id)}" data-mode="file-transfer">Files</button>
                            ${d.macAddress ? `<button class="btn-sm ab-wol" data-mac="${escapeHtml(d.macAddress)}">WoL</button>` : ''}
                            <button class="btn-sm ab-shortcut" data-id="${escapeHtml(d.id)}" title="Export .opendesk Desktop Shortcut">Shortcut</button>
                            <button class="btn-sm btn-danger ab-del" data-id="${escapeHtml(d.id)}">✕</button>
                          </div>
                        </div>`;
                      })
                      .join('')}
                  </div>`
            }
          </section>
        </div>
      </div>
    </div>
  `;

  // Wire Dashboard actions
  const doConnect = async () => {
    const target = (root.querySelector('#connect-target') as HTMLInputElement).value.trim();
    const mode = (root.querySelector('#connect-mode') as HTMLSelectElement).value as SessionMode;
    const pass = (root.querySelector('#connect-pass') as HTMLInputElement).value;
    const totp = (root.querySelector('#connect-totp') as HTMLInputElement).value.trim();
    if (!target) return showToast('Enter a target IP:port, hostname, or ID', 'error');

    showToast(`Connecting to ${target} over TLS 1.3…`, 'info');
    try {
      const summary = (await window.opendesk.connectTargetString(target, {
        mode,
        unattendedPassword: pass || undefined,
        totpCode: totp || undefined,
      })) as ActiveSessionSummary;
      openSessionTab(summary);
    } catch (err) {
      showToast(`Connection failed: ${(err as Error).message}`, 'error');
    }
  };

  root.querySelector('#btn-connect')?.addEventListener('click', () => void doConnect());
  root.querySelector('#connect-target')?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') void doConnect();
  });

  root.querySelector('#btn-save-alias')?.addEventListener('click', async () => {
    const val = (root.querySelector('#alias-input') as HTMLInputElement).value.trim();
    if (!val) return;
    state.identity = (await window.opendesk.updateAlias(val)) as AppState['identity'];
    showToast(`Updated alias to ${val}`, 'success');
  });

  root.querySelector('#btn-copy-ts')?.addEventListener('click', () => {
    const addr = `${state.tailscale?.selfIp}:${state.listenPort}`;
    void window.opendesk.copyText(addr);
    showToast(`Copied Tailscale address ${addr}`, 'success');
  });
  root.querySelector('#btn-copy-ip')?.addEventListener('click', () => {
    const addr = `${state.localIps[0] || '127.0.0.1'}:${state.listenPort}`;
    void window.opendesk.copyText(addr);
    showToast(`Copied ${addr}`, 'success');
  });

  root.querySelector('#ts-refresh-btn')?.addEventListener('click', async () => {
    showToast('Refreshing Tailscale Tailnet peers…', 'info');
    state.tailscale = (await window.opendesk.refreshTailscale()) as TailscaleStatusSnapshot | null;
    render();
  });

  root.querySelector('#ts-acl-btn')?.addEventListener('click', async () => {
    const res = (await window.opendesk.restrictAclToTailscale()) as {
      settings: AppState['settings'];
      aclRules: AppState['aclRules'];
    };
    state.settings = res.settings;
    state.aclRules = res.aclRules;
    showToast('ACL restricted to Tailscale subnet (100.64.0.0/10)', 'success');
    render();
  });

  root.querySelectorAll<HTMLButtonElement>('.ts-connect').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const pass = (root.querySelector('#connect-pass') as HTMLInputElement | null)?.value || '';
      const totp = (root.querySelector('#connect-totp') as HTMLInputElement | null)?.value.trim() || '';
      try {
        showToast(`Connecting to Tailnet peer ${btn.dataset.host}…`, 'info');
        const summary = (await window.opendesk.connect({
          host: btn.dataset.host!,
          port: Number(btn.dataset.port),
          mode: btn.dataset.mode as SessionMode,
          unattendedPassword: pass || undefined,
          totpCode: totp || undefined,
        })) as ActiveSessionSummary;
        openSessionTab(summary);
      } catch (err) {
        showToast((err as Error).message, 'error');
      }
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.ts-save').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const peer = JSON.parse(btn.dataset.peer!) as TailscalePeer;
      const saved = (await window.opendesk.upsertAddressBook({
        name: peer.hostname,
        host: peer.ip,
        port: peer.port,
        useRelay: false,
        alias: peer.dnsName || peer.hostname,
        tags: ['tailscale', peer.os],
        favorite: true,
        notes: peer.dnsName ? `Tailscale MagicDNS: ${peer.dnsName}` : 'Tailscale peer',
        defaultMode: 'desktop',
      })) as AddressBookEntry;
      state.addressBook.push(saved);
      showToast(`Saved ${peer.hostname} to Address Book`, 'success');
      render();
    });
  });
  root.querySelector('#btn-copy-id')?.addEventListener('click', () => {
    void window.opendesk.copyText(id.numericId);
    showToast(`Copied ID ${formatId(id.numericId)}`, 'success');
  });
  root.querySelector('#btn-copy-fp')?.addEventListener('click', () => {
    void window.opendesk.copyText(id.fingerprint);
    showToast('Copied Ed25519 SHA-256 fingerprint', 'success');
  });

  root.querySelector('#btn-wol')?.addEventListener('click', async () => {
    const mac = (root.querySelector('#wol-mac') as HTMLInputElement).value.trim();
    if (!mac) return showToast('Enter a MAC address (e.g. AA:BB:CC:DD:EE:FF)', 'error');
    try {
      await window.opendesk.sendWol(mac);
      showToast(`Sent Wake-on-LAN Magic Packet to ${mac}`, 'success');
    } catch (err) {
      showToast((err as Error).message, 'error');
    }
  });

  root.querySelectorAll<HTMLButtonElement>('.lan-connect').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const summary = (await window.opendesk.connect({
          host: btn.dataset.host!,
          port: Number(btn.dataset.port),
          mode: btn.dataset.mode as SessionMode,
          expectedFingerprint: btn.dataset.fp || undefined,
        })) as ActiveSessionSummary;
        openSessionTab(summary);
      } catch (err) {
        showToast((err as Error).message, 'error');
      }
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.lan-save').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const peer = JSON.parse(btn.dataset.peer!) as DiscoveredPeer;
      const saved = (await window.opendesk.upsertAddressBook({
        name: peer.hostname,
        host: peer.ip,
        port: peer.port,
        useRelay: false,
        numericId: peer.numericId,
        alias: peer.alias,
        fingerprint: peer.fingerprint,
        tags: ['lan', peer.os],
        favorite: false,
        notes: 'Discovered on LAN',
        defaultMode: 'desktop',
      })) as AddressBookEntry;
      state.addressBook.push(saved);
      showToast(`Saved ${peer.hostname} to Address Book`, 'success');
      render();
    });
  });

  root.querySelector('#ab-search')?.addEventListener('input', (e) => {
    state.searchQuery = (e.target as HTMLInputElement).value;
    render();
  });

  root.querySelector('#ab-tag')?.addEventListener('change', (e) => {
    state.tagFilter = (e.target as HTMLSelectElement).value;
    render();
  });

  root.querySelector('#ab-add')?.addEventListener('click', () => openAddDeviceModal());

  root.querySelector('#ab-probe-all')?.addEventListener('click', async () => {
    for (const d of state.addressBook) {
      if (d.useRelay) continue;
      state.probeStatus.set(d.id, 'checking');
      render();
      const online = (await window.opendesk.probePeer(d.host, d.port)) as boolean;
      state.probeStatus.set(d.id, online ? 'online' : 'offline');
      render();
    }
  });

  root.querySelectorAll<HTMLButtonElement>('.ab-conn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const entry = state.addressBook.find((x) => x.id === btn.dataset.id);
      if (!entry) return;
      try {
        const summary = (await window.opendesk.connect({
          host: entry.host,
          port: entry.port,
          useRelay: entry.useRelay,
          targetId: entry.useRelay ? entry.numericId || entry.host : undefined,
          mode: btn.dataset.mode as SessionMode,
          expectedFingerprint: entry.fingerprint || undefined,
        })) as ActiveSessionSummary;
        openSessionTab(summary);
      } catch (err) {
        showToast((err as Error).message, 'error');
      }
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.ab-wol').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await window.opendesk.sendWol(btn.dataset.mac!);
      showToast(`Sent WoL to ${btn.dataset.mac}`, 'success');
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.ab-shortcut').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const entry = state.addressBook.find((x) => x.id === btn.dataset.id);
      if (!entry) return;
      const res = (await window.opendesk.createShortcutFile({
        version: 1,
        name: entry.name,
        host: entry.host,
        port: entry.port,
        useRelay: entry.useRelay,
        targetId: entry.numericId,
        mode: entry.defaultMode,
        expectedFingerprint: entry.fingerprint,
      })) as { saved: boolean; filePath?: string };
      if (res.saved) showToast(`Saved shortcut: ${res.filePath}`, 'success');
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.ab-del').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.addressBook = (await window.opendesk.deleteAddressBook(btn.dataset.id!)) as AddressBookEntry[];
      render();
    });
  });
}

function openSessionTab(summary: ActiveSessionSummary): void {
  let ui = state.sessions.get(summary.sessionId);
  if (!ui) {
    ui = createSessionUi(summary);
    state.sessions.set(summary.sessionId, ui);
    if (summary.mode === 'file-transfer') {
      void loadLocalFiles(ui, '', render);
      void window.opendesk.requestRemoteFiles(summary.sessionId, '');
    }
  } else {
    ui.summary = summary;
  }
  if (!state.popoutSessionId) {
    state.activeTab = `session:${summary.sessionId}`;
  }
  render();
}

// --- Modals ---

function closeModal(): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.add('hidden');
  backdrop.innerHTML = '';
}

function showConsentModal(req: IncomingConsentRequest): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  backdrop.innerHTML = `
    <div class="modal-card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0;">Incoming OpenDesk Connection Request</h3>
        <span class="status-pill ${req.trusted ? 'status-ok' : 'status-warn'}">${req.trusted ? 'Trusted Key' : 'First-Time Peer'}</span>
      </div>
      <div class="kv-list" style="margin-top:0;">
        <div class="kv-row"><span>Requester</span><strong>${escapeHtml(req.peerAlias)} (${escapeHtml(formatId(req.peerId))})</strong></div>
        <div class="kv-row"><span>Source Address</span><span class="mono">${escapeHtml(req.peerAddress)} (${escapeHtml(req.peerOs)})</span></div>
        <div class="kv-row"><span>Requested Mode</span><span class="tag">${escapeHtml(req.requestedMode)}</span></div>
        <div class="kv-row"><span>Ed25519 Fingerprint</span><span class="mono" style="font-size:11px;">${escapeHtml(shortFingerprint(req.peerFingerprint))}</span></div>
      </div>

      <div>
        <strong style="font-size:12px;">Session Permissions (Toggleable)</strong>
        <div class="cap-grid" style="margin-top:8px;">
          ${ALL_CAPABILITY_KEYS.map(
            (key) => `
            <label class="checkbox-row">
              <input type="checkbox" class="consent-cap" data-cap="${key}" ${req.capabilities[key] ? 'checked' : ''}/>
              ${CAPABILITY_LABELS[key]}
            </label>
          `
          ).join('')}
        </div>
      </div>

      <label class="checkbox-row">
        <input type="checkbox" id="consent-trust" ${req.trusted ? 'checked' : ''} />
        Pin this peer's Ed25519 public key in Trusted Keys (TOFU)
      </label>

      <div class="modal-actions">
        <button id="consent-reject" class="btn-danger">Dismiss / Reject</button>
        <button id="consent-accept" class="btn-ok">Accept Connection</button>
      </div>
    </div>
  `;

  backdrop.querySelector('#consent-reject')?.addEventListener('click', () => {
    void window.opendesk.resolveConsent(req.requestId, false);
    closeModal();
  });

  backdrop.querySelector('#consent-accept')?.addEventListener('click', () => {
    const caps: CapabilityFlags = { ...req.capabilities };
    backdrop.querySelectorAll<HTMLInputElement>('.consent-cap').forEach((cb) => {
      caps[cb.dataset.cap as keyof CapabilityFlags] = cb.checked;
    });
    const trust = (backdrop.querySelector('#consent-trust') as HTMLInputElement).checked;
    void window.opendesk.resolveConsent(req.requestId, true, caps, trust);
    closeModal();
  });
}

function showSwitchSidesModal(req: SwitchSidesConsentRequest): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  const becomingHost = req.proposedRole === 'host';
  backdrop.innerHTML = `
    <div class="modal-card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0;">Switch Sides Request</h3>
        <span class="status-pill ${becomingHost ? 'status-warn' : 'status-ok'}">
          ${becomingHost ? 'Remote Wants Control of THIS Desk' : 'Switch to Controlling Remote'}
        </span>
      </div>
      <p class="muted" style="margin:0;">
        ${
          becomingHost
            ? `<strong>${escapeHtml(req.peerAlias)}</strong> is requesting to reverse session roles so they can view and control <strong>your screen</strong>. Choose which permissions to grant before accepting.`
            : `<strong>${escapeHtml(req.peerAlias)}</strong> is offering to reverse session roles so you become the controller of their desk.`
        }
      </p>
      <div class="kv-list" style="margin-top:0;">
        <div class="kv-row"><span>Peer</span><strong>${escapeHtml(req.peerAlias)} (${escapeHtml(formatId(req.peerId))})</strong></div>
        <div class="kv-row"><span>Address</span><span class="mono">${escapeHtml(req.peerAddress)} (${escapeHtml(req.peerOs)})</span></div>
        <div class="kv-row"><span>Ed25519 Fingerprint</span><span class="mono" style="font-size:11px;">${escapeHtml(shortFingerprint(req.peerFingerprint))}</span></div>
      </div>

      ${
        becomingHost
          ? `<div>
              <strong style="font-size:12px;">Permissions to Grant (Live Toggleable)</strong>
              <div class="cap-grid" style="margin-top:8px;">
                ${ALL_CAPABILITY_KEYS.map(
                  (key) => `
                  <label class="checkbox-row">
                    <input type="checkbox" class="switch-cap" data-cap="${key}" ${req.capabilities[key] ? 'checked' : ''} />
                    ${CAPABILITY_LABELS[key]}
                  </label>
                `
                ).join('')}
              </div>
            </div>`
          : ''
      }

      <div class="modal-actions">
        <button id="switch-decline" class="btn-danger">Decline</button>
        <button id="switch-accept" class="btn-ok">Accept Switch Sides</button>
      </div>
    </div>
  `;

  backdrop.querySelector('#switch-decline')?.addEventListener('click', () => {
    void window.opendesk.resolveSwitchSides(req.requestId, false);
    closeModal();
  });

  backdrop.querySelector('#switch-accept')?.addEventListener('click', () => {
    let caps: CapabilityFlags | undefined;
    if (becomingHost) {
      caps = { ...req.capabilities };
      backdrop.querySelectorAll<HTMLInputElement>('.switch-cap').forEach((cb) => {
        caps![cb.dataset.cap as keyof CapabilityFlags] = cb.checked;
      });
    }
    void window.opendesk.resolveSwitchSides(req.requestId, true, caps);
    closeModal();
  });
}

function showOutgoingSwitchSidesModal(session: SessionUiState): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  const sid = session.summary.sessionId;
  const becomingHost = session.summary.role === 'controller';
  const defaultProfile =
    state.profiles.find((p) => p.id === (state.settings?.defaultProfileId ?? 'default')) ?? state.profiles[0];
  const initialCaps: CapabilityFlags = defaultProfile
    ? { ...defaultProfile.capabilities }
    : { ...session.summary.capabilities };

  backdrop.innerHTML = `
    <div class="modal-card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0;">Confirm Switch Sides</h3>
        <span class="status-pill ${becomingHost ? 'status-warn' : 'status-ok'}">
          ${becomingHost ? 'You Will Become Host (Sharing THIS Desk)' : 'Request Control of Remote Desk'}
        </span>
      </div>
      <p class="muted" style="margin:0;">
        ${
          becomingHost
            ? `You are about to offer <strong>${escapeHtml(session.summary.peerAlias)}</strong> access to <strong>your own screen</strong>. Choose the exact permissions to grant before sending the request.`
            : `Ask <strong>${escapeHtml(session.summary.peerAlias)}</strong> to switch roles so you control their screen instead (they must explicitly accept on their end).`
        }
      </p>
      ${
        becomingHost
          ? `<div>
              <strong style="font-size:12px;">Permissions to Grant Once Accepted</strong>
              <div class="cap-grid" style="margin-top:8px;">
                ${ALL_CAPABILITY_KEYS.map(
                  (key) => `
                  <label class="checkbox-row">
                    <input type="checkbox" class="out-switch-cap" data-cap="${key}" ${initialCaps[key] ? 'checked' : ''} />
                    ${CAPABILITY_LABELS[key]}
                  </label>
                `
                ).join('')}
              </div>
            </div>`
          : ''
      }
      <div class="modal-actions">
        <button id="out-switch-cancel" class="btn-ghost">Cancel</button>
        <button id="out-switch-send" class="${becomingHost ? 'btn-ok' : 'btn-primary'}">Send Switch Sides Request</button>
      </div>
    </div>
  `;

  backdrop.querySelector('#out-switch-cancel')?.addEventListener('click', () => closeModal());
  backdrop.querySelector('#out-switch-send')?.addEventListener('click', () => {
    let caps: CapabilityFlags | undefined;
    if (becomingHost) {
      caps = { ...initialCaps };
      backdrop.querySelectorAll<HTMLInputElement>('.out-switch-cap').forEach((cb) => {
        caps![cb.dataset.cap as keyof CapabilityFlags] = cb.checked;
      });
    }
    void window.opendesk.switchSides(sid, caps);
    showToast('Switch Sides request sent — waiting for peer approval…', 'info');
    closeModal();
  });
}

function openAddDeviceModal(): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  backdrop.innerHTML = `
    <div class="modal-card">
      <h3 style="margin:0;">Add Address Book Device</h3>
      <div class="form-grid">
        <div class="field"><label>Display Name</label><input id="dev-name" placeholder="Finance Workstation 01" /></div>
        <div class="field"><label>Host / IP / WireGuard IP / ID</label><input id="dev-host" class="mono" placeholder="10.8.0.12" /></div>
        <div class="field"><label>Port</label><input id="dev-port" type="number" value="47690" /></div>
        <div class="field"><label>MAC Address (for WoL)</label><input id="dev-mac" class="mono" placeholder="AA:BB:CC:DD:EE:FF" /></div>
        <div class="field"><label>Tags (comma separated)</label><input id="dev-tags" placeholder="prod, windows, wireguard" /></div>
        <div class="field"><label>Pinned Ed25519 Fingerprint (optional)</label><input id="dev-fp" class="mono" placeholder="SHA-256 fingerprint" /></div>
      </div>
      <label class="checkbox-row"><input type="checkbox" id="dev-relay" /> Connect through configured Self-Hosted Relay</label>
      <label class="checkbox-row"><input type="checkbox" id="dev-fav" /> Mark as Favorite</label>
      <div class="modal-actions">
        <button id="dev-cancel">Cancel</button>
        <button id="dev-save" class="btn-primary">Save Device</button>
      </div>
    </div>
  `;

  backdrop.querySelector('#dev-cancel')?.addEventListener('click', closeModal);
  backdrop.querySelector('#dev-save')?.addEventListener('click', async () => {
    const val = (id: string) => (backdrop.querySelector(`#${id}`) as HTMLInputElement).value.trim();
    const chk = (id: string) => (backdrop.querySelector(`#${id}`) as HTMLInputElement).checked;
    const name = val('dev-name') || val('dev-host');
    const host = val('dev-host');
    if (!host) return showToast('Host or ID is required', 'error');

    const entry = (await window.opendesk.upsertAddressBook({
      name,
      host,
      port: Number(val('dev-port')) || 47690,
      useRelay: chk('dev-relay'),
      macAddress: val('dev-mac') || undefined,
      fingerprint: val('dev-fp') || undefined,
      tags: val('dev-tags')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      favorite: chk('dev-fav'),
      notes: '',
      defaultMode: 'desktop',
    })) as AddressBookEntry;

    state.addressBook.push(entry);
    closeModal();
    showToast(`Added "${entry.name}"`, 'success');
    render();
  });
}

function showPostSessionCommentModal(auditLogId: string, peerAlias: string): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  backdrop.innerHTML = `
    <div class="modal-card" style="max-width:440px;">
      <h3 style="margin:0;">Session Ended · ${escapeHtml(peerAlias)}</h3>
      <p class="muted" style="margin:0;">Optionally record a ticket ID, billing code, or compliance note in the local audit log.</p>
      <div class="field"><label>Session Notes</label><textarea id="post-note" rows="3" placeholder="e.g. Ticket #4821 — updated printer spooler"></textarea></div>
      <div class="field"><label>Tags (comma separated)</label><input id="post-tags" placeholder="support, maintenance" /></div>
      <div class="modal-actions">
        <button id="post-skip">Skip</button>
        <button id="post-save" class="btn-primary">Save Note</button>
      </div>
    </div>
  `;
  backdrop.querySelector('#post-skip')?.addEventListener('click', closeModal);
  backdrop.querySelector('#post-save')?.addEventListener('click', async () => {
    const comment = (backdrop.querySelector('#post-note') as HTMLTextAreaElement).value.trim();
    const tags = (backdrop.querySelector('#post-tags') as HTMLInputElement).value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    await window.opendesk.saveSessionComment(auditLogId, comment, tags);
    closeModal();
    showToast('Audit note saved', 'success');
  });
}

function render(): void {
  renderTabs();
  const root = document.getElementById('workspace-root')!;

  if (state.activeTab === 'dashboard') {
    renderDashboard(root);
    return;
  }
  if (state.activeTab === 'recordings') {
    renderRecordingsView(root, state, render);
    return;
  }
  if (state.activeTab === 'settings') {
    renderSettingsView(root, state, render, applyTheme);
    return;
  }
  if (state.activeTab.startsWith('session:')) {
    const sid = state.activeTab.slice('session:'.length);
    const session = state.sessions.get(sid);
    if (session) {
      renderSessionView(root, session, state, render, showOutgoingSwitchSidesModal);
      return;
    }
    state.activeTab = 'dashboard';
    renderDashboard(root);
  }
}

function subscribeIpcEvents(): void {
  window.opendesk.on('opendesk:lan-peers', (peers: unknown) => {
    state.discoveredPeers = peers as DiscoveredPeer[];
    if (state.activeTab === 'dashboard') render();
  });

  window.opendesk.on('opendesk:tailscale-status', (snap: unknown) => {
    state.tailscale = snap as TailscaleStatusSnapshot;
    renderTabs();
    if (state.activeTab === 'dashboard') render();
  });

  window.opendesk.on('opendesk:relay-status', (status: unknown) => {
    const st = status as { connected: boolean; host: string };
    state.relayConnected = st.connected;
    state.relayHost = st.host;
    renderTabs();
  });

  window.opendesk.on('opendesk:consent-request', (req: unknown) => {
    if (!state.popoutSessionId) {
      showConsentModal(req as IncomingConsentRequest);
    }
  });

  window.opendesk.on('opendesk:consent-expired', () => closeModal());

  window.opendesk.on('opendesk:switch-sides-request', (req: unknown) => {
    if (!state.popoutSessionId) {
      showSwitchSidesModal(req as SwitchSidesConsentRequest);
    }
  });

  window.opendesk.on('opendesk:switch-sides-expired', () => closeModal());

  window.opendesk.on('opendesk:switch-sides-declined', (payload: unknown) => {
    const p = payload as { sessionId: string; reason?: string };
    showToast(p.reason || 'Remote peer declined Switch Sides', 'info');
  });

  window.opendesk.on('opendesk:session-started', (summary: unknown) => {
    openSessionTab(summary as ActiveSessionSummary);
  });

  window.opendesk.on('opendesk:session-updated', (summary: unknown) => {
    const s = summary as ActiveSessionSummary;
    const ui = state.sessions.get(s.sessionId);
    if (ui) {
      ui.summary = s;
      if (state.activeTab === `session:${s.sessionId}`) render();
    }
  });

  window.opendesk.on('opendesk:session-ended', (payload: unknown) => {
    const p = payload as { sessionId: string; auditLogId: string; peerAlias: string; reason?: string };
    state.sessions.delete(p.sessionId);
    disposeSessionCanvases(p.sessionId);
    if (state.activeTab === `session:${p.sessionId}`) {
      state.activeTab = 'dashboard';
    }
    render();
    if (!state.popoutSessionId && p.auditLogId) {
      showPostSessionCommentModal(p.auditLogId, p.peerAlias);
    }
  });

  window.opendesk.on('opendesk:screen-frame', (payload: unknown) => {
    const p = payload as { sessionId: string; header: FrameHeader; bytes: Uint8Array };
    if (state.popoutSessionId) {
      if (p.sessionId !== state.popoutSessionId || p.header.displayIndex !== state.popoutDisplayIndex) {
        return;
      }
    }
    const ui = state.sessions.get(p.sessionId);
    if (!ui) return;
    if (!state.popoutSessionId && p.header.displayIndex !== ui.summary.activeDisplayIndex) {
      return;
    }
    drawIncomingScreenFrame(ui, p.header, p.bytes);
  });

  window.opendesk.on('opendesk:audio-chunk', (payload: unknown) => {
    const p = payload as { sessionId: string; header: AudioChunkHeader; bytes: Uint8Array };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      playAudioChunk(ui, p.header, p.bytes);
    }
  });

  window.opendesk.on('opendesk:chat-message', (payload: unknown) => {
    const p = payload as { sessionId: string; message: ChatMessage };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.chat.push(p.message);
      if (state.activeTab === `session:${p.sessionId}` && ui.drawer === 'chat') render();
    }
  });

  window.opendesk.on('opendesk:wb-stroke', (payload: unknown) => {
    const p = payload as { sessionId: string; stroke: WhiteboardStroke };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.strokes.push(p.stroke);
      redrawWhiteboard(ui);
    }
  });

  window.opendesk.on('opendesk:wb-clear', (payload: unknown) => {
    const p = payload as { sessionId: string };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.strokes = [];
      redrawWhiteboard(ui);
    }
  });

  window.opendesk.on('opendesk:wb-undo', (payload: unknown) => {
    const p = payload as { sessionId: string };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.strokes.pop();
      redrawWhiteboard(ui);
    }
  });

  window.opendesk.on('opendesk:sysinfo-response', (payload: unknown) => {
    const p = payload as { sessionId: string; info: SystemInfoSnapshot };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.sysInfo = p.info;
      if (state.activeTab === `session:${p.sessionId}` && ui.drawer === 'sysinfo') render();
    }
  });

  window.opendesk.on('opendesk:file-list-response', (payload: unknown) => {
    const p = payload as { sessionId: string; dirPath: string; entries: FileEntry[]; error?: string };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      if (p.error) showToast(`Remote directory error: ${p.error}`, 'error');
      ui.remoteDir = p.dirPath;
      ui.remoteEntries = p.entries;
      if (state.activeTab === `session:${p.sessionId}`) render();
    }
  });

  window.opendesk.on('opendesk:file-transfer-progress', (payload: unknown) => {
    const p = payload as {
      sessionId: string;
      transferId: string;
      fileName: string;
      direction: 'upload' | 'download';
      transferred: number;
      total: number;
      done: boolean;
    };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.transfers.set(p.transferId, p);
      if (p.done) {
        showToast(`${p.direction === 'upload' ? 'Uploaded' : 'Downloaded'} ${p.fileName}`, 'success');
        if (ui.drawer === 'files' || ui.summary.mode === 'file-transfer') {
          void loadLocalFiles(ui, ui.localDir, render);
          void window.opendesk.requestRemoteFiles(p.sessionId, ui.remoteDir);
        }
      } else if (state.activeTab === `session:${p.sessionId}` && ui.drawer === 'files') {
        render();
      }
    }
  });

  window.opendesk.on('opendesk:tunnels-updated', (payload: unknown) => {
    const p = payload as { sessionId: string; rules: TcpTunnelRule[] };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.tunnels = p.rules;
      if (state.activeTab === `session:${p.sessionId}` && ui.drawer === 'tunnels') render();
    }
  });

  window.opendesk.on('opendesk:term-output', (payload: unknown) => {
    const p = payload as { sessionId: string; data: string };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.terminalText += p.data;
      if (ui.terminalText.length > 60_000) ui.terminalText = ui.terminalText.slice(-60_000);
      const outEl = document.getElementById(`term-out-${p.sessionId}`);
      if (outEl) {
        outEl.innerHTML = renderAnsiToHtml(ui.terminalText);
        outEl.scrollTop = outEl.scrollHeight;
      }
    }
  });

  window.opendesk.on('opendesk:session-stats', (payload: unknown) => {
    const p = payload as SessionStatsUpdate;
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      ui.rttMs = p.rttMs;
      ui.transportMode = p.transportMode;
      ui.adaptiveBitrateKbps = p.adaptiveBitrateKbps;
      ui.summary.rttMs = p.rttMs;
      ui.summary.transportMode = p.transportMode;
      ui.summary.adaptiveBitrateKbps = p.adaptiveBitrateKbps;
      const fpsEl = document.getElementById(`fps-${p.sessionId}`);
      if (fpsEl) {
        fpsEl.textContent = formatTelemetryLabel(ui);
      }
    }
  });

  window.opendesk.on('opendesk:auto-connect', (payload: unknown) => {
    const p = payload as { req: ConnectRequest; fullscreen: boolean };
    void window.opendesk
      .connect(p.req)
      .then((summary) => openSessionTab(summary as ActiveSessionSummary))
      .catch((err) => showToast(`Auto-connect failed: ${(err as Error).message}`, 'error'));
  });
}

async function init(): Promise<void> {
  subscribeIpcEvents();
  const boot = (await window.opendesk.getBootstrap()) as {
    identity: AppState['identity'];
    settings: AppState['settings'];
    profiles: AppState['profiles'];
    aclRules: AppState['aclRules'];
    trustedPeers: AppState['trustedPeers'];
    addressBook: AppState['addressBook'];
    discoveredPeers: AppState['discoveredPeers'];
    tailscale: TailscaleStatusSnapshot | null;
    activeSessions: ActiveSessionSummary[];
    listenPort: number;
    localIps: string[];
    platform: AppState['platform'];
    version: string;
    secretStorageEncrypted?: boolean;
  };

  state.identity = boot.identity;
  state.settings = boot.settings;
  state.profiles = boot.profiles;
  state.aclRules = boot.aclRules;
  state.trustedPeers = boot.trustedPeers;
  state.addressBook = boot.addressBook;
  state.discoveredPeers = boot.discoveredPeers;
  state.tailscale = boot.tailscale;
  state.listenPort = boot.listenPort;
  state.localIps = boot.localIps;
  state.platform = boot.platform;
  state.version = boot.version;
  state.secretStorageEncrypted = Boolean(boot.secretStorageEncrypted);

  for (const s of boot.activeSessions) {
    state.sessions.set(s.sessionId, createSessionUi(s));
  }

  applyTheme();
  render();
}

void init();
