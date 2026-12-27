import {
  ActiveSessionSummary,
  AddressBookEntry,
  ALL_CAPABILITY_KEYS,
  AudioChunkHeader,
  AuditLogEntry,
  CapabilityFlags,
  ChatMessage,
  ConnectRequest,
  DiscoveredPeer,
  FileEntry,
  FrameHeader,
  HostDiagStats,
  IncomingConsentRequest,
  PermissionProfile,
  RecentConnectionEntry,
  RecordingMetadata,
  RemoteCursorShape,
  SessionDiagEntry,
  SessionMode,
  SessionStatsUpdate,
  SwitchSidesConsentRequest,
  SystemInfoSnapshot,
  TailscalePeer,
  TailscaleStatusSnapshot,
  TcpTunnelRule,
  UpdateStatus,
  WhiteboardStroke,
} from '../domain/types';
import { brandIcon, icon } from './icons';
import { AppState, CAPABILITY_LABELS, createInitialState, SessionUiState } from './state';
import {
  appendSessionDiag,
  applyRemoteDiagTelemetry,
  disposeSessionCanvases,
  drawIncomingScreenFrame,
  loadLocalFiles,
  playAudioChunk,
  recordTelemetrySample,
  redrawWhiteboard,
  renderSessionView,
  updateTelemetryDom,
} from './session-view';
import { renderSettingsView } from './settings-view';
import { renderRecordingsView } from './recordings-view';
import { renderAnsiToHtml } from './terminal-renderer';
import { escapeHtml, formatDuration, formatId, shortFingerprint, showToast } from './utils';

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
  // Default to AnyDesk-style 1:1 modifier mapping (Cmd = Win, Control = Ctrl).
  // Users can still opt in to Cmd <-> Ctrl swapping via Settings or the session Actions popover.
  const defaultSwapCmdCtrl = state.settings?.swapCmdCtrlAuto === true;

  return {
    summary,
    scalingMode: state.settings?.scalingMode ?? 'shrink',
    keyboardMode: state.settings?.keyboardMode ?? 'translate',
    swapCmdCtrl: defaultSwapCmdCtrl,
    autoAdaptResolution: state.settings?.autoAdaptResolution ?? false,
    qualityPreset: state.settings?.qualityPreset ?? 'balanced',
    targetFps: state.settings?.targetFps ?? 'auto',
    targetBitrateKbps: state.settings?.targetBitrateKbps ?? 'auto',
    transportPreference: state.settings?.transportPreference ?? 'auto',
    autoBitrate: (state.settings?.targetBitrateKbps ?? 'auto') === 'auto' ? state.settings?.autoBitrate !== false : false,
    codecMode: state.settings?.codecMode ?? 'auto',
    activeCodecLabel: '',
    remoteCursorShape: 'default',
    grayscale: state.settings?.grayscale ?? false,
    audioMuted: false,
    whiteboardEnabled: false,
    whiteboardTool: 'pen',
    whiteboardColor: '#7fa0c4',
    strokes: [],
    drawer: summary.mode === 'terminal' ? 'terminal' : 'none',
    toolbarCollapsed: false,
    toolbarPinned: true,
    toolbarPinnedFullscreen: false,
    isFullscreen: Boolean(document.fullscreenElement),
    openPopover: 'none',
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
    lastFrameRecvMs: 0,
    maxFrameGapMs: 0,
    decodeQueueSize: 0,
    rttMs: summary.rttMs ?? 0,
    transportMode: summary.transportMode ?? 'tcp',
    adaptiveBitrateKbps: summary.adaptiveBitrateKbps,
    rxBytesWindow: 0,
    rxBitrateKbps: 0,
    droppedVideoFrames: 0,
    lastSampleDroppedFrames: 0,
    socketQueueBytes: 0,
    congested: false,
    diagLogs: [
      {
        ts: Date.now(),
        side: 'local',
        level: 'info',
        category: 'session',
        message: `Session connected (${summary.role}) with ${summary.peerAlias || summary.peerId} over ${summary.transportMode || 'tcp'}`,
      },
    ],
    diagFilter: 'all',
    diagTab: 'graphs',
    diagExpanded: false,
    diagHistory: [],
    lastFpsDropLogMs: 0,
    lastRttWarnLogMs: 0,
    canvasWidth: 1280,
    canvasHeight: 720,
    streamWidth: summary.displays[summary.activeDisplayIndex]?.width ?? 0,
    streamHeight: summary.displays[summary.activeDisplayIndex]?.height ?? 0,
  };
}

function peerHasSavedAutoLogin(host: string, port: number, fingerprint?: string): boolean {
  const fpNorm = fingerprint ? fingerprint.replace(/:/g, '').toUpperCase() : '';
  return (
    state.recentConnections.some(
      (r) =>
        r.hasSavedPassword &&
        ((fpNorm && r.fingerprint.replace(/:/g, '').toUpperCase() === fpNorm) ||
          (r.host.toLowerCase() === host.toLowerCase() && r.port === port))
    ) ||
    state.addressBook.some(
      (a) =>
        a.hasSavedPassword &&
        ((fpNorm && (a.fingerprint || '').replace(/:/g, '').toUpperCase() === fpNorm) ||
          (a.host.toLowerCase() === host.toLowerCase() && a.port === port))
    )
  );
}

async function connectWithAutoLoginPrompt(req: ConnectRequest, peerDisplayName?: string): Promise<void> {
  try {
    showToast(`Connecting to ${peerDisplayName || req.host}…`, 'info');
    const summary = (await window.opendesk.connect(req)) as ActiveSessionSummary;
    openSessionTab(summary);
  } catch (err) {
    const msg = (err as Error).message || 'Connection failed';
    if (msg.includes('[BAD_PASSWORD]') || msg.includes('[SAVED_PASSWORD_INVALID]') || msg.includes('[TOTP_REQUIRED]')) {
      openAutoLoginModal({
        title: `Unattended Login · ${peerDisplayName || req.host}`,
        subtitle: msg.includes('[SAVED_PASSWORD_INVALID]')
          ? 'Your previously saved password was rejected by the remote host. Enter the updated password below.'
          : 'Enter the remote host’s unattended password (saved in your OS Keychain so future connections auto-login).',
        req,
        requireTotp: msg.includes('[TOTP_REQUIRED]'),
        connectAfterSave: true,
      });
      return;
    }
    showToast(msg, 'error');
  }
}

let sidebarDismissBound = false;

function syncSidebarDom(): void {
  const shellEl = document.getElementById('app-shell');
  const railEl = document.getElementById('app-rail');
  const toggleBtn = document.getElementById('btn-sidebar-toggle');
  if (shellEl) {
    shellEl.classList.toggle('shell--rail-open', state.sidebarOpen);
  }
  if (railEl) {
    railEl.classList.toggle('is-open', state.sidebarOpen);
    if (!state.sidebarOpen) {
      const active = document.activeElement as HTMLElement | null;
      if (active && railEl.contains(active)) active.blur();
    }
  }
  if (toggleBtn) {
    toggleBtn.classList.toggle('is-on', state.sidebarOpen);
    toggleBtn.setAttribute('aria-expanded', state.sidebarOpen ? 'true' : 'false');
    toggleBtn.title = state.sidebarOpen ? 'Close sidebar' : 'Open sidebar';
  }
}

function ensureSidebarDismissBehavior(): void {
  if (sidebarDismissBound) return;
  sidebarDismissBound = true;
  document.addEventListener('mousedown', (ev) => {
    if (!state.sidebarOpen) return;
    const shellEl = document.getElementById('app-shell');
    if (!shellEl || !shellEl.classList.contains('shell--session')) return;
    const target = ev.target as Node | null;
    const railEl = document.getElementById('app-rail');
    const toggleBtn = document.getElementById('btn-sidebar-toggle');
    if (target && ((railEl && railEl.contains(target)) || (toggleBtn && toggleBtn.contains(target)))) {
      return;
    }
    state.sidebarOpen = false;
    syncSidebarDom();
  });
}

function renderShellChrome(): void {
  const shellEl = document.getElementById('app-shell')!;
  const railEl = document.getElementById('app-rail')!;
  const topBar = document.getElementById('app-topbar')!;
  const topLeft = document.getElementById('topbar-left')!;
  const topRight = document.getElementById('topbar-right')!;
  ensureSidebarDismissBehavior();

  if (state.popoutSessionId) {
    shellEl.classList.add('shell--popout');
    shellEl.classList.remove('shell--session', 'shell--rail-open');
    topBar.classList.add('top--session');
    topLeft.innerHTML = `<span class="top__title">Monitor ${state.popoutDisplayIndex + 1} Popout</span>`;
    topRight.innerHTML = '';
    return;
  }

  shellEl.classList.remove('shell--popout');
  const inSession = state.activeTab.startsWith('session:');
  const activeSessionId = inSession ? state.activeTab.slice('session:'.length) : null;
  const activeSess = activeSessionId ? state.sessions.get(activeSessionId) : undefined;
  const inControllerDesktop = Boolean(
    activeSess && activeSess.summary.role === 'controller' && activeSess.summary.mode === 'desktop'
  );
  shellEl.classList.toggle('shell--session', inControllerDesktop);
  topBar.classList.toggle('top--session', inControllerDesktop);

  // Left Collapsible Navigation Rail (toggled via hamburger button beside session tabs)
  const navItems: Array<{ id: string; label: string; iconName: Parameters<typeof icon>[0] }> = [
    { id: 'dashboard', label: 'Overview', iconName: 'overview' },
    { id: 'history', label: 'History & Logins', iconName: 'history' },
    { id: 'recordings', label: 'Recordings', iconName: 'recordings' },
    { id: 'settings', label: 'Settings', iconName: 'settings' },
  ];

  const activeSessions = Array.from(state.sessions.values());

  railEl.innerHTML = `
    <div class="rail__top">
      <div class="mark">${brandIcon(32)}</div>
      <div class="rail__brand">
        <span class="rail__brand-title">OpenDesk</span>
        <span class="rail__brand-sub">v${escapeHtml(state.version)}</span>
      </div>
    </div>
    <nav class="rail__nav">
      ${navItems
        .map(
          (item) => `
        <button class="rail__btn ${state.activeTab === item.id ? 'is-on' : ''}" data-nav="${item.id}" title="${escapeHtml(item.label)}">
          <span class="rail__icon">${icon(item.iconName, 17)}</span>
          <span class="rail__label">${escapeHtml(item.label)}</span>
        </button>
      `
        )
        .join('')}
      ${
        activeSessions.length > 0
          ? `<div class="rail__section">Active Sessions</div>
             ${activeSessions
               .map((s) => {
                 const tabId = `session:${s.summary.sessionId}`;
                 const ic =
                   s.summary.mode === 'file-transfer'
                     ? 'folder'
                     : s.summary.mode === 'terminal'
                       ? 'terminal'
                       : 'desktop';
                 return `
                   <button class="rail__btn ${state.activeTab === tabId ? 'is-on' : ''}" data-nav="${escapeHtml(tabId)}" title="${escapeHtml(s.summary.peerAlias || s.summary.peerId)}">
                     <span class="rail__icon" style="color:var(--ok-bright)">${icon(ic, 16)}</span>
                     <span class="rail__label">${escapeHtml(s.summary.peerAlias || s.summary.peerId)}</span>
                   </button>
                 `;
               })
               .join('')}`
          : ''
      }
    </nav>
  `;

  railEl.querySelectorAll<HTMLButtonElement>('[data-nav]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = btn.dataset.nav!;
      state.activeTab = target;
      if (inControllerDesktop || target.startsWith('session:')) {
        state.sidebarOpen = false;
      }
      if (target === 'recordings') {
        state.recordings = (await window.opendesk.listRecordings()) as RecordingMetadata[];
      } else if (target === 'history') {
        state.auditLogs = (await window.opendesk.getAuditLogs()) as AuditLogEntry[];
        state.recentConnections = (await window.opendesk.getRecentConnections()) as RecentConnectionEntry[];
      }
      render();
    });
  });

  // Top Bar Left: Hamburger Toggle + Page Title + Live Session Switcher Pills
  const pageTitle =
    state.activeTab === 'dashboard'
      ? 'Overview'
      : state.activeTab === 'history'
        ? 'History & Auto-Logins'
        : state.activeTab === 'recordings'
          ? 'Session Recordings'
          : state.activeTab === 'settings'
            ? 'Settings'
            : '';

  topLeft.innerHTML = `
    <button
      id="btn-sidebar-toggle"
      class="iconbtn sidebar-toggle-btn ${state.sidebarOpen ? 'is-on' : ''}"
      title="${state.sidebarOpen ? 'Close sidebar' : 'Open sidebar'}"
      aria-label="Toggle sidebar"
      aria-expanded="${state.sidebarOpen ? 'true' : 'false'}"
    >${icon('menu', 16)}</button>
    ${pageTitle ? `<span class="top__title">${escapeHtml(pageTitle)}</span>` : ''}
    ${activeSessions
      .map((s) => {
        const tabId = `session:${s.summary.sessionId}`;
        const label = s.summary.peerAlias || s.summary.peerId;
        return `
          <button class="sess-tab ${state.activeTab === tabId ? 'is-on' : ''}" data-sesstab="${escapeHtml(tabId)}">
            <span class="tab-dot"></span>
            <span>${escapeHtml(label)}</span>
            <span class="tab-close" data-closesid="${escapeHtml(s.summary.sessionId)}" title="Disconnect">×</span>
          </button>
        `;
      })
      .join('')}
  `;

  const sidebarToggleBtn = document.getElementById('btn-sidebar-toggle');
  if (sidebarToggleBtn) {
    sidebarToggleBtn.addEventListener('click', () => {
      state.sidebarOpen = !state.sidebarOpen;
      syncSidebarDom();
      sidebarToggleBtn.blur();
    });
  }
  syncSidebarDom();

  topLeft.querySelectorAll<HTMLButtonElement>('[data-sesstab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeTab = btn.dataset.sesstab!;
      state.sidebarOpen = false;
      render();
    });
  });

  topLeft.querySelectorAll<HTMLElement>('[data-closesid]').forEach((x) => {
    x.addEventListener('click', (e) => {
      e.stopPropagation();
      void window.opendesk.disconnect(x.dataset.closesid!);
    });
  });

  // Top Bar Right: In-App Update Button + Tailscale / Relay + Listener Status
  const up = state.updateStatus;
  let updateHtml = '';
  if (up?.stage === 'downloading' || up?.stage === 'applying') {
    const pct = up.progressPercent != null ? ` ${up.progressPercent}%` : '';
    updateHtml = `
      <span class="refresh-wrap">
        <button class="btn-sm btn-primary" disabled>
          <span class="btnspin"></span>
          <span>${up.stage === 'applying' ? 'Applying…' : `Updating${pct}…`}</span>
        </button>
        <span class="loadbar"></span>
      </span>
    `;
  } else if (up?.stage === 'available' || state.rosettaDetected) {
    const label = state.rosettaDetected
      ? 'Switch to Native arm64'
      : `Update v${escapeHtml(up?.latestVersion || '')}`;
    updateHtml = `
      <button id="topbar-install-update" class="btn-sm btn-primary" title="${escapeHtml(up?.message || 'Apply update without reinstalling')}">
        ${icon('download', 13)}
        <span>${label}</span>
      </button>
    `;
  }

  let netBadge = `<span class="status-pill status-muted">Direct LAN</span>`;
  if (state.tailscale?.running && state.tailscale.selfIp) {
    netBadge = `<span class="status-pill status-ok" title="Connected to Tailscale Tailnet">Tailscale · ${escapeHtml(state.tailscale.selfIp)}</span>`;
  } else if (state.settings?.relay.enabled && state.settings.relay.host) {
    netBadge = state.relayConnected
      ? `<span class="status-pill status-ok">Relay · ${escapeHtml(state.relayHost)}</span>`
      : `<span class="status-pill status-warn">Relay Offline</span>`;
  }

  topRight.innerHTML = `
    ${updateHtml}
    ${netBadge}
    <span class="status-pill status-muted mono" title="TLS 1.3 Listener Port">TLS :${state.listenPort}</span>
  `;

  topRight.querySelector('#topbar-install-update')?.addEventListener('click', async () => {
    showToast('Downloading and applying update…', 'info');
    state.updateStatus = (await window.opendesk.installUpdate()) as UpdateStatus | null;
    renderShellChrome();
  });
}

function renderDashboard(root: HTMLElement): void {
  const id = state.identity;
  if (!id) {
    root.innerHTML = '<div class="dashboard"><div class="card"><span class="btnspin"></span> Initializing cryptographic identity…</div></div>';
    return;
  }

  const unattProfile = state.profiles.find((p) => p.id === 'unattended') || state.profiles[0];
  const unattActive = Boolean(unattProfile?.allowUnattended && unattProfile?.passwordHash);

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

  const recentSlice = state.recentConnections.slice(0, 6);

  root.innerHTML = `
    <div class="dashboard">
      <!-- Quick Connect Cockpit Bar -->
      <section class="connect-banner">
        <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:8px;min-width:0;">
          <strong style="font-family:var(--display);font-size:14.5px;letter-spacing:-0.015em;">Connect to Remote Desk</strong>
          <span class="muted" style="font-size:12px;min-width:0;">Tailscale / LAN IP (<code>100.x.y.z:47690</code>), <code>opendesk://</code> URI, or 9-digit ID via self-hosted relay</span>
        </div>
        <div class="connect-row">
          <input id="connect-target" class="connect-input" placeholder="100.97.146.81:47690  or  192.168.1.50  or  482910345" />
          <select id="connect-mode">
            <option value="desktop">Remote Desktop</option>
            <option value="file-transfer">File Transfer</option>
            <option value="terminal">Headless Shell</option>
          </select>
          <input id="connect-pass" type="password" placeholder="Unattended password (auto-saved)" style="width:215px;" />
          <input id="connect-totp" class="mono" placeholder="2FA" maxlength="6" style="width:78px;" />
          <label class="checkbox-row" style="font-size:12px;color:var(--muted);" title="Encrypts and saves password in OS Keychain for 1-click auto-login">
            <input type="checkbox" id="connect-remember" checked />
            Auto-login
          </label>
          <button id="btn-connect" class="btn-primary">Connect</button>
        </div>
      </section>

      <div class="dash-grid">
        <!-- Left Column: Local Desk Identity, Unattended Setup & WoL -->
        <div style="display:flex;flex-direction:column;gap:14px;">
          <section class="card">
            <div class="card-header">
              <h3 class="card-title">This Desk</h3>
              <span class="status-pill status-ok">Ed25519 · TLS 1.3</span>
            </div>
            <div class="id-display">${escapeHtml(formatId(id.numericId))}</div>
            <div style="display:flex;gap:6px;margin-bottom:10px;">
              <input id="alias-input" value="${escapeHtml(id.alias)}" style="flex:1;" title="Device Alias (name@namespace)" />
              <button id="btn-save-alias" class="btn-sm btn-ghost">Save</button>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              ${
                state.tailscale?.running && state.tailscale.selfIp
                  ? `<button id="btn-copy-ts" class="btn-sm btn-primary">${icon('copy', 12)} Copy Tailscale</button>`
                  : ''
              }
              <button id="btn-copy-ip" class="btn-sm ${state.tailscale?.running ? '' : 'btn-primary'}">${icon('copy', 12)} Copy IP:Port</button>
              <button id="btn-copy-id" class="btn-sm">${icon('copy', 12)} ID</button>
              <button id="btn-copy-fp" class="btn-sm" title="Copy Ed25519 SHA-256 Fingerprint">${icon('shield', 12)} Key</button>
            </div>
            <div class="kv-list">
              ${
                state.tailscale?.running && state.tailscale.selfIp
                  ? `<div class="kv-row"><span>Tailscale</span><span class="mono" style="color:var(--ok)">${escapeHtml(state.tailscale.selfIp)}:${state.listenPort}</span></div>`
                  : ''
              }
              <div class="kv-row"><span>LAN IP</span><span class="mono">${escapeHtml(state.localIps.map((ip) => `${ip}:${state.listenPort}`).join(', ') || `127.0.0.1:${state.listenPort}`)}</span></div>
              <div class="kv-row"><span>Fingerprint</span><span class="mono" title="${escapeHtml(id.fingerprint)}">${escapeHtml(shortFingerprint(id.fingerprint))}</span></div>
              <div class="kv-row"><span>2FA (TOTP)</span><span>${state.settings?.totp.enabled ? '<strong style="color:var(--ok)">Enabled</strong>' : 'Off'}</span></div>
              <div class="kv-row"><span>ACL</span><span>${state.settings?.aclEnabled ? '<strong style="color:var(--ok)">Enforced</strong>' : 'Open'}</span></div>
            </div>
          </section>

          <!-- Quick Incoming Unattended Access Card -->
          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Unattended Access (This Desk)</h3>
              <span class="status-pill ${unattActive ? 'status-ok' : 'status-muted'}">${unattActive ? 'Active' : 'Off'}</span>
            </div>
            <p class="muted" style="margin:0 0 10px;font-size:12px;">
              Set a password here to connect to this machine anytime without someone clicking Accept.
            </p>
            <div style="display:flex;gap:6px;">
              <input id="quick-unatt-pass" type="password" placeholder="${unattActive ? '•••••••• (new password)' : 'Set unattended password…'}" style="flex:1;" />
              <button id="btn-save-unatt" class="btn-sm btn-primary">${unattActive ? 'Update' : 'Enable'}</button>
              ${unattActive ? `<button id="btn-disable-unatt" class="btn-sm btn-danger" title="Disable unattended password access">Off</button>` : ''}
            </div>
          </section>

          <section class="card">
            <div class="card-header" style="margin-bottom:8px;">
              <h3 class="card-title">Wake-on-LAN</h3>
            </div>
            <div style="display:flex;gap:6px;">
              <input id="wol-mac" class="mono" placeholder="AA:BB:CC:DD:EE:FF" style="flex:1;" />
              <button id="btn-wol" class="btn-sm">Wake</button>
            </div>
          </section>
        </div>

        <!-- Right Column: Recent History, Tailscale Peers, LAN Peers & Address Book -->
        <div style="display:flex;flex-direction:column;gap:14px;">
          ${
            recentSlice.length > 0
              ? `<section class="card">
                  <div class="card-header">
                    <h3 class="card-title">Recent Connections (${state.recentConnections.length})</h3>
                    <div style="display:flex;gap:6px;">
                      <button id="btn-view-all-history" class="btn-sm">All History</button>
                    </div>
                  </div>
                  <div class="device-grid">
                    ${recentSlice
                      .map(
                        (r) => `
                      <div class="device-card">
                        <div class="device-top">
                          <span class="device-name">${escapeHtml(r.peerAlias || r.peerId)}</span>
                          <span style="display:inline-flex;gap:4px;align-items:center;">
                            ${r.hasSavedPassword ? `<span class="status-pill status-accent" title="Unattended password saved in Keychain">${icon('key', 10)} Auto</span>` : ''}
                            <span class="tag">${escapeHtml(r.os)}</span>
                          </span>
                        </div>
                        <div class="mono muted" style="font-size:11.5px;">
                          ${escapeHtml(r.host)}:${r.port}${r.useRelay ? ' · relay' : ''} · ${new Date(r.lastConnectedAt).toLocaleDateString()}
                        </div>
                        <div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;margin-top:2px;">
                          <button class="btn-sm btn-primary hist-conn" data-id="${escapeHtml(r.id)}" data-mode="desktop">Connect</button>
                          <button class="btn-sm hist-conn" data-id="${escapeHtml(r.id)}" data-mode="file-transfer">Files</button>
                          <button class="btn-sm hist-conn" data-id="${escapeHtml(r.id)}" data-mode="terminal">Shell</button>
                          <div style="flex:1;"></div>
                          <span class="device-actions-secondary" style="display:inline-flex;gap:4px;">
                            <button class="iconbtn ${r.hasSavedPassword ? 'is-on' : ''} hist-key" data-id="${escapeHtml(r.id)}" title="${r.hasSavedPassword ? 'Update or clear saved auto-login password' : 'Save unattended auto-login password'}">${icon('key', 13)}</button>
                            <button class="iconbtn hist-pin" data-id="${escapeHtml(r.id)}" title="Save to Address Book">${icon('plus', 13)}</button>
                            <button class="iconbtn hist-del" data-id="${escapeHtml(r.id)}" title="Remove from history">${icon('trash', 13)}</button>
                          </span>
                        </div>
                      </div>
                    `
                      )
                      .join('')}
                  </div>
                </section>`
              : ''
          }

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Tailscale / Tailnet Peers (${state.tailscale?.peers.length ?? 0})</h3>
              <div style="display:flex;gap:6px;align-items:center;">
                ${
                  state.tailscale?.running
                    ? `<button id="ts-acl-btn" class="btn-sm" title="Allow only Tailscale 100.64.0.0/10 peers in ACL">Tailscale-Only ACL</button>`
                    : ''
                }
                <span class="refresh-wrap">
                  <button id="ts-refresh-btn" class="btn-sm" ${state.tailscaleRefreshing ? 'disabled' : ''}>
                    ${state.tailscaleRefreshing ? '<span class="btnspin"></span>' : icon('refresh', 12)}
                    Refresh
                  </button>
                  ${state.tailscaleRefreshing ? '<span class="loadbar"></span>' : ''}
                </span>
              </div>
            </div>
            ${
              !state.tailscale?.installed
                ? '<div class="muted">Tailscale was not detected on this device. Install Tailscale on your Mac and Windows PC to auto-discover and connect across any network with zero port forwarding.</div>'
                : !state.tailscale.running
                  ? `<div class="muted">${escapeHtml(state.tailscale.diagnosticMessage || `Tailscale is installed (state: ${state.tailscale.backendState}). Connect Tailscale to see your Tailnet devices.`)}</div>`
                  : state.tailscale.peers.length === 0
                    ? '<div class="muted">Tailscale is connected, but no other peers were found in your Tailnet yet.</div>'
                    : `<div class="device-grid">
                        ${state.tailscale.peers
                          .map((p) => {
                            const hasAuto = peerHasSavedAutoLogin(p.ip, p.port);
                            return `
                              <div class="device-card">
                                <div class="device-top">
                                  <span class="device-name">${escapeHtml(p.hostname)}</span>
                                  <span style="display:inline-flex;gap:4px;align-items:center;">
                                    ${hasAuto ? `<span class="status-pill status-accent" title="Auto-Login saved">${icon('key', 10)} Auto</span>` : ''}
                                    <span class="status-pill ${p.openDeskReachable ? 'status-ok' : p.online ? 'status-warn' : 'status-muted'}">
                                      ${p.openDeskReachable ? 'OpenDesk Ready' : p.online ? 'Online' : 'Offline'} · ${escapeHtml(p.os)}
                                    </span>
                                  </span>
                                </div>
                                <div class="mono muted" style="font-size:11.5px;">${escapeHtml(p.ip)}:${p.port}${p.dnsName ? `<br/>${escapeHtml(p.dnsName)}` : ''}</div>
                                <div style="display:flex;gap:5px;margin-top:2px;flex-wrap:wrap;align-items:center;">
                                  <button class="btn-sm btn-primary ts-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-name="${escapeHtml(p.hostname)}" data-mode="desktop">Connect</button>
                                  <button class="btn-sm ts-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-name="${escapeHtml(p.hostname)}" data-mode="file-transfer">Files</button>
                                  <button class="btn-sm ts-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-name="${escapeHtml(p.hostname)}" data-mode="terminal">Shell</button>
                                  <div style="flex:1;"></div>
                                  <span class="device-actions-secondary" style="display:inline-flex;gap:4px;">
                                    <button class="iconbtn ${hasAuto ? 'is-on' : ''} ts-key" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-name="${escapeHtml(p.hostname)}" title="Configure Unattended Auto-Login">${icon('key', 13)}</button>
                                    <button class="iconbtn ts-save" data-peer="${escapeHtml(JSON.stringify(p))}" title="Save to Address Book">${icon('plus', 13)}</button>
                                  </span>
                                </div>
                              </div>
                            `;
                          })
                          .join('')}
                      </div>`
            }
          </section>

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Discovered on LAN (${state.discoveredPeers.length})</h3>
              <span class="muted" style="font-size:11.5px;">Direct subnet UDP discovery</span>
            </div>
            ${
              state.discoveredPeers.length === 0
                ? '<div class="muted">No other OpenDesk peers detected on the local broadcast subnet right now.</div>'
                : `<div class="device-grid">
                    ${state.discoveredPeers
                      .map((p) => {
                        const hasAuto = peerHasSavedAutoLogin(p.ip, p.port, p.fingerprint);
                        return `
                          <div class="device-card">
                            <div class="device-top">
                              <span class="device-name">${escapeHtml(p.hostname)}</span>
                              <span style="display:inline-flex;gap:4px;align-items:center;">
                                ${hasAuto ? `<span class="status-pill status-accent">${icon('key', 10)} Auto</span>` : ''}
                                <span class="status-pill status-ok">LAN · ${escapeHtml(p.os)}</span>
                              </span>
                            </div>
                            <div class="mono muted" style="font-size:11.5px;">${escapeHtml(p.ip)}:${p.port} · ${escapeHtml(formatId(p.numericId))}</div>
                            <div style="display:flex;gap:5px;margin-top:2px;align-items:center;">
                              <button class="btn-sm btn-primary lan-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-name="${escapeHtml(p.hostname)}" data-mode="desktop" data-fp="${escapeHtml(p.fingerprint)}">Connect</button>
                              <button class="btn-sm lan-connect" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-name="${escapeHtml(p.hostname)}" data-mode="file-transfer" data-fp="${escapeHtml(p.fingerprint)}">Files</button>
                              <div style="flex:1;"></div>
                              <span class="device-actions-secondary" style="display:inline-flex;gap:4px;">
                                <button class="iconbtn ${hasAuto ? 'is-on' : ''} lan-key" data-host="${escapeHtml(p.ip)}" data-port="${p.port}" data-fp="${escapeHtml(p.fingerprint)}" data-name="${escapeHtml(p.hostname)}" title="Configure Auto-Login">${icon('key', 13)}</button>
                                <button class="iconbtn lan-save" data-peer="${escapeHtml(JSON.stringify(p))}" title="Save to Address Book">${icon('plus', 13)}</button>
                              </span>
                            </div>
                          </div>
                        `;
                      })
                      .join('')}
                  </div>`
            }
          </section>

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">Address Book (${state.addressBook.length})</h3>
              <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                <input id="ab-search" placeholder="Search devices…" value="${escapeHtml(state.searchQuery)}" style="width:165px;padding:4px 8px;" />
                ${
                  allTags.length > 0
                    ? `<select id="ab-tag" style="padding:4px 8px;">
                         <option value="">All Tags</option>
                         ${allTags.map((t) => `<option value="${escapeHtml(t)}" ${state.tagFilter === t ? 'selected' : ''}>${escapeHtml(t)}</option>`).join('')}
                       </select>`
                    : ''
                }
                <span class="refresh-wrap">
                  <button id="ab-probe-all" class="btn-sm" ${state.probingAll ? 'disabled' : ''}>Probe</button>
                  ${state.probingAll ? '<span class="loadbar"></span>' : ''}
                </span>
                <button id="ab-add" class="btn-sm btn-primary">${icon('plus', 12)} Add Device</button>
              </div>
            </div>

            ${
              filteredBook.length === 0
                ? '<div class="muted">No saved devices yet. Pin peers from Tailscale, LAN, or History for 1-click auto-login access.</div>'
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
                            <span style="display:inline-flex;gap:4px;align-items:center;">
                              ${d.hasSavedPassword ? `<span class="status-pill status-accent" title="Auto-login password saved">${icon('key', 10)} Auto</span>` : ''}
                              ${badge}
                            </span>
                          </div>
                          <div class="mono muted" style="font-size:11.5px;">${escapeHtml(d.host)}:${d.port}${d.useRelay ? ' (Relay)' : ''}</div>
                          ${d.tags.length > 0 ? `<div class="tag-row">${d.tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join('')}</div>` : ''}
                          <div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;margin-top:2px;">
                            <button class="btn-sm btn-primary ab-conn" data-id="${escapeHtml(d.id)}" data-mode="desktop">Connect</button>
                            <button class="btn-sm ab-conn" data-id="${escapeHtml(d.id)}" data-mode="file-transfer">Files</button>
                            ${d.macAddress ? `<button class="btn-sm ab-wol" data-mac="${escapeHtml(d.macAddress)}">WoL</button>` : ''}
                            <div style="flex:1;"></div>
                            <span class="device-actions-secondary" style="display:inline-flex;gap:4px;">
                              <button class="iconbtn ${d.hasSavedPassword ? 'is-on' : ''} ab-key" data-id="${escapeHtml(d.id)}" title="Set or Clear Auto-Login Password">${icon('key', 13)}</button>
                              <button class="iconbtn ab-shortcut" data-id="${escapeHtml(d.id)}" title="Export .opendesk Shortcut">${icon('external', 13)}</button>
                              <button class="iconbtn ab-del" data-id="${escapeHtml(d.id)}" title="Delete">${icon('trash', 13)}</button>
                            </span>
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

  // Wire Dashboard Actions
  const doConnect = async () => {
    const target = (root.querySelector('#connect-target') as HTMLInputElement).value.trim();
    const mode = (root.querySelector('#connect-mode') as HTMLSelectElement).value as SessionMode;
    const pass = (root.querySelector('#connect-pass') as HTMLInputElement).value;
    const totp = (root.querySelector('#connect-totp') as HTMLInputElement).value.trim();
    const remember = (root.querySelector('#connect-remember') as HTMLInputElement).checked;
    if (!target) return showToast('Enter a target IP:port, hostname, or ID', 'error');

    showToast(`Connecting to ${target} over TLS 1.3…`, 'info');
    try {
      const summary = (await window.opendesk.connectTargetString(target, {
        mode,
        unattendedPassword: pass || undefined,
        rememberPassword: remember,
        totpCode: totp || undefined,
      })) as ActiveSessionSummary;
      openSessionTab(summary);
    } catch (err) {
      const msg = (err as Error).message || 'Connection failed';
      if (msg.includes('[BAD_PASSWORD]') || msg.includes('[SAVED_PASSWORD_INVALID]') || msg.includes('[TOTP_REQUIRED]')) {
        const hostPort = target.replace(/^opendesk:\/\//i, '').split(/[/?#]/)[0];
        const [hostPart, portPart] = hostPort.includes(':') && !/^\d{9}$/.test(hostPort)
          ? hostPort.split(':')
          : [hostPort, String(state.listenPort)];
        openAutoLoginModal({
          title: `Unattended Login · ${target}`,
          subtitle: msg.includes('[SAVED_PASSWORD_INVALID]')
            ? 'Your previously saved password was rejected by the remote host. Enter the updated password below.'
            : 'Enter the remote host’s unattended password (saved in your OS Keychain so future connections auto-login).',
          req: {
            host: hostPart,
            port: Number(portPart) || state.listenPort,
            mode,
            totpCode: totp || undefined,
          },
          requireTotp: msg.includes('[TOTP_REQUIRED]'),
          connectAfterSave: true,
        });
        return;
      }
      showToast(`Connection failed: ${msg}`, 'error');
    }
  };

  root.querySelector('#btn-connect')?.addEventListener('click', () => void doConnect());
  root.querySelector('#connect-target')?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') void doConnect();
  });

  root.querySelector('#btn-save-alias')?.addEventListener('click', async (ev) => {
    const btn = ev.currentTarget as HTMLButtonElement;
    const val = (root.querySelector('#alias-input') as HTMLInputElement).value.trim();
    if (!val) return;
    state.identity = (await window.opendesk.updateAlias(val)) as AppState['identity'];
    btn.textContent = 'Saved';
    showToast(`Updated alias to ${val}`, 'success');
  });

  // Quick Unattended Password Setup on This Machine
  root.querySelector('#btn-save-unatt')?.addEventListener('click', async () => {
    const pw = (root.querySelector('#quick-unatt-pass') as HTMLInputElement).value.trim();
    if (!pw && !unattActive) {
      return showToast('Enter an unattended password first', 'error');
    }
    state.profiles = (await window.opendesk.setQuickUnattendedPassword(pw, true)) as PermissionProfile[];
    showToast('Unattended access password saved and active', 'success');
    render();
  });

  root.querySelector('#btn-disable-unatt')?.addEventListener('click', async () => {
    state.profiles = (await window.opendesk.setQuickUnattendedPassword('', false)) as PermissionProfile[];
    showToast('Unattended password access disabled', 'info');
    render();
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
    if (!mac) return showToast('Enter a MAC address first', 'error');
    try {
      await window.opendesk.sendWol(mac);
      showToast(`Broadcast Wake-on-LAN packet to ${mac}`, 'success');
    } catch (err) {
      showToast((err as Error).message, 'error');
    }
  });

  // Recent History actions on Dashboard
  root.querySelector('#btn-view-all-history')?.addEventListener('click', async () => {
    state.activeTab = 'history';
    state.auditLogs = (await window.opendesk.getAuditLogs()) as AuditLogEntry[];
    render();
  });

  root.querySelectorAll<HTMLButtonElement>('.hist-conn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const rec = state.recentConnections.find((x) => x.id === btn.dataset.id);
      if (!rec) return;
      const pass = (root.querySelector('#connect-pass') as HTMLInputElement | null)?.value || '';
      const totp = (root.querySelector('#connect-totp') as HTMLInputElement | null)?.value.trim() || '';
      void connectWithAutoLoginPrompt(
        {
          host: rec.host,
          port: rec.port,
          useRelay: rec.useRelay,
          targetId: rec.useRelay ? rec.peerId : undefined,
          mode: btn.dataset.mode as SessionMode,
          expectedFingerprint: rec.fingerprint || undefined,
          unattendedPassword: pass || undefined,
          rememberPassword: true,
          totpCode: totp || undefined,
        },
        rec.peerAlias || rec.host
      );
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.hist-key').forEach((btn) => {
    btn.addEventListener('click', () => {
      const rec = state.recentConnections.find((x) => x.id === btn.dataset.id);
      if (!rec) return;
      openAutoLoginModal({
        title: `Auto-Login · ${rec.peerAlias || rec.host}`,
        subtitle: 'Save or clear the unattended password stored in your OS Keychain for this device.',
        req: {
          host: rec.host,
          port: rec.port,
          useRelay: rec.useRelay,
          targetId: rec.useRelay ? rec.peerId : undefined,
          mode: rec.mode,
          expectedFingerprint: rec.fingerprint || undefined,
        },
        hasExisting: Boolean(rec.hasSavedPassword),
        connectAfterSave: false,
      });
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.hist-pin').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const rec = state.recentConnections.find((x) => x.id === btn.dataset.id);
      if (!rec) return;
      const saved = (await window.opendesk.upsertAddressBook({
        name: rec.peerAlias || rec.host,
        host: rec.host,
        port: rec.port,
        useRelay: rec.useRelay,
        numericId: rec.peerId,
        alias: rec.peerAlias,
        fingerprint: rec.fingerprint,
        tags: ['recent', rec.os],
        favorite: true,
        notes: '',
        defaultMode: rec.mode,
      })) as AddressBookEntry;
      state.addressBook.push(saved);
      showToast(`Pinned ${saved.name} to Address Book`, 'success');
      render();
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.hist-del').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.recentConnections = (await window.opendesk.deleteRecentConnection(btn.dataset.id!)) as RecentConnectionEntry[];
      render();
    });
  });

  // Tailscale Peers actions
  root.querySelector('#ts-refresh-btn')?.addEventListener('click', async () => {
    state.tailscaleRefreshing = true;
    render();
    state.tailscale = (await window.opendesk.refreshTailscale()) as TailscaleStatusSnapshot | null;
    state.tailscaleRefreshing = false;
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
    btn.addEventListener('click', () => {
      const pass = (root.querySelector('#connect-pass') as HTMLInputElement | null)?.value || '';
      const totp = (root.querySelector('#connect-totp') as HTMLInputElement | null)?.value.trim() || '';
      void connectWithAutoLoginPrompt(
        {
          host: btn.dataset.host!,
          port: Number(btn.dataset.port),
          mode: btn.dataset.mode as SessionMode,
          unattendedPassword: pass || undefined,
          rememberPassword: true,
          totpCode: totp || undefined,
        },
        btn.dataset.name || btn.dataset.host
      );
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.ts-key').forEach((btn) => {
    btn.addEventListener('click', () => {
      const host = btn.dataset.host!;
      const port = Number(btn.dataset.port);
      const name = btn.dataset.name || host;
      openAutoLoginModal({
        title: `Auto-Login · ${name}`,
        subtitle: 'Store the unattended password in OS Keychain for instant 1-click Tailscale connections.',
        req: { host, port, mode: 'desktop' },
        hasExisting: peerHasSavedAutoLogin(host, port),
        connectAfterSave: false,
      });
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

  // LAN Peers actions
  root.querySelectorAll<HTMLButtonElement>('.lan-connect').forEach((btn) => {
    btn.addEventListener('click', () => {
      const pass = (root.querySelector('#connect-pass') as HTMLInputElement | null)?.value || '';
      const totp = (root.querySelector('#connect-totp') as HTMLInputElement | null)?.value.trim() || '';
      void connectWithAutoLoginPrompt(
        {
          host: btn.dataset.host!,
          port: Number(btn.dataset.port),
          mode: btn.dataset.mode as SessionMode,
          expectedFingerprint: btn.dataset.fp || undefined,
          unattendedPassword: pass || undefined,
          rememberPassword: true,
          totpCode: totp || undefined,
        },
        btn.dataset.name || btn.dataset.host
      );
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.lan-key').forEach((btn) => {
    btn.addEventListener('click', () => {
      const host = btn.dataset.host!;
      const port = Number(btn.dataset.port);
      const fp = btn.dataset.fp || undefined;
      openAutoLoginModal({
        title: `Auto-Login · ${btn.dataset.name || host}`,
        subtitle: 'Save unattended password in OS Keychain for 1-click LAN auto-login.',
        req: { host, port, mode: 'desktop', expectedFingerprint: fp },
        hasExisting: peerHasSavedAutoLogin(host, port, fp),
        connectAfterSave: false,
      });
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
        notes: '',
        defaultMode: 'desktop',
      })) as AddressBookEntry;
      state.addressBook.push(saved);
      showToast(`Saved ${peer.hostname} to Address Book`, 'success');
      render();
    });
  });

  // Address Book actions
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
    state.probingAll = true;
    render();
    for (const d of state.addressBook) {
      if (d.useRelay) continue;
      state.probeStatus.set(d.id, 'checking');
      render();
      const online = (await window.opendesk.probePeer(d.host, d.port)) as boolean;
      state.probeStatus.set(d.id, online ? 'online' : 'offline');
      render();
    }
    state.probingAll = false;
    render();
  });

  root.querySelectorAll<HTMLButtonElement>('.ab-conn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const entry = state.addressBook.find((x) => x.id === btn.dataset.id);
      if (!entry) return;
      void connectWithAutoLoginPrompt(
        {
          host: entry.host,
          port: entry.port,
          useRelay: entry.useRelay,
          targetId: entry.useRelay ? entry.numericId || entry.host : undefined,
          mode: btn.dataset.mode as SessionMode,
          expectedFingerprint: entry.fingerprint || undefined,
        },
        entry.name
      );
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.ab-key').forEach((btn) => {
    btn.addEventListener('click', () => {
      const entry = state.addressBook.find((x) => x.id === btn.dataset.id);
      if (!entry) return;
      openAutoLoginModal({
        title: `Auto-Login · ${entry.name}`,
        subtitle: 'Save or clear the encrypted unattended password for this Address Book device.',
        req: {
          host: entry.host,
          port: entry.port,
          useRelay: entry.useRelay,
          targetId: entry.useRelay ? entry.numericId || entry.host : undefined,
          mode: entry.defaultMode,
          expectedFingerprint: entry.fingerprint || undefined,
        },
        hasExisting: Boolean(entry.hasSavedPassword),
        connectAfterSave: false,
      });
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

function renderHistoryView(root: HTMLElement): void {
  root.innerHTML = `
    <div class="dashboard">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Recent Outgoing Connections & Auto-Logins (${state.recentConnections.length})</h3>
            <span class="muted" style="font-size:12px;">Passwords saved for auto-login are encrypted at rest with your OS Keychain (Windows DPAPI / macOS Keychain).</span>
          </div>
          ${
            state.recentConnections.length > 0
              ? `<button id="hist-clear-all" class="btn-sm btn-danger">${icon('trash', 12)} Clear History</button>`
              : ''
          }
        </div>
        <table class="data-table">
          <thead>
            <tr>
              <th>Remote Desk</th>
              <th>Endpoint</th>
              <th>OS</th>
              <th>Auto-Login</th>
              <th>Last Connected</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${
              state.recentConnections.length === 0
                ? '<tr><td colspan="6" class="muted">No outgoing connections recorded yet. Connect to any peer to populate history automatically.</td></tr>'
                : state.recentConnections
                    .map(
                      (r) => `
                  <tr>
                    <td>
                      <strong>${escapeHtml(r.peerAlias || r.peerId)}</strong>
                      <div class="mono muted" style="font-size:11px;">${escapeHtml(formatId(r.peerId))}</div>
                    </td>
                    <td class="mono">${escapeHtml(r.host)}:${r.port}${r.useRelay ? ' (Relay)' : ''}</td>
                    <td><span class="tag">${escapeHtml(r.os)}</span></td>
                    <td>
                      ${
                        r.hasSavedPassword
                          ? `<span class="status-pill status-accent">${icon('key', 10)} Keychain Saved</span>`
                          : `<span class="muted" style="font-size:12px;">Not saved</span>`
                      }
                    </td>
                    <td class="muted">${new Date(r.lastConnectedAt).toLocaleString()}</td>
                    <td>
                      <div style="display:flex;gap:5px;justify-content:flex-end;">
                        <button class="btn-sm btn-primary hrow-conn" data-id="${escapeHtml(r.id)}" data-mode="desktop">Connect</button>
                        <button class="btn-sm hrow-conn" data-id="${escapeHtml(r.id)}" data-mode="file-transfer">Files</button>
                        <button class="btn-sm hrow-conn" data-id="${escapeHtml(r.id)}" data-mode="terminal">Shell</button>
                        <button class="iconbtn ${r.hasSavedPassword ? 'is-on' : ''} hrow-key" data-id="${escapeHtml(r.id)}" title="Manage Auto-Login Password">${icon('key', 13)}</button>
                        <button class="iconbtn hrow-del" data-id="${escapeHtml(r.id)}" title="Remove">${icon('trash', 13)}</button>
                      </div>
                    </td>
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Session Audit Log (${state.auditLogs.length})</h3>
          <button id="hist-export-csv" class="btn-sm">${icon('download', 12)} Export CSV</button>
        </div>
        <table class="data-table">
          <thead><tr><th>Time</th><th>Direction</th><th>Peer</th><th>Mode</th><th>Duration</th><th>Status</th><th>Notes</th></tr></thead>
          <tbody>
            ${
              state.auditLogs.length === 0
                ? '<tr><td colspan="7" class="muted">No session audit entries yet.</td></tr>'
                : state.auditLogs
                    .slice(0, 80)
                    .map(
                      (a) => `
                  <tr>
                    <td class="muted">${new Date(a.startedAt).toLocaleString()}</td>
                    <td><span class="tag">${escapeHtml(a.direction)}</span></td>
                    <td><strong>${escapeHtml(a.peerAlias)}</strong><div class="mono muted" style="font-size:11px;">${escapeHtml(a.peerAddress)}</div></td>
                    <td>${escapeHtml(a.mode)}</td>
                    <td class="mono">${a.durationSec != null ? formatDuration(a.durationSec) : '—'}</td>
                    <td><span class="tag">${escapeHtml(a.status)}</span></td>
                    <td>${escapeHtml(a.comment || '')}</td>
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

  root.querySelector('#hist-clear-all')?.addEventListener('click', async () => {
    if (!window.confirm('Clear all recent connection history? (Saved Keychain passwords in Address Book remain intact.)')) return;
    state.recentConnections = (await window.opendesk.clearRecentConnections()) as RecentConnectionEntry[];
    render();
  });

  root.querySelector('#hist-export-csv')?.addEventListener('click', async () => {
    const res = (await window.opendesk.exportAuditCsv()) as { saved: boolean; filePath?: string };
    if (res.saved) showToast(`Exported CSV to ${res.filePath}`, 'success');
  });

  root.querySelectorAll<HTMLButtonElement>('.hrow-conn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const rec = state.recentConnections.find((x) => x.id === btn.dataset.id);
      if (!rec) return;
      void connectWithAutoLoginPrompt(
        {
          host: rec.host,
          port: rec.port,
          useRelay: rec.useRelay,
          targetId: rec.useRelay ? rec.peerId : undefined,
          mode: btn.dataset.mode as SessionMode,
          expectedFingerprint: rec.fingerprint || undefined,
        },
        rec.peerAlias || rec.host
      );
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.hrow-key').forEach((btn) => {
    btn.addEventListener('click', () => {
      const rec = state.recentConnections.find((x) => x.id === btn.dataset.id);
      if (!rec) return;
      openAutoLoginModal({
        title: `Auto-Login · ${rec.peerAlias || rec.host}`,
        subtitle: 'Update or remove the saved unattended password for this peer.',
        req: {
          host: rec.host,
          port: rec.port,
          useRelay: rec.useRelay,
          targetId: rec.useRelay ? rec.peerId : undefined,
          mode: rec.mode,
          expectedFingerprint: rec.fingerprint || undefined,
        },
        hasExisting: Boolean(rec.hasSavedPassword),
        connectAfterSave: false,
      });
    });
  });

  root.querySelectorAll<HTMLButtonElement>('.hrow-del').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.recentConnections = (await window.opendesk.deleteRecentConnection(btn.dataset.id!)) as RecentConnectionEntry[];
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
    if (summary.role === 'controller' && summary.mode === 'desktop') {
      state.sidebarOpen = false;
    }
  }
  render();
}

// --- Modals ---

function closeModal(): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.add('hidden');
  backdrop.innerHTML = '';
}

function openAutoLoginModal(opts: {
  title: string;
  subtitle: string;
  req: ConnectRequest;
  hasExisting?: boolean;
  requireTotp?: boolean;
  connectAfterSave: boolean;
}): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  backdrop.innerHTML = `
    <div class="modal-card" style="max-width:440px;">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0;">${escapeHtml(opts.title)}</h3>
        <span class="status-pill status-accent">${icon('key', 11)} Keychain</span>
      </div>
      <p class="muted" style="margin:0;">${escapeHtml(opts.subtitle)}</p>
      <div class="field">
        <label>Unattended Password</label>
        <input id="al-pass" type="password" placeholder="${opts.hasExisting ? '•••••••• (enter new password)' : 'Enter unattended password'}" autofocus />
      </div>
      ${
        opts.requireTotp
          ? `<div class="field">
               <label>6-Digit 2FA TOTP Code</label>
               <input id="al-totp" class="mono" maxlength="6" placeholder="123456" />
             </div>`
          : ''
      }
      <label class="checkbox-row">
        <input type="checkbox" id="al-remember" checked />
        Remember password in OS Keychain for 1-click auto-login
      </label>
      <div class="modal-actions">
        ${opts.hasExisting ? `<button id="al-forget" class="btn-danger" style="margin-right:auto;">Forget Saved</button>` : ''}
        <button id="al-cancel">Cancel</button>
        <button id="al-submit" class="btn-primary">${opts.connectAfterSave ? 'Connect' : 'Save Auto-Login'}</button>
      </div>
    </div>
  `;

  backdrop.querySelector('#al-cancel')?.addEventListener('click', closeModal);

  backdrop.querySelector('#al-forget')?.addEventListener('click', async () => {
    const res = (await window.opendesk.clearSavedPassword({
      fingerprint: opts.req.expectedFingerprint,
      host: opts.req.host,
      port: opts.req.port,
      targetId: opts.req.targetId,
    })) as { recentConnections: RecentConnectionEntry[]; addressBook: AddressBookEntry[] };
    state.recentConnections = res.recentConnections;
    state.addressBook = res.addressBook;
    closeModal();
    showToast('Removed saved auto-login password', 'info');
    render();
  });

  const submit = async () => {
    const pw = (backdrop.querySelector('#al-pass') as HTMLInputElement).value;
    const totp = (backdrop.querySelector('#al-totp') as HTMLInputElement | null)?.value.trim() || undefined;
    const remember = (backdrop.querySelector('#al-remember') as HTMLInputElement).checked;
    if (!pw.trim()) return showToast('Enter a password', 'error');

    if (opts.connectAfterSave) {
      closeModal();
      try {
        const summary = (await window.opendesk.connect({
          ...opts.req,
          unattendedPassword: pw,
          rememberPassword: remember,
          totpCode: totp,
        })) as ActiveSessionSummary;
        state.addressBook = (await window.opendesk.getBootstrap().then((b: unknown) => (b as { addressBook: AddressBookEntry[] }).addressBook));
        openSessionTab(summary);
      } catch (err) {
        showToast((err as Error).message, 'error');
      }
    } else {
      const res = (await window.opendesk.savePeerPassword(
        {
          fingerprint: opts.req.expectedFingerprint,
          host: opts.req.host,
          port: opts.req.port,
          targetId: opts.req.targetId,
        },
        pw
      )) as { recentConnections: RecentConnectionEntry[]; addressBook: AddressBookEntry[] };
      state.recentConnections = res.recentConnections;
      state.addressBook = res.addressBook;
      closeModal();
      showToast('Saved encrypted auto-login password in OS Keychain', 'success');
      render();
    }
  };

  backdrop.querySelector('#al-submit')?.addEventListener('click', () => void submit());
  backdrop.querySelector('#al-pass')?.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') void submit();
  });
}

function showConsentModal(req: IncomingConsentRequest): void {
  const backdrop = document.getElementById('modal-backdrop')!;
  backdrop.classList.remove('hidden');
  backdrop.innerHTML = `
    <div class="modal-card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0;">Incoming Connection Request</h3>
        <span class="status-pill ${req.trusted ? 'status-ok' : 'status-warn'}">${req.trusted ? 'Trusted Key' : 'First-Time Peer'}</span>
      </div>
      <div class="kv-list" style="margin-top:0;">
        <div class="kv-row"><span>Requester</span><strong>${escapeHtml(req.peerAlias)} (${escapeHtml(formatId(req.peerId))})</strong></div>
        <div class="kv-row"><span>Source</span><span class="mono">${escapeHtml(req.peerAddress)} (${escapeHtml(req.peerOs)})</span></div>
        <div class="kv-row"><span>Mode</span><span class="tag">${escapeHtml(req.requestedMode)}</span></div>
        <div class="kv-row"><span>Ed25519 Key</span><span class="mono" style="font-size:11px;">${escapeHtml(shortFingerprint(req.peerFingerprint))}</span></div>
      </div>

      <div>
        <span class="eyebrow">Session Permissions</span>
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

      <div style="display:flex;flex-direction:column;gap:6px;border-top:1px solid var(--line);padding-top:10px;">
        <label class="checkbox-row">
          <input type="checkbox" id="consent-trust" ${req.trusted ? 'checked' : ''} />
          Pin this peer's Ed25519 public key in Trusted Keys (TOFU)
        </label>
        <label class="checkbox-row">
          <input type="checkbox" id="consent-auto-unatt" />
          Always allow unattended auto-login from this Trusted Key (skip prompt next time)
        </label>
      </div>

      <div class="modal-actions">
        <button id="consent-reject" class="btn-danger">Decline</button>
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
    const autoAccept = (backdrop.querySelector('#consent-auto-unatt') as HTMLInputElement).checked;
    const trust = (backdrop.querySelector('#consent-trust') as HTMLInputElement).checked || autoAccept;
    void window.opendesk.resolveConsent(req.requestId, true, caps, trust, autoAccept);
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
          ${becomingHost ? 'Remote Wants Control of This Desk' : 'Switch to Controlling Remote'}
        </span>
      </div>
      <p class="muted" style="margin:0;">
        ${
          becomingHost
            ? `<strong>${escapeHtml(req.peerAlias)}</strong> is requesting to reverse session roles so they can view and control <strong>your screen</strong>.`
            : `<strong>${escapeHtml(req.peerAlias)}</strong> is offering to reverse session roles so you become the controller of their desk.`
        }
      </p>
      <div class="kv-list" style="margin-top:0;">
        <div class="kv-row"><span>Peer</span><strong>${escapeHtml(req.peerAlias)} (${escapeHtml(formatId(req.peerId))})</strong></div>
        <div class="kv-row"><span>Address</span><span class="mono">${escapeHtml(req.peerAddress)} (${escapeHtml(req.peerOs)})</span></div>
        <div class="kv-row"><span>Ed25519 Key</span><span class="mono" style="font-size:11px;">${escapeHtml(shortFingerprint(req.peerFingerprint))}</span></div>
      </div>

      ${
        becomingHost
          ? `<div>
              <span class="eyebrow">Permissions to Grant</span>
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
          ${becomingHost ? 'Share This Desk' : 'Request Control'}
        </span>
      </div>
      <p class="muted" style="margin:0;">
        ${
          becomingHost
            ? `Offer <strong>${escapeHtml(session.summary.peerAlias)}</strong> access to <strong>your own screen</strong> with the permissions below.`
            : `Ask <strong>${escapeHtml(session.summary.peerAlias)}</strong> to switch roles so you control their screen instead.`
        }
      </p>
      ${
        becomingHost
          ? `<div>
              <span class="eyebrow">Permissions to Grant</span>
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
        <button id="out-switch-cancel">Cancel</button>
        <button id="out-switch-send" class="${becomingHost ? 'btn-ok' : 'btn-primary'}">Send Request</button>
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
        <div class="field"><label>Display Name</label><input id="dev-name" placeholder="MacBook Pro / Office PC" /></div>
        <div class="field"><label>Host / Tailscale IP / ID</label><input id="dev-host" class="mono" placeholder="100.97.146.81" /></div>
        <div class="field"><label>Port</label><input id="dev-port" type="number" value="47690" /></div>
        <div class="field"><label>Unattended Auto-Login Password</label><input id="dev-pass" type="password" placeholder="Optional (Keychain encrypted)" /></div>
        <div class="field"><label>MAC Address (for WoL)</label><input id="dev-mac" class="mono" placeholder="AA:BB:CC:DD:EE:FF" /></div>
        <div class="field"><label>Tags (comma separated)</label><input id="dev-tags" placeholder="tailscale, prod, windows" /></div>
        <div class="field" style="grid-column:1 / -1;"><label>Pinned Ed25519 Fingerprint (optional)</label><input id="dev-fp" class="mono" placeholder="SHA-256 fingerprint" /></div>
      </div>
      <label class="checkbox-row"><input type="checkbox" id="dev-relay" /> Connect through configured Self-Hosted Relay</label>
      <label class="checkbox-row"><input type="checkbox" id="dev-fav" checked /> Mark as Favorite</label>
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
    const unattendedPassword = (backdrop.querySelector('#dev-pass') as HTMLInputElement).value;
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
      unattendedPassword: unattendedPassword || undefined,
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
      <p class="muted" style="margin:0;">Optionally record a session note or tag in the local audit log.</p>
      <div class="field"><label>Session Notes</label><textarea id="post-note" rows="2" placeholder="Optional note…"></textarea></div>
      <div class="field"><label>Tags (comma separated)</label><input id="post-tags" placeholder="support, maintenance" /></div>
      <div class="modal-actions">
        <button id="post-skip">Dismiss</button>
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
  renderShellChrome();
  const root = document.getElementById('workspace-root')!;

  if (state.activeTab === 'dashboard') {
    renderDashboard(root);
    return;
  }
  if (state.activeTab === 'history') {
    renderHistoryView(root);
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

// Close open session popovers when clicking anywhere outside `.pop-anchor`
document.addEventListener('mousedown', (ev) => {
  if (!state.activeTab.startsWith('session:')) return;
  const sid = state.activeTab.slice('session:'.length);
  const sess = state.sessions.get(sid);
  if (!sess || sess.openPopover === 'none') return;
  const target = ev.target as HTMLElement | null;
  if (target && target.closest('.pop-anchor')) return;
  sess.openPopover = 'none';
  render();
});

function subscribeIpcEvents(): void {
  window.opendesk.on('opendesk:lan-peers', (peers: unknown) => {
    state.discoveredPeers = peers as DiscoveredPeer[];
    if (state.activeTab === 'dashboard') render();
  });

  window.opendesk.on('opendesk:tailscale-status', (snap: unknown) => {
    state.tailscale = snap as TailscaleStatusSnapshot;
    renderShellChrome();
    if (state.activeTab === 'dashboard') render();
  });

  window.opendesk.on('opendesk:history-updated', (recentList: unknown) => {
    state.recentConnections = recentList as RecentConnectionEntry[];
    if (state.activeTab === 'dashboard' || state.activeTab === 'history') render();
  });

  window.opendesk.on('opendesk:update-status', (st: unknown) => {
    state.updateStatus = st as UpdateStatus;
    if (state.updateStatus.rosettaDetected !== undefined) {
      state.rosettaDetected = state.updateStatus.rosettaDetected;
    }
    renderShellChrome();
    if (state.activeTab === 'settings' && state.settingsSubtab === 'general') {
      render();
    }
  });

  window.opendesk.on('opendesk:relay-status', (status: unknown) => {
    const st = status as { connected: boolean; host: string };
    state.relayConnected = st.connected;
    state.relayHost = st.host;
    renderShellChrome();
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
    if (state.popoutSessionId) return;
    const p = payload as { sessionId: string; header: AudioChunkHeader; bytes: Uint8Array };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      playAudioChunk(ui, p.header, p.bytes);
    }
  });

  window.opendesk.on('opendesk:cursor-shape', (payload: unknown) => {
    const p = payload as { sessionId: string; shape: RemoteCursorShape };
    const ui = state.sessions.get(p.sessionId);
    if (!ui) return;
    ui.remoteCursorShape = p.shape || 'default';
    const canvas = document.getElementById(`canvas-${p.sessionId}`) as HTMLCanvasElement | null;
    if (canvas) {
      canvas.style.cursor = ui.whiteboardEnabled ? 'crosshair' : ui.remoteCursorShape;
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
      ui.droppedVideoFrames = p.droppedVideoFrames;
      if (typeof p.socketQueueBytes === 'number') ui.socketQueueBytes = p.socketQueueBytes;
      if (typeof p.congested === 'boolean') ui.congested = p.congested;
      ui.summary.rttMs = p.rttMs;
      ui.summary.transportMode = p.transportMode;
      ui.summary.adaptiveBitrateKbps = p.adaptiveBitrateKbps;

      const now = performance.now();
      if (p.rttMs > 170 && now - ui.lastRttWarnLogMs >= 5000) {
        ui.lastRttWarnLogMs = now;
        appendSessionDiag(ui, {
          side: 'local',
          level: 'warn',
          category: 'network',
          message: `High network latency detected: RTT ${p.rttMs} ms (${p.transportMode.toUpperCase()})`,
        });
      }
      recordTelemetrySample(ui);
      updateTelemetryDom(ui);
    }
  });

  window.opendesk.on('opendesk:diag-telemetry', (payload: unknown) => {
    const p = payload as {
      sessionId: string;
      hostStats?: HostDiagStats;
      events?: SessionDiagEntry[];
    };
    const ui = state.sessions.get(p.sessionId);
    if (ui) {
      applyRemoteDiagTelemetry(ui, p.hostStats, p.events);
    }
  });

  window.opendesk.on('opendesk:auto-connect', (payload: unknown) => {
    const p = payload as { req: ConnectRequest; fullscreen: boolean };
    void connectWithAutoLoginPrompt(p.req);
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
    recentConnections?: RecentConnectionEntry[];
    discoveredPeers: AppState['discoveredPeers'];
    tailscale: TailscaleStatusSnapshot | null;
    activeSessions: ActiveSessionSummary[];
    listenPort: number;
    localIps: string[];
    platform: AppState['platform'];
    version: string;
    rosettaDetected?: boolean;
    updateStatus?: UpdateStatus | null;
    secretStorageEncrypted?: boolean;
  };

  state.identity = boot.identity;
  state.settings = boot.settings;
  state.profiles = boot.profiles;
  state.aclRules = boot.aclRules;
  state.trustedPeers = boot.trustedPeers;
  state.addressBook = boot.addressBook;
  state.recentConnections = boot.recentConnections ?? [];
  state.discoveredPeers = boot.discoveredPeers;
  state.tailscale = boot.tailscale;
  state.listenPort = boot.listenPort;
  state.localIps = boot.localIps;
  state.platform = boot.platform;
  state.version = boot.version;
  state.rosettaDetected = Boolean(boot.rosettaDetected);
  state.updateStatus = boot.updateStatus ?? null;
  state.secretStorageEncrypted = Boolean(boot.secretStorageEncrypted);

  for (const s of boot.activeSessions) {
    state.sessions.set(s.sessionId, createSessionUi(s));
  }

  applyTheme();
  render();
}

void init();
