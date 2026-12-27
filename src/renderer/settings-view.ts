import {
  ALL_CAPABILITY_KEYS,
  AuditLogEntry,
  CapabilityFlags,
  CodecMode,
  PermissionProfile,
  TargetBitrateKbps,
  TransportPreference,
  UpdateStatus,
} from '../domain/types';
import { normalizeTargetBitrateKbps, normalizeTransportPreference } from '../domain/network-adapt';
import { icon } from './icons';
import { AppState, CAPABILITY_LABELS } from './state';
import { escapeHtml, formatDuration, shortFingerprint, showToast } from './utils';

export function renderSettingsView(
  container: HTMLElement,
  state: AppState,
  rerender: () => void,
  applyTheme: () => void
): void {
  const settings = state.settings;
  if (!settings) return;

  const subtabs: Array<{ id: AppState['settingsSubtab']; label: string }> = [
    { id: 'general', label: 'General & Network' },
    { id: 'profiles', label: 'Permission Profiles' },
    { id: 'totp', label: 'Two-Factor Auth (2FA)' },
    { id: 'acl', label: 'Access Control (ACL)' },
    { id: 'trusted', label: 'Trusted Keys (TOFU)' },
    { id: 'deploy', label: 'Service & Fleet Deploy' },
    { id: 'audit', label: 'Audit Logs' },
  ];

  container.innerHTML = `
    <div class="settings-layout">
      <div class="settings-nav">
        ${subtabs
          .map(
            (t) =>
              `<button class="${state.settingsSubtab === t.id ? 'active' : ''}" data-subtab="${t.id}">${t.label}</button>`
          )
          .join('')}
      </div>
      <div id="settings-body" class="settings-content"></div>
    </div>
  `;

  container.querySelectorAll<HTMLButtonElement>('[data-subtab]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.settingsSubtab = btn.dataset.subtab as AppState['settingsSubtab'];
      if (state.settingsSubtab === 'audit') {
        state.auditLogs = (await window.opendesk.getAuditLogs()) as AuditLogEntry[];
      }
      rerender();
    });
  });

  const body = container.querySelector<HTMLElement>('#settings-body')!;

  if (state.settingsSubtab === 'general') {
    const up = state.updateStatus;
    const isBusyUpdate = up?.stage === 'checking' || up?.stage === 'downloading' || up?.stage === 'applying';
    const hasUpdate = up?.stage === 'available';

    body.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Software Updates & Architecture</h3>
            <div class="muted" style="font-size:12px;margin-top:2px;">
              OpenDesk v${escapeHtml(state.version)} · ${escapeHtml(state.platform)} ${state.rosettaDetected ? '· <strong style="color:var(--warn)">Intel x64 (Rosetta 2)</strong>' : '· Native'}
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <span class="refresh-wrap">
              <button id="set-check-updates" class="btn-sm" ${isBusyUpdate ? 'disabled' : ''}>
                ${up?.stage === 'checking' ? '<span class="btnspin"></span> Checking…' : icon('refresh', 13) + ' Check Updates'}
              </button>
              ${isBusyUpdate ? '<span class="loadbar"></span>' : ''}
            </span>
            ${
              hasUpdate || state.rosettaDetected
                ? `<button id="set-apply-update" class="btn-sm btn-primary" ${isBusyUpdate ? 'disabled' : ''}>
                     ${icon('download', 13)}
                     ${
                       state.rosettaDetected
                         ? 'Switch to Native Apple Silicon (arm64)'
                         : `Update Now to v${escapeHtml(up?.latestVersion || '')}`
                     }
                   </button>`
                : ''
            }
          </div>
        </div>
        <div class="muted" style="font-size:12.5px;">
          ${
            up?.stage === 'downloading'
              ? `Downloading update (${up.progressPercent ?? 0}%)…`
              : escapeHtml(
                  up?.message ||
                    'Updates apply on the fly without uninstalling or resetting your identity, history, or macOS permissions.'
                )
          }
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">General, Display & Post-Session Hardening</h3>
          <span class="status-pill ${state.secretStorageEncrypted ? 'status-ok' : 'status-muted'}" title="Ed25519 private key, TLS key, TOTP secret, saved auto-logins, and relay secret encryption status">
            ${state.secretStorageEncrypted ? icon('shield', 12) + ' Keychain Encrypted' : 'Key File 0600'}
          </span>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>Theme</label>
            <select id="set-theme">
              <option value="system" ${settings.theme === 'system' ? 'selected' : ''}>System Synced</option>
              <option value="dark" ${settings.theme === 'dark' ? 'selected' : ''}>Dark</option>
              <option value="light" ${settings.theme === 'light' ? 'selected' : ''}>Light</option>
            </select>
          </div>
          <div class="field">
            <label>Default Image Quality</label>
            <select id="set-quality">
              <option value="best" ${settings.qualityPreset === 'best' ? 'selected' : ''}>Best (High Bitrate / Sharp)</option>
              <option value="balanced" ${settings.qualityPreset === 'balanced' ? 'selected' : ''}>Balanced</option>
              <option value="fast" ${settings.qualityPreset === 'fast' ? 'selected' : ''}>Fast (Low Bandwidth)</option>
            </select>
          </div>
          <div class="field">
            <label>Default Target FPS</label>
            <select id="set-fps">
              <option value="auto" ${(settings.targetFps ?? 'auto') === 'auto' ? 'selected' : ''}>Auto (Adapt to Internet Speed)</option>
              <option value="15" ${settings.targetFps === 15 ? 'selected' : ''}>15 FPS (Power / Low Bandwidth)</option>
              <option value="24" ${settings.targetFps === 24 ? 'selected' : ''}>24 FPS (Smooth Office)</option>
              <option value="30" ${settings.targetFps === 30 ? 'selected' : ''}>30 FPS (Balanced)</option>
              <option value="60" ${settings.targetFps === 60 ? 'selected' : ''}>60 FPS (High Motion)</option>
            </select>
          </div>
          <div class="field">
            <label>Default Target Bitrate</label>
            <select id="set-bitrate">
              <option value="auto" ${(settings.targetBitrateKbps ?? 'auto') === 'auto' ? 'selected' : ''}>Auto (Adapt to Internet Speed)</option>
              <option value="1000" ${settings.targetBitrateKbps === 1000 ? 'selected' : ''}>1 Mbps (Low Bandwidth)</option>
              <option value="2000" ${settings.targetBitrateKbps === 2000 ? 'selected' : ''}>2 Mbps (Efficient)</option>
              <option value="3500" ${settings.targetBitrateKbps === 3500 ? 'selected' : ''}>3.5 Mbps (Balanced)</option>
              <option value="6000" ${settings.targetBitrateKbps === 6000 ? 'selected' : ''}>6 Mbps (Sharp)</option>
              <option value="10000" ${settings.targetBitrateKbps === 10000 ? 'selected' : ''}>10 Mbps (High Detail)</option>
              <option value="15000" ${settings.targetBitrateKbps === 15000 ? 'selected' : ''}>15 Mbps (Ultra / LAN)</option>
            </select>
          </div>
          <div class="field">
            <label>Default Connection Mode (Transport)</label>
            <select id="set-transport">
              <option value="auto" ${(settings.transportPreference ?? 'auto') === 'auto' ? 'selected' : ''}>Auto (UDP P2P with TCP Fallback)</option>
              <option value="udp-p2p" ${settings.transportPreference === 'udp-p2p' ? 'selected' : ''}>UDP P2P (Low Latency / No TCP Stalls)</option>
              <option value="tcp" ${settings.transportPreference === 'tcp' ? 'selected' : ''}>TCP (Reliable TLS Stream)</option>
            </select>
          </div>
          <div class="field">
            <label>Default Video Codec</label>
            <select id="set-codec">
              <option value="auto" ${(settings.codecMode ?? 'auto') === 'auto' ? 'selected' : ''}>Auto (Adapt to Internet Speed &amp; GPU)</option>
              <option value="h264-high" ${settings.codecMode === 'h264-high' ? 'selected' : ''}>H.264 High Profile (Sharp GPU Video)</option>
              <option value="hevc" ${settings.codecMode === 'hevc' ? 'selected' : ''}>HEVC / H.265 (Hardware if Supported)</option>
              <option value="av1" ${settings.codecMode === 'av1' ? 'selected' : ''}>AV1 (High Efficiency Compression)</option>
              <option value="h264" ${settings.codecMode === 'h264' ? 'selected' : ''}>H.264 Baseline (Max Compatibility)</option>
              <option value="vp9" ${settings.codecMode === 'vp9' ? 'selected' : ''}>VP9 (WebCodecs Video)</option>
              <option value="webp" ${settings.codecMode === 'webp' ? 'selected' : ''}>WebP Dirty-Rect (Text / Lossless)</option>
            </select>
          </div>
          <div class="field">
            <label>Default Keyboard Mode</label>
            <select id="set-kb">
              <option value="translate" ${settings.keyboardMode === 'translate' ? 'selected' : ''}>Translate (Auto Layout)</option>
              <option value="scancode" ${settings.keyboardMode === 'scancode' ? 'selected' : ''}>1:1 Physical Scancode</option>
            </select>
          </div>
          <div class="field">
            <label>Remote Print (PDF) Policy</label>
            <select id="set-print">
              <option value="prompt" ${settings.remotePrintPolicy === 'prompt' ? 'selected' : ''}>Always Prompt for Printer</option>
              <option value="auto" ${settings.remotePrintPolicy === 'auto' ? 'selected' : ''}>Auto-Print to Default Printer</option>
              <option value="save-pdf" ${settings.remotePrintPolicy === 'save-pdf' ? 'selected' : ''}>Save Received PDF</option>
              <option value="dismiss" ${settings.remotePrintPolicy === 'dismiss' ? 'selected' : ''}>Dismiss</option>
            </select>
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin-top:14px;">
          <label class="checkbox-row"><input type="checkbox" id="set-auto-bitrate" ${settings.autoBitrate !== false ? 'checked' : ''}/> Auto Bitrate (Adapt to Internet Speed)</label>
          <label class="checkbox-row"><input type="checkbox" id="set-lan" ${settings.lanDiscoveryEnabled ? 'checked' : ''}/> Enable UDP LAN Peer Discovery</label>
          <label class="checkbox-row"><input type="checkbox" id="set-border" ${settings.showSessionBorder ? 'checked' : ''}/> Show Active Session Screen Border</label>
          <label class="checkbox-row"><input type="checkbox" id="set-lock" ${settings.lockOnDisconnect ? 'checked' : ''}/> Lock Remote Account on Disconnect</label>
          <label class="checkbox-row"><input type="checkbox" id="set-rec-in" ${settings.autoRecordIncoming ? 'checked' : ''}/> Auto-Record Incoming Sessions</label>
          <label class="checkbox-row"><input type="checkbox" id="set-rec-out" ${settings.autoRecordOutgoing ? 'checked' : ''}/> Auto-Record Outgoing Sessions</label>
          <label class="checkbox-row"><input type="checkbox" id="set-audio" ${settings.audioCaptureEnabled ? 'checked' : ''}/> Enable System Audio Loopback (Opus)</label>
          <label class="checkbox-row"><input type="checkbox" id="set-swap-cmd" ${settings.swapCmdCtrlAuto === true ? 'checked' : ''}/> Swap Cmd ↔ Ctrl (off = AnyDesk 1:1: Cmd = Win, Control = Ctrl)</label>
          <label class="checkbox-row"><input type="checkbox" id="set-auto-res" ${settings.autoAdaptResolution ? 'checked' : ''}/> Auto-Adapt Remote Resolution to Viewport</label>
        </div>

        <div class="field" style="margin-top:14px;">
          <label>Host File Manager Allowed Folders / Root Jail (Optional — one absolute folder path per line; leave empty for full filesystem access)</label>
          <textarea id="set-fm-jail" rows="2" class="mono" placeholder="e.g. C:\\Users\\Public\\Dropzone&#10;D:\\SharedSupport">${escapeHtml((settings.fileManagerAllowedDirs ?? []).join('\n'))}</textarea>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h3 class="card-title">Direct TLS Listener, Proxy & Optional Self-Hosted Relay</h3></div>
        <div class="form-grid">
          <div class="field">
            <label>Direct Listen Port (TCP TLS 1.3)</label>
            <input id="set-port" type="number" value="${settings.listenPort}" />
          </div>
          <div class="field">
            <label>Bind Address</label>
            <input id="set-bind" value="${escapeHtml(settings.bindAddress)}" />
          </div>
        </div>

        <h4 style="margin:16px 0 8px;">Optional Self-Hosted Zero-Trust Relay (Your Own VPS)</h4>
        <label class="checkbox-row" style="margin-bottom:8px;">
          <input type="checkbox" id="set-relay-on" ${settings.relay.enabled ? 'checked' : ''}/>
          Connect to my self-hosted <code>opendesk-relay</code> server (enables 9-digit ID & @alias lookup across NAT)
        </label>
        <label class="checkbox-row" style="margin-bottom:8px;">
          <input type="checkbox" id="set-relay-tls" ${settings.relay.useTls ? 'checked' : ''}/>
          Encrypt relay control &amp; secret with outer TLS (requires <code>OPENDESK_RELAY_TLS_CERT</code>/<code>KEY</code> on relay)
        </label>
        <label class="checkbox-row" style="margin-bottom:8px;">
          <input type="checkbox" id="set-relay-strict" ${(settings.relay.rejectUnauthorized ?? true) ? 'checked' : ''}/>
          Strict CA Certificate Verification (uncheck only if using an unpinned self-signed cert)
        </label>
        <label class="checkbox-row" style="margin-bottom:10px;">
          <input type="checkbox" id="set-relay-udp" ${(settings.relay.udpHolePunch ?? true) ? 'checked' : ''}/>
          Enable P2P UDP NAT Hole-Punching on relay (direct E2EE UDP media/input, automatic TCP fallback)
        </label>
        <div class="form-grid">
          <div class="field"><label>Relay Host / IP</label><input id="set-relay-host" placeholder="relay.example.com" value="${escapeHtml(settings.relay.host)}"/></div>
          <div class="field"><label>Relay Port</label><input id="set-relay-port" type="number" value="${settings.relay.port}"/></div>
          <div class="field"><label>Shared Secret (Optional)</label><input id="set-relay-secret" type="password" value="${escapeHtml(settings.relay.sharedSecret || '')}"/></div>
          <div class="field"><label>Pinned Relay Cert SHA-256 (Optional)</label><input id="set-relay-pin" class="mono" placeholder="AA:BB:CC:… (logged on relay startup)" value="${escapeHtml(settings.relay.pinnedCertSha256 || '')}"/></div>
        </div>

        <h4 style="margin:16px 0 8px;">Outbound Proxy (HTTP CONNECT / SOCKS5)</h4>
        <div class="form-grid">
          <div class="field">
            <label>Proxy Mode</label>
            <select id="set-proxy-mode">
              <option value="none" ${settings.proxy.mode === 'none' ? 'selected' : ''}>Direct (No Proxy)</option>
              <option value="http" ${settings.proxy.mode === 'http' ? 'selected' : ''}>HTTP / HTTPS CONNECT</option>
              <option value="socks5" ${settings.proxy.mode === 'socks5' ? 'selected' : ''}>SOCKS5</option>
            </select>
          </div>
          <div class="field"><label>Proxy Host</label><input id="set-proxy-host" value="${escapeHtml(settings.proxy.host)}"/></div>
          <div class="field"><label>Proxy Port</label><input id="set-proxy-port" type="number" value="${settings.proxy.port}"/></div>
          <div class="field"><label>Username</label><input id="set-proxy-user" value="${escapeHtml(settings.proxy.username || '')}"/></div>
          <div class="field"><label>Password</label><input id="set-proxy-pass" type="password" value="${escapeHtml(settings.proxy.password || '')}"/></div>
        </div>

        <div style="margin-top:16px;display:flex;justify-content:flex-end;">
          <button id="save-general" class="btn-primary">Save Settings</button>
        </div>
      </div>
    `;

    body.querySelector('#set-check-updates')?.addEventListener('click', async () => {
      state.updateStatus = (await window.opendesk.checkForUpdates()) as UpdateStatus | null;
      rerender();
    });

    body.querySelector('#set-apply-update')?.addEventListener('click', async () => {
      showToast('Downloading and applying update…', 'info');
      state.updateStatus = (await window.opendesk.installUpdate()) as UpdateStatus | null;
      rerender();
    });

    body.querySelector('#save-general')?.addEventListener('click', async (ev) => {
      const saveBtn = ev.currentTarget as HTMLButtonElement;
      const val = (id: string) =>
        (body.querySelector(`#${id}`) as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement).value;
      const chk = (id: string) => (body.querySelector(`#${id}`) as HTMLInputElement).checked;
      const fmAllowed = val('set-fm-jail')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const rawFps = val('set-fps');
      const parsedFps: 'auto' | 15 | 24 | 30 | 60 =
        rawFps === 'auto' ? 'auto' : ((Number(rawFps) || 30) as 15 | 24 | 30 | 60);
      const parsedBitrate: TargetBitrateKbps = normalizeTargetBitrateKbps(val('set-bitrate'));
      const parsedTransport: TransportPreference = normalizeTransportPreference(val('set-transport'));
      state.settings = (await window.opendesk.updateSettings({
        theme: val('set-theme') as 'system' | 'dark' | 'light',
        qualityPreset: val('set-quality') as 'best' | 'balanced' | 'fast',
        targetFps: parsedFps,
        targetBitrateKbps: parsedBitrate,
        transportPreference: parsedTransport,
        autoBitrate: parsedBitrate === 'auto' ? chk('set-auto-bitrate') : false,
        codecMode: val('set-codec') as CodecMode,
        keyboardMode: val('set-kb') as 'translate' | 'scancode',
        swapCmdCtrlAuto: chk('set-swap-cmd'),
        autoAdaptResolution: chk('set-auto-res'),
        fileManagerAllowedDirs: fmAllowed,
        remotePrintPolicy: val('set-print') as 'auto' | 'prompt' | 'save-pdf' | 'dismiss',
        lanDiscoveryEnabled: chk('set-lan'),
        showSessionBorder: chk('set-border'),
        lockOnDisconnect: chk('set-lock'),
        autoRecordIncoming: chk('set-rec-in'),
        autoRecordOutgoing: chk('set-rec-out'),
        audioCaptureEnabled: chk('set-audio'),
        listenPort: Number(val('set-port')) || 47690,
        bindAddress: val('set-bind') || '0.0.0.0',
        relay: {
          enabled: chk('set-relay-on'),
          host: val('set-relay-host').trim(),
          port: Number(val('set-relay-port')) || 47691,
          useTls: chk('set-relay-tls'),
          rejectUnauthorized: chk('set-relay-strict'),
          pinnedCertSha256: val('set-relay-pin').trim(),
          udpHolePunch: chk('set-relay-udp'),
          sharedSecret: val('set-relay-secret'),
        },
        proxy: {
          mode: val('set-proxy-mode') as 'none' | 'http' | 'socks5',
          host: val('set-proxy-host').trim(),
          port: Number(val('set-proxy-port')) || 1080,
          username: val('set-proxy-user').trim() || undefined,
          password: val('set-proxy-pass') || undefined,
        },
      })) as AppState['settings'];
      applyTheme();
      saveBtn.textContent = 'Saved';
      showToast('Settings saved', 'success');
      setTimeout(() => rerender(), 550);
    });
  } else if (state.settingsSubtab === 'profiles') {
    body.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Permission Profiles & Unattended Access</h3>
          <button id="add-profile-btn" class="btn-sm btn-primary">+ New Custom Profile</button>
        </div>
        <p class="muted" style="margin-top:0;">Each profile controls 13 granular session capabilities and can optionally have its own salted/hashed unattended access password and TOTP 2FA requirement.</p>
        <div style="display:flex;flex-direction:column;gap:14px;">
          ${state.profiles
            .map(
              (p) => `
            <div class="device-card" data-profile-id="${escapeHtml(p.id)}">
              <div class="device-top">
                <div>
                  <strong>${escapeHtml(p.name)}</strong>
                  ${p.builtIn ? '<span class="tag" style="margin-left:6px;">Built-In</span>' : ''}
                  ${p.allowUnattended && p.passwordHash ? '<span class="status-pill status-ok" style="margin-left:6px;">Unattended Password Set</span>' : ''}
                </div>
                <div style="display:flex;gap:6px;">
                  <button class="btn-sm btn-primary prof-save" data-id="${escapeHtml(p.id)}">Save Profile</button>
                  ${!p.builtIn ? `<button class="btn-sm btn-danger prof-del" data-id="${escapeHtml(p.id)}">Delete</button>` : ''}
                </div>
              </div>
              <div class="form-grid" style="margin-top:6px;">
                <div class="field">
                  <label>Set / Change Unattended Password (scrypt hashed)</label>
                  <input class="prof-pass" type="password" placeholder="${p.passwordHash ? '•••••••• (leave blank to keep)' : 'Enter password to enable unattended access'}" />
                </div>
                <div class="field" style="justify-content:flex-end;">
                  <label class="checkbox-row"><input type="checkbox" class="prof-unatt" ${p.allowUnattended ? 'checked' : ''}/> Allow Unattended Login</label>
                  <label class="checkbox-row"><input type="checkbox" class="prof-totp" ${p.requireTotp ? 'checked' : ''}/> Require TOTP 2FA</label>
                </div>
              </div>
              <div class="cap-grid" style="margin-top:8px;">
                ${ALL_CAPABILITY_KEYS.map(
                  (key) => `
                  <label class="checkbox-row">
                    <input type="checkbox" class="prof-cap" data-cap="${key}" ${p.capabilities[key] ? 'checked' : ''}/>
                    ${CAPABILITY_LABELS[key]}
                  </label>
                `
                ).join('')}
              </div>
              <div class="field" style="margin-top:8px;">
                <label>Profile File Manager Allowed Folders (Optional root jail override, comma-separated)</label>
                <input class="prof-jail mono" placeholder="Leave blank to inherit global allowed folders" value="${escapeHtml((p.fileManagerAllowedDirs ?? []).join(', '))}" />
              </div>
            </div>
          `
            )
            .join('')}
        </div>
      </div>
    `;

    body.querySelector('#add-profile-btn')?.addEventListener('click', async () => {
      const name = window.prompt('Custom profile name (e.g., "Helpdesk Tier 1"):');
      if (!name?.trim()) return;
      const base = state.profiles[0];
      const created: PermissionProfile = {
        id: `custom-${Date.now()}`,
        name: name.trim(),
        builtIn: false,
        allowUnattended: false,
        requireTotp: false,
        capabilities: { ...base.capabilities },
      };
      state.profiles = (await window.opendesk.upsertProfile(created)) as PermissionProfile[];
      showToast(`Created profile "${created.name}"`, 'success');
      rerender();
    });

    body.querySelectorAll<HTMLButtonElement>('.prof-save').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.id!;
        const card = body.querySelector<HTMLElement>(`[data-profile-id="${id}"]`)!;
        const existing = state.profiles.find((x) => x.id === id)!;
        const caps: CapabilityFlags = { ...existing.capabilities };
        card.querySelectorAll<HTMLInputElement>('.prof-cap').forEach((cb) => {
          const k = cb.dataset.cap as keyof CapabilityFlags;
          caps[k] = cb.checked;
        });
        const newPass = card.querySelector<HTMLInputElement>('.prof-pass')?.value || '';
        const jailRaw = card.querySelector<HTMLInputElement>('.prof-jail')?.value || '';
        const fileManagerAllowedDirs = jailRaw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        const updated: PermissionProfile = {
          ...existing,
          allowUnattended: card.querySelector<HTMLInputElement>('.prof-unatt')?.checked ?? existing.allowUnattended,
          requireTotp: card.querySelector<HTMLInputElement>('.prof-totp')?.checked ?? existing.requireTotp,
          capabilities: caps,
          fileManagerAllowedDirs,
        };
        state.profiles = (await window.opendesk.upsertProfile(updated, newPass)) as PermissionProfile[];
        showToast(`Saved profile "${updated.name}"`, 'success');
        rerender();
      });
    });

    body.querySelectorAll<HTMLButtonElement>('.prof-del').forEach((btn) => {
      btn.addEventListener('click', async () => {
        state.profiles = (await window.opendesk.deleteProfile(btn.dataset.id!)) as PermissionProfile[];
        showToast('Profile deleted', 'info');
        rerender();
      });
    });
  } else if (state.settingsSubtab === 'totp') {
    body.innerHTML = `<div class="card"><div class="muted">Loading offline TOTP 2FA setup…</div></div>`;
    void window.opendesk.generateTotpSetup().then((setup: { enabled: boolean; secretBase32: string; uri: string; qrSvg: string }) => {
      body.innerHTML = `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">RFC 6238 Two-Factor Authentication (100% Offline)</h3>
            <span class="status-pill ${setup.enabled ? 'status-ok' : 'status-muted'}">${setup.enabled ? '2FA Enforced' : 'Disabled'}</span>
          </div>
          <p class="muted" style="margin-top:0;">Scan this locally generated QR code with any authenticator app (Aegis, Bitwarden, Google Authenticator, Apple Passwords). No cloud server is used.</p>
          <div style="display:flex;gap:20px;align-items:center;flex-wrap:wrap;">
            <div class="qr-box">${setup.qrSvg}</div>
            <div style="flex:1;min-width:240px;display:flex;flex-direction:column;gap:10px;">
              <div class="field">
                <label>Base32 Secret Key</label>
                <input class="mono" readonly value="${escapeHtml(setup.secretBase32)}" />
              </div>
              <div class="field">
                <label>Enter 6-digit verification code to ${setup.enabled ? 'confirm' : 'enable'}</label>
                <div style="display:flex;gap:8px;">
                  <input id="totp-code-in" class="mono" placeholder="123456" maxlength="6" style="width:140px;" />
                  ${
                    setup.enabled
                      ? '<button id="totp-disable" class="btn-danger">Disable 2FA</button>'
                      : '<button id="totp-enable" class="btn-primary">Verify & Enable 2FA</button>'
                  }
                </div>
              </div>
            </div>
          </div>
        </div>
      `;

      body.querySelector('#totp-enable')?.addEventListener('click', async () => {
        const code = (body.querySelector('#totp-code-in') as HTMLInputElement).value;
        const res = (await window.opendesk.verifyAndEnableTotp(code, true)) as { ok: boolean; error?: string };
        if (!res.ok) {
          showToast(res.error || 'Invalid TOTP code', 'error');
          return;
        }
        if (state.settings) state.settings.totp.enabled = true;
        showToast('Two-Factor Authentication enabled!', 'success');
        rerender();
      });

      body.querySelector('#totp-disable')?.addEventListener('click', async () => {
        await window.opendesk.verifyAndEnableTotp('', false);
        if (state.settings) state.settings.totp.enabled = false;
        showToast('Two-Factor Authentication disabled', 'info');
        rerender();
      });
    });
  } else if (state.settingsSubtab === 'acl') {
    body.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Access Control List (ACL) Allowlist / Denylist</h3>
          <label class="checkbox-row">
            <input type="checkbox" id="acl-enabled" ${settings.aclEnabled ? 'checked' : ''}/>
            Enforce ACL before session negotiation
          </label>
        </div>
        <p class="muted" style="margin-top:0;">Match peers by 9-digit Device ID (<code>450*</code>), Alias wildcard (<code>*@it-ops</code>), Ed25519 Fingerprint prefix, or IP/CIDR (<code>10.0.0.0/24</code>). Unauthorized peers are dropped immediately.</p>
        <div class="connect-row" style="margin-bottom:12px;">
          <input id="acl-label" placeholder="Label (e.g. WireGuard Subnet)" />
          <input id="acl-pattern" class="mono" placeholder="10.8.0.0/24 or *@acme or 482*" style="flex:1;" />
          <select id="acl-action">
            <option value="allow">Allow</option>
            <option value="deny">Deny</option>
          </select>
          <button id="acl-add" class="btn-primary">Add Rule</button>
        </div>
        <table class="data-table">
          <thead><tr><th>Label</th><th>Pattern</th><th>Action</th><th></th></tr></thead>
          <tbody>
            ${
              state.aclRules.length === 0
                ? '<tr><td colspan="4" class="muted">No ACL rules defined yet.</td></tr>'
                : state.aclRules
                    .map(
                      (r) => `
                  <tr>
                    <td>${escapeHtml(r.label)}</td>
                    <td class="mono">${escapeHtml(r.pattern)}</td>
                    <td><span class="status-pill ${r.action === 'allow' ? 'status-ok' : 'status-warn'}">${r.action.toUpperCase()}</span></td>
                    <td><button class="btn-sm btn-danger acl-del" data-id="${escapeHtml(r.id)}">Remove</button></td>
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    `;

    body.querySelector('#acl-enabled')?.addEventListener('change', async (ev) => {
      const enabled = (ev.target as HTMLInputElement).checked;
      state.settings = (await window.opendesk.updateSettings({ aclEnabled: enabled })) as AppState['settings'];
      showToast(enabled ? 'ACL enforcement enabled' : 'ACL enforcement disabled', 'info');
    });

    body.querySelector('#acl-add')?.addEventListener('click', async () => {
      const label = (body.querySelector('#acl-label') as HTMLInputElement).value.trim() || 'Rule';
      const pattern = (body.querySelector('#acl-pattern') as HTMLInputElement).value.trim();
      const action = (body.querySelector('#acl-action') as HTMLSelectElement).value as 'allow' | 'deny';
      if (!pattern) return showToast('Pattern is required', 'error');
      state.aclRules = (await window.opendesk.upsertAclRule({ label, pattern, action, enabled: true })) as AppState['aclRules'];
      showToast('ACL rule added', 'success');
      rerender();
    });

    body.querySelectorAll<HTMLButtonElement>('.acl-del').forEach((btn) => {
      btn.addEventListener('click', async () => {
        state.aclRules = (await window.opendesk.deleteAclRule(btn.dataset.id!)) as AppState['aclRules'];
        rerender();
      });
    });
  } else if (state.settingsSubtab === 'trusted') {
    body.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Trusted Peer Keys (TOFU / Auto-Login)</h3>
          <label class="checkbox-row">
            <input type="checkbox" id="req-trusted" ${settings.requireTrustedKey ? 'checked' : ''}/>
            Reject unknown keys automatically
          </label>
        </div>
        <p class="muted" style="margin-top:0;">Enable <strong>Unattended Auto-Accept</strong> on your own trusted laptops/workstations to connect immediately without entering a password or clicking Accept.</p>
        <table class="data-table">
          <thead><tr><th>Alias / ID</th><th>Ed25519 Fingerprint</th><th>Unattended Auto-Accept</th><th>Last Seen</th><th></th></tr></thead>
          <tbody>
            ${
              state.trustedPeers.length === 0
                ? '<tr><td colspan="5" class="muted">No pinned peer fingerprints yet. Peers are pinned on verified connection or consent approval.</td></tr>'
                : state.trustedPeers
                    .map(
                      (p) => `
                  <tr>
                    <td><strong>${escapeHtml(p.alias)}</strong><div class="mono muted">${escapeHtml(p.numericId)}</div></td>
                    <td class="mono" title="${escapeHtml(p.fingerprint)}">${escapeHtml(shortFingerprint(p.fingerprint))}</td>
                    <td>
                      <label class="checkbox-row">
                        <input type="checkbox" class="trusted-auto-cb" data-fp="${escapeHtml(p.fingerprint)}" ${p.autoAcceptUnattended ? 'checked' : ''} />
                        <span>${p.autoAcceptUnattended ? 'Auto-Accept On' : 'Prompt / Password'}</span>
                      </label>
                    </td>
                    <td class="muted">${new Date(p.lastSeen).toLocaleString()}</td>
                    <td><button class="btn-sm btn-danger revoke-fp" data-fp="${escapeHtml(p.fingerprint)}">Revoke</button></td>
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    `;

    body.querySelector('#req-trusted')?.addEventListener('change', async (ev) => {
      const checked = (ev.target as HTMLInputElement).checked;
      state.settings = (await window.opendesk.updateSettings({ requireTrustedKey: checked })) as AppState['settings'];
      showToast(checked ? 'Strict trusted-key mode enabled' : 'Strict trusted-key mode disabled', 'info');
    });

    body.querySelectorAll<HTMLInputElement>('.trusted-auto-cb').forEach((cb) => {
      cb.addEventListener('change', async () => {
        state.trustedPeers = (await window.opendesk.setTrustedAutoAccept(
          cb.dataset.fp!,
          cb.checked
        )) as AppState['trustedPeers'];
        showToast(
          cb.checked
            ? 'Enabled passwordless unattended auto-login for this key'
            : 'Disabled passwordless auto-accept for this key',
          'success'
        );
        rerender();
      });
    });

    body.querySelectorAll<HTMLButtonElement>('.revoke-fp').forEach((btn) => {
      btn.addEventListener('click', async () => {
        state.trustedPeers = (await window.opendesk.revokeTrustedPeer(btn.dataset.fp!)) as AppState['trustedPeers'];
        showToast('Peer key revoked', 'info');
        rerender();
      });
    });
  } else if (state.settingsSubtab === 'deploy') {
    body.innerHTML = `<div class="card"><div class="muted">Inspecting local OS service & deployment templates…</div></div>`;
    void window.opendesk.getServiceStatus().then((svc: { installed: boolean; running: boolean; mode: string; details: string }) => {
      body.innerHTML = `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Execution Mode & Privileged Service</h3>
            <span class="status-pill ${svc.running ? 'status-ok' : 'status-muted'}">${escapeHtml(svc.mode)}</span>
          </div>
          <p>${escapeHtml(svc.details)}</p>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button id="open-deploy-dir" class="btn-primary">Open Deployment Assets Folder</button>
            ${
              state.platform === 'win32'
                ? `<button id="win-svc-install" class="btn-ok">${svc.installed ? 'Reinstall' : 'Install'} Windows SYSTEM Service (UAC / Lock Screen)</button>
                   ${svc.installed ? '<button id="win-svc-uninstall" class="btn-danger">Uninstall Windows Service</button>' : ''}`
                : ''
            }
          </div>
          <div class="kv-list" style="margin-top:14px;">
            <div class="kv-row"><span>Windows Session-0 SYSTEM Service Host</span><code class="mono">deploy/windows/OpenDeskService.cs + install-service.ps1</code></div>
            <div class="kv-row"><span>Windows Group Policy Templates</span><code class="mono">deploy/windows/opendesk.admx &amp; .adml</code></div>
            <div class="kv-row"><span>macOS Pre-Login LaunchDaemon &amp; Agent</span><code class="mono">deploy/macos/com.opendesk.daemon.plist</code></div>
            <div class="kv-row"><span>macOS MDM Profile (TCC / PPPC)</span><code class="mono">deploy/macos/opendesk-mdm.mobileconfig</code></div>
            <div class="kv-row"><span>Self-Hosted Zero-Trust Relay + UDP STUN</span><code class="mono">npm run relay:start (dist/relay/server.js)</code></div>
            <div class="kv-row"><span>CLI Automation Examples</span><code class="mono">opendesk --get-id | --set-password &lt; pass.txt | --connect 10.0.0.5 --file-transfer</code></div>
          </div>
        </div>
      `;
      body.querySelector('#open-deploy-dir')?.addEventListener('click', () => {
        void window.opendesk.openDeployFolder();
      });
      body.querySelector('#win-svc-install')?.addEventListener('click', async () => {
        showToast('Requesting UAC elevation to install OpenDesk Session-0 SYSTEM Service…', 'info');
        const res = (await window.opendesk.runWindowsServiceAction('install')) as { ok: boolean; message: string };
        showToast(res.message, res.ok ? 'success' : 'error');
        rerender();
      });
      body.querySelector('#win-svc-uninstall')?.addEventListener('click', async () => {
        showToast('Requesting UAC elevation to remove OpenDesk Windows Service…', 'info');
        const res = (await window.opendesk.runWindowsServiceAction('uninstall')) as { ok: boolean; message: string };
        showToast(res.message, res.ok ? 'success' : 'error');
        rerender();
      });
    });
  } else if (state.settingsSubtab === 'audit') {
    body.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Session Audit Logs (${state.auditLogs.length})</h3>
          <button id="export-csv" class="btn-sm btn-primary">Export CSV</button>
        </div>
        <table class="data-table">
          <thead><tr><th>Time</th><th>Dir</th><th>Peer</th><th>Mode</th><th>Duration</th><th>Status</th><th>Notes</th></tr></thead>
          <tbody>
            ${
              state.auditLogs.length === 0
                ? '<tr><td colspan="7" class="muted">No session audit entries yet.</td></tr>'
                : state.auditLogs
                    .map(
                      (a) => `
                  <tr>
                    <td class="muted">${new Date(a.startedAt).toLocaleString()}</td>
                    <td>${escapeHtml(a.direction)}</td>
                    <td><strong>${escapeHtml(a.peerAlias)}</strong><div class="mono muted">${escapeHtml(a.peerAddress)}</div></td>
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
    `;
    body.querySelector('#export-csv')?.addEventListener('click', async () => {
      const res = (await window.opendesk.exportAuditCsv()) as { saved: boolean; filePath?: string };
      if (res.saved) showToast(`Exported audit CSV to ${res.filePath}`, 'success');
    });
  }
}
