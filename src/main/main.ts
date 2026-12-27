import {
  app,
  BrowserWindow,
  clipboard,
  desktopCapturer,
  dialog,
  ipcMain,
  Menu,
  nativeImage,
  safeStorage,
  screen,
  shell,
  Tray,
} from 'electron';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  AclRule,
  ActiveSessionSummary,
  AddressBookEntry,
  AppSettings,
  AudioChunkHeader,
  CapabilityFlags,
  CodecMode,
  ConnectRequest,
  DisplayInfo,
  FrameHeader,
  KeyInputEvent,
  MouseInputEvent,
  OpenDeskShortcut,
  PermissionProfile,
  QualityPreset,
  SessionDiagEntry,
  SpecialKeyAction,
  TargetBitrateKbps,
  TargetFps,
  TransportPreference,
  WhiteboardStroke,
} from '../domain/types';
import { buildTotpUri, hashPassword, verifyTotpCode } from '../domain/crypto';
import { renderQrSvg } from '../domain/qr';
import { parseCliArgs, parseOpenDeskTarget } from '../domain/uri';
import { sendWakeOnLan } from '../domain/wol';
import { OpenDeskStore, PeerCredentialLookup, resolveDefaultDataDir, SecretCipher } from '../persistence/store';
import { DiagFileLogger } from '../persistence/diag-logger';
import { LanDiscoveryService } from '../transport/lan-discovery';
import { TailscaleDiscoveryService } from '../transport/tailscale-discovery';
import { probeTcpPeer } from '../transport/tls-transport';
import { SessionManager } from '../transport/session-manager';
import { listRecordings, loadRecording } from '../transport/recording';
import { createOsInputBridge } from '../platform/os-bridge';
import { isRunningUnderRosetta } from '../platform/macos-bridge';
import { collectSystemInfo } from '../platform/sysinfo';
import { getServiceStatus, resolveDeployAssetPath, runWindowsServiceAction } from '../platform/service-manager';
import { OpenDeskUpdater, resolveActiveLiveBundle } from '../integrations/updater';

function createElectronSecretCipher(): SecretCipher {
  return {
    isAvailable: () => {
      try {
        return safeStorage.isEncryptionAvailable();
      } catch {
        return false;
      }
    },
    encrypt: (plain: string) => safeStorage.encryptString(plain).toString('base64'),
    decrypt: (cipherB64: string) => safeStorage.decryptString(Buffer.from(cipherB64, 'base64')),
  };
}

function readLocalPackageVersion(): string {
  try {
    const pkgPath = path.join(__dirname, '..', '..', 'package.json');
    if (fs.existsSync(pkgPath)) {
      const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
      if (parsed.version) return parsed.version;
    }
  } catch {
    // ignore
  }
  return app.getVersion();
}

const cli = parseCliArgs(process.argv.slice(1));
const dataDir = resolveDefaultDataDir(cli.portable, cli.dataDir);
const runtimeVersion = readLocalPackageVersion();
const electronMajor = Number.parseInt(String(process.versions.electron || '35').split('.')[0], 10) || 35;

// --- Live OTA Bootloader: Delegate seamlessly to newer verified OTA bundle if present ---
const globalBootState = globalThis as { __OPENDESK_LIVE_BOOTED__?: string };
const isDelegatedLiveBoot = Boolean(
  globalBootState.__OPENDESK_LIVE_BOOTED__ || process.env.OPENDESK_LIVE_BOOTED
);
// Immediately scrub OPENDESK_LIVE_BOOTED from process.env so app.relaunch() never inherits it
// and skips the OTA bootloader on subsequent hot-update restarts (even from older installed binaries).
if (process.env.OPENDESK_LIVE_BOOTED) {
  globalBootState.__OPENDESK_LIVE_BOOTED__ = process.env.OPENDESK_LIVE_BOOTED;
  delete process.env.OPENDESK_LIVE_BOOTED;
}

if (!isDelegatedLiveBoot) {
  const activeLive = resolveActiveLiveBundle(dataDir, runtimeVersion, electronMajor);
  if (activeLive) {
    globalBootState.__OPENDESK_LIVE_BOOTED__ = activeLive.version;
    process.env.OPENDESK_LIVE_ROOT = activeLive.rootDir;
    // Set transiently only during require() in case an older bundle inspects process.env
    process.env.OPENDESK_LIVE_BOOTED = activeLive.version;
    try {
      // Dynamic CommonJS entrypoint handoff into verified live-update bundle
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      require(path.join(activeLive.rootDir, 'dist', 'main', 'main.js'));
    } finally {
      delete process.env.OPENDESK_LIVE_BOOTED;
    }
    // Stop executing the older bundled main.js
  } else {
    bootMainProcess();
  }
} else {
  bootMainProcess();
}

function bootMainProcess(): void {
const store = new OpenDeskStore(dataDir, 'default', cli.portable);
const diagLogger = new DiagFileLogger(dataDir);
diagLogger.write(
  'main',
  'info',
  'session',
  `Boot v${runtimeVersion} platform=${process.platform} arch=${process.arch} liveRoot=${process.env.OPENDESK_LIVE_ROOT ?? 'bundled'} exec=${process.execPath}`
);

// --- Headless CLI Queries (Immediate stdout output without launching GUI) ---
function handleImmediateCliFlags(): boolean {
  const identity = store.getIdentity();
  if (cli.getId) {
    process.stdout.write(`${identity.numericId}\n`);
    return true;
  }
  if (cli.getAlias) {
    process.stdout.write(`${identity.alias}\n`);
    return true;
  }
  if (cli.getFingerprint) {
    process.stdout.write(`${identity.fingerprint}\n`);
    return true;
  }
  if (cli.getStatus) {
    process.stdout.write(
      JSON.stringify({
        numericId: identity.numericId,
        alias: identity.alias,
        fingerprint: identity.fingerprint,
        listenPort: store.getSettings().listenPort,
        portable: cli.portable,
        dataDir,
      }) + '\n'
    );
    return true;
  }
  if (cli.setPasswordStdin) {
    const raw = fs.readFileSync(0, 'utf8').trim();
    if (!raw) {
      process.stderr.write('No password received on stdin\n');
      process.exit(1);
    }
    const targetId = cli.profileId || 'unattended';
    const profile = store.getProfile(targetId) || store.getProfiles()[0];
    if (profile) {
      profile.allowUnattended = true;
      profile.passwordHash = hashPassword(raw);
      store.upsertProfile(profile);
      process.stdout.write(`Updated unattended password for profile "${profile.name}"\n`);
    }
    return true;
  }
  return false;
}

if (handleImmediateCliFlags()) {
  app.exit(0);
}

// Single-instance lock (except when explicit --data-dir is passed for multi-instance testing)
if (!cli.dataDir) {
  const gotLock = app.requestSingleInstanceLock();
  if (!gotLock) {
    app.quit();
  }
}

let mainWindow: BrowserWindow | null = null;
let captureWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let privacyWindows: BrowserWindow[] = [];
let borderWindow: BrowserWindow | null = null;
const popoutWindows = new Map<string, BrowserWindow>();
let pendingDisplayMediaSourceId: string | null = null;

const osBridge = createOsInputBridge(false);
let lanDiscovery: LanDiscoveryService | null = null;
let tailscaleDiscovery: TailscaleDiscoveryService | null = null;
let updater: OpenDeskUpdater | null = null;

let cachedDisplays: DisplayInfo[] | null = null;

function refreshDisplaysCache(): DisplayInfo[] {
  const primary = screen.getPrimaryDisplay();
  cachedDisplays = screen.getAllDisplays().map((d, index) => {
    let physX: number | undefined;
    let physY: number | undefined;
    let physWidth: number | undefined;
    let physHeight: number | undefined;
    if (process.platform === 'win32') {
      try {
        const phys = screen.dipToScreenRect(null, d.bounds);
        physX = phys.x;
        physY = phys.y;
        physWidth = phys.width;
        physHeight = phys.height;
      } catch {
        // fallback to scaleFactor calculation in Win32InputBridge
      }
    }
    return {
      id: String(d.id),
      index,
      name: d.label || `Display ${index + 1}`,
      width: d.bounds.width,
      height: d.bounds.height,
      scaleFactor: d.scaleFactor,
      x: d.bounds.x,
      y: d.bounds.y,
      physX,
      physY,
      physWidth,
      physHeight,
      isPrimary: d.id === primary.id,
    };
  });
  return cachedDisplays;
}

function getDisplays(): DisplayInfo[] {
  return cachedDisplays ?? refreshDisplaysCache();
}

function setPrivacyCurtain(enabled: boolean): void {
  for (const win of privacyWindows) {
    if (!win.isDestroyed()) win.destroy();
  }
  privacyWindows = [];
  if (!enabled) return;

  for (const disp of screen.getAllDisplays()) {
    const win = new BrowserWindow({
      x: disp.bounds.x,
      y: disp.bounds.y,
      width: disp.bounds.width,
      height: disp.bounds.height,
      frame: false,
      kiosk: true,
      alwaysOnTop: true,
      skipTaskbar: true,
      movable: false,
      resizable: false,
      focusable: false,
      backgroundColor: '#000000',
    });
    win.setAlwaysOnTop(true, 'screen-saver');
    win.setIgnoreMouseEvents(true);
    // Exclude curtain from screen capture where supported (Windows SetWindowDisplayAffinity)
    win.setContentProtection(true);
    void win.loadURL(
      `data:text/html;charset=utf-8,${encodeURIComponent(
        '<!doctype html><html><body style="margin:0;background:#000;color:#222;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;user-select:none;"><div>OpenDesk Privacy Mode Active</div></body></html>'
      )}`
    );
    privacyWindows.push(win);
  }
}

function setSessionBorder(enabled: boolean, _label = ''): void {
  if (borderWindow && !borderWindow.isDestroyed()) {
    borderWindow.destroy();
    borderWindow = null;
  }
  if (!enabled) return;
  const primary = screen.getPrimaryDisplay();
  const pillW = 96;
  const pillH = 14;
  const x = primary.bounds.x + Math.max(0, primary.bounds.width - 280);
  const y = primary.bounds.y;
  borderWindow = new BrowserWindow({
    x,
    y,
    width: pillW,
    height: pillH,
    frame: false,
    thickFrame: false,
    transparent: true,
    backgroundColor: '#00000000',
    alwaysOnTop: true,
    skipTaskbar: true,
    focusable: false,
    hasShadow: false,
    resizable: false,
    movable: false,
  });
  borderWindow.setIgnoreMouseEvents(true);
  borderWindow.setAlwaysOnTop(true, 'floating');
  // Exclude from remote desktop capture so the controller never sees a duplicate overlay bar
  borderWindow.setContentProtection(true);
  diagLogger.write('main', 'info', 'display', `setSessionBorder enabled=true bounds=${x},${y} ${pillW}x${pillH}`);
  void borderWindow.loadURL(
    `data:text/html;charset=utf-8,${encodeURIComponent(
      `<!doctype html><html><body style="margin:0;padding:0;overflow:hidden;background:transparent;pointer-events:none;font-family:system-ui,-apple-system,sans-serif;display:flex;justify-content:center;"><div style="height:13px;line-height:13px;padding:0 7px;border-radius:0 0 5px 5px;background:rgba(14,18,24,0.52);color:rgba(230,234,240,0.78);font-size:8.5px;font-weight:600;letter-spacing:0.03em;display:inline-flex;align-items:center;gap:4px;border:1px solid rgba(127,160,196,0.22);border-top:none;opacity:0.65;"><span style="width:4px;height:4px;border-radius:50%;background:#4ade80;display:inline-block;"></span>OpenDesk</div></body></html>`
    )}`
  );
}

const sessionManager = new SessionManager(store, osBridge, {
  getDisplays,
  getClipboardText: () => clipboard.readText(),
  setClipboardText: (text: string) => clipboard.writeText(text),
  hasClipboardImage: () => {
    try {
      return clipboard.availableFormats().some((fmt) => fmt.toLowerCase().startsWith('image/'));
    } catch {
      return false;
    }
  },
  getClipboardImageHash: () => {
    try {
      const img = clipboard.readImage();
      if (!img || img.isEmpty()) return null;
      const size = img.getSize();
      const bitmap = img.toBitmap();
      const h = crypto.createHash('sha256');
      h.update(`${size.width}x${size.height}:${bitmap.length}:`);
      // Sample 16 evenly spaced 512-byte slices (~8 KB total) instead of hashing 15-33 MB on the UI thread
      const sliceBytes = 512;
      if (bitmap.length <= sliceBytes * 16) {
        h.update(bitmap);
      } else {
        const stride = Math.floor((bitmap.length - sliceBytes) / 15);
        for (let i = 0; i < 16; i++) {
          const start = i * stride;
          h.update(bitmap.subarray(start, start + sliceBytes));
        }
      }
      return h.digest('hex');
    } catch {
      return null;
    }
  },
  getClipboardImagePng: () => {
    try {
      const img = clipboard.readImage();
      if (!img || img.isEmpty()) return null;
      return img.toPNG();
    } catch {
      return null;
    }
  },
  setClipboardImagePng: (pngBytes: Buffer) => {
    try {
      const img = nativeImage.createFromBuffer(pngBytes);
      if (!img.isEmpty()) clipboard.writeImage(img);
    } catch {
      // ignore invalid image buffer
    }
  },
  setPrivacyCurtain,
  setSessionBorder,
  onDiagLog: (side, level, category, message) => {
    diagLogger.write(side, level, category, message);
  },
  getLocalDiagLogTail: (maxLines = 220) => diagLogger.readTail(maxLines),
  getLocalDiagMeta: () => ({
    version: app.getVersion(),
    platform: process.platform,
    arch: process.arch,
    osRelease: os.release(),
    hostname: os.hostname(),
    electron: process.versions.electron,
  }),
  onRemotePrintJob: async ({ fileName, pdfBytes }) => {
    const policy = store.getSettings().remotePrintPolicy;
    if (policy === 'dismiss') return;

    const tmpPdf = path.join(os.tmpdir(), `opendesk-print-${Date.now()}-${fileName.replace(/[^a-zA-Z0-9._-]/g, '_')}`);
    fs.writeFileSync(tmpPdf, pdfBytes);

    if (policy === 'save-pdf') {
      const saveRes = await dialog.showSaveDialog({
        title: 'Save Remote Print PDF',
        defaultPath: path.join(os.homedir(), 'Downloads', fileName),
        filters: [{ name: 'PDF Document', extensions: ['pdf'] }],
      });
      if (!saveRes.canceled && saveRes.filePath) {
        fs.copyFileSync(tmpPdf, saveRes.filePath);
      }
      return;
    }

    const printWin = new BrowserWindow({ show: false });
    await printWin.loadFile(tmpPdf);
    printWin.webContents.print({ silent: policy === 'auto', printBackground: true }, () => {
      printWin.destroy();
    });
  },
  getExecutableInfo: () => ({
    execPath: process.execPath,
    args: process.argv.slice(1),
  }),
});

function broadcastToUi(channel: string, ...args: unknown[]): void {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, ...args);
  }
  for (const win of popoutWindows.values()) {
    if (!win.isDestroyed()) {
      win.webContents.send(channel, ...args);
    }
  }
}

function resolveAppIconPath(): string | undefined {
  const candidates = [
    process.env.OPENDESK_LIVE_ROOT ? path.join(process.env.OPENDESK_LIVE_ROOT, 'icon.png') : '',
    path.join(process.resourcesPath || '', 'icon.png'),
    path.join(app.getAppPath(), 'build-resources', 'icon.png'),
    path.join(process.cwd(), 'build-resources', 'icon.png'),
  ];
  for (const p of candidates) {
    if (p && fs.existsSync(p)) return p;
  }
  return undefined;
}

function createMainWindow(): void {
  const iconPath = resolveAppIconPath();
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 980,
    minHeight: 620,
    title: 'OpenDesk',
    backgroundColor: '#14181e',
    icon: iconPath,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  mainWindow.setMenuBarVisibility(false);
  if (process.platform === 'darwin') {
    // Minimal macOS menu so standard app quit works without Ctrl/Cmd+R/W/Zoom stealing remote keystrokes
    Menu.setApplicationMenu(
      Menu.buildFromTemplate([
        {
          label: 'OpenDesk',
          submenu: [{ role: 'about' }, { type: 'separator' }, { role: 'quit' }],
        },
      ])
    );
  } else {
    Menu.setApplicationMenu(null);
    mainWindow.setMenu(null);
  }
  void mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));

  mainWindow.on('focus', () => {
    sessionManager.syncClipboardNow();
  });

  mainWindow.on('blur', () => {
    sessionManager.syncClipboardNow();
  });

  mainWindow.on('close', (ev) => {
    if (tray && !appIsQuitting) {
      ev.preventDefault();
      mainWindow?.hide();
    }
  });
}

function createCaptureWorkerWindow(): void {
  captureWindow = new BrowserWindow({
    show: false,
    width: 320,
    height: 240,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      backgroundThrottling: false,
    },
  });
  captureWindow.webContents.session.setDisplayMediaRequestHandler(async (_request, callback) => {
    try {
      const sources = await desktopCapturer.getSources({
        types: ['screen'],
        thumbnailSize: { width: 1, height: 1 },
      });
      const wantedId = pendingDisplayMediaSourceId;
      const chosen = (wantedId ? sources.find((s) => s.id === wantedId) : undefined) ?? sources[0];
      if (chosen) {
        callback({ video: chosen });
      } else {
        callback({});
      }
    } catch {
      callback({});
    }
  });
  void captureWindow.loadFile(path.join(__dirname, '..', 'renderer', 'capture.html'));
}

function createSystemTray(): void {
  const pngPath = resolveAppIconPath();
  const img = pngPath ? nativeImage.createFromPath(pngPath).resize({ width: 16, height: 16 }) : nativeImage.createEmpty();
  tray = new Tray(img);
  const identity = store.getIdentity();
  tray.setToolTip(`OpenDesk — ID ${identity.numericId}`);
  const menu = Menu.buildFromTemplate([
    { label: `OpenDesk ID: ${identity.numericId}`, enabled: false },
    { type: 'separator' },
    {
      label: 'Show OpenDesk',
      click: () => {
        mainWindow?.show();
        mainWindow?.focus();
      },
    },
    {
      label: 'Copy My ID',
      click: () => clipboard.writeText(identity.numericId),
    },
    { type: 'separator' },
    {
      label: 'Quit OpenDesk',
      click: () => {
        appIsQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
  tray.on('double-click', () => {
    mainWindow?.show();
    mainWindow?.focus();
  });
}

let appIsQuitting = false;

function wireSessionManagerEvents(): void {
  sessionManager.on('consent-request', (req) => {
    if (mainWindow) {
      mainWindow.show();
      mainWindow.focus();
    }
    broadcastToUi('opendesk:consent-request', req);
  });
  sessionManager.on('consent-expired', (requestId) => broadcastToUi('opendesk:consent-expired', requestId));
  sessionManager.on('switch-sides-request', (req) => {
    if (mainWindow) {
      mainWindow.show();
      mainWindow.focus();
    }
    broadcastToUi('opendesk:switch-sides-request', req);
  });
  sessionManager.on('switch-sides-expired', (requestId) =>
    broadcastToUi('opendesk:switch-sides-expired', requestId)
  );
  sessionManager.on('switch-sides-declined', (payload) =>
    broadcastToUi('opendesk:switch-sides-declined', payload)
  );
  sessionManager.on('session-started', (summary: ActiveSessionSummary) => {
    broadcastToUi('opendesk:session-started', summary);
    // Auto-minimize the remote host's OpenDesk window when an incoming desktop session connects
    // so the controller lands cleanly on the remote desktop instead of OpenDesk's own window.
    if (
      summary.role === 'host' &&
      summary.mode === 'desktop' &&
      mainWindow &&
      !mainWindow.isDestroyed() &&
      mainWindow.isVisible() &&
      !mainWindow.isMinimized()
    ) {
      const hasControllerDesktop = sessionManager
        .getActiveSessions()
        .some((s) => s.role === 'controller' && s.mode === 'desktop');
      if (!hasControllerDesktop) {
        mainWindow.minimize();
      }
    }
  });
  sessionManager.on('session-updated', (summary) => broadcastToUi('opendesk:session-updated', summary));
  sessionManager.on('session-ended', (payload) => broadcastToUi('opendesk:session-ended', payload));
  sessionManager.on('relay-status', (status) => broadcastToUi('opendesk:relay-status', status));
  sessionManager.on('chat-message', (payload) => broadcastToUi('opendesk:chat-message', payload));
  sessionManager.on('whiteboard-stroke', (payload) => broadcastToUi('opendesk:wb-stroke', payload));
  sessionManager.on('whiteboard-clear', (payload) => broadcastToUi('opendesk:wb-clear', payload));
  sessionManager.on('whiteboard-undo', (payload) => broadcastToUi('opendesk:wb-undo', payload));
  sessionManager.on('sysinfo-response', (payload) => broadcastToUi('opendesk:sysinfo-response', payload));
  sessionManager.on('file-list-response', (payload) => broadcastToUi('opendesk:file-list-response', payload));
  sessionManager.on('file-op-result', (payload) => broadcastToUi('opendesk:file-op-result', payload));
  sessionManager.on('file-transfer-progress', (payload) => broadcastToUi('opendesk:file-transfer-progress', payload));
  sessionManager.on('tunnels-updated', (payload) => broadcastToUi('opendesk:tunnels-updated', payload));
  sessionManager.on('terminal-output', (payload) => broadcastToUi('opendesk:term-output', payload));

  sessionManager.on('screen-frame', (payload: { sessionId: string; header: FrameHeader; data: Buffer }) => {
    broadcastToUi('opendesk:screen-frame', {
      sessionId: payload.sessionId,
      header: payload.header,
      bytes: new Uint8Array(payload.data),
    });
  });

  sessionManager.on('audio-chunk', (payload: { sessionId: string; header: AudioChunkHeader; data: Buffer }) => {
    // Route audio strictly to mainWindow so popped-out monitor windows never play duplicate out-of-phase audio
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('opendesk:audio-chunk', {
        sessionId: payload.sessionId,
        header: payload.header,
        bytes: new Uint8Array(payload.data),
      });
    }
  });

  sessionManager.on('capture-demand-changed', (demand) => {
    if (captureWindow && !captureWindow.isDestroyed()) {
      captureWindow.webContents.send('opendesk:capture-demand', demand);
    }
  });

  sessionManager.on('capture-bitrate', (payload) => {
    if (captureWindow && !captureWindow.isDestroyed()) {
      captureWindow.webContents.send('opendesk:capture-bitrate', payload);
    }
  });

  sessionManager.on('force-keyframe', (payload) => {
    if (captureWindow && !captureWindow.isDestroyed()) {
      captureWindow.webContents.send('opendesk:force-keyframe', payload);
    }
  });

  sessionManager.on('session-stats', (stats) => {
    broadcastToUi('opendesk:session-stats', stats);
  });

  sessionManager.on('diag-telemetry', (payload) => {
    broadcastToUi('opendesk:diag-telemetry', payload);
  });

  sessionManager.on('cursor-shape', (payload) => {
    broadcastToUi('opendesk:cursor-shape', payload);
  });

  sessionManager.on('history-updated', (recentList) => {
    broadcastToUi('opendesk:history-updated', recentList);
  });
}

function registerIpcHandlers(): void {
  ipcMain.handle('opendesk:bootstrap', async () => ({
    identity: store.getIdentity(),
    settings: store.getSettings(),
    profiles: store.getProfiles(),
    aclRules: store.getAclRules(),
    trustedPeers: store.getTrustedPeers(),
    addressBook: store.getAddressBook(),
    recentConnections: store.getRecentConnections(),
    discoveredPeers: lanDiscovery?.getPeers() ?? [],
    tailscale: tailscaleDiscovery?.getSnapshot() ?? null,
    activeSessions: sessionManager.getActiveSessions(),
    listenPort: sessionManager.getListenPort(),
    localIps: Object.values(os.networkInterfaces())
      .flat()
      .filter((i): i is os.NetworkInterfaceInfo => Boolean(i && i.family === 'IPv4' && !i.internal))
      .map((i) => i.address),
    platform: process.platform,
    version: runtimeVersion,
    rosettaDetected: isRunningUnderRosetta(),
    updateStatus: updater?.getStatus() ?? null,
    secretStorageEncrypted: store.isSecretStorageEncrypted(),
  }));

  ipcMain.handle('opendesk:update-alias', (_ev, alias: string) => {
    const id = store.updateAlias(alias);
    lanDiscovery?.updateIdentity(id, sessionManager.getListenPort());
    return id;
  });

  ipcMain.handle('opendesk:update-settings', (_ev, patch: Partial<AppSettings>) => {
    const updated = store.updateSettings(patch);
    sessionManager.updateNetworkConfig();
    if (updated.lanDiscoveryEnabled) lanDiscovery?.start();
    else lanDiscovery?.stop();
    return updated;
  });

  ipcMain.handle('opendesk:service-status', () => getServiceStatus(store.getSettings().portableMode));
  ipcMain.handle('opendesk:local-sysinfo', () =>
    collectSystemInfo(getDisplays(), store.getSettings().portableMode)
  );

  // Profiles, ACL, Trusted Peers, TOTP
  ipcMain.handle('opendesk:upsert-profile', (_ev, profile: PermissionProfile, newPlainPassword?: string) => {
    const copy = { ...profile };
    if (newPlainPassword && newPlainPassword.trim().length > 0) {
      copy.passwordHash = hashPassword(newPlainPassword.trim());
      copy.allowUnattended = true;
    }
    return store.upsertProfile(copy);
  });
  ipcMain.handle('opendesk:delete-profile', (_ev, id: string) => store.deleteProfile(id));
  ipcMain.handle('opendesk:set-quick-unattended', (_ev, password: string, enabled: boolean) => {
    const target = store.getProfile('unattended') || store.getProfiles()[0];
    if (!target) return store.getProfiles();
    const copy: PermissionProfile = { ...target, allowUnattended: enabled };
    if (password && password.trim().length > 0) {
      copy.passwordHash = hashPassword(password.trim());
      copy.allowUnattended = true;
    }
    return store.upsertProfile(copy);
  });
  ipcMain.handle('opendesk:upsert-acl', (_ev, rule: Omit<AclRule, 'id'> & { id?: string }) =>
    store.upsertAclRule(rule)
  );
  ipcMain.handle('opendesk:delete-acl', (_ev, id: string) => store.deleteAclRule(id));
  ipcMain.handle('opendesk:revoke-trusted', (_ev, fp: string) => store.revokeTrustedPeer(fp));
  ipcMain.handle('opendesk:set-trusted-auto-accept', (_ev, fp: string, autoAccept: boolean) =>
    store.setTrustedPeerAutoAccept(fp, autoAccept)
  );

  ipcMain.handle('opendesk:totp-setup', () => {
    const settings = store.getSettings();
    const id = store.getIdentity();
    const uri = buildTotpUri(settings.totp.secretBase32, id.alias || id.numericId, 'OpenDesk');
    return {
      enabled: settings.totp.enabled,
      secretBase32: settings.totp.secretBase32,
      uri,
      qrSvg: renderQrSvg(uri, 4, 3),
    };
  });

  ipcMain.handle('opendesk:totp-toggle', (_ev, code: string, enabled: boolean) => {
    const settings = store.getSettings();
    if (enabled && !verifyTotpCode(settings.totp.secretBase32, code)) {
      return { ok: false, error: 'Invalid 6-digit TOTP code. Check your authenticator app clock.' };
    }
    store.updateSettings({ totp: { ...settings.totp, enabled } });
    return { ok: true, enabled };
  });

  // Address Book, History, Auto-Login Credentials, Probe, WoL, Shortcuts, Updater
  ipcMain.handle(
    'opendesk:upsert-address-book',
    (
      _ev,
      entry: Omit<AddressBookEntry, 'id' | 'workspaceId' | 'hasSavedPassword'> & {
        id?: string;
        unattendedPassword?: string;
      }
    ) => store.upsertAddressBookEntry(entry)
  );
  ipcMain.handle('opendesk:delete-address-book', (_ev, id: string) => store.deleteAddressBookEntry(id));
  ipcMain.handle('opendesk:recent-connections', () => store.getRecentConnections());
  ipcMain.handle('opendesk:delete-recent', (_ev, id: string) => store.deleteRecentConnection(id));
  ipcMain.handle('opendesk:clear-recent', () => store.clearRecentConnections());
  ipcMain.handle('opendesk:save-peer-password', (_ev, lookup: PeerCredentialLookup, password: string) => {
    store.setSavedPeerPassword(lookup, password);
    return {
      recentConnections: store.getRecentConnections(),
      addressBook: store.getAddressBook(),
    };
  });
  ipcMain.handle('opendesk:clear-saved-password', (_ev, lookup: PeerCredentialLookup) => {
    store.clearSavedPeerPassword(lookup);
    return {
      recentConnections: store.getRecentConnections(),
      addressBook: store.getAddressBook(),
    };
  });
  ipcMain.handle('opendesk:check-updates', () => updater?.checkForUpdates() ?? null);
  ipcMain.handle('opendesk:install-update', () => updater?.installUpdate() ?? null);
  ipcMain.handle('opendesk:probe-peer', (_ev, host: string, port: number) => probeTcpPeer(host, port));
  ipcMain.handle('opendesk:refresh-tailscale', () => tailscaleDiscovery?.refresh() ?? null);
  ipcMain.handle('opendesk:restrict-acl-tailscale', () => {
    const existing = store.getAclRules();
    const hasCgnat = existing.some((r) => r.pattern.trim() === '100.64.0.0/10' && r.action === 'allow');
    if (!hasCgnat) {
      store.upsertAclRule({
        label: 'Tailscale / Tailnet CGNAT',
        pattern: '100.64.0.0/10',
        action: 'allow',
        enabled: true,
      });
    }
    const settings = store.updateSettings({ aclEnabled: true });
    return { settings, aclRules: store.getAclRules() };
  });
  ipcMain.handle('opendesk:send-wol', (_ev, mac: string, broadcast?: string) => sendWakeOnLan(mac, broadcast));
  ipcMain.handle('opendesk:copy-text', (_ev, text: string) => {
    clipboard.writeText(text);
    return true;
  });
  ipcMain.handle('opendesk:sync-clipboard-now', (_ev, sessionId?: string) =>
    sessionManager.syncClipboardNow(sessionId, true)
  );

  ipcMain.handle('opendesk:create-shortcut', async (_ev, shortcut: OpenDeskShortcut) => {
    const res = await dialog.showSaveDialog({
      title: 'Save OpenDesk Connection Shortcut',
      defaultPath: path.join(os.homedir(), 'Desktop', `${shortcut.name.replace(/[^a-zA-Z0-9_-]/g, '_')}.opendesk`),
      filters: [{ name: 'OpenDesk Shortcut', extensions: ['opendesk'] }],
    });
    if (res.canceled || !res.filePath) return { saved: false };
    fs.writeFileSync(res.filePath, JSON.stringify(shortcut, null, 2), 'utf8');
    return { saved: true, filePath: res.filePath };
  });

  // Sessions
  ipcMain.handle('opendesk:connect', (_ev, req: ConnectRequest) => sessionManager.connectOutgoing(req));
  ipcMain.handle('opendesk:connect-target', (_ev, target: string, extra?: Partial<ConnectRequest>) => {
    const parsed = parseOpenDeskTarget(target, store.getSettings().listenPort);
    return sessionManager.connectOutgoing({ ...parsed, ...extra });
  });
  ipcMain.handle('opendesk:disconnect', (_ev, sessionId: string) => {
    sessionManager.disconnectSession(sessionId);
    return true;
  });
  ipcMain.handle(
    'opendesk:resolve-consent',
    (
      _ev,
      requestId: string,
      accepted: boolean,
      capabilities?: CapabilityFlags,
      trustPeer?: boolean,
      autoAcceptUnattended?: boolean
    ) => sessionManager.resolveConsent(requestId, accepted, capabilities, trustPeer, autoAcceptUnattended)
  );
  ipcMain.handle(
    'opendesk:resolve-switch-sides',
    (_ev, requestId: string, accepted: boolean, capabilities?: CapabilityFlags) =>
      sessionManager.resolveSwitchSides(requestId, accepted, capabilities)
  );
  ipcMain.handle('opendesk:update-session-caps', (_ev, sessionId: string, capabilities: CapabilityFlags) => {
    sessionManager.updateSessionCapabilities(sessionId, capabilities);
    return true;
  });
  ipcMain.handle('opendesk:save-session-comment', (_ev, auditLogId: string, comment: string, tags: string[]) => {
    sessionManager.addSessionComment(auditLogId, comment, tags);
    return true;
  });

  // Input & Viewport Controls
  ipcMain.on('opendesk:mouse', (_ev, sessionId: string, mouseEv: MouseInputEvent) =>
    sessionManager.sendMouseInput(sessionId, mouseEv)
  );
  ipcMain.on('opendesk:key', (_ev, sessionId: string, keyEv: KeyInputEvent) =>
    sessionManager.sendKeyInput(sessionId, keyEv)
  );
  ipcMain.handle('opendesk:special-key', (_ev, sessionId: string, action: SpecialKeyAction) => {
    sessionManager.sendSpecialKey(sessionId, action);
    return true;
  });
  ipcMain.handle('opendesk:select-display', (_ev, sessionId: string, displayIndex: number) => {
    sessionManager.selectDisplay(sessionId, displayIndex);
    return true;
  });
  ipcMain.handle('opendesk:open-monitor-popout', (_ev, sessionId: string, displayIndex: number) => {
    const key = `${sessionId}:${displayIndex}`;
    const existing = popoutWindows.get(key);
    if (existing && !existing.isDestroyed()) {
      existing.focus();
      return true;
    }
    let currentKey = key;
    let currentDisplayIdx = displayIndex;
    const win = new BrowserWindow({
      width: 1100,
      height: 700,
      title: `OpenDesk — Monitor ${displayIndex + 1}`,
      backgroundColor: '#14181e',
      webPreferences: {
        preload: path.join(__dirname, 'preload.js'),
        contextIsolation: true,
        nodeIntegration: false,
      },
    });
    win.setMenuBarVisibility(false);
    void win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'), {
      query: { popoutSessionId: sessionId, displayIndex: String(displayIndex) },
    });
    sessionManager.registerPopoutDisplay(sessionId, displayIndex);
    (win as unknown as { __updatePopoutTrack?: (nextIdx: number) => void }).__updatePopoutTrack = (nextIdx: number) => {
      popoutWindows.delete(currentKey);
      currentDisplayIdx = nextIdx;
      currentKey = `${sessionId}:${nextIdx}`;
      popoutWindows.set(currentKey, win);
      win.setTitle(`OpenDesk — Monitor ${nextIdx + 1}`);
    };
    win.on('closed', () => {
      popoutWindows.delete(currentKey);
      sessionManager.unregisterPopoutDisplay(sessionId, currentDisplayIdx);
    });
    popoutWindows.set(currentKey, win);
    return true;
  });
  ipcMain.handle(
    'opendesk:set-popout-display',
    (ev, sessionId: string, prevDisplayIndex: number, nextDisplayIndex: number) => {
      const senderWin = BrowserWindow.fromWebContents(ev.sender);
      const updaterFn = (senderWin as unknown as { __updatePopoutTrack?: (nextIdx: number) => void } | null)
        ?.__updatePopoutTrack;
      updaterFn?.(nextDisplayIndex);
      sessionManager.switchPopoutDisplay(sessionId, prevDisplayIndex, nextDisplayIndex);
      return true;
    }
  );
  ipcMain.handle(
    'opendesk:set-quality',
    (
      _ev,
      sessionId: string,
      qualityPreset: QualityPreset,
      colorDepth: number,
      grayscale: boolean,
      codecMode?: CodecMode,
      targetFps?: TargetFps,
      autoBitrate?: boolean,
      targetBitrateKbps?: TargetBitrateKbps,
      transportPreference?: TransportPreference
    ) => {
      sessionManager.sendQualityConfig(
        sessionId,
        qualityPreset,
        colorDepth,
        grayscale,
        codecMode,
        targetFps,
        autoBitrate,
        targetBitrateKbps,
        transportPreference
      );
      // Persist chosen stream quality preferences across reconnects and restarts
      store.updateSettings({
        qualityPreset,
        ...(colorDepth === 32 || colorDepth === 16 || colorDepth === 8 ? { colorDepth } : {}),
        grayscale,
        ...(codecMode ? { codecMode } : {}),
        ...(targetFps !== undefined ? { targetFps } : {}),
        ...(typeof autoBitrate === 'boolean' ? { autoBitrate } : {}),
        ...(targetBitrateKbps !== undefined ? { targetBitrateKbps } : {}),
        ...(transportPreference !== undefined ? { transportPreference } : {}),
      });
      return true;
    }
  );
  ipcMain.handle('opendesk:set-audio', (_ev, sessionId: string, enabled: boolean) => {
    sessionManager.setAudioEnabled(sessionId, enabled);
    return true;
  });
  ipcMain.handle('opendesk:set-input-lock', (_ev, sessionId: string, locked: boolean) => {
    sessionManager.setRemoteInputLock(sessionId, locked);
    return true;
  });
  ipcMain.handle('opendesk:set-privacy-mode', (_ev, sessionId: string, enabled: boolean) => {
    sessionManager.setPrivacyMode(sessionId, enabled);
    return true;
  });
  ipcMain.handle('opendesk:switch-sides', (_ev, sessionId: string, proposedHostCapabilities?: CapabilityFlags) => {
    sessionManager.requestSwitchSides(sessionId, proposedHostCapabilities);
    return true;
  });
  ipcMain.on('opendesk:request-keyframe', (_ev, sessionId: string, displayIndex: number) => {
    sessionManager.requestKeyframe(sessionId, displayIndex);
  });
  ipcMain.handle(
    'opendesk:request-display-res',
    (_ev, sessionId: string, displayIndex: number, width: number, height: number) => {
      sessionManager.requestDisplayResolution(sessionId, displayIndex, width, height);
      return true;
    }
  );
  ipcMain.handle('opendesk:restore-display-res', (_ev, sessionId: string) => {
    sessionManager.restoreDisplayResolution(sessionId);
    return true;
  });
  ipcMain.handle('opendesk:win-service-action', (_ev, action: 'install' | 'uninstall') =>
    runWindowsServiceAction(action, process.execPath)
  );
  ipcMain.handle('opendesk:save-screenshot', async (_ev, dataUrl: string, defaultName: string) => {
    const res = await dialog.showSaveDialog({
      title: 'Save Remote Screenshot',
      defaultPath: path.join(os.homedir(), 'Pictures', defaultName),
      filters: [{ name: 'PNG Image', extensions: ['png'] }],
    });
    if (res.canceled || !res.filePath) return { saved: false };
    const b64 = dataUrl.replace(/^data:image\/\w+;base64,/, '');
    fs.writeFileSync(res.filePath, Buffer.from(b64, 'base64'));
    return { saved: true, filePath: res.filePath };
  });

  // Collaboration & Diagnostics
  ipcMain.handle('opendesk:send-chat', (_ev, sessionId: string, text: string) =>
    sessionManager.sendChatMessage(sessionId, text)
  );
  ipcMain.on('opendesk:wb-stroke', (_ev, sessionId: string, stroke: WhiteboardStroke) =>
    sessionManager.sendWhiteboardStroke(sessionId, stroke)
  );
  ipcMain.handle('opendesk:wb-clear', (_ev, sessionId: string) => {
    sessionManager.clearWhiteboard(sessionId);
    return true;
  });
  ipcMain.handle('opendesk:wb-undo', (_ev, sessionId: string) => {
    sessionManager.undoWhiteboard(sessionId);
    return true;
  });
  ipcMain.handle('opendesk:request-sysinfo', (_ev, sessionId: string) => {
    sessionManager.requestSysInfo(sessionId);
    return true;
  });
  ipcMain.handle('opendesk:power-action', (_ev, sessionId: string, action: 'restart' | 'restart-safemode') => {
    sessionManager.sendPowerAction(sessionId, action);
    return true;
  });
  ipcMain.handle('opendesk:request-elevation', (_ev, sessionId: string) => {
    sessionManager.requestRemoteElevation(sessionId);
    return true;
  });
  ipcMain.handle('opendesk:relay-wol', (_ev, sessionId: string, macAddress: string) => {
    sessionManager.relayWakeOnLan(sessionId, macAddress);
    return true;
  });
  ipcMain.handle('opendesk:send-remote-print', async (_ev, sessionId: string) => {
    const res = await dialog.showOpenDialog({
      title: 'Select PDF to Print on Remote/Local Peer',
      filters: [{ name: 'PDF Document', extensions: ['pdf'] }],
      properties: ['openFile'],
    });
    if (res.canceled || res.filePaths.length === 0) return { sent: false };
    sessionManager.sendRemotePrintPdf(sessionId, res.filePaths[0]);
    return { sent: true, fileName: path.basename(res.filePaths[0]) };
  });

  // Remote Terminal (Real PTY)
  ipcMain.handle('opendesk:term-start', (_ev, sessionId: string, cols = 100, rows = 30) => {
    sessionManager.startRemoteTerminal(sessionId, 'default', cols, rows);
    return true;
  });
  ipcMain.on('opendesk:term-input', (_ev, sessionId: string, data: string) =>
    sessionManager.sendRemoteTerminalInput(sessionId, data)
  );
  ipcMain.on('opendesk:term-resize', (_ev, sessionId: string, cols: number, rows: number) =>
    sessionManager.resizeRemoteTerminal(sessionId, cols, rows)
  );
  ipcMain.handle('opendesk:term-stop', (_ev, sessionId: string) => {
    sessionManager.stopRemoteTerminal(sessionId);
    return true;
  });

  // Local & Remote File Manager
  ipcMain.handle('opendesk:local-files', (_ev, dirPath: string) => {
    const resolved = dirPath || os.homedir();
    const dirents = fs.readdirSync(resolved, { withFileTypes: true });
    const entries = dirents
      .map((d) => {
        const full = path.join(resolved, d.name);
        try {
          const stat = fs.statSync(full);
          return {
            name: d.name,
            path: full,
            isDirectory: d.isDirectory(),
            size: d.isDirectory() ? 0 : stat.size,
            modifiedAt: stat.mtime.toISOString(),
          };
        } catch {
          return null;
        }
      })
      .filter((x): x is NonNullable<typeof x> => x !== null)
      .sort((a, b) => Number(b.isDirectory) - Number(a.isDirectory) || a.name.localeCompare(b.name));
    return { dirPath: resolved, parentPath: path.dirname(resolved), entries };
  });
  ipcMain.handle('opendesk:local-mkdir', (_ev, dirPath: string) => {
    fs.mkdirSync(dirPath, { recursive: true });
    return true;
  });
  ipcMain.handle('opendesk:local-rename', (_ev, oldPath: string, newPath: string) => {
    fs.renameSync(oldPath, newPath);
    return true;
  });
  ipcMain.handle('opendesk:local-delete', (_ev, targetPath: string) => {
    fs.rmSync(targetPath, { recursive: true, force: true });
    return true;
  });
  ipcMain.handle('opendesk:remote-files', (_ev, sessionId: string, dirPath: string) =>
    sessionManager.requestRemoteFileList(sessionId, dirPath)
  );
  ipcMain.handle('opendesk:remote-mkdir', (_ev, sessionId: string, dirPath: string) =>
    sessionManager.requestRemoteMkdir(sessionId, dirPath)
  );
  ipcMain.handle('opendesk:remote-rename', (_ev, sessionId: string, oldPath: string, newPath: string) =>
    sessionManager.requestRemoteRename(sessionId, oldPath, newPath)
  );
  ipcMain.handle('opendesk:remote-delete', (_ev, sessionId: string, targetPath: string) =>
    sessionManager.requestRemoteDelete(sessionId, targetPath)
  );
  ipcMain.handle('opendesk:upload-file', (_ev, sessionId: string, localPath: string, remoteTargetDir: string) =>
    sessionManager.uploadFileToRemote(sessionId, localPath, remoteTargetDir)
  );
  ipcMain.handle(
    'opendesk:download-file',
    (_ev, sessionId: string, remoteFilePath: string, localTargetDir: string, isDirectory = false) =>
      sessionManager.downloadFileFromRemote(sessionId, remoteFilePath, localTargetDir, isDirectory)
  );
  ipcMain.handle('opendesk:cancel-transfer', (_ev, sessionId: string, transferId: string) => {
    sessionManager.cancelFileTransfer(sessionId, transferId);
    return true;
  });

  // TCP Tunnels
  ipcMain.handle(
    'opendesk:tunnel-forward',
    (_ev, sessionId: string, localHost: string, localPort: number, remoteHost: string, remotePort: number) =>
      sessionManager.addForwardTunnel(sessionId, localHost, localPort, remoteHost, remotePort)
  );
  ipcMain.handle(
    'opendesk:tunnel-reverse',
    (_ev, sessionId: string, remoteBindPort: number, localTargetHost: string, localTargetPort: number) =>
      sessionManager.requestReverseTunnel(sessionId, remoteBindPort, localTargetHost, localTargetPort)
  );
  ipcMain.handle('opendesk:tunnel-remove', (_ev, sessionId: string, ruleId: string) => {
    sessionManager.removeTunnel(sessionId, ruleId);
    return true;
  });
  ipcMain.handle('opendesk:tunnel-list', (_ev, sessionId: string) => sessionManager.getTunnels(sessionId));

  // Recordings & Audit
  ipcMain.handle('opendesk:toggle-recording', (_ev, sessionId: string, enabled: boolean) =>
    sessionManager.toggleRecording(sessionId, enabled)
  );
  ipcMain.handle('opendesk:list-recordings', () => listRecordings(store.getRecordingsDir()));
  ipcMain.handle('opendesk:load-recording', (_ev, filePath: string) => loadRecording(filePath));
  ipcMain.handle('opendesk:delete-recording', (_ev, filePath: string) => {
    fs.rmSync(filePath, { force: true });
    return listRecordings(store.getRecordingsDir());
  });
  ipcMain.handle('opendesk:audit-logs', () => store.getAuditLogs(500));
  ipcMain.handle('opendesk:export-audit-csv', async () => {
    const res = await dialog.showSaveDialog({
      title: 'Export OpenDesk Audit Logs',
      defaultPath: path.join(os.homedir(), 'Downloads', `opendesk-audit-${Date.now()}.csv`),
      filters: [{ name: 'CSV Spreadsheet', extensions: ['csv'] }],
    });
    if (res.canceled || !res.filePath) return { saved: false };
    fs.writeFileSync(res.filePath, store.exportAuditLogsCsv(), 'utf8');
    return { saved: true, filePath: res.filePath };
  });
  ipcMain.handle('opendesk:open-deploy-folder', () => {
    const dir = resolveDeployAssetPath();
    void shell.openPath(dir);
    return dir;
  });

  // Capture Worker IPC
  ipcMain.handle('opendesk:set-pending-display-source', (_ev, sourceId: string) => {
    pendingDisplayMediaSourceId = sourceId;
    return true;
  });

  ipcMain.handle('opendesk:capture-sources', async (_ev, withThumbnails = false) => {
    const displays = refreshDisplaysCache();
    const sources = await desktopCapturer.getSources({
      types: ['screen'],
      // Only pay the PNG thumbnail cost when explicitly needed (WebP fallback).
      // Normal WebCodecs / getUserMedia capture only needs source IDs + displayId!
      thumbnailSize: withThumbnails ? { width: 1280, height: 720 } : { width: 1, height: 1 },
    });
    return {
      displays,
      sources: sources.map((s) => ({
        id: s.id,
        displayId: s.display_id,
        name: s.name,
        thumbnailDataUrl: withThumbnails ? s.thumbnail.toDataURL() : '',
      })),
    };
  });

  ipcMain.on('opendesk:captured-frame', (_ev, header: FrameHeader, bytes: Uint8Array) => {
    sessionManager.broadcastCapturedFrame(header, Buffer.from(bytes));
  });

  ipcMain.on('opendesk:captured-audio', (_ev, header: AudioChunkHeader, bytes: Uint8Array) => {
    sessionManager.broadcastCapturedAudio(header, Buffer.from(bytes));
  });

  ipcMain.on(
    'opendesk:capture-diag',
    (
      _ev,
      payload: {
        captureFps: number;
        targetFps: number;
        encodeQueueSize: number;
        encoderDroppedFrames: number;
        bitrateKbps: number;
        width: number;
        height: number;
        codec: string;
        activeDisplayIndex: number;
        event?: Omit<SessionDiagEntry, 'ts' | 'side'>;
      }
    ) => {
      sessionManager.reportCaptureDiagnostics(payload);
    }
  );

  ipcMain.on(
    'opendesk:diag-log',
    (
      _ev,
      payload: {
        side?: 'local' | 'remote' | 'main';
        level: SessionDiagEntry['level'];
        category: SessionDiagEntry['category'];
        message: string;
      }
    ) => {
      diagLogger.write(payload.side ?? 'local', payload.level, payload.category, payload.message);
    }
  );

  ipcMain.handle('opendesk:open-logs-dir', async () => {
    await shell.openPath(diagLogger.logsDir);
    return { ok: true, logsDir: diagLogger.logsDir, logPath: diagLogger.logPath };
  });

  ipcMain.handle('opendesk:read-diag-log', (_ev, maxLines = 250) => {
    return {
      logPath: diagLogger.logPath,
      logsDir: diagLogger.logsDir,
      tail: diagLogger.readTail(maxLines),
    };
  });

  ipcMain.handle('opendesk:collect-e2e-logs', async (_ev, sessionId: string, localUiReport = '') => {
    const res = await sessionManager.collectEndToEndLogs(sessionId, localUiReport);
    try {
      clipboard.writeText(res.bundle);
    } catch {
      // Renderer also attempts navigator.clipboard.writeText
    }
    return { ok: true, bundle: res.bundle, remoteIncluded: res.remoteIncluded };
  });
}

function handleLaunchTarget(targetOrShortcut?: string, shortcutFile?: string): void {
  let req: ConnectRequest | null = null;
  if (shortcutFile && fs.existsSync(shortcutFile)) {
    try {
      const sc = JSON.parse(fs.readFileSync(shortcutFile, 'utf8')) as OpenDeskShortcut;
      req = {
        host: sc.host,
        port: sc.port,
        useRelay: sc.useRelay,
        targetId: sc.targetId,
        mode: sc.mode,
        expectedFingerprint: sc.expectedFingerprint,
      };
    } catch {
      // ignore invalid shortcut
    }
  } else if (targetOrShortcut) {
    try {
      req = parseOpenDeskTarget(targetOrShortcut, store.getSettings().listenPort);
      req.mode = cli.mode || req.mode;
    } catch {
      // ignore invalid URI
    }
  }
  if (req && mainWindow) {
    mainWindow.webContents.once('did-finish-load', () => {
      broadcastToUi('opendesk:auto-connect', { req, fullscreen: cli.fullscreen });
    });
  }
}

app.on('second-instance', (_ev, commandLine) => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  }
  const nextCli = parseCliArgs(commandLine.slice(1));
  if (nextCli.connectTarget || nextCli.shortcutFile) {
    handleLaunchTarget(nextCli.connectTarget, nextCli.shortcutFile);
  }
});

app.on('open-url', (ev, url) => {
  ev.preventDefault();
  if (mainWindow) {
    mainWindow.show();
    broadcastToUi('opendesk:auto-connect', {
      req: parseOpenDeskTarget(url, store.getSettings().listenPort),
      fullscreen: false,
    });
  }
});

app.whenReady().then(async () => {
  // Activate OS Keychain (Windows DPAPI / macOS Keychain) secret encryption for opendesk-store.json
  store.attachSecretCipher(createElectronSecretCipher());

  // Keep cached display geometry (including Win32 physical rects) synced without per-event polling
  refreshDisplaysCache();
  screen.on('display-added', () => refreshDisplaysCache());
  screen.on('display-removed', () => refreshDisplaysCache());
  screen.on('display-metrics-changed', () => refreshDisplaysCache());

  // Register custom URI protocol handler `opendesk://`
  if (!cli.portable) {
    app.setAsDefaultProtocolClient('opendesk');
  }

  updater = new OpenDeskUpdater({
    dataDir,
    currentVersion: runtimeVersion,
    bundledVersion: app.getVersion(),
    electronMajor,
    portableMode: store.getSettings().portableMode,
    relaunchApp: () => {
      appIsQuitting = true;
      delete process.env.OPENDESK_LIVE_BOOTED;
      delete process.env.OPENDESK_LIVE_ROOT;
      app.relaunch();
      app.exit(0);
    },
    quitForExternalUpdate: () => {
      appIsQuitting = true;
      delete process.env.OPENDESK_LIVE_BOOTED;
      delete process.env.OPENDESK_LIVE_ROOT;
      app.exit(0);
    },
  });
  updater.on('status-changed', (st) => broadcastToUi('opendesk:update-status', st));

  registerIpcHandlers();
  wireSessionManagerEvents();

  const boundPort = await sessionManager.startServer();

  lanDiscovery = new LanDiscoveryService(store.getIdentity(), boundPort);
  lanDiscovery.on('peers-changed', (peers) => broadcastToUi('opendesk:lan-peers', peers));
  if (store.getSettings().lanDiscoveryEnabled) {
    lanDiscovery.start();
  }

  tailscaleDiscovery = new TailscaleDiscoveryService(boundPort);
  tailscaleDiscovery.on('status-changed', (snap) => broadcastToUi('opendesk:tailscale-status', snap));
  tailscaleDiscovery.start();

  if (!cli.headlessService) {
    createMainWindow();
    createSystemTray();
    // Silent background update check shortly after UI loads
    setTimeout(() => {
      void updater?.checkForUpdates();
    }, 4000);
  }
  createCaptureWorkerWindow();

  if (cli.connectTarget || cli.shortcutFile) {
    handleLaunchTarget(cli.connectTarget, cli.shortcutFile);
  }
});

app.on('before-quit', () => {
  appIsQuitting = true;
  setPrivacyCurtain(false);
  setSessionBorder(false);
  lanDiscovery?.stop();
  tailscaleDiscovery?.stop();
  void sessionManager.stopAll();
});

app.on('activate', () => {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createMainWindow();
  } else {
    mainWindow.show();
    mainWindow.focus();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !tray) {
    app.quit();
  }
});
}
