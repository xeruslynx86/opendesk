import { contextBridge, ipcRenderer } from 'electron';
import {
  AclRule,
  AddressBookEntry,
  AppSettings,
  CapabilityFlags,
  CodecMode,
  ConnectRequest,
  KeyInputEvent,
  MouseInputEvent,
  OpenDeskShortcut,
  PermissionProfile,
  QualityPreset,
  SpecialKeyAction,
  TargetBitrateKbps,
  TargetFps,
  TransportPreference,
  WhiteboardStroke,
} from '../domain/types';

const api = {
  // Bootstrap & Identity
  getBootstrap: () => ipcRenderer.invoke('opendesk:bootstrap'),
  updateAlias: (alias: string) => ipcRenderer.invoke('opendesk:update-alias', alias),
  updateSettings: (patch: Partial<AppSettings>) => ipcRenderer.invoke('opendesk:update-settings', patch),
  getServiceStatus: () => ipcRenderer.invoke('opendesk:service-status'),
  getLocalSysInfo: () => ipcRenderer.invoke('opendesk:local-sysinfo'),

  // Security: Profiles, Passwords, TOTP, ACL, Trusted Keys
  upsertProfile: (profile: PermissionProfile, newPlainPassword?: string) =>
    ipcRenderer.invoke('opendesk:upsert-profile', profile, newPlainPassword),
  deleteProfile: (id: string) => ipcRenderer.invoke('opendesk:delete-profile', id),
  setQuickUnattendedPassword: (password: string, enabled: boolean) =>
    ipcRenderer.invoke('opendesk:set-quick-unattended', password, enabled),
  upsertAclRule: (rule: Omit<AclRule, 'id'> & { id?: string }) => ipcRenderer.invoke('opendesk:upsert-acl', rule),
  deleteAclRule: (id: string) => ipcRenderer.invoke('opendesk:delete-acl', id),
  revokeTrustedPeer: (fingerprint: string) => ipcRenderer.invoke('opendesk:revoke-trusted', fingerprint),
  setTrustedAutoAccept: (fingerprint: string, autoAccept: boolean) =>
    ipcRenderer.invoke('opendesk:set-trusted-auto-accept', fingerprint, autoAccept),
  generateTotpSetup: () => ipcRenderer.invoke('opendesk:totp-setup'),
  verifyAndEnableTotp: (code: string, enabled: boolean) =>
    ipcRenderer.invoke('opendesk:totp-toggle', code, enabled),

  // Address Book, History, Saved Auto-Login Credentials, LAN Discovery, Tailscale, WoL, Shortcuts
  upsertAddressBook: (
    entry: Omit<AddressBookEntry, 'id' | 'workspaceId' | 'hasSavedPassword'> & {
      id?: string;
      unattendedPassword?: string;
    }
  ) => ipcRenderer.invoke('opendesk:upsert-address-book', entry),
  deleteAddressBook: (id: string) => ipcRenderer.invoke('opendesk:delete-address-book', id),
  getRecentConnections: () => ipcRenderer.invoke('opendesk:recent-connections'),
  deleteRecentConnection: (id: string) => ipcRenderer.invoke('opendesk:delete-recent', id),
  clearRecentConnections: () => ipcRenderer.invoke('opendesk:clear-recent'),
  savePeerPassword: (
    lookup: { fingerprint?: string; host?: string; port?: number; targetId?: string },
    password: string
  ) => ipcRenderer.invoke('opendesk:save-peer-password', lookup, password),
  clearSavedPassword: (lookup: { fingerprint?: string; host?: string; port?: number; targetId?: string }) =>
    ipcRenderer.invoke('opendesk:clear-saved-password', lookup),
  probePeer: (host: string, port: number) => ipcRenderer.invoke('opendesk:probe-peer', host, port),
  refreshTailscale: () => ipcRenderer.invoke('opendesk:refresh-tailscale'),
  restrictAclToTailscale: () => ipcRenderer.invoke('opendesk:restrict-acl-tailscale'),
  sendWol: (macAddress: string, broadcastAddress?: string) =>
    ipcRenderer.invoke('opendesk:send-wol', macAddress, broadcastAddress),
  createShortcutFile: (shortcut: OpenDeskShortcut) => ipcRenderer.invoke('opendesk:create-shortcut', shortcut),
  copyText: (text: string) => ipcRenderer.invoke('opendesk:copy-text', text),
  syncClipboardNow: (sessionId?: string) => ipcRenderer.invoke('opendesk:sync-clipboard-now', sessionId),

  // In-App Live Updater (OTA + In-Place Binary)
  checkForUpdates: () => ipcRenderer.invoke('opendesk:check-updates'),
  installUpdate: () => ipcRenderer.invoke('opendesk:install-update'),

  // Sessions
  connect: (req: ConnectRequest) => ipcRenderer.invoke('opendesk:connect', req),
  connectTargetString: (target: string, extra?: Partial<ConnectRequest>) =>
    ipcRenderer.invoke('opendesk:connect-target', target, extra),
  disconnect: (sessionId: string) => ipcRenderer.invoke('opendesk:disconnect', sessionId),
  resolveConsent: (
    requestId: string,
    accepted: boolean,
    capabilities?: CapabilityFlags,
    trustPeer?: boolean,
    autoAcceptUnattended?: boolean
  ) => ipcRenderer.invoke('opendesk:resolve-consent', requestId, accepted, capabilities, trustPeer, autoAcceptUnattended),
  resolveSwitchSides: (requestId: string, accepted: boolean, capabilities?: CapabilityFlags) =>
    ipcRenderer.invoke('opendesk:resolve-switch-sides', requestId, accepted, capabilities),
  updateSessionCapabilities: (sessionId: string, capabilities: CapabilityFlags) =>
    ipcRenderer.invoke('opendesk:update-session-caps', sessionId, capabilities),
  saveSessionComment: (auditLogId: string, comment: string, tags: string[]) =>
    ipcRenderer.invoke('opendesk:save-session-comment', auditLogId, comment, tags),

  // Display, Input & Controls
  sendMouse: (sessionId: string, ev: MouseInputEvent) => ipcRenderer.send('opendesk:mouse', sessionId, ev),
  sendKey: (sessionId: string, ev: KeyInputEvent) => ipcRenderer.send('opendesk:key', sessionId, ev),
  sendSpecialKey: (sessionId: string, action: SpecialKeyAction) =>
    ipcRenderer.invoke('opendesk:special-key', sessionId, action),
  selectDisplay: (sessionId: string, displayIndex: number) =>
    ipcRenderer.invoke('opendesk:select-display', sessionId, displayIndex),
  openMonitorPopout: (sessionId: string, displayIndex: number) =>
    ipcRenderer.invoke('opendesk:open-monitor-popout', sessionId, displayIndex),
  setPopoutDisplay: (sessionId: string, prevDisplayIndex: number, nextDisplayIndex: number) =>
    ipcRenderer.invoke('opendesk:set-popout-display', sessionId, prevDisplayIndex, nextDisplayIndex),
  setQuality: (
    sessionId: string,
    qualityPreset: QualityPreset,
    colorDepth: number,
    grayscale: boolean,
    codecMode?: CodecMode,
    targetFps?: TargetFps,
    autoBitrate?: boolean,
    targetBitrateKbps?: TargetBitrateKbps,
    transportPreference?: TransportPreference
  ) =>
    ipcRenderer.invoke(
      'opendesk:set-quality',
      sessionId,
      qualityPreset,
      colorDepth,
      grayscale,
      codecMode,
      targetFps,
      autoBitrate,
      targetBitrateKbps,
      transportPreference
    ),
  setAudioEnabled: (sessionId: string, enabled: boolean) =>
    ipcRenderer.invoke('opendesk:set-audio', sessionId, enabled),
  setRemoteInputLock: (sessionId: string, locked: boolean) =>
    ipcRenderer.invoke('opendesk:set-input-lock', sessionId, locked),
  setPrivacyMode: (sessionId: string, enabled: boolean) =>
    ipcRenderer.invoke('opendesk:set-privacy-mode', sessionId, enabled),
  switchSides: (sessionId: string, proposedHostCapabilities?: CapabilityFlags) =>
    ipcRenderer.invoke('opendesk:switch-sides', sessionId, proposedHostCapabilities),
  requestKeyframe: (sessionId: string, displayIndex: number) =>
    ipcRenderer.send('opendesk:request-keyframe', sessionId, displayIndex),
  requestDisplayResolution: (sessionId: string, displayIndex: number, width: number, height: number) =>
    ipcRenderer.invoke('opendesk:request-display-res', sessionId, displayIndex, width, height),
  restoreDisplayResolution: (sessionId: string) =>
    ipcRenderer.invoke('opendesk:restore-display-res', sessionId),
  runWindowsServiceAction: (action: 'install' | 'uninstall') =>
    ipcRenderer.invoke('opendesk:win-service-action', action),
  saveScreenshot: (dataUrl: string, defaultName: string) =>
    ipcRenderer.invoke('opendesk:save-screenshot', dataUrl, defaultName),

  // Collaboration & Diagnostics
  sendChat: (sessionId: string, text: string) => ipcRenderer.invoke('opendesk:send-chat', sessionId, text),
  sendWhiteboardStroke: (sessionId: string, stroke: WhiteboardStroke) =>
    ipcRenderer.send('opendesk:wb-stroke', sessionId, stroke),
  clearWhiteboard: (sessionId: string) => ipcRenderer.invoke('opendesk:wb-clear', sessionId),
  undoWhiteboard: (sessionId: string) => ipcRenderer.invoke('opendesk:wb-undo', sessionId),
  requestSysInfo: (sessionId: string) => ipcRenderer.invoke('opendesk:request-sysinfo', sessionId),
  sendPowerAction: (sessionId: string, action: 'restart' | 'restart-safemode') =>
    ipcRenderer.invoke('opendesk:power-action', sessionId, action),
  requestElevation: (sessionId: string) => ipcRenderer.invoke('opendesk:request-elevation', sessionId),
  relayWol: (sessionId: string, macAddress: string) => ipcRenderer.invoke('opendesk:relay-wol', sessionId, macAddress),
  sendRemotePrint: (sessionId: string) => ipcRenderer.invoke('opendesk:send-remote-print', sessionId),

  // Headless Remote Terminal (Real PTY)
  startTerminal: (sessionId: string, cols = 100, rows = 30) =>
    ipcRenderer.invoke('opendesk:term-start', sessionId, cols, rows),
  sendTerminalInput: (sessionId: string, data: string) => ipcRenderer.send('opendesk:term-input', sessionId, data),
  resizeTerminal: (sessionId: string, cols: number, rows: number) =>
    ipcRenderer.send('opendesk:term-resize', sessionId, cols, rows),
  stopTerminal: (sessionId: string) => ipcRenderer.invoke('opendesk:term-stop', sessionId),

  // File Manager
  listLocalFiles: (dirPath: string) => ipcRenderer.invoke('opendesk:local-files', dirPath),
  localMkdir: (dirPath: string) => ipcRenderer.invoke('opendesk:local-mkdir', dirPath),
  localRename: (oldPath: string, newPath: string) => ipcRenderer.invoke('opendesk:local-rename', oldPath, newPath),
  localDelete: (targetPath: string) => ipcRenderer.invoke('opendesk:local-delete', targetPath),
  requestRemoteFiles: (sessionId: string, dirPath: string) =>
    ipcRenderer.invoke('opendesk:remote-files', sessionId, dirPath),
  remoteMkdir: (sessionId: string, dirPath: string) => ipcRenderer.invoke('opendesk:remote-mkdir', sessionId, dirPath),
  remoteRename: (sessionId: string, oldPath: string, newPath: string) =>
    ipcRenderer.invoke('opendesk:remote-rename', sessionId, oldPath, newPath),
  remoteDelete: (sessionId: string, targetPath: string) =>
    ipcRenderer.invoke('opendesk:remote-delete', sessionId, targetPath),
  uploadFile: (sessionId: string, localPath: string, remoteTargetDir: string) =>
    ipcRenderer.invoke('opendesk:upload-file', sessionId, localPath, remoteTargetDir),
  downloadFile: (sessionId: string, remoteFilePath: string, localTargetDir: string, isDirectory = false) =>
    ipcRenderer.invoke('opendesk:download-file', sessionId, remoteFilePath, localTargetDir, isDirectory),
  cancelTransfer: (sessionId: string, transferId: string) =>
    ipcRenderer.invoke('opendesk:cancel-transfer', sessionId, transferId),

  // TCP Tunnels
  addForwardTunnel: (
    sessionId: string,
    localHost: string,
    localPort: number,
    remoteHost: string,
    remotePort: number
  ) => ipcRenderer.invoke('opendesk:tunnel-forward', sessionId, localHost, localPort, remoteHost, remotePort),
  addReverseTunnel: (
    sessionId: string,
    remoteBindPort: number,
    localTargetHost: string,
    localTargetPort: number
  ) => ipcRenderer.invoke('opendesk:tunnel-reverse', sessionId, remoteBindPort, localTargetHost, localTargetPort),
  removeTunnel: (sessionId: string, ruleId: string) => ipcRenderer.invoke('opendesk:tunnel-remove', sessionId, ruleId),
  getTunnels: (sessionId: string) => ipcRenderer.invoke('opendesk:tunnel-list', sessionId),

  // Recordings & Audit
  toggleRecording: (sessionId: string, enabled: boolean) =>
    ipcRenderer.invoke('opendesk:toggle-recording', sessionId, enabled),
  listRecordings: () => ipcRenderer.invoke('opendesk:list-recordings'),
  loadRecording: (filePath: string) => ipcRenderer.invoke('opendesk:load-recording', filePath),
  deleteRecording: (filePath: string) => ipcRenderer.invoke('opendesk:delete-recording', filePath),
  getAuditLogs: () => ipcRenderer.invoke('opendesk:audit-logs'),
  exportAuditCsv: () => ipcRenderer.invoke('opendesk:export-audit-csv'),
  openDeployFolder: () => ipcRenderer.invoke('opendesk:open-deploy-folder'),
  logDiag: (payload: {
    side?: 'local' | 'remote' | 'main';
    level: 'info' | 'warn' | 'error';
    category: 'fps' | 'network' | 'encoder' | 'display' | 'session' | 'input';
    message: string;
  }) => ipcRenderer.send('opendesk:diag-log', payload),
  openLogsDir: () => ipcRenderer.invoke('opendesk:open-logs-dir') as Promise<{ ok: boolean; logsDir: string; logPath: string }>,
  readDiagLog: (maxLines = 250) =>
    ipcRenderer.invoke('opendesk:read-diag-log', maxLines) as Promise<{ logPath: string; logsDir: string; tail: string }>,
  collectEndToEndLogs: (sessionId: string, localUiReport = '') =>
    ipcRenderer.invoke('opendesk:collect-e2e-logs', sessionId, localUiReport) as Promise<{
      ok: boolean;
      bundle: string;
      remoteIncluded: boolean;
    }>,

  // Capture Worker Channels
  setPendingDisplayMediaSource: (sourceId: string) =>
    ipcRenderer.invoke('opendesk:set-pending-display-source', sourceId),
  getCaptureSources: (withThumbnails = false) => ipcRenderer.invoke('opendesk:capture-sources', withThumbnails),
  pushCapturedFrame: (header: unknown, bytes: Uint8Array) =>
    ipcRenderer.send('opendesk:captured-frame', header, bytes),
  pushCapturedAudio: (header: unknown, bytes: Uint8Array) =>
    ipcRenderer.send('opendesk:captured-audio', header, bytes),
  pushCaptureDiag: (payload: unknown) => ipcRenderer.send('opendesk:capture-diag', payload),

  // Event Subscriptions
  on: (channel: string, listener: (...args: unknown[]) => void) => {
    const wrapped = (_event: Electron.IpcRendererEvent, ...args: unknown[]) => listener(...args);
    ipcRenderer.on(channel, wrapped);
    return () => ipcRenderer.removeListener(channel, wrapped);
  },
};

contextBridge.exposeInMainWorld('opendesk', api);

export type OpenDeskPreloadApi = typeof api;
