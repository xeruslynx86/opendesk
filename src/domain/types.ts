export type PlatformOS = 'win32' | 'darwin' | 'linux' | 'unknown';

export type SessionMode = 'desktop' | 'file-transfer' | 'terminal';

export type QualityPreset = 'best' | 'balanced' | 'fast';
export type TargetFps = 'auto' | 15 | 24 | 30 | 60;
export type TargetBitrateKbps = 'auto' | 1000 | 2000 | 3500 | 6000 | 10000 | 15000;
export type TransportPreference = 'auto' | 'udp-p2p' | 'tcp';
export type NetworkSpeedTier = 'excellent' | 'good' | 'moderate' | 'constrained';

export interface TelemetrySample {
  ts: number;
  fps: number;
  hostCaptureFps: number;
  targetFps: number;
  rttMs: number;
  bitrateKbps: number;
  rxBitrateKbps: number;
  socketQueueKb: number;
  droppedFramesDelta: number;
  transportMode: 'tcp' | 'udp-p2p';
  networkTier: NetworkSpeedTier;
  congested: boolean;
}

export type CodecMode = 'auto' | 'hevc' | 'h264-high' | 'h264' | 'av1' | 'vp9' | 'webp';

export type ScalingMode = 'original' | 'shrink' | 'stretch';

export type KeyboardMode = 'translate' | 'scancode';

export type ColorDepth = 32 | 16 | 8;

export type RemoteCursorShape =
  | 'default'
  | 'text'
  | 'pointer'
  | 'wait'
  | 'progress'
  | 'crosshair'
  | 'move'
  | 'not-allowed'
  | 'ns-resize'
  | 'ew-resize'
  | 'nesw-resize'
  | 'nwse-resize'
  | 'help'
  | 'grab'
  | 'grabbing'
  | 'none';

export type RemotePrintPolicy = 'auto' | 'prompt' | 'save-pdf' | 'dismiss';

export interface CapabilityFlags {
  hearAudio: boolean;
  controlInput: boolean;
  accessClipboard: boolean;
  useFileManager: boolean;
  lockRemoteInput: boolean;
  triggerRestart: boolean;
  useWhiteboard: boolean;
  createTcpTunnels: boolean;
  enablePrivacyMode: boolean;
  recordSession: boolean;
  showOperatorCursor: boolean;
  querySysInfo: boolean;
  useRemotePrint: boolean;
}

export const ALL_CAPABILITY_KEYS: ReadonlyArray<keyof CapabilityFlags> = [
  'hearAudio',
  'controlInput',
  'accessClipboard',
  'useFileManager',
  'lockRemoteInput',
  'triggerRestart',
  'useWhiteboard',
  'createTcpTunnels',
  'enablePrivacyMode',
  'recordSession',
  'showOperatorCursor',
  'querySysInfo',
  'useRemotePrint',
] as const;

export interface PermissionProfile {
  id: string;
  name: string;
  builtIn: boolean;
  allowUnattended: boolean;
  passwordHash?: string; // scrypt$salt$hash
  requireTotp: boolean;
  capabilities: CapabilityFlags;
  fileManagerAllowedDirs?: string[];
}

export interface AclRule {
  id: string;
  label: string;
  pattern: string; // device ID, fingerprint prefix, IP/CIDR, or wildcard alias (e.g. *@it-ops)
  action: 'allow' | 'deny';
  enabled: boolean;
}

export interface TrustedPeer {
  fingerprint: string;
  numericId: string;
  alias: string;
  firstSeen: string;
  lastSeen: string;
  notes?: string;
  autoAcceptUnattended?: boolean;
}

export interface IdentityData {
  workspaceId: string;
  numericId: string; // 9-digit deterministic ID from Ed25519 pubkey
  alias: string; // optional device-name@namespace
  ed25519PublicKeyPem: string;
  ed25519PrivateKeyPem: string;
  tlsCertPem: string;
  tlsKeyPem: string;
  fingerprint: string; // SHA-256 hex of Ed25519 SPKI DER (colon-separated)
  createdAt: string;
}

export interface ProxyConfig {
  mode: 'none' | 'http' | 'socks5';
  host: string;
  port: number;
  username?: string;
  password?: string;
}

export interface RelayConfig {
  enabled: boolean;
  host: string;
  port: number;
  useTls: boolean;
  rejectUnauthorized?: boolean;
  pinnedCertSha256?: string;
  udpHolePunch?: boolean;
  sharedSecret?: string;
  namespace?: string;
}

export interface TotpConfig {
  enabled: boolean;
  secretBase32: string;
  issuer: string;
  accountName: string;
}

export interface AppSettings {
  workspaceId: string;
  listenPort: number;
  bindAddress: string;
  lanDiscoveryEnabled: boolean;
  theme: 'system' | 'dark' | 'light';
  qualityPreset: QualityPreset;
  targetFps?: TargetFps;
  targetBitrateKbps?: TargetBitrateKbps;
  transportPreference?: TransportPreference;
  autoBitrate?: boolean;
  codecMode: CodecMode;
  scalingMode: ScalingMode;
  keyboardMode: KeyboardMode;
  swapCmdCtrl?: boolean;
  swapCmdCtrlAuto?: boolean;
  autoAdaptResolution?: boolean;
  colorDepth: ColorDepth;
  grayscale: boolean;
  showRemoteCursor: boolean;
  showSessionBorder: boolean;
  lockOnDisconnect: boolean;
  autoRecordIncoming: boolean;
  autoRecordOutgoing: boolean;
  recordingDir: string;
  remotePrintPolicy: RemotePrintPolicy;
  aclEnabled: boolean;
  requireTrustedKey: boolean;
  fileManagerAllowedDirs?: string[];
  proxy: ProxyConfig;
  relay: RelayConfig;
  totp: TotpConfig;
  defaultProfileId: string;
  audioCaptureEnabled: boolean;
  portableMode: boolean;
}

export interface AddressBookEntry {
  id: string;
  workspaceId: string;
  name: string;
  host: string; // IP, hostname, WireGuard IP, or 9-digit ID via relay
  port: number;
  useRelay: boolean;
  numericId?: string;
  alias?: string;
  fingerprint?: string;
  macAddress?: string; // for Wake-on-LAN
  tags: string[];
  favorite: boolean;
  notes: string;
  defaultMode: SessionMode;
  lastConnectedAt?: string;
  thumbnailDataUrl?: string;
  hasSavedPassword?: boolean;
}

export interface RecentConnectionEntry {
  id: string;
  workspaceId: string;
  peerId: string;
  peerAlias: string;
  host: string;
  port: number;
  useRelay: boolean;
  os: PlatformOS;
  mode: SessionMode;
  fingerprint: string;
  lastConnectedAt: string;
  hasSavedPassword?: boolean;
}

export interface DiscoveredPeer {
  numericId: string;
  alias: string;
  hostname: string;
  ip: string;
  port: number;
  os: PlatformOS;
  fingerprint: string;
  lastSeenMs: number;
}

export interface AuditLogEntry {
  id: string;
  workspaceId: string;
  direction: 'incoming' | 'outgoing';
  peerId: string;
  peerAlias: string;
  peerAddress: string;
  peerFingerprint: string;
  mode: SessionMode;
  startedAt: string;
  endedAt?: string;
  durationSec?: number;
  status: 'accepted' | 'rejected' | 'auth-failed' | 'completed' | 'error';
  comment?: string;
  tags?: string[];
}

export interface DisplayInfo {
  id: string;
  index: number;
  name: string;
  width: number;
  height: number;
  scaleFactor: number;
  x: number;
  y: number;
  physX?: number;
  physY?: number;
  physWidth?: number;
  physHeight?: number;
  isPrimary: boolean;
}

export interface SystemInfoSnapshot {
  hostname: string;
  osPlatform: PlatformOS;
  osRelease: string;
  osVersion: string;
  arch: string;
  cpuModel: string;
  cpuCores: number;
  totalMemoryBytes: number;
  freeMemoryBytes: number;
  uptimeSeconds: number;
  displays: DisplayInfo[];
  networkInterfaces: Array<{
    name: string;
    address: string;
    mac: string;
    family: string;
    internal: boolean;
  }>;
  disks: Array<{
    mount: string;
    sizeBytes: number;
    freeBytes: number;
    fsType?: string;
  }>;
  serviceMode: 'portable' | 'installed-service';
  elevated: boolean;
  tccPermissions?: {
    screenRecording: 'granted' | 'denied' | 'unknown';
    accessibility: 'granted' | 'denied' | 'unknown';
    fullDiskAccess: 'granted' | 'denied' | 'unknown';
  };
}

export interface MouseInputEvent {
  kind: 'move' | 'down' | 'up' | 'wheel' | 'hwheel';
  x: number; // normalized 0..1 within target display
  y: number; // normalized 0..1 within target display
  displayIndex: number;
  button?: 'left' | 'right' | 'middle' | 'back' | 'forward';
  deltaX?: number;
  deltaY?: number;
}

export interface KeyInputEvent {
  kind: 'down' | 'up';
  mode: KeyboardMode;
  key: string; // logical key e.g. 'a', 'Enter', 'Shift'
  code: string; // physical DOM code e.g. 'KeyA', 'ControlLeft'
  ctrl: boolean;
  alt: boolean;
  shift: boolean;
  meta: boolean;
  sourceOs: PlatformOS;
  swapCmdCtrl?: boolean;
}

export type SpecialKeyAction =
  | 'ctrl-alt-del'
  | 'alt-tab'
  | 'win-cmd'
  | 'print-screen'
  | 'lock-screen'
  | 'task-manager'
  | 'desktop-left'
  | 'desktop-right'
  | 'release-keys';

export interface FileEntry {
  name: string;
  path: string;
  isDirectory: boolean;
  size: number;
  modifiedAt: string;
}

export interface FileTreeEntry {
  relativePath: string;
  fullPath: string;
  isDirectory: boolean;
  size: number;
}

export interface WhiteboardStroke {
  id: string;
  tool: 'pen' | 'line' | 'arrow' | 'rect';
  color: string;
  width: number;
  points: Array<{ x: number; y: number }>; // normalized 0..1
  authorId: string;
}

export interface ChatMessage {
  id: string;
  senderId: string;
  senderAlias: string;
  text: string;
  timestamp: string;
}

export interface TcpTunnelRule {
  id: string;
  direction: 'forward' | 'reverse';
  localHost: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  active: boolean;
  bytesIn: number;
  bytesOut: number;
}

export interface IncomingConsentRequest {
  requestId: string;
  peerId: string;
  peerAlias: string;
  peerOs: PlatformOS;
  peerAddress: string;
  peerFingerprint: string;
  trusted: boolean;
  requestedMode: SessionMode;
  capabilities: CapabilityFlags;
  profileId: string;
}

export interface SwitchSidesConsentRequest {
  requestId: string;
  sessionId: string;
  peerId: string;
  peerAlias: string;
  peerOs: PlatformOS;
  peerAddress: string;
  peerFingerprint: string;
  currentRole: 'controller' | 'host';
  proposedRole: 'controller' | 'host';
  capabilities: CapabilityFlags;
}

export interface ActiveSessionSummary {
  sessionId: string;
  direction: 'incoming' | 'outgoing';
  role: 'controller' | 'host';
  peerId: string;
  peerAlias: string;
  peerOs: PlatformOS;
  peerAddress: string;
  peerFingerprint: string;
  mode: SessionMode;
  capabilities: CapabilityFlags;
  operatorColor: string;
  connectedAt: string;
  privacyMode: boolean;
  remoteInputLocked: boolean;
  recording: boolean;
  displays: DisplayInfo[];
  activeDisplayIndex: number;
  rttMs?: number;
  transportMode?: 'tcp' | 'udp-p2p';
  adaptiveBitrateKbps?: number;
}

export interface SessionStatsUpdate {
  sessionId: string;
  rttMs: number;
  transportMode: 'tcp' | 'udp-p2p';
  adaptiveBitrateKbps?: number;
  droppedVideoFrames: number;
  socketQueueBytes?: number;
  congested?: boolean;
}

export interface HostDiagStats {
  captureFps: number;
  targetFps: number;
  encodeQueueSize: number;
  encoderDroppedFrames: number;
  bitrateKbps: number;
  adaptiveFactor: number;
  width: number;
  height: number;
  codec: string;
  droppedVideoFrames: number;
  socketQueueBytes: number;
  congested: boolean;
  rttMs: number;
  transportMode: 'tcp' | 'udp-p2p';
  networkTier?: NetworkSpeedTier;
  activeDisplayIndex: number;
  updatedAt: number;
}

export interface SessionDiagEntry {
  ts: number;
  side: 'local' | 'remote';
  level: 'info' | 'warn' | 'error';
  category: 'fps' | 'network' | 'encoder' | 'display' | 'session' | 'input';
  message: string;
}

export interface RecordingMetadata {
  id: string;
  filePath: string;
  fileName: string;
  peerId: string;
  peerAlias: string;
  direction: 'incoming' | 'outgoing';
  startedAt: string;
  durationMs: number;
  frameCount: number;
  sizeBytes: number;
}

export interface FrameHeader {
  displayIndex: number;
  width: number;
  height: number;
  tileX: number;
  tileY: number;
  tileWidth: number;
  tileHeight: number;
  isFullFrame: boolean;
  format: 'jpeg' | 'webp' | 'png' | 'h264' | 'hevc' | 'vp9' | 'av1';
  codec?: string;
  keyframe?: boolean;
  timestampMs: number;
  seq: number;
}

export interface AudioChunkHeader {
  sampleRate: number;
  channels: number;
  format: 'pcm16' | 'opus' | 'webm-opus';
  timestampMs: number;
  descriptionBase64?: string;
}

export interface ConnectRequest {
  host: string;
  port: number;
  useRelay?: boolean;
  targetId?: string;
  mode: SessionMode;
  unattendedPassword?: string;
  rememberPassword?: boolean;
  profileId?: string;
  totpCode?: string;
  expectedFingerprint?: string;
}

export interface OpenDeskShortcut {
  version: 1;
  name: string;
  host: string;
  port: number;
  useRelay?: boolean;
  targetId?: string;
  mode: SessionMode;
  fullscreen?: boolean;
  expectedFingerprint?: string;
}

export interface TailscalePeer {
  id: string;
  hostname: string;
  dnsName: string;
  ip: string;
  os: string;
  online: boolean;
  openDeskReachable: boolean;
  port: number;
  lastSeen?: string;
}

export interface TailscaleStatusSnapshot {
  installed: boolean;
  running: boolean;
  backendState: string;
  selfIp?: string;
  selfDnsName?: string;
  selfHostname?: string;
  tailnetName?: string;
  peers: TailscalePeer[];
  checkedAt: string;
  source?: 'localapi' | 'unix-socket' | 'cli';
  diagnosticMessage?: string;
}

export type UpdateStage =
  | 'idle'
  | 'checking'
  | 'available'
  | 'up-to-date'
  | 'downloading'
  | 'applying'
  | 'ready-to-restart'
  | 'error';

export interface UpdateStatus {
  stage: UpdateStage;
  currentVersion: string;
  latestVersion?: string;
  releaseNotes?: string;
  releaseUrl?: string;
  deliveryKind?: 'ota-live' | 'binary-inplace';
  rosettaDetected?: boolean;
  progressPercent?: number;
  transferredBytes?: number;
  totalBytes?: number;
  message?: string;
  checkedAt?: string;
}
