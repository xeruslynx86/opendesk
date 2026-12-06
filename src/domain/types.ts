export type PlatformOS = 'win32' | 'darwin' | 'linux' | 'unknown';

export type SessionMode = 'desktop' | 'file-transfer' | 'terminal';

export type QualityPreset = 'best' | 'balanced' | 'fast';

export type ScalingMode = 'original' | 'shrink' | 'stretch';

export type KeyboardMode = 'translate' | 'scancode';

export type ColorDepth = 32 | 16 | 8;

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
  scalingMode: ScalingMode;
  keyboardMode: KeyboardMode;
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
}

export type SpecialKeyAction =
  | 'ctrl-alt-del'
  | 'alt-tab'
  | 'win-cmd'
  | 'print-screen'
  | 'lock-screen'
  | 'task-manager';

export interface FileEntry {
  name: string;
  path: string;
  isDirectory: boolean;
  size: number;
  modifiedAt: string;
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
  format: 'jpeg' | 'webp' | 'png';
  timestampMs: number;
  seq: number;
}

export interface AudioChunkHeader {
  sampleRate: number;
  channels: number;
  format: 'pcm16' | 'webm-opus';
  timestampMs: number;
}

export interface ConnectRequest {
  host: string;
  port: number;
  useRelay?: boolean;
  targetId?: string;
  mode: SessionMode;
  unattendedPassword?: string;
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
}
