import {
  AclRule,
  ActiveSessionSummary,
  AddressBookEntry,
  AppSettings,
  AuditLogEntry,
  CapabilityFlags,
  ChatMessage,
  CodecMode,
  DiscoveredPeer,
  FileEntry,
  IdentityData,
  PermissionProfile,
  PlatformOS,
  RecordingMetadata,
  ScalingMode,
  SystemInfoSnapshot,
  TailscaleStatusSnapshot,
  TcpTunnelRule,
  TrustedPeer,
  WhiteboardStroke,
} from '../domain/types';

export interface FileTransferState {
  transferId: string;
  fileName: string;
  direction: 'upload' | 'download';
  transferred: number;
  total: number;
  done: boolean;
}

export interface SessionUiState {
  summary: ActiveSessionSummary;
  scalingMode: ScalingMode;
  keyboardMode: 'translate' | 'scancode';
  swapCmdCtrl: boolean;
  autoAdaptResolution: boolean;
  qualityPreset: 'best' | 'balanced' | 'fast';
  codecMode: CodecMode;
  activeCodecLabel: string;
  grayscale: boolean;
  audioMuted: boolean;
  whiteboardEnabled: boolean;
  whiteboardTool: 'pen' | 'line' | 'arrow' | 'rect';
  whiteboardColor: string;
  strokes: WhiteboardStroke[];
  drawer: 'none' | 'chat' | 'files' | 'sysinfo' | 'terminal' | 'tunnels';
  chat: ChatMessage[];
  sysInfo?: SystemInfoSnapshot;
  terminalText: string;
  terminalStarted: boolean;
  tunnels: TcpTunnelRule[];
  localDir: string;
  localEntries: FileEntry[];
  remoteDir: string;
  remoteEntries: FileEntry[];
  selectedLocalPaths: Set<string>;
  selectedRemotePaths: Set<string>;
  transfers: Map<string, FileTransferState>;
  fps: number;
  frameCountWindow: number;
  lastFpsSampleMs: number;
  rttMs: number;
  transportMode: 'tcp' | 'udp-p2p';
  adaptiveBitrateKbps?: number;
  canvasWidth: number;
  canvasHeight: number;
}

export interface AppState {
  identity: IdentityData | null;
  settings: AppSettings | null;
  profiles: PermissionProfile[];
  aclRules: AclRule[];
  trustedPeers: TrustedPeer[];
  addressBook: AddressBookEntry[];
  discoveredPeers: DiscoveredPeer[];
  tailscale: TailscaleStatusSnapshot | null;
  localIps: string[];
  listenPort: number;
  platform: PlatformOS;
  version: string;
  secretStorageEncrypted: boolean;
  relayConnected: boolean;
  relayHost: string;
  activeTab: string; // 'dashboard' | 'recordings' | 'settings' | `session:${id}`
  settingsSubtab: 'general' | 'profiles' | 'totp' | 'acl' | 'trusted' | 'deploy' | 'audit';
  sessions: Map<string, SessionUiState>;
  recordings: RecordingMetadata[];
  auditLogs: AuditLogEntry[];
  probeStatus: Map<string, 'online' | 'offline' | 'checking'>;
  searchQuery: string;
  tagFilter: string;
  popoutSessionId: string | null;
  popoutDisplayIndex: number;
}

export const CAPABILITY_LABELS: Record<keyof CapabilityFlags, string> = {
  hearAudio: 'Hear Remote Audio',
  controlInput: 'Control Keyboard & Mouse',
  accessClipboard: 'Sync Clipboard',
  useFileManager: 'Use File Manager',
  lockRemoteInput: 'Lock Remote Input',
  triggerRestart: 'Trigger Restart / Safe Mode',
  useWhiteboard: 'Draw on Whiteboard',
  createTcpTunnels: 'Create TCP Tunnels',
  enablePrivacyMode: 'Enable Privacy Mode',
  recordSession: 'Record Session',
  showOperatorCursor: 'Show Operator Cursor',
  querySysInfo: 'Query System Info',
  useRemotePrint: 'Use Remote Print (PDF)',
};

export function createInitialState(): AppState {
  const params = new URLSearchParams(window.location.search);
  const popoutSessionId = params.get('popoutSessionId');
  const popoutDisplayIndex = Number(params.get('displayIndex') || 0);

  return {
    identity: null,
    settings: null,
    profiles: [],
    aclRules: [],
    trustedPeers: [],
    addressBook: [],
    discoveredPeers: [],
    tailscale: null,
    localIps: [],
    listenPort: 47690,
    platform: 'win32',
    version: '1.1.0',
    secretStorageEncrypted: false,
    relayConnected: false,
    relayHost: '',
    activeTab: popoutSessionId ? `session:${popoutSessionId}` : 'dashboard',
    settingsSubtab: 'general',
    sessions: new Map(),
    recordings: [],
    auditLogs: [],
    probeStatus: new Map(),
    searchQuery: '',
    tagFilter: '',
    popoutSessionId,
    popoutDisplayIndex,
  };
}
