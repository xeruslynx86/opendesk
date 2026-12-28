import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import {
  ActiveSessionSummary,
  AudioChunkHeader,
  CapabilityFlags,
  ChatMessage,
  CodecMode,
  ConnectRequest,
  DisplayInfo,
  FileEntry,
  FileTreeEntry,
  FrameHeader,
  HostDiagStats,
  IncomingConsentRequest,
  KeyInputEvent,
  MouseInputEvent,
  PlatformOS,
  QualityPreset,
  RemoteCursorShape,
  SessionDiagEntry,
  SessionMode,
  SessionStatsUpdate,
  SpecialKeyAction,
  SwitchSidesConsentRequest,
  SystemInfoSnapshot,
  TargetBitrateKbps,
  TargetFps,
  TcpTunnelRule,
  TransportPreference,
  WhiteboardStroke,
} from '../domain/types';
import {
  computePublicKeyFingerprint,
  deriveNumericId,
  signChallenge,
  verifyChallenge,
  verifyPassword,
  verifyTotpCode,
} from '../domain/crypto';
import { DecodedFrame, encodeFrame, FrameDecoder, MessageType } from '../domain/protocol';
import {
  createInitialNetworkAdaptState,
  NetworkAdaptState,
  normalizeTargetBitrateKbps,
  normalizeTransportPreference,
  resolveNumericFps,
  resolveTargetBitrateBps,
  stepNetworkAdaptation,
} from '../domain/network-adapt';
import {
  defaultInteractiveCapabilities,
  evaluateAcl,
  intersectCapabilities,
  isExactAllowedRoot,
  isPathWithinAllowedDirs,
} from '../domain/security';
import { normalizePlatform } from '../domain/keymap';
import { sendWakeOnLan } from '../domain/wol';
import { OpenDeskStore } from '../persistence/store';
import { connectToPeer, OpenDeskTlsServer } from './tls-transport';
import { PrioritySocketWriter } from './priority-writer';
import { UdpCandidate, UdpMediaChannel } from './udp-media';
import { TcpTunnelManager } from './tcp-tunnel';
import { SessionRecorder } from './recording';
import { OsInputBridge } from '../platform/os-bridge';
import { PtyHostSession, spawnHostPty } from '../platform/pty-host';
import { collectSystemInfo } from '../platform/sysinfo';

const OPERATOR_COLORS = ['#38bdf8', '#f472b6', '#4ade80', '#fbbf24', '#a78bfa', '#fb7185'];
const MAX_CLIPBOARD_IMAGE_BYTES = 8 * 1024 * 1024; // 8 MB safety cap

export interface PendingConsentEntry {
  request: IncomingConsentRequest;
  resolve: (decision: {
    accepted: boolean;
    capabilities?: CapabilityFlags;
    trustPeer?: boolean;
    autoAcceptUnattended?: boolean;
  }) => void;
  socket: tls.TLSSocket;
  peerPublicKeyPem: string;
}

interface ActiveSessionInternal {
  summary: ActiveSessionSummary;
  socket: tls.TLSSocket;
  writer: PrioritySocketWriter;
  udpChannel: UdpMediaChannel | null;
  decoder: FrameDecoder;
  tunnels: TcpTunnelManager;
  recorder: SessionRecorder | null;
  auditLogId: string;
  startedMs: number;
  fileManagerAllowedDirs: string[];
  pendingFileUploads: Map<string, { targetPath: string; partPath: string; fd: number; received: number; total: number }>;
  pendingFileDownloads: Map<
    string,
    { localPath: string; partPath: string; fd: number | null; received: number; total: number; resumeOffset: number }
  >;
  pendingResumeQueries: Map<string, (offset: number) => void>;
  pendingTreeRequests: Map<string, (entries: FileTreeEntry[], error?: string) => void>;
  pendingDiagLogRequests: Map<string, (res: { peerMeta?: Record<string, unknown>; peerLogs?: string; error?: string }) => void>;
  activeOutgoingTransfers: Map<string, { cancel: () => void }>;
  subscribedDisplays: Set<number>;
  popoutDisplays: Set<number>;
  terminals: Map<string, PtyHostSession>;
  qualityPreset: QualityPreset;
  targetFps: TargetFps;
  targetBitrateKbps: TargetBitrateKbps;
  transportPreference: TransportPreference;
  autoBitrate: boolean;
  codecMode: CodecMode;
  colorDepth: number;
  grayscale: boolean;
  audioEnabled: boolean;
  rttMs: number;
  adaptiveBitrateFactor: number;
  lastAdaptiveStepMs: number;
  congestionStreak: number;
  networkAdapt: NetworkAdaptState;
  lastReportedDroppedFrames: number;
  lastReportedUdpDropped: number;
  lastReportedUdpRecovered: number;
  lastUdpRecoveryLogMs: number;
  lastUdpTcpFallbackLogMs: number;
  pingTimer: NodeJS.Timeout | null;
  pendingPingTs: number[];
  lastPongSentTs: number;
  tcpStallPaused: boolean;
  tcpStallStartedMs: number;
  tcpVideoFenceUntilMs: number;
  displayModeAdapted: boolean;
}

export interface SessionManagerHooks {
  getDisplays: () => DisplayInfo[];
  getClipboardText: () => string;
  setClipboardText: (text: string) => void;
  hasClipboardImage?: () => boolean;
  getClipboardImageHash?: () => string | null;
  getClipboardImagePng?: () => Buffer | null;
  setClipboardImagePng?: (pngBytes: Buffer) => void;
  setPrivacyCurtain: (enabled: boolean) => void;
  setSessionBorder: (enabled: boolean, label?: string) => void;
  onRemotePrintJob: (job: { sessionId: string; fileName: string; pdfBytes: Buffer }) => void;
  getExecutableInfo: () => { execPath: string; args: string[] };
  onDiagLog?: (
    side: 'local' | 'remote' | 'main',
    level: SessionDiagEntry['level'],
    category: SessionDiagEntry['category'],
    message: string
  ) => void;
  getLocalDiagLogTail?: (maxLines?: number) => string;
  getLocalDiagMeta?: () => Record<string, unknown>;
}

export class SessionManager extends EventEmitter {
  private readonly store: OpenDeskStore;
  private readonly osBridge: OsInputBridge;
  private readonly hooks: SessionManagerHooks;
  private tlsServer: OpenDeskTlsServer | null = null;
  private sessions = new Map<string, ActiveSessionInternal>();
  private pendingConsents = new Map<string, PendingConsentEntry>();
  private pendingSwitchSides = new Map<string, { request: SwitchSidesConsentRequest; timer: NodeJS.Timeout }>();
  private pendingOutgoingSwitchSides = new Map<string, { proposedHostCapabilities?: CapabilityFlags }>();
  private colorCursor = 0;
  private listenPort = 0;
  private lastClipboard = '';
  private lastClipboardImageHash = '';
  private lastAppliedImageHashes = new Set<string>();
  private clipboardTimer: NodeJS.Timeout | null = null;
  private clipboardQuickTimers = new Set<NodeJS.Timeout>();
  private clipboardPollTick = 0;

  constructor(store: OpenDeskStore, osBridge: OsInputBridge, hooks: SessionManagerHooks) {
    super();
    this.store = store;
    this.osBridge = osBridge;
    this.hooks = hooks;
    this.osBridge.setDiagHandler?.((level, message) => {
      this.hooks.onDiagLog?.('main', level, 'input', message);
      for (const s of this.sessions.values()) {
        if (s.summary.role === 'host') {
          this.emitHostDiagEvent(s, level, 'input', message);
        }
      }
    });
    this.osBridge.setCursorShapeHandler?.((shape: RemoteCursorShape) => {
      for (const s of this.sessions.values()) {
        if (s.summary.role === 'host' && s.summary.mode === 'desktop' && !s.socket.destroyed) {
          s.writer.enqueue(MessageType.CursorShape, { shape });
        }
      }
    });
  }

  private syncCursorWatch(): void {
    const hasHostDesktop = Array.from(this.sessions.values()).some(
      (s) => s.summary.role === 'host' && s.summary.mode === 'desktop'
    );
    this.osBridge.setCursorWatchEnabled?.(hasHostDesktop);
  }

  async startServer(): Promise<number> {
    const settings = this.store.getSettings();
    const identity = this.store.getIdentity();
    this.tlsServer = new OpenDeskTlsServer(identity, settings.relay, settings.proxy);
    this.tlsServer.on('connection', (sock: tls.TLSSocket, remoteAddr: string) => {
      this.handleIncomingConnection(sock, remoteAddr);
    });
    this.tlsServer.on('relay-status', (status: { connected: boolean; host: string }) => {
      this.emit('relay-status', status);
    });
    this.listenPort = await this.tlsServer.start(settings.bindAddress, settings.listenPort);

    this.startClipboardWatcher();
    return this.listenPort;
  }

  getListenPort(): number {
    return this.listenPort;
  }

  updateNetworkConfig(): void {
    const settings = this.store.getSettings();
    this.tlsServer?.updateRelayConfig(settings.relay, settings.proxy);
  }

  async stopAll(): Promise<void> {
    if (this.clipboardTimer) {
      clearInterval(this.clipboardTimer);
      this.clipboardTimer = null;
    }
    for (const t of this.clipboardQuickTimers) {
      clearTimeout(t);
    }
    this.clipboardQuickTimers.clear();
    for (const [reqId, pending] of this.pendingConsents.entries()) {
      pending.resolve({ accepted: false });
      pending.socket.destroy();
      this.pendingConsents.delete(reqId);
    }
    for (const [reqId, pending] of this.pendingSwitchSides.entries()) {
      clearTimeout(pending.timer);
      this.pendingSwitchSides.delete(reqId);
    }
    this.pendingOutgoingSwitchSides.clear();
    for (const sessionId of Array.from(this.sessions.keys())) {
      this.disconnectSession(sessionId, 'Application shutting down');
    }
    if (this.tlsServer) {
      await this.tlsServer.stop();
      this.tlsServer = null;
    }
    this.osBridge.stop();
  }

  getActiveSessions(): ActiveSessionSummary[] {
    return Array.from(this.sessions.values()).map((s) => ({ ...s.summary }));
  }

  getHostCaptureDemand(): {
    needed: boolean;
    displayIndices: number[];
    qualityPreset: QualityPreset;
    targetFps: 15 | 24 | 30 | 60;
    targetBitrateKbps: TargetBitrateKbps;
    codecMode: CodecMode;
    grayscale: boolean;
    audioNeeded: boolean;
    adaptiveBitrateFactor: number;
  } {
    const hostSessions = Array.from(this.sessions.values()).filter(
      (s) => s.summary.role === 'host' && s.summary.mode === 'desktop'
    );
    if (hostSessions.length === 0) {
      return {
        needed: false,
        displayIndices: [],
        qualityPreset: 'balanced',
        targetFps: resolveNumericFps(this.store.getSettings().targetFps, 30),
        targetBitrateKbps: normalizeTargetBitrateKbps(this.store.getSettings().targetBitrateKbps),
        codecMode: this.store.getSettings().codecMode ?? 'auto',
        grayscale: false,
        audioNeeded: false,
        adaptiveBitrateFactor: 1,
      };
    }
    const indices = new Set<number>();
    let bestPreset: QualityPreset = 'fast';
    let maxFps: 15 | 24 | 30 | 60 = 15;
    let targetBitrateKbps: TargetBitrateKbps = hostSessions[0].targetBitrateKbps;
    let codecMode: CodecMode =
      hostSessions[0].codecMode === 'auto' ? hostSessions[0].networkAdapt.effectiveCodec : hostSessions[0].codecMode;
    let grayscale = true;
    let audioNeeded = false;
    let minBitrateFactor = 1;
    for (const s of hostSessions) {
      if (s.subscribedDisplays.size > 0) {
        for (const idx of s.subscribedDisplays) indices.add(idx);
      } else {
        indices.add(s.summary.activeDisplayIndex);
      }
      if (s.qualityPreset === 'best') bestPreset = 'best';
      else if (s.qualityPreset === 'balanced' && bestPreset === 'fast') bestPreset = 'balanced';
      const sessionFps = s.targetFps === 'auto' ? s.networkAdapt.effectiveFps : resolveNumericFps(s.targetFps, 30);
      if (sessionFps > maxFps) maxFps = sessionFps;
      if (typeof s.targetBitrateKbps === 'number') {
        targetBitrateKbps =
          typeof targetBitrateKbps === 'number'
            ? (Math.min(targetBitrateKbps, s.targetBitrateKbps) as TargetBitrateKbps)
            : s.targetBitrateKbps;
      }
      const sessionCodec = s.codecMode === 'auto' ? s.networkAdapt.effectiveCodec : s.codecMode;
      if (sessionCodec === 'webp') codecMode = 'webp';
      if (!s.grayscale) grayscale = false;
      if (s.summary.capabilities.hearAudio && s.audioEnabled) audioNeeded = true;
      if (s.adaptiveBitrateFactor < minBitrateFactor) minBitrateFactor = s.adaptiveBitrateFactor;
    }
    return {
      needed: true,
      displayIndices: Array.from(indices).sort((a, b) => a - b),
      qualityPreset: bestPreset,
      targetFps: maxFps,
      targetBitrateKbps,
      codecMode,
      grayscale,
      audioNeeded,
      adaptiveBitrateFactor: minBitrateFactor,
    };
  }

  /**
   * Receives live capture & encoder telemetry from the host capture worker and forwards
   * combined host capture + socket/network diagnostics to both the local UI and connected controllers.
   */
  reportCaptureDiagnostics(payload: {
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
  }): void {
    const now = Date.now();
    for (const session of this.sessions.values()) {
      if (session.summary.role !== 'host' || session.summary.mode !== 'desktop') continue;
      const wStats = session.writer.getStats();
      const udpStats = session.udpChannel?.getStats();
      const totalDroppedFrames = wStats.droppedVideoFrames + (udpStats?.droppedFrames ?? 0);
      const hostStats: HostDiagStats = {
        captureFps: payload.captureFps,
        targetFps: payload.targetFps,
        encodeQueueSize: payload.encodeQueueSize,
        encoderDroppedFrames: payload.encoderDroppedFrames,
        bitrateKbps: payload.bitrateKbps,
        adaptiveFactor: session.adaptiveBitrateFactor,
        width: payload.width,
        height: payload.height,
        codec: payload.codec,
        droppedVideoFrames: totalDroppedFrames,
        socketQueueBytes: wStats.queuedBytes,
        congested: wStats.congested,
        rttMs: Math.round(session.rttMs),
        transportMode: session.udpChannel?.isConnected() ? 'udp-p2p' : 'tcp',
        networkTier: session.networkAdapt.tier,
        activeDisplayIndex: payload.activeDisplayIndex,
        updatedAt: now,
      };

      const events: SessionDiagEntry[] = [];
      if (payload.event) {
        events.push({ ts: now, side: 'remote', ...payload.event });
        this.hooks.onDiagLog?.('main', payload.event.level, payload.event.category, `[capture] ${payload.event.message}`);
      }
      if (totalDroppedFrames > session.lastReportedDroppedFrames) {
        const delta = totalDroppedFrames - session.lastReportedDroppedFrames;
        session.lastReportedDroppedFrames = totalDroppedFrames;
        events.push({
          ts: now,
          side: 'remote',
          level: 'warn',
          category: 'network',
          message: session.udpChannel?.isConnected()
            ? `UDP dropped ${delta} video frame${delta > 1 ? 's' : ''} after NACK retries (recovered ${udpStats?.recoveredFrames ?? 0}, RTT ${Math.round(session.rttMs)} ms)`
            : `Host socket dropped ${delta} stale video frame${delta > 1 ? 's' : ''} (queue ${(wStats.queuedBytes / 1024).toFixed(0)} KB, RTT ${Math.round(session.rttMs)} ms)`,
        });
      }

      // Notify local host UI (as side='local')
      this.emit('diag-telemetry', {
        sessionId: session.summary.sessionId,
        hostStats,
        events: events.map((e) => ({ ...e, side: 'local' as const })),
      });

      // Forward over control channel to controller (as side='remote')
      if (!session.socket.destroyed) {
        session.writer.enqueue(MessageType.DiagTelemetry, {
          hostStats,
          events,
        });
      }
    }
  }

  /**
   * Broadcasts a captured frame from the host capture worker to all active host sessions viewing that display.
   * Uses the direct P2P UDP tunnel when punched and frame fits within UDP fragment cap; otherwise
   * routes through the session's PrioritySocketWriter (P2 Video lane) with stale-frame drop protection.
   */
  broadcastCapturedFrame(header: FrameHeader, imageBytes: Buffer): void {
    const encoded = encodeFrame(MessageType.ScreenFrame, header, imageBytes);
    const isKeyframe = Boolean(header.keyframe || header.isFullFrame);
    const now = Date.now();
    for (const session of this.sessions.values()) {
      if (session.summary.role !== 'host' || session.summary.mode !== 'desktop') continue;
      if (!session.subscribedDisplays.has(header.displayIndex)) continue;

      let sentUdp = false;
      const udpReady = Boolean(session.udpChannel?.isConnected());
      // Avoid UDP deltas overtaking an oversized TCP keyframe that just fell back to TCP
      const fencedToTcp = now < session.tcpVideoFenceUntilMs && !isKeyframe;
      if (udpReady && !fencedToTcp) {
        sentUdp = session.udpChannel!.sendEncodedFrame(encoded);
        if (!sentUdp) {
          // Oversized frame (>253 KB) had to use TCP; keep immediate trailing deltas on TCP briefly
          // so they arrive in strict seq order behind this frame instead of racing over UDP.
          session.tcpVideoFenceUntilMs = now + 140;
          if (now - session.lastUdpTcpFallbackLogMs >= 5000) {
            session.lastUdpTcpFallbackLogMs = now;
            this.emitHostDiagEvent(
              session,
              'info',
              'network',
              `Oversized ${isKeyframe ? 'keyframe' : 'delta'} (${Math.round(encoded.length / 1024)} KB) exceeded UDP cap — routed over TCP with 140 ms order fence`
            );
          }
        }
      }
      if (!sentUdp && !session.socket.destroyed) {
        session.writer.enqueueEncoded(MessageType.ScreenFrame, encoded, {
          displayIndex: header.displayIndex,
          isKeyframe,
        });
      }
      if (session.recorder) {
        session.recorder.appendFrame(header, imageBytes);
      }
    }
  }

  broadcastCapturedAudio(header: AudioChunkHeader, audioBytes: Buffer): void {
    const encoded = encodeFrame(MessageType.AudioChunk, header, audioBytes);
    for (const session of this.sessions.values()) {
      if (session.summary.role !== 'host' || session.summary.mode !== 'desktop') continue;
      if (!session.summary.capabilities.hearAudio || !session.audioEnabled) continue;

      let sentUdp = false;
      if (session.udpChannel?.isConnected()) {
        sentUdp = session.udpChannel.sendEncodedFrame(encoded);
      }
      if (!sentUdp && !session.socket.destroyed) {
        session.writer.enqueueEncoded(MessageType.AudioChunk, encoded);
      }
    }
  }

  // --- Outgoing Controller Connection ---

  async connectOutgoing(req: ConnectRequest): Promise<ActiveSessionSummary> {
    const settings = this.store.getSettings();
    const identity = this.store.getIdentity();

    const socket = await connectToPeer({
      host: req.host,
      port: req.port,
      identity,
      proxy: settings.proxy,
      relay: settings.relay,
      useRelay: req.useRelay,
      targetId: req.targetId,
    });

    const decoder = new FrameDecoder();
    const pendingHandshakeFrames: DecodedFrame[] = [];
    const clientChallenge = crypto.randomBytes(32);

    const waitNextFrame = <T = Record<string, unknown>>(timeoutMs = 60_000): Promise<DecodedFrame<T>> => {
      if (pendingHandshakeFrames.length > 0) {
        return Promise.resolve(pendingHandshakeFrames.shift()! as DecodedFrame<T>);
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          cleanup();
          reject(new Error('Timed out waiting for remote peer response'));
        }, timeoutMs);

        const onData = (chunk: Buffer) => {
          try {
            const frames = decoder.push(chunk);
            if (frames.length > 0) {
              if (frames.length > 1) {
                pendingHandshakeFrames.push(...frames.slice(1));
              }
              cleanup();
              resolve(frames[0] as DecodedFrame<T>);
            }
          } catch (err) {
            cleanup();
            reject(err);
          }
        };
        const onClose = () => {
          cleanup();
          reject(new Error('Remote peer closed connection during handshake'));
        };
        const onErr = (err: Error) => {
          cleanup();
          reject(err);
        };
        const cleanup = () => {
          clearTimeout(timer);
          socket.off('data', onData);
          socket.off('close', onClose);
          socket.off('error', onErr);
        };

        socket.on('data', onData);
        socket.once('close', onClose);
        socket.once('error', onErr);
      });
    };

    // 1. Send Client Hello
    socket.write(
      encodeFrame(MessageType.Hello, {
        version: 1,
        numericId: identity.numericId,
        alias: identity.alias,
        os: normalizePlatform(process.platform),
        ed25519PublicKeyPem: identity.ed25519PublicKeyPem,
        mode: req.mode,
      })
    );

    // 2. Receive Server Challenge + Hello
    const challengeFrame = await waitNextFrame<{
      error?: string;
      numericId: string;
      alias: string;
      os: PlatformOS;
      ed25519PublicKeyPem: string;
      challengeBase64: string;
    }>(15_000);

    if (challengeFrame.type === MessageType.Disconnect || challengeFrame.meta.error) {
      socket.destroy();
      throw new Error(String(challengeFrame.meta.error || 'Connection rejected by remote host'));
    }
    if (challengeFrame.type !== MessageType.Challenge) {
      socket.destroy();
      throw new Error('Unexpected handshake frame from remote peer');
    }

    const peerPubPem = challengeFrame.meta.ed25519PublicKeyPem;
    const peerFingerprint = computePublicKeyFingerprint(peerPubPem);
    const derivedPeerId = deriveNumericId(peerPubPem);
    if (derivedPeerId !== challengeFrame.meta.numericId) {
      socket.destroy();
      throw new Error('Peer numeric ID does not match cryptographic Ed25519 key');
    }

    if (req.expectedFingerprint) {
      const a = req.expectedFingerprint.replace(/:/g, '').toUpperCase();
      const b = peerFingerprint.replace(/:/g, '').toUpperCase();
      if (a !== b) {
        socket.destroy();
        throw new Error(`SECURITY ALERT: Remote fingerprint mismatch! Expected ${req.expectedFingerprint}, got ${peerFingerprint}`);
      }
    }

    // 3. Sign server's challenge & send AuthRequest (using saved auto-login password if available)
    const serverChallenge = Buffer.from(challengeFrame.meta.challengeBase64, 'base64');
    const clientSig = signChallenge(identity.ed25519PrivateKeyPem, serverChallenge);
    const savedPassword = !req.unattendedPassword
      ? this.store.getSavedPeerPassword({
          fingerprint: peerFingerprint,
          host: req.host,
          port: req.port,
          targetId: req.targetId,
        })
      : undefined;
    const effectivePassword = req.unattendedPassword || savedPassword || '';

    socket.write(
      encodeFrame(MessageType.AuthRequest, {
        signature: clientSig,
        clientChallengeBase64: clientChallenge.toString('base64'),
        mode: req.mode,
        profileId: req.profileId || 'default',
        password: effectivePassword,
        totpCode: req.totpCode || '',
      })
    );

    // 4. Wait for AuthResponse (may wait up to 60s for attended user Accept/Reject)
    const authResp = await waitNextFrame<{
      accepted: boolean;
      reason?: string;
      code?: string;
      serverSignature?: string;
      sessionId?: string;
      capabilities?: CapabilityFlags;
      operatorColor?: string;
      displays?: DisplayInfo[];
    }>(65_000);

    if (authResp.type !== MessageType.AuthResponse || !authResp.meta.accepted) {
      socket.destroy();
      if (authResp.meta.code === 'BAD_PASSWORD' && savedPassword && !req.unattendedPassword) {
        this.store.clearSavedPeerPassword({
          fingerprint: peerFingerprint,
          host: req.host,
          port: req.port,
          targetId: req.targetId,
        });
        throw new Error(
          '[SAVED_PASSWORD_INVALID] Saved unattended password was rejected by remote host — please enter the current password.'
        );
      }
      const code = authResp.meta.code ? `[${authResp.meta.code}] ` : '';
      throw new Error(`${code}${authResp.meta.reason || 'Remote host declined the connection'}`);
    }

    // Verify server's mutual Ed25519 signature
    if (!authResp.meta.serverSignature || !verifyChallenge(peerPubPem, clientChallenge, authResp.meta.serverSignature)) {
      socket.destroy();
      throw new Error('Remote host failed mutual Ed25519 signature verification');
    }

    // Persist or refresh encrypted auto-login password when requested
    if (req.unattendedPassword && req.rememberPassword) {
      this.store.setSavedPeerPassword(
        {
          fingerprint: peerFingerprint,
          host: req.host,
          port: req.port,
          targetId: req.targetId,
        },
        req.unattendedPassword
      );
    } else if (savedPassword) {
      this.store.setSavedPeerPassword(
        {
          fingerprint: peerFingerprint,
          host: req.host,
          port: req.port,
          targetId: req.targetId,
        },
        savedPassword
      );
    }

    // Record TOFU trust & recent connection history automatically on verified outgoing session
    this.store.trustPeer({
      fingerprint: peerFingerprint,
      numericId: derivedPeerId,
      alias: challengeFrame.meta.alias,
    });
    this.store.touchAddressBookConnection(req.host, req.port);
    const recentList = this.store.recordRecentConnection({
      peerId: derivedPeerId,
      peerAlias: challengeFrame.meta.alias || derivedPeerId,
      host: req.host,
      port: req.port,
      useRelay: Boolean(req.useRelay),
      os: challengeFrame.meta.os,
      mode: req.mode,
      fingerprint: peerFingerprint,
      lastConnectedAt: new Date().toISOString(),
    });
    this.emit('history-updated', recentList);

    const sessionId = authResp.meta.sessionId || crypto.randomUUID();
    const summary: ActiveSessionSummary = {
      sessionId,
      direction: 'outgoing',
      role: 'controller',
      peerId: derivedPeerId,
      peerAlias: challengeFrame.meta.alias,
      peerOs: challengeFrame.meta.os,
      peerAddress: req.useRelay ? `relay://${req.targetId || req.host}` : `${req.host}:${req.port}`,
      peerFingerprint,
      mode: req.mode,
      capabilities: authResp.meta.capabilities || defaultInteractiveCapabilities(),
      operatorColor: authResp.meta.operatorColor || OPERATOR_COLORS[0],
      connectedAt: new Date().toISOString(),
      privacyMode: false,
      remoteInputLocked: false,
      recording: false,
      displays: authResp.meta.displays || [],
      activeDisplayIndex: 0,
    };

    const audit = this.store.addAuditLog({
      direction: 'outgoing',
      peerId: summary.peerId,
      peerAlias: summary.peerAlias,
      peerAddress: summary.peerAddress,
      peerFingerprint: summary.peerFingerprint,
      mode: summary.mode,
      startedAt: summary.connectedAt,
      status: 'accepted',
    });

    const session = this.registerActiveSession(summary, socket, decoder, audit.id);
    while (pendingHandshakeFrames.length > 0 && this.sessions.has(sessionId)) {
      this.dispatchFrame(session, pendingHandshakeFrames.shift()!);
    }
    if (settings.autoRecordOutgoing && summary.capabilities.recordSession) {
      this.toggleRecording(sessionId, true);
    }

    // Send initial quality, codec, FPS, bitrate, and transport mode preference
    const initialBitrate = normalizeTargetBitrateKbps(settings.targetBitrateKbps);
    const initialTransport = normalizeTransportPreference(settings.transportPreference);
    this.sendQualityConfig(
      sessionId,
      settings.qualityPreset,
      settings.colorDepth,
      settings.grayscale,
      settings.codecMode ?? 'auto',
      settings.targetFps ?? 'auto',
      initialBitrate === 'auto' ? settings.autoBitrate !== false : false,
      initialBitrate,
      initialTransport
    );
    return { ...session.summary };
  }

  // --- Incoming Host Connection ---

  private handleIncomingConnection(socket: tls.TLSSocket, remoteAddress: string): void {
    const decoder = new FrameDecoder();
    const serverChallenge = crypto.randomBytes(32);
    const identity = this.store.getIdentity();
    const settings = this.store.getSettings();

    let stage: 'hello' | 'auth' | 'done' = 'hello';
    let peerInfo: {
      numericId: string;
      alias: string;
      os: PlatformOS;
      publicKeyPem: string;
      fingerprint: string;
      mode: SessionMode;
    } | null = null;

    const failAndClose = (reason: string, code?: string) => {
      try {
        socket.write(encodeFrame(MessageType.AuthResponse, { accepted: false, reason, code }));
      } catch {
        // ignore
      }
      setTimeout(() => socket.destroy(), 50);
    };

    const onHandshakeData = (chunk: Buffer) => {
      let frames: DecodedFrame[];
      try {
        frames = decoder.push(chunk);
      } catch {
        socket.destroy();
        return;
      }

      for (const frame of frames) {
        if (stage === 'hello' && frame.type === MessageType.Hello) {
          const pubPem = String(frame.meta.ed25519PublicKeyPem || '');
          const claimedId = String(frame.meta.numericId || '');
          if (!pubPem || deriveNumericId(pubPem) !== claimedId) {
            failAndClose('Invalid cryptographic identity');
            return;
          }

          const fingerprint = computePublicKeyFingerprint(pubPem);
          const alias = String(frame.meta.alias || claimedId);
          const osType = normalizePlatform(String(frame.meta.os || 'unknown'));
          const mode = (frame.meta.mode as SessionMode) || 'desktop';

          // Enforce ACL before negotiation
          const aclResult = evaluateAcl(settings.aclEnabled, this.store.getAclRules(), {
            numericId: claimedId,
            alias,
            fingerprint,
            remoteIp: remoteAddress,
          });
          if (!aclResult.allowed) {
            this.store.addAuditLog({
              direction: 'incoming',
              peerId: claimedId,
              peerAlias: alias,
              peerAddress: remoteAddress,
              peerFingerprint: fingerprint,
              mode,
              startedAt: new Date().toISOString(),
              status: 'rejected',
              comment: aclResult.reason,
            });
            failAndClose(aclResult.reason || 'Blocked by Access Control List', 'ACL_DENIED');
            return;
          }

          if (settings.requireTrustedKey && !this.store.isPeerTrusted(fingerprint)) {
            failAndClose('Host requires pre-trusted Ed25519 public key', 'UNTRUSTED_KEY');
            return;
          }

          peerInfo = { numericId: claimedId, alias, os: osType, publicKeyPem: pubPem, fingerprint, mode };
          stage = 'auth';

          socket.write(
            encodeFrame(MessageType.Challenge, {
              numericId: identity.numericId,
              alias: identity.alias,
              os: normalizePlatform(process.platform),
              ed25519PublicKeyPem: identity.ed25519PublicKeyPem,
              challengeBase64: serverChallenge.toString('base64'),
            })
          );
        } else if (stage === 'auth' && frame.type === MessageType.AuthRequest && peerInfo) {
          stage = 'done';
          socket.off('data', onHandshakeData);

          const sig = String(frame.meta.signature || '');
          if (!verifyChallenge(peerInfo.publicKeyPem, serverChallenge, sig)) {
            failAndClose('Ed25519 challenge signature verification failed', 'BAD_SIGNATURE');
            return;
          }

          const clientChallenge = Buffer.from(String(frame.meta.clientChallengeBase64 || ''), 'base64');
          const serverSignature = signChallenge(identity.ed25519PrivateKeyPem, clientChallenge);
          const password = String(frame.meta.password || '');
          const totpCode = String(frame.meta.totpCode || '');
          const requestedProfileId = String(frame.meta.profileId || settings.defaultProfileId || 'default');
          const requestedMode = (frame.meta.mode as SessionMode) || peerInfo.mode;

          void this.authorizeIncomingPeer({
            socket,
            decoder,
            remoteAddress,
            peerInfo,
            serverSignature,
            password,
            totpCode,
            requestedProfileId,
            requestedMode,
          });
          return;
        }
      }
    };

    socket.on('data', onHandshakeData);
    socket.on('error', () => {
      // handled on close
    });
  }

  private async authorizeIncomingPeer(params: {
    socket: tls.TLSSocket;
    decoder: FrameDecoder;
    remoteAddress: string;
    peerInfo: {
      numericId: string;
      alias: string;
      os: PlatformOS;
      publicKeyPem: string;
      fingerprint: string;
      mode: SessionMode;
    };
    serverSignature: string;
    password: string;
    totpCode: string;
    requestedProfileId: string;
    requestedMode: SessionMode;
  }): Promise<void> {
    const { socket, decoder, remoteAddress, peerInfo, serverSignature, password, totpCode, requestedProfileId, requestedMode } = params;
    const settings = this.store.getSettings();
    const profiles = this.store.getProfiles();

    const rejectWith = (reason: string, code: string) => {
      this.store.addAuditLog({
        direction: 'incoming',
        peerId: peerInfo.numericId,
        peerAlias: peerInfo.alias,
        peerAddress: remoteAddress,
        peerFingerprint: peerInfo.fingerprint,
        mode: requestedMode,
        startedAt: new Date().toISOString(),
        status: code === 'REJECTED' ? 'rejected' : 'auth-failed',
        comment: reason,
      });
      if (!socket.destroyed) {
        socket.write(encodeFrame(MessageType.AuthResponse, { accepted: false, reason, code }));
        setTimeout(() => socket.destroy(), 50);
      }
    };

    // Check Unattended Password flow first
    if (password) {
      const candidateProfiles = profiles.filter((p) => p.allowUnattended && p.passwordHash);
      const matched =
        candidateProfiles.find((p) => p.id === requestedProfileId && verifyPassword(password, p.passwordHash!)) ??
        candidateProfiles.find((p) => verifyPassword(password, p.passwordHash!));

      if (!matched) {
        rejectWith('Invalid unattended access password', 'BAD_PASSWORD');
        return;
      }

      if (matched.requireTotp || settings.totp.enabled) {
        if (!totpCode) {
          rejectWith('Two-Factor Authentication (TOTP) code required', 'TOTP_REQUIRED');
          return;
        }
        if (!verifyTotpCode(settings.totp.secretBase32, totpCode)) {
          rejectWith('Invalid 2FA TOTP code', 'INVALID_TOTP');
          return;
        }
      }

      this.finalizeAcceptedIncoming({
        socket,
        decoder,
        remoteAddress,
        peerInfo,
        serverSignature,
        mode: requestedMode,
        capabilities: { ...matched.capabilities },
        fileManagerAllowedDirs: matched.fileManagerAllowedDirs,
      });
      return;
    }

    // Check Trusted Ed25519 Key Unattended Auto-Accept flow
    if (this.store.isPeerAutoAcceptUnattended(peerInfo.fingerprint)) {
      if (settings.totp.enabled) {
        if (!totpCode) {
          rejectWith('Two-Factor Authentication (TOTP) code required', 'TOTP_REQUIRED');
          return;
        }
        if (!verifyTotpCode(settings.totp.secretBase32, totpCode)) {
          rejectWith('Invalid 2FA TOTP code', 'INVALID_TOTP');
          return;
        }
      }
      const autoProfile =
        profiles.find((p) => p.id === 'unattended') ??
        profiles.find((p) => p.id === settings.defaultProfileId) ??
        profiles[0];
      this.finalizeAcceptedIncoming({
        socket,
        decoder,
        remoteAddress,
        peerInfo,
        serverSignature,
        mode: requestedMode,
        capabilities: { ...(autoProfile?.capabilities ?? defaultInteractiveCapabilities()) },
        fileManagerAllowedDirs: autoProfile?.fileManagerAllowedDirs,
      });
      return;
    }

    // Otherwise: Interactive Consent Dialog
    const defaultProfile =
      profiles.find((p) => p.id === requestedProfileId) ??
      profiles.find((p) => p.id === settings.defaultProfileId) ??
      profiles[0];

    const requestId = crypto.randomUUID();
    const consentRequest: IncomingConsentRequest = {
      requestId,
      peerId: peerInfo.numericId,
      peerAlias: peerInfo.alias,
      peerOs: peerInfo.os,
      peerAddress: remoteAddress,
      peerFingerprint: peerInfo.fingerprint,
      trusted: this.store.isPeerTrusted(peerInfo.fingerprint),
      requestedMode,
      capabilities: { ...(defaultProfile?.capabilities ?? defaultInteractiveCapabilities()) },
      profileId: defaultProfile?.id ?? 'default',
    };

    const decision = await new Promise<{
      accepted: boolean;
      capabilities?: CapabilityFlags;
      trustPeer?: boolean;
      autoAcceptUnattended?: boolean;
    }>((resolve) => {
      const timer = setTimeout(() => {
        this.pendingConsents.delete(requestId);
        this.emit('consent-expired', requestId);
        resolve({ accepted: false });
      }, 60_000);

      const cleanupResolve = (val: {
        accepted: boolean;
        capabilities?: CapabilityFlags;
        trustPeer?: boolean;
        autoAcceptUnattended?: boolean;
      }) => {
        clearTimeout(timer);
        this.pendingConsents.delete(requestId);
        resolve(val);
      };

      this.pendingConsents.set(requestId, {
        request: consentRequest,
        resolve: cleanupResolve,
        socket,
        peerPublicKeyPem: peerInfo.publicKeyPem,
      });

      socket.once('close', () => cleanupResolve({ accepted: false }));
      this.emit('consent-request', consentRequest);
    });

    if (!decision.accepted || socket.destroyed) {
      rejectWith('Connection declined by remote user', 'REJECTED');
      return;
    }

    if (decision.trustPeer || decision.autoAcceptUnattended) {
      this.store.trustPeer({
        fingerprint: peerInfo.fingerprint,
        numericId: peerInfo.numericId,
        alias: peerInfo.alias,
        ...(decision.autoAcceptUnattended ? { autoAcceptUnattended: true } : {}),
      });
    }

    this.finalizeAcceptedIncoming({
      socket,
      decoder,
      remoteAddress,
      peerInfo,
      serverSignature,
      mode: requestedMode,
      capabilities: decision.capabilities ?? consentRequest.capabilities,
      fileManagerAllowedDirs: defaultProfile?.fileManagerAllowedDirs,
    });
  }

  resolveConsent(
    requestId: string,
    accepted: boolean,
    capabilities?: CapabilityFlags,
    trustPeer?: boolean,
    autoAcceptUnattended?: boolean
  ): boolean {
    const entry = this.pendingConsents.get(requestId);
    if (!entry) return false;
    entry.resolve({ accepted, capabilities, trustPeer, autoAcceptUnattended });
    return true;
  }

  private finalizeAcceptedIncoming(params: {
    socket: tls.TLSSocket;
    decoder: FrameDecoder;
    remoteAddress: string;
    peerInfo: {
      numericId: string;
      alias: string;
      os: PlatformOS;
      publicKeyPem: string;
      fingerprint: string;
    };
    serverSignature: string;
    mode: SessionMode;
    capabilities: CapabilityFlags;
    fileManagerAllowedDirs?: string[];
  }): void {
    const {
      socket,
      decoder,
      remoteAddress,
      peerInfo,
      serverSignature,
      mode,
      capabilities,
      fileManagerAllowedDirs,
    } = params;
    const sessionId = crypto.randomUUID();
    const operatorColor = OPERATOR_COLORS[this.colorCursor++ % OPERATOR_COLORS.length];
    const displays = this.hooks.getDisplays();
    const settings = this.store.getSettings();

    socket.write(
      encodeFrame(MessageType.AuthResponse, {
        accepted: true,
        serverSignature,
        sessionId,
        capabilities,
        operatorColor,
        displays,
      })
    );

    const summary: ActiveSessionSummary = {
      sessionId,
      direction: 'incoming',
      role: 'host',
      peerId: peerInfo.numericId,
      peerAlias: peerInfo.alias,
      peerOs: peerInfo.os,
      peerAddress: remoteAddress,
      peerFingerprint: peerInfo.fingerprint,
      mode,
      capabilities,
      operatorColor,
      connectedAt: new Date().toISOString(),
      privacyMode: false,
      remoteInputLocked: false,
      recording: false,
      displays,
      activeDisplayIndex: 0,
      transportMode: 'tcp',
    };

    const audit = this.store.addAuditLog({
      direction: 'incoming',
      peerId: summary.peerId,
      peerAlias: summary.peerAlias,
      peerAddress: summary.peerAddress,
      peerFingerprint: summary.peerFingerprint,
      mode: summary.mode,
      startedAt: summary.connectedAt,
      status: 'accepted',
    });

    const effectiveAllowedDirs =
      fileManagerAllowedDirs && fileManagerAllowedDirs.length > 0
        ? fileManagerAllowedDirs
        : settings.fileManagerAllowedDirs ?? [];

    const session = this.registerActiveSession(summary, socket, decoder, audit.id, effectiveAllowedDirs);
    if (settings.autoRecordIncoming) {
      this.toggleRecording(sessionId, true);
    }
    if (settings.showSessionBorder) {
      this.hooks.setSessionBorder(true, `${summary.peerAlias} (${summary.peerId})`);
    }
    this.emit('capture-demand-changed', this.getHostCaptureDemand());

    // Proactively initiate direct P2P UDP media channel on both direct/Tailscale and relay desktop sessions
    // whenever transport preference allows UDP ('auto' or 'udp-p2p'). Falls back cleanly to TLS TCP if blocked.
    const isRelaySession = remoteAddress.startsWith('relay://');
    const relayAllowsUdp = !isRelaySession || (settings.relay.enabled && settings.relay.udpHolePunch !== false);
    if (summary.mode === 'desktop' && session.transportPreference !== 'tcp' && relayAllowsUdp) {
      void this.initiateUdpHolePunch(session);
    }
  }

  private registerActiveSession(
    summary: ActiveSessionSummary,
    socket: tls.TLSSocket,
    decoder: FrameDecoder,
    auditLogId: string,
    fileManagerAllowedDirs: string[] = []
  ): ActiveSessionInternal {
    summary.transportMode = summary.transportMode ?? 'tcp';

    const lastDropKeyframeByDisplay = new Map<number, number>();
    const writer = new PrioritySocketWriter(socket, {
      onVideoFrameDropped: (displayIndex) => {
        const s = this.sessions.get(summary.sessionId);
        if (s && s.summary.role === 'host') {
          this.stepAdaptiveBitrate(s, true);
          // Do not inject recovery keyframes while TCP pipe is actively draining a stall
          if (s.tcpStallPaused) return;
          const now = Date.now();
          const lastKf = lastDropKeyframeByDisplay.get(displayIndex) ?? 0;
          // Throttle recovery keyframes to at most once per 1200ms per display so drops don't trigger a keyframe storm!
          if (now - lastKf >= 1200) {
            lastDropKeyframeByDisplay.set(displayIndex, now);
            this.emit('force-keyframe', { displayIndex });
          }
        }
      },
    });

    const sendFrame = (type: MessageType, meta: object, binary?: Buffer) => {
      writer.enqueue(type, meta, binary);
    };

    const tunnels = new TcpTunnelManager(sendFrame, (rules) => {
      this.emit('tunnels-updated', { sessionId: summary.sessionId, rules });
    });

    const session: ActiveSessionInternal = {
      summary,
      socket,
      writer,
      udpChannel: null,
      decoder,
      tunnels,
      recorder: null,
      auditLogId,
      startedMs: Date.now(),
      fileManagerAllowedDirs: fileManagerAllowedDirs.map((d) => d.trim()).filter(Boolean),
      pendingFileUploads: new Map(),
      pendingFileDownloads: new Map(),
      pendingResumeQueries: new Map(),
      pendingTreeRequests: new Map(),
      pendingDiagLogRequests: new Map(),
      activeOutgoingTransfers: new Map(),
      subscribedDisplays: new Set([summary.activeDisplayIndex]),
      popoutDisplays: new Set(),
      terminals: new Map(),
      qualityPreset: this.store.getSettings().qualityPreset,
      targetFps: this.store.getSettings().targetFps ?? 'auto',
      targetBitrateKbps: normalizeTargetBitrateKbps(this.store.getSettings().targetBitrateKbps),
      transportPreference: normalizeTransportPreference(this.store.getSettings().transportPreference),
      autoBitrate:
        normalizeTargetBitrateKbps(this.store.getSettings().targetBitrateKbps) === 'auto'
          ? this.store.getSettings().autoBitrate !== false
          : false,
      codecMode: this.store.getSettings().codecMode ?? 'auto',
      colorDepth: this.store.getSettings().colorDepth,
      grayscale: this.store.getSettings().grayscale,
      audioEnabled: this.store.getSettings().audioCaptureEnabled,
      rttMs: 0,
      adaptiveBitrateFactor: 1,
      lastAdaptiveStepMs: Date.now(),
      congestionStreak: 0,
      networkAdapt: createInitialNetworkAdaptState(
        this.store.getSettings().targetFps ?? 'auto',
        this.store.getSettings().codecMode ?? 'auto'
      ),
      lastReportedDroppedFrames: 0,
      lastReportedUdpDropped: 0,
      lastReportedUdpRecovered: 0,
      lastUdpRecoveryLogMs: 0,
      lastUdpTcpFallbackLogMs: 0,
      pingTimer: null,
      pendingPingTs: [],
      lastPongSentTs: 0,
      tcpStallPaused: false,
      tcpStallStartedMs: 0,
      tcpVideoFenceUntilMs: 0,
      displayModeAdapted: false,
    };

    this.sessions.set(summary.sessionId, session);

    socket.on('data', (chunk: Buffer) => {
      try {
        const frames = decoder.push(chunk);
        for (const frame of frames) {
          this.dispatchFrame(session, frame);
        }
      } catch (err) {
        this.disconnectSession(summary.sessionId, `Protocol error: ${(err as Error).message}`);
      }
    });

    // Periodic 1s RTT probe & unacked-ping TCP stall watchdog
    session.pingTimer = setInterval(() => {
      if (session.socket.destroyed) return;
      const now = Date.now();
      session.pendingPingTs.push(now);
      if (session.pendingPingTs.length > 60) {
        session.pendingPingTs.splice(0, session.pendingPingTs.length - 60);
      }
      session.writer.enqueue(MessageType.Ping, { ts: now });

      // Detect TCP send-buffer stalls BEFORE any Pong returns:
      // if the oldest unacked Ping has been waiting >= 1600ms on a host TCP session,
      // pause video injection so the kernel TCP buffer drains and Ping/Pong/Input recover immediately.
      const oldestUnacked = session.pendingPingTs[0] ?? now;
      const unackedMs = Math.max(0, now - oldestUnacked);
      if (
        session.summary.role === 'host' &&
        session.summary.mode === 'desktop' &&
        !session.udpChannel?.isConnected() &&
        unackedMs >= 1600
      ) {
        const effectiveRtt = Math.max(session.rttMs, unackedMs);
        this.setTcpVideoStallPaused(session, true, `unacked ping ${Math.round(unackedMs)} ms`);
        this.stepAdaptiveBitrate(session, true, effectiveRtt);
        this.emitSessionStats(session, effectiveRtt);
      }
    }, 1000);
    session.pingTimer.unref();

    const onEnd = () => {
      this.cleanupSession(summary.sessionId, 'completed');
    };
    socket.once('close', onEnd);
    socket.once('error', () => {
      this.cleanupSession(summary.sessionId, 'error');
    });

    this.startClipboardWatcher();
    if (summary.role === 'controller' && summary.capabilities.accessClipboard) {
      this.pushCurrentClipboardToSession(session);
    }

    this.syncCursorWatch();
    this.emit('session-started', { ...summary });
    return session;
  }

  private getActiveAllowedDirs(session: ActiveSessionInternal): string[] {
    if (session.fileManagerAllowedDirs.length > 0) return session.fileManagerAllowedDirs;
    return (this.store.getSettings().fileManagerAllowedDirs ?? []).map((d) => d.trim()).filter(Boolean);
  }

  private isHostPathPermitted(session: ActiveSessionInternal, targetPath: string): boolean {
    const allowed = this.getActiveAllowedDirs(session);
    if (allowed.length === 0) return true;
    return isPathWithinAllowedDirs(targetPath, allowed, {
      resolveRealPath: (p) => fs.realpathSync(p),
    });
  }

  private emitHostDiagEvent(
    session: ActiveSessionInternal,
    level: SessionDiagEntry['level'],
    category: SessionDiagEntry['category'],
    message: string
  ): void {
    const ts = Date.now();
    this.hooks.onDiagLog?.('local', level, category, `[sid=${session.summary.sessionId.slice(0, 8)}] ${message}`);
    this.emit('diag-telemetry', {
      sessionId: session.summary.sessionId,
      events: [{ ts, side: 'local' as const, level, category, message }],
    });
    if (session.summary.role === 'host' && !session.socket.destroyed) {
      session.writer.enqueue(MessageType.DiagTelemetry, {
        events: [{ ts, side: 'remote' as const, level, category, message }],
      });
    }
  }

  private syncCapturePauseState(): void {
    const hostDesktopSessions = Array.from(this.sessions.values()).filter(
      (s) => s.summary.role === 'host' && s.summary.mode === 'desktop'
    );
    const allPaused = hostDesktopSessions.length > 0 && hostDesktopSessions.every((s) => s.tcpStallPaused);
    this.emit('capture-bitrate', { paused: allPaused });
  }

  private setTcpVideoStallPaused(session: ActiveSessionInternal, paused: boolean, reason: string): void {
    if (session.tcpStallPaused === paused) return;
    session.tcpStallPaused = paused;
    session.tcpStallStartedMs = paused ? Date.now() : 0;
    session.writer.setVideoPaused(paused);
    this.syncCapturePauseState();

    if (paused) {
      this.emitHostDiagEvent(
        session,
        'warn',
        'network',
        `TCP stall detected (${reason}) — pausing video frames to drain socket buffer`
      );
    } else {
      this.emitHostDiagEvent(
        session,
        'info',
        'network',
        `TCP video stream resumed (${reason})`
      );
      for (const displayIndex of session.subscribedDisplays) {
        this.emit('force-keyframe', { displayIndex });
      }
    }
  }

  private stepAdaptiveBitrate(
    session: ActiveSessionInternal,
    congestedOrDrop: boolean,
    rttOverrideMs?: number
  ): void {
    const now = Date.now();
    const wStats = session.writer.getStats();
    const prevState = session.networkAdapt;
    const effectiveRtt = typeof rttOverrideMs === 'number' ? rttOverrideMs : session.rttMs;
    const effectiveAutoBitrate = session.targetBitrateKbps === 'auto' && session.autoBitrate;
    const result = stepNetworkAdaptation(prevState, {
      nowMs: now,
      rttMs: effectiveRtt,
      congested: congestedOrDrop || wStats.congested,
      socketQueueBytes: wStats.queuedBytes,
      droppedFrames: congestedOrDrop,
      qualityPreset: session.qualityPreset,
      targetFps: session.targetFps,
      codecMode: session.codecMode,
      autoBitrate: effectiveAutoBitrate,
    });

    session.networkAdapt = result.nextState;
    session.adaptiveBitrateFactor = result.nextState.bitrateFactor;
    session.lastAdaptiveStepMs = result.nextState.lastChangeMs;
    session.congestionStreak = result.nextState.degradedStreak;

    if (!result.bitrateChanged && !result.demandChanged) return;

    const targetBitrateBps = resolveTargetBitrateBps(
      session.qualityPreset,
      session.targetBitrateKbps,
      effectiveAutoBitrate,
      result.nextState.bitrateFactor
    );
    session.summary.adaptiveBitrateKbps = Math.round(targetBitrateBps / 1000);

    if (result.demandChanged) {
      this.emit('capture-demand-changed', this.getHostCaptureDemand());
    } else if (result.bitrateChanged) {
      this.emit('capture-bitrate', {
        factor: result.nextState.bitrateFactor,
        targetBitrateBps,
      });
    }

    const parts: string[] = [];
    if (result.bitrateChanged) {
      parts.push(
        `bitrate ${Math.round(prevState.bitrateFactor * 100)}%→${Math.round(result.nextState.bitrateFactor * 100)}% (${session.summary.adaptiveBitrateKbps} kbps)`
      );
    }
    if (prevState.effectiveFps !== result.nextState.effectiveFps) {
      parts.push(`auto-FPS ${prevState.effectiveFps}→${result.nextState.effectiveFps}`);
    }
    if (prevState.effectiveCodec !== result.nextState.effectiveCodec) {
      parts.push(`auto-codec ${prevState.effectiveCodec}→${result.nextState.effectiveCodec}`);
    }

    this.emitHostDiagEvent(
      session,
      result.nextState.bitrateFactor < prevState.bitrateFactor ||
        result.nextState.effectiveFps < prevState.effectiveFps
        ? 'warn'
        : 'info',
      'network',
      `Network adapt [${prevState.tier}→${result.nextState.tier}]: ${parts.join(', ')} (${result.reason})`
    );
  }

  private closeSessionUdpChannel(session: ActiveSessionInternal): void {
    if (!session.udpChannel) return;
    const ch = session.udpChannel;
    session.udpChannel = null;
    try {
      ch.close();
    } catch {
      // ignore close errors
    }
  }

  private applyTransportPreference(session: ActiveSessionInternal, pref: TransportPreference): void {
    session.transportPreference = pref;
    switch (pref) {
      case 'tcp': {
        const wasUdp = Boolean(session.udpChannel?.isConnected());
        this.closeSessionUdpChannel(session);
        session.summary.transportMode = 'tcp';
        this.emit('session-updated', { ...session.summary });
        this.emitSessionStats(session);
        if (wasUdp) {
          this.emitHostDiagEvent(session, 'info', 'network', 'Switched video/audio transport to TLS TCP (user selected TCP)');
        }
        break;
      }
      case 'udp-p2p':
      case 'auto': {
        if (session.summary.role === 'host' && session.summary.mode === 'desktop') {
          if (!session.udpChannel?.isConnected()) {
            this.closeSessionUdpChannel(session);
            void this.initiateUdpHolePunch(session);
          }
        }
        break;
      }
      default: {
        const _exhaustive: never = pref;
        return _exhaustive;
      }
    }
  }

  private async initiateUdpHolePunch(session: ActiveSessionInternal): Promise<void> {
    if (session.socket.destroyed || session.udpChannel || session.transportPreference === 'tcp') return;
    const settings = this.store.getSettings();
    const sessionKey = crypto.randomBytes(32);
    const punchToken = crypto.randomBytes(16).toString('hex');
    const useRelayStun = Boolean(settings.relay.enabled && settings.relay.host && settings.relay.port);

    const channel = new UdpMediaChannel({
      role: 'host',
      sessionKey,
      punchToken,
      relayHost: useRelayStun ? settings.relay.host : undefined,
      relayUdpPort: useRelayStun ? settings.relay.port : undefined,
      relaySecret: useRelayStun ? settings.relay.sharedSecret || undefined : undefined,
    });
    session.udpChannel = channel;
    this.wireUdpChannelEvents(session, channel);

    try {
      const { candidates } = await channel.start();
      if (
        session.socket.destroyed ||
        session.udpChannel !== channel ||
        (session.transportPreference as TransportPreference) === 'tcp'
      ) {
        channel.close();
        if (session.udpChannel === channel) session.udpChannel = null;
        return;
      }
      session.writer.enqueue(MessageType.UdpPunchOffer, {
        punchToken,
        keyBase64: sessionKey.toString('base64'),
        relayHost: useRelayStun ? settings.relay.host : '',
        relayUdpPort: useRelayStun ? settings.relay.port : 0,
        candidates,
      });
    } catch {
      channel.close();
      if (session.udpChannel === channel) session.udpChannel = null;
    }
  }

  private wireUdpChannelEvents(session: ActiveSessionInternal, channel: UdpMediaChannel): void {
    channel.on('frame', (frame: DecodedFrame) => {
      if (this.sessions.has(session.summary.sessionId)) {
        this.dispatchFrame(session, frame);
      }
    });
    channel.on('connected', (peer: { ip: string; port: number }) => {
      if (session.udpChannel !== channel || session.transportPreference === 'tcp') {
        channel.close();
        return;
      }
      session.summary.transportMode = 'udp-p2p';
      if (session.tcpStallPaused) {
        this.setTcpVideoStallPaused(session, false, 'switched to direct UDP P2P');
      }
      this.emit('session-updated', { ...session.summary });
      this.emitSessionStats(session);
      this.emitHostDiagEvent(
        session,
        'info',
        'network',
        `Switched video/audio transport to direct UDP P2P (${peer.ip}:${peer.port}, 2 MB buffers, Selective NACK enabled)`
      );
    });
    channel.on('punch-timeout', () => {
      if (session.udpChannel === channel) {
        this.closeSessionUdpChannel(session);
      }
      if (session.summary.role === 'host') {
        this.emitHostDiagEvent(
          session,
          'info',
          'network',
          'Direct UDP P2P probe timed out — staying on TLS TCP transport'
        );
      }
    });
    channel.on('fallback-tcp', () => {
      if (session.udpChannel === channel) {
        this.closeSessionUdpChannel(session);
      }
      session.summary.transportMode = 'tcp';
      this.emit('session-updated', { ...session.summary });
      this.emitSessionStats(session);
      this.emitHostDiagEvent(session, 'warn', 'network', 'UDP P2P stalled — fell back to TLS TCP transport');
      if (session.summary.role === 'host' && session.transportPreference === 'udp-p2p') {
        setTimeout(() => {
          const live = this.sessions.get(session.summary.sessionId);
          if (live && !live.socket.destroyed && live.transportPreference === 'udp-p2p' && !live.udpChannel) {
            void this.initiateUdpHolePunch(live);
          }
        }, 5000);
      }
    });
  }

  private emitSessionStats(session: ActiveSessionInternal, rttOverrideMs?: number): void {
    const stats = session.writer.getStats();
    const udpStats = session.udpChannel?.getStats();
    const udpDropped = udpStats?.droppedFrames ?? 0;
    const effectiveAutoBitrate = session.targetBitrateKbps === 'auto' && session.autoBitrate;
    const effectiveBitrateBps = resolveTargetBitrateBps(
      session.qualityPreset,
      session.targetBitrateKbps,
      effectiveAutoBitrate,
      session.adaptiveBitrateFactor
    );
    const effectiveRtt = Math.round(typeof rttOverrideMs === 'number' ? rttOverrideMs : session.rttMs);

    // Surface UDP NACK recoveries and permanent UDP frame losses directly in local/file logs
    if (udpStats) {
      const now = Date.now();
      if (udpStats.droppedFrames > session.lastReportedUdpDropped) {
        const dropDelta = udpStats.droppedFrames - session.lastReportedUdpDropped;
        session.lastReportedUdpDropped = udpStats.droppedFrames;
        this.emitHostDiagEvent(
          session,
          'warn',
          'network',
          `UDP lost ${dropDelta} video frame${dropDelta > 1 ? 's' : ''} after NACK retries (total lost ${udpStats.droppedFrames}, NACK recovered ${udpStats.recoveredFrames}, NACKs sent ${udpStats.nacksSent}, RTT ${effectiveRtt} ms)`
        );
      }
      if (
        udpStats.recoveredFrames > session.lastReportedUdpRecovered &&
        now - session.lastUdpRecoveryLogMs >= 5000
      ) {
        const recDelta = udpStats.recoveredFrames - session.lastReportedUdpRecovered;
        session.lastReportedUdpRecovered = udpStats.recoveredFrames;
        session.lastUdpRecoveryLogMs = now;
        this.emitHostDiagEvent(
          session,
          'info',
          'network',
          `UDP Selective NACK recovered ${recDelta} packet-loss frame${recDelta > 1 ? 's' : ''} seamlessly (total ${udpStats.recoveredFrames}, NACKs ${udpStats.nacksSent}, RTT ${effectiveRtt} ms)`
        );
      }
    }

    const payload: SessionStatsUpdate = {
      sessionId: session.summary.sessionId,
      rttMs: effectiveRtt,
      transportMode: session.udpChannel?.isConnected() ? 'udp-p2p' : 'tcp',
      adaptiveBitrateKbps: Math.round(effectiveBitrateBps / 1000),
      droppedVideoFrames: stats.droppedVideoFrames + udpDropped,
      socketQueueBytes: stats.queuedBytes,
      congested: stats.congested,
    };
    session.summary.rttMs = payload.rttMs;
    session.summary.transportMode = payload.transportMode;
    session.summary.adaptiveBitrateKbps = payload.adaptiveBitrateKbps;
    this.emit('session-stats', payload);
  }

  private dispatchFrame(session: ActiveSessionInternal, frame: DecodedFrame): void {
    const sid = session.summary.sessionId;
    const cap = session.summary.capabilities;

    switch (frame.type) {
      case MessageType.Disconnect:
        this.cleanupSession(sid, 'completed', String(frame.meta.reason || 'Peer disconnected'));
        break;

      case MessageType.CapabilitiesUpdate: {
        const nextCaps = frame.meta.capabilities as CapabilityFlags | undefined;
        if (nextCaps) {
          session.summary.capabilities =
            session.summary.role === 'host'
              ? intersectCapabilities(session.summary.capabilities, nextCaps)
              : nextCaps;
          this.emit('session-updated', { ...session.summary });
          this.emit('capture-demand-changed', this.getHostCaptureDemand());
        }
        break;
      }

      case MessageType.DisplayList: {
        session.summary.displays = (frame.meta.displays as DisplayInfo[]) || [];
        this.emit('session-updated', { ...session.summary });
        break;
      }

      case MessageType.SelectDisplay: {
        if (session.summary.role === 'host') {
          const idx = Math.max(0, Number(frame.meta.displayIndex) || 0);
          session.summary.activeDisplayIndex = idx;
          const rawList = frame.meta.displayIndices;
          if (Array.isArray(rawList) && rawList.length > 0) {
            session.subscribedDisplays = new Set(
              rawList.map((n) => Math.max(0, Number(n) || 0))
            );
            session.subscribedDisplays.add(idx);
          } else {
            session.subscribedDisplays = new Set([idx]);
          }
          this.emit('capture-demand-changed', this.getHostCaptureDemand());
        }
        break;
      }

      case MessageType.QualityConfig: {
        if (session.summary.role === 'host') {
          session.qualityPreset = (frame.meta.qualityPreset as QualityPreset) || 'balanced';
          const cm = frame.meta.codecMode;
          if (
            cm === 'auto' ||
            cm === 'hevc' ||
            cm === 'h264-high' ||
            cm === 'h264' ||
            cm === 'av1' ||
            cm === 'vp9' ||
            cm === 'webp'
          ) {
            session.codecMode = cm;
          }
          if (frame.meta.targetFps === 'auto') {
            session.targetFps = 'auto';
          } else {
            const tfps = Number(frame.meta.targetFps);
            if (tfps === 15 || tfps === 24 || tfps === 30 || tfps === 60) {
              session.targetFps = tfps;
            }
          }
          if (frame.meta.targetBitrateKbps !== undefined) {
            session.targetBitrateKbps = normalizeTargetBitrateKbps(frame.meta.targetBitrateKbps);
          }
          if (typeof frame.meta.autoBitrate === 'boolean') {
            session.autoBitrate = session.targetBitrateKbps === 'auto' ? frame.meta.autoBitrate : false;
          } else if (frame.meta.targetBitrateKbps !== undefined) {
            session.autoBitrate = session.targetBitrateKbps === 'auto';
          }
          session.colorDepth = Number(frame.meta.colorDepth) || 32;
          session.grayscale = Boolean(frame.meta.grayscale);
          if (frame.meta.transportPreference !== undefined) {
            const nextPref = normalizeTransportPreference(frame.meta.transportPreference);
            this.applyTransportPreference(session, nextPref);
          }
          // Recompute network-adaptive effective targets cleanly while preserving measured tier
          const now = Date.now();
          session.networkAdapt = {
            ...createInitialNetworkAdaptState(session.targetFps, session.codecMode, now),
            tier: session.networkAdapt.tier,
          };
          const effectiveAutoBitrate = session.targetBitrateKbps === 'auto' && session.autoBitrate;
          const synced = stepNetworkAdaptation(session.networkAdapt, {
            nowMs: now,
            rttMs: session.rttMs,
            congested: session.writer.getStats().congested,
            socketQueueBytes: session.writer.getStats().queuedBytes,
            droppedFrames: false,
            qualityPreset: session.qualityPreset,
            targetFps: session.targetFps,
            codecMode: session.codecMode,
            autoBitrate: effectiveAutoBitrate,
          });
          session.networkAdapt = synced.nextState;
          session.adaptiveBitrateFactor = synced.nextState.bitrateFactor;
          session.congestionStreak = 0;
          session.lastAdaptiveStepMs = now;
          this.emit('capture-demand-changed', this.getHostCaptureDemand());
          this.emitSessionStats(session);
          this.emitHostDiagEvent(
            session,
            'info',
            'encoder',
            `Stream config updated: quality=${session.qualityPreset}, targetFps=${session.targetFps} (eff ${session.networkAdapt.effectiveFps}), bitrate=${session.targetBitrateKbps === 'auto' ? `auto(${session.autoBitrate})` : `${session.targetBitrateKbps}kbps`}, transport=${session.transportPreference}, codec=${session.codecMode} (eff ${session.networkAdapt.effectiveCodec})`
          );
        }
        break;
      }

      case MessageType.DiagTelemetry: {
        const events = Array.isArray(frame.meta.events) ? (frame.meta.events as SessionDiagEntry[]) : [];
        for (const ev of events) {
          this.hooks.onDiagLog?.('remote', ev.level, ev.category, `[sid=${sid.slice(0, 8)}] ${ev.message}`);
        }
        this.emit('diag-telemetry', {
          sessionId: sid,
          hostStats: frame.meta.hostStats as HostDiagStats | undefined,
          events,
        });
        break;
      }

      case MessageType.CursorShape: {
        const shape = String(frame.meta.shape || 'default') as RemoteCursorShape;
        this.emit('cursor-shape', { sessionId: sid, shape });
        break;
      }

      case MessageType.DiagLogsRequest: {
        const requestId = String(frame.meta.requestId || '');
        const maxLines = Math.max(50, Math.min(500, Number(frame.meta.maxLines) || 220));
        if (requestId && !session.socket.destroyed) {
          const peerMeta: Record<string, unknown> = {
            ...(this.hooks.getLocalDiagMeta?.() ?? {}),
            role: session.summary.role,
            mode: session.summary.mode,
            transportMode: session.udpChannel?.isConnected() ? 'udp-p2p' : 'tcp',
            rttMs: Math.round(session.rttMs),
            qualityPreset: session.qualityPreset,
            targetFps: session.targetFps,
            effectiveFps: session.networkAdapt.effectiveFps,
            codecMode: session.codecMode,
            effectiveCodec: session.networkAdapt.effectiveCodec,
            autoBitrate: session.autoBitrate,
            networkTier: session.networkAdapt.tier,
            adaptiveBitrateFactor: session.adaptiveBitrateFactor,
            activeDisplayIndex: session.summary.activeDisplayIndex,
            displays: this.hooks.getDisplays().map((d) => ({
              index: d.index,
              width: d.width,
              height: d.height,
              scaleFactor: d.scaleFactor,
            })),
          };
          const peerLogs = this.hooks.getLocalDiagLogTail?.(maxLines) ?? '';
          session.writer.enqueue(MessageType.DiagLogsResponse, {
            requestId,
            peerMeta,
            peerLogs,
          });
        }
        break;
      }

      case MessageType.DiagLogsResponse: {
        const requestId = String(frame.meta.requestId || '');
        const cb = session.pendingDiagLogRequests.get(requestId);
        if (cb) {
          session.pendingDiagLogRequests.delete(requestId);
          cb({
            peerMeta: (frame.meta.peerMeta as Record<string, unknown> | undefined) ?? undefined,
            peerLogs: typeof frame.meta.peerLogs === 'string' ? frame.meta.peerLogs : '',
          });
        }
        break;
      }

      case MessageType.ScreenFrame: {
        const header = frame.meta as unknown as FrameHeader;
        if (session.recorder) {
          session.recorder.appendFrame(header, frame.binary);
        }
        this.emit('screen-frame', { sessionId: sid, header, data: frame.binary });
        break;
      }

      case MessageType.AudioChunk: {
        const header = frame.meta as unknown as AudioChunkHeader;
        this.emit('audio-chunk', { sessionId: sid, header, data: frame.binary });
        break;
      }

      case MessageType.AudioControl: {
        if (session.summary.role === 'host') {
          session.audioEnabled = Boolean(frame.meta.enabled);
          this.emit('capture-demand-changed', this.getHostCaptureDemand());
        }
        break;
      }

      case MessageType.KeyframeRequest: {
        if (session.summary.role === 'host') {
          const displayIndex = Math.max(0, Number(frame.meta.displayIndex) || 0);
          this.emit('force-keyframe', { displayIndex });
        }
        break;
      }

      case MessageType.UdpPunchOffer: {
        const settings = this.store.getSettings();
        if (session.transportPreference === 'tcp') break;
        const isRelayOffer = typeof frame.meta.relayHost === 'string' && frame.meta.relayHost.length > 0;
        if (isRelayOffer && settings.relay.udpHolePunch === false && session.transportPreference !== 'udp-p2p') break;
        if (session.udpChannel?.isConnected()) break;
        if (session.udpChannel) {
          this.closeSessionUdpChannel(session);
        }
        const punchToken = typeof frame.meta.punchToken === 'string' ? frame.meta.punchToken : '';
        const keyB64 = typeof frame.meta.keyBase64 === 'string' ? frame.meta.keyBase64 : '';
        const peerCands = Array.isArray(frame.meta.candidates) ? (frame.meta.candidates as UdpCandidate[]) : [];
        if (!punchToken || !keyB64) break;
        const sessionKey = Buffer.from(keyB64, 'base64');
        if (sessionKey.length !== 32) break;

        const relayHost =
          typeof frame.meta.relayHost === 'string' && frame.meta.relayHost
            ? frame.meta.relayHost
            : undefined;
        const relayUdpPort =
          relayHost && typeof frame.meta.relayUdpPort === 'number' && frame.meta.relayUdpPort > 0
            ? frame.meta.relayUdpPort
            : undefined;

        const channel = new UdpMediaChannel({
          role: 'controller',
          sessionKey,
          punchToken,
          relayHost,
          relayUdpPort,
          relaySecret: relayHost ? settings.relay.sharedSecret || undefined : undefined,
        });
        session.udpChannel = channel;
        this.wireUdpChannelEvents(session, channel);
        void channel
          .start()
          .then(({ candidates }) => {
            if (session.socket.destroyed || session.udpChannel !== channel || session.transportPreference === 'tcp') {
              channel.close();
              if (session.udpChannel === channel) session.udpChannel = null;
              return;
            }
            session.writer.enqueue(MessageType.UdpPunchAnswer, { punchToken, candidates });
            channel.addPeerCandidates(peerCands);
          })
          .catch(() => {
            channel.close();
            if (session.udpChannel === channel) session.udpChannel = null;
          });
        break;
      }

      case MessageType.UdpPunchAnswer: {
        const peerCands = Array.isArray(frame.meta.candidates) ? (frame.meta.candidates as UdpCandidate[]) : [];
        if (session.udpChannel && peerCands.length > 0) {
          session.udpChannel.addPeerCandidates(peerCands);
        }
        break;
      }

      case MessageType.DisplayModeRequest: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const displayIndex = Math.max(0, Number(frame.meta.displayIndex) || 0);
          const width = Math.max(800, Number(frame.meta.width) || 1920);
          const height = Math.max(600, Number(frame.meta.height) || 1080);
          void this.osBridge.setDisplayResolution(displayIndex, width, height).then((res) => {
            if (res.ok) {
              session.displayModeAdapted = true;
              setTimeout(() => {
                if (!session.socket.destroyed) {
                  const displays = this.hooks.getDisplays();
                  session.summary.displays = displays;
                  session.writer.enqueue(MessageType.DisplayList, { displays });
                  this.emit('force-keyframe', { displayIndex });
                }
              }, 400);
            }
          });
        }
        break;
      }

      case MessageType.DisplayModeRestore: {
        if (session.summary.role === 'host' && session.displayModeAdapted) {
          session.displayModeAdapted = false;
          void this.osBridge.restoreDisplayResolution().then(() => {
            setTimeout(() => {
              if (!session.socket.destroyed) {
                const displays = this.hooks.getDisplays();
                session.summary.displays = displays;
                session.writer.enqueue(MessageType.DisplayList, { displays });
              }
            }, 400);
          });
        }
        break;
      }

      case MessageType.MouseInput: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const ev = frame.meta as unknown as MouseInputEvent;
          this.osBridge.injectMouse(ev, this.hooks.getDisplays());
          if (cap.showOperatorCursor) {
            this.emit('operator-cursor', {
              sessionId: sid,
              alias: session.summary.peerAlias,
              color: session.summary.operatorColor,
              x: ev.x,
              y: ev.y,
              displayIndex: ev.displayIndex,
            });
          }
        }
        break;
      }

      case MessageType.KeyInput: {
        const ev = frame.meta as unknown as KeyInputEvent;
        if (session.summary.role !== 'host' || !cap.controlInput) {
          this.emitHostDiagEvent(
            session,
            'warn',
            'input',
            `Host dropped KeyInput ${ev.kind} ${ev.code} (role=${session.summary.role} controlInput=${cap.controlInput})`
          );
          break;
        }
        this.hooks.onDiagLog?.(
          'main',
          'info',
          'input',
          `Host recv KeyInput ${ev.kind} code=${ev.code} key=${ev.key} ctrl=${ev.ctrl ? 1 : 0} alt=${ev.alt ? 1 : 0} shift=${ev.shift ? 1 : 0} meta=${ev.meta ? 1 : 0} swap=${ev.swapCmdCtrl ? 1 : 0} mode=${ev.mode}`
        );
        this.osBridge.injectKey(ev);
        if (
          cap.accessClipboard &&
          ev.kind === 'down' &&
          (ev.ctrl || ev.meta) &&
          (ev.code === 'KeyC' ||
            ev.code === 'KeyX' ||
            ev.key.toLowerCase() === 'c' ||
            ev.key.toLowerCase() === 'x')
        ) {
          this.scheduleQuickClipboardSync();
        }
        break;
      }

      case MessageType.SpecialKey: {
        const action = frame.meta.action as SpecialKeyAction;
        if (session.summary.role !== 'host' || !cap.controlInput) {
          this.emitHostDiagEvent(
            session,
            'warn',
            'input',
            `Host dropped SpecialKey ${action} (role=${session.summary.role} controlInput=${cap.controlInput})`
          );
          break;
        }
        this.emitHostDiagEvent(session, 'info', 'input', `Host recv SpecialKey ${action}`);
        this.osBridge.injectSpecialKey(action);
        break;
      }

      case MessageType.RemoteInputLock: {
        if (session.summary.role === 'host' && cap.lockRemoteInput) {
          const locked = Boolean(frame.meta.locked);
          session.summary.remoteInputLocked = locked;
          this.osBridge.setInputLock(locked);
          this.emit('session-updated', { ...session.summary });
        }
        break;
      }

      case MessageType.PrivacyMode: {
        if (session.summary.role === 'host' && cap.enablePrivacyMode) {
          const enabled = Boolean(frame.meta.enabled);
          session.summary.privacyMode = enabled;
          this.hooks.setPrivacyCurtain(enabled);
          if (cap.lockRemoteInput) {
            this.osBridge.setInputLock(enabled);
            session.summary.remoteInputLocked = enabled;
          }
          this.emit('session-updated', { ...session.summary });
        }
        break;
      }

      case MessageType.SwitchSidesRequest: {
        // Require explicit local user consent before flipping roles (prevents silent takeover!)
        const proposedRole: 'controller' | 'host' = session.summary.role === 'host' ? 'controller' : 'host';
        const defaultProfile =
          this.store.getProfile(this.store.getSettings().defaultProfileId) ?? this.store.getProfiles()[0];
        const proposedCaps: CapabilityFlags =
          proposedRole === 'host'
            ? { ...(defaultProfile?.capabilities ?? defaultInteractiveCapabilities()) }
            : { ...session.summary.capabilities };

        const requestId = crypto.randomUUID();
        const req: SwitchSidesConsentRequest = {
          requestId,
          sessionId: sid,
          peerId: session.summary.peerId,
          peerAlias: session.summary.peerAlias,
          peerOs: session.summary.peerOs,
          peerAddress: session.summary.peerAddress,
          peerFingerprint: session.summary.peerFingerprint,
          currentRole: session.summary.role,
          proposedRole,
          capabilities: proposedCaps,
        };

        const timer = setTimeout(() => {
          const pending = this.pendingSwitchSides.get(requestId);
          if (pending) {
            this.pendingSwitchSides.delete(requestId);
            this.emit('switch-sides-expired', requestId);
            if (!session.socket.destroyed) {
              session.writer.enqueue(MessageType.SwitchSidesAccept, {
                accepted: false,
                reason: 'Switch sides request timed out',
              });
            }
          }
        }, 60_000);

        this.pendingSwitchSides.set(requestId, { request: req, timer });
        this.emit('switch-sides-request', req);
        break;
      }

      case MessageType.SwitchSidesAccept: {
        // Ignore unsolicited SwitchSidesAccept frames when we never sent a SwitchSidesRequest
        const outgoingEntry = this.pendingOutgoingSwitchSides.get(sid);
        if (!outgoingEntry) {
          break;
        }
        this.pendingOutgoingSwitchSides.delete(sid);

        if (!frame.meta.accepted) {
          this.emit('switch-sides-declined', {
            sessionId: sid,
            reason: String(frame.meta.reason || 'Remote user declined Switch Sides'),
          });
          break;
        }

        const prevRole = session.summary.role;
        session.summary.role = session.summary.role === 'host' ? 'controller' : 'host';
        session.summary.activeDisplayIndex = 0;
        session.subscribedDisplays = new Set([0]);
        session.popoutDisplays.clear();
        this.syncCursorWatch();
        if (prevRole === 'host') {
          session.summary.privacyMode = false;
          session.summary.remoteInputLocked = false;
          const remainingHosts = Array.from(this.sessions.values()).filter((x) => x.summary.role === 'host');
          if (remainingHosts.length === 0) {
            this.osBridge.setInputLock(false);
            this.hooks.setPrivacyCurtain(false);
            this.hooks.setSessionBorder(false);
          }
        }
        if (session.summary.role === 'host') {
          // Enforce the capabilities pre-selected by THIS peer before sending SwitchSidesRequest
          if (outgoingEntry.proposedHostCapabilities) {
            session.summary.capabilities = { ...outgoingEntry.proposedHostCapabilities };
          } else if (frame.meta.capabilities) {
            session.summary.capabilities = { ...(frame.meta.capabilities as CapabilityFlags) };
          }
          session.summary.displays = this.hooks.getDisplays();
          session.writer.enqueue(MessageType.CapabilitiesUpdate, { capabilities: session.summary.capabilities });
          session.writer.enqueue(MessageType.DisplayList, { displays: session.summary.displays });
        } else {
          if (frame.meta.capabilities) {
            session.summary.capabilities = { ...(frame.meta.capabilities as CapabilityFlags) };
          }
          if (Array.isArray(frame.meta.displays)) {
            session.summary.displays = frame.meta.displays as DisplayInfo[];
          }
        }
        this.emit('session-updated', { ...session.summary });
        this.emit('capture-demand-changed', this.getHostCaptureDemand());
        break;
      }

      case MessageType.ClipboardText: {
        if (cap.accessClipboard && typeof frame.meta.text === 'string') {
          this.hooks.setClipboardText(frame.meta.text);
          // Read back OS-normalized text (e.g. Windows CRLF vs macOS LF) to prevent echo loops
          const readBack = this.safeGetClipboardText();
          this.lastClipboard = readBack || frame.meta.text;
          // Writing text replaces any prior clipboard image so re-copying the same image later will sync again
          this.lastClipboardImageHash = '';
          this.lastAppliedImageHashes.clear();
        }
        break;
      }

      case MessageType.ClipboardImage: {
        if (
          cap.accessClipboard &&
          this.hooks.setClipboardImagePng &&
          frame.binary.length > 0 &&
          frame.binary.length <= MAX_CLIPBOARD_IMAGE_BYTES
        ) {
          const incomingHash = crypto.createHash('sha256').update(frame.binary).digest('hex');
          this.hooks.setClipboardImagePng(frame.binary);
          // Record both incoming PNG hash and post-write OS readback hash so macOS TIFF/Windows DIB re-encoding never loops
          const readBackHash = this.readLocalClipboardImageHash();
          this.lastAppliedImageHashes = new Set([incomingHash]);
          if (readBackHash) {
            this.lastAppliedImageHashes.add(readBackHash);
            this.lastClipboardImageHash = readBackHash;
          } else {
            this.lastClipboardImageHash = incomingHash;
          }
          // Writing an image clears OS clipboard text; update snapshot so re-copying prior text syncs again
          this.lastClipboard = this.safeGetClipboardText();
        }
        break;
      }

      case MessageType.FileListRequest: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          this.handleFileListRequest(session, String(frame.meta.requestId), String(frame.meta.dirPath || ''));
        }
        break;
      }

      case MessageType.FileListResponse: {
        this.emit('file-list-response', {
          sessionId: sid,
          requestId: String(frame.meta.requestId),
          dirPath: String(frame.meta.dirPath || ''),
          entries: (frame.meta.entries as FileEntry[]) || [],
          error: frame.meta.error ? String(frame.meta.error) : undefined,
        });
        break;
      }

      case MessageType.FileMkdirRequest: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          const targetDir = String(frame.meta.dirPath || '');
          if (!this.isHostPathPermitted(session, targetDir)) {
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: frame.meta.requestId,
              ok: false,
              error: 'Access denied: path is outside configured File Manager allowed folders',
            });
            break;
          }
          try {
            fs.mkdirSync(targetDir, { recursive: true });
            session.writer.enqueue(MessageType.FileOpResult, { requestId: frame.meta.requestId, ok: true });
          } catch (err) {
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: frame.meta.requestId,
              ok: false,
              error: (err as Error).message,
            });
          }
        }
        break;
      }

      case MessageType.FileRenameRequest: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          const oldPath = String(frame.meta.oldPath || '');
          const newPath = String(frame.meta.newPath || '');
          if (!this.isHostPathPermitted(session, oldPath) || !this.isHostPathPermitted(session, newPath)) {
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: frame.meta.requestId,
              ok: false,
              error: 'Access denied: rename path is outside configured File Manager allowed folders',
            });
            break;
          }
          try {
            fs.renameSync(oldPath, newPath);
            session.writer.enqueue(MessageType.FileOpResult, { requestId: frame.meta.requestId, ok: true });
          } catch (err) {
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: frame.meta.requestId,
              ok: false,
              error: (err as Error).message,
            });
          }
        }
        break;
      }

      case MessageType.FileDeleteRequest: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          const targetPath = String(frame.meta.targetPath || '');
          const allowed = this.getActiveAllowedDirs(session);
          if (
            !this.isHostPathPermitted(session, targetPath) ||
            isExactAllowedRoot(targetPath, allowed, { resolveRealPath: (p) => fs.realpathSync(p) })
          ) {
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: frame.meta.requestId,
              ok: false,
              error: 'Access denied: cannot delete outside or at File Manager allowed root folder',
            });
            break;
          }
          try {
            fs.rmSync(targetPath, { recursive: true, force: true });
            session.writer.enqueue(MessageType.FileOpResult, { requestId: frame.meta.requestId, ok: true });
          } catch (err) {
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: frame.meta.requestId,
              ok: false,
              error: (err as Error).message,
            });
          }
        }
        break;
      }

      case MessageType.FileOpResult: {
        this.emit('file-op-result', {
          sessionId: sid,
          requestId: String(frame.meta.requestId),
          ok: Boolean(frame.meta.ok),
          error: frame.meta.error ? String(frame.meta.error) : undefined,
        });
        break;
      }

      case MessageType.FileDownloadRequest: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          const remotePath = String(frame.meta.remotePath || '');
          const transferId = String(frame.meta.transferId || '');
          const startOffset = Math.max(0, Number(frame.meta.offset) || 0);
          if (!this.isHostPathPermitted(session, remotePath)) {
            session.writer.enqueue(MessageType.FileTransferCancel, {
              transferId,
              reason: 'Access denied: path is outside configured File Manager allowed folders',
            });
            session.writer.enqueue(MessageType.FileOpResult, {
              requestId: transferId,
              ok: false,
              error: 'Access denied: path is outside configured File Manager allowed folders',
            });
            break;
          }
          this.streamLocalFileToPeer(session, transferId, remotePath, '', 'download', startOffset);
        }
        break;
      }

      case MessageType.FileTreeRequest: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          this.handleFileTreeRequest(session, String(frame.meta.requestId || ''), String(frame.meta.dirPath || ''));
        }
        break;
      }

      case MessageType.FileTreeResponse: {
        const reqId = String(frame.meta.requestId || '');
        const cb = session.pendingTreeRequests.get(reqId);
        if (cb) {
          session.pendingTreeRequests.delete(reqId);
          cb(
            (frame.meta.entries as FileTreeEntry[]) || [],
            frame.meta.error ? String(frame.meta.error) : undefined
          );
        }
        break;
      }

      case MessageType.FileResumeQuery: {
        if (session.summary.role === 'host' && cap.useFileManager) {
          const requestId = String(frame.meta.requestId || '');
          const targetPath = String(frame.meta.targetPath || '');
          let existingOffset = 0;
          if (targetPath && this.isHostPathPermitted(session, targetPath)) {
            const partPath = `${targetPath}.odpart`;
            try {
              const st = fs.statSync(partPath);
              if (st.isFile()) existingOffset = st.size;
            } catch {
              existingOffset = 0;
            }
          }
          session.writer.enqueue(MessageType.FileResumeReply, { requestId, offset: existingOffset });
        }
        break;
      }

      case MessageType.FileResumeReply: {
        const requestId = String(frame.meta.requestId || '');
        const cb = session.pendingResumeQueries.get(requestId);
        if (cb) {
          session.pendingResumeQueries.delete(requestId);
          cb(Math.max(0, Number(frame.meta.offset) || 0));
        }
        break;
      }

      case MessageType.FileChunk: {
        if (cap.useFileManager) {
          this.handleIncomingFileChunk(session, frame);
        }
        break;
      }

      case MessageType.FileTransferCancel: {
        const transferId = String(frame.meta.transferId || '');
        const up = session.pendingFileUploads.get(transferId);
        if (up) {
          try {
            fs.closeSync(up.fd);
          } catch {
            // ignore
          }
          session.pendingFileUploads.delete(transferId);
        }
        const dl = session.pendingFileDownloads.get(transferId);
        if (dl) {
          if (dl.fd !== null) {
            try {
              fs.closeSync(dl.fd);
            } catch {
              // ignore
            }
          }
          session.pendingFileDownloads.delete(transferId);
        }
        const out = session.activeOutgoingTransfers.get(transferId);
        if (out) {
          out.cancel();
          session.activeOutgoingTransfers.delete(transferId);
        }
        break;
      }

      case MessageType.ChatMessage: {
        const msg = frame.meta as unknown as ChatMessage;
        this.emit('chat-message', { sessionId: sid, message: msg });
        break;
      }

      case MessageType.WhiteboardStroke: {
        if (cap.useWhiteboard) {
          this.emit('whiteboard-stroke', {
            sessionId: sid,
            stroke: frame.meta as unknown as WhiteboardStroke,
          });
        }
        break;
      }

      case MessageType.WhiteboardClear: {
        if (cap.useWhiteboard) {
          this.emit('whiteboard-clear', { sessionId: sid });
        }
        break;
      }

      case MessageType.WhiteboardUndo: {
        if (cap.useWhiteboard) {
          this.emit('whiteboard-undo', { sessionId: sid });
        }
        break;
      }

      case MessageType.SysInfoRequest: {
        if (cap.querySysInfo) {
          void collectSystemInfo(this.hooks.getDisplays(), this.store.getSettings().portableMode).then((info) => {
            if (!session.socket.destroyed) {
              session.writer.enqueue(MessageType.SysInfoResponse, { info });
            }
          });
        }
        break;
      }

      case MessageType.SysInfoResponse: {
        this.emit('sysinfo-response', {
          sessionId: sid,
          info: frame.meta.info as SystemInfoSnapshot,
        });
        break;
      }

      case MessageType.PowerAction: {
        if (session.summary.role === 'host' && cap.triggerRestart) {
          const action = frame.meta.action === 'restart-safemode' ? 'restart-safemode' : 'restart';
          void this.osBridge.triggerPowerAction(action).then((res) => {
            this.sendChatMessage(sid, `[System] ${res.message}`);
          });
        }
        break;
      }

      case MessageType.ElevationRequest: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const execInfo = this.hooks.getExecutableInfo();
          void this.osBridge.requestElevation(execInfo.execPath, execInfo.args).then((res) => {
            this.sendChatMessage(sid, `[System] ${res.message}`);
          });
        }
        break;
      }

      case MessageType.WolRelayRequest: {
        const mac = String(frame.meta.macAddress || '');
        const bcast = String(frame.meta.broadcastAddress || '255.255.255.255');
        if (mac) {
          void sendWakeOnLan(mac, bcast)
            .then(() => this.sendChatMessage(sid, `[WoL] Magic packet sent to ${mac}`))
            .catch((err) => this.sendChatMessage(sid, `[WoL Error] ${(err as Error).message}`));
        }
        break;
      }

      case MessageType.RemotePrintJob: {
        if (cap.useRemotePrint) {
          this.hooks.onRemotePrintJob({
            sessionId: sid,
            fileName: String(frame.meta.fileName || 'remote-print.pdf'),
            pdfBytes: frame.binary,
          });
        }
        break;
      }

      case MessageType.TerminalStart: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const cols = Math.max(10, Number(frame.meta.cols) || 100);
          const rows = Math.max(4, Number(frame.meta.rows) || 30);
          this.startHostTerminal(session, String(frame.meta.terminalId || 'default'), cols, rows);
        }
        break;
      }

      case MessageType.TerminalInput: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const pty = session.terminals.get(String(frame.meta.terminalId || 'default'));
          if (pty) {
            pty.write(String(frame.meta.data || ''));
          }
        }
        break;
      }

      case MessageType.TerminalResize: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const pty = session.terminals.get(String(frame.meta.terminalId || 'default'));
          if (pty) {
            pty.resize(Number(frame.meta.cols) || 100, Number(frame.meta.rows) || 30);
          }
        }
        break;
      }

      case MessageType.TerminalOutput: {
        this.emit('terminal-output', {
          sessionId: sid,
          terminalId: String(frame.meta.terminalId || 'default'),
          data: String(frame.meta.data || ''),
        });
        break;
      }

      case MessageType.TerminalStop: {
        const termId = String(frame.meta.terminalId || 'default');
        const proc = session.terminals.get(termId);
        if (proc) {
          proc.kill();
          session.terminals.delete(termId);
        }
        break;
      }

      case MessageType.TunnelOpen: {
        if (cap.createTcpTunnels) {
          session.tunnels.handleRemoteOpen(
            String(frame.meta.streamId),
            String(frame.meta.targetHost || '127.0.0.1'),
            Number(frame.meta.targetPort)
          );
        }
        break;
      }

      case MessageType.TunnelData: {
        if (cap.createTcpTunnels) {
          session.tunnels.handleData(String(frame.meta.streamId), frame.binary);
        }
        break;
      }

      case MessageType.TunnelClose: {
        session.tunnels.handleClose(String(frame.meta.streamId));
        break;
      }

      case MessageType.TunnelReverseBind: {
        if (cap.createTcpTunnels) {
          session.tunnels.handleRemoteReverseBind(
            String(frame.meta.bindHost || '127.0.0.1'),
            Number(frame.meta.bindPort),
            String(frame.meta.targetHost || '127.0.0.1'),
            Number(frame.meta.targetPort)
          );
        }
        break;
      }

      case MessageType.Ping:
        session.writer.enqueue(MessageType.Pong, { ts: frame.meta.ts });
        break;

      case MessageType.Pong: {
        const sentTs = Number(frame.meta.ts) || 0;
        if (sentTs > 0 && sentTs > session.lastPongSentTs) {
          session.lastPongSentTs = sentTs;
          while (session.pendingPingTs.length > 0 && session.pendingPingTs[0] <= sentTs) {
            session.pendingPingTs.shift();
          }
          const sample = Math.max(1, Date.now() - sentTs);
          // Asymmetric EWMA: track spikes promptly and also decay quickly once the TCP buffer drains
          if (session.rttMs === 0) {
            session.rttMs = sample;
          } else if (sample < session.rttMs * 0.55) {
            session.rttMs = session.rttMs * 0.35 + sample * 0.65;
          } else {
            session.rttMs = session.rttMs * 0.65 + sample * 0.35;
          }

          if (session.summary.role === 'host' && session.summary.mode === 'desktop' && !session.udpChannel?.isConnected()) {
            const wStats = session.writer.getStats();
            if (sample >= 700 || session.rttMs >= 750) {
              this.setTcpVideoStallPaused(session, true, `RTT ${Math.round(sample)} ms`);
            } else if (session.tcpStallPaused && sample < 450 && wStats.queuedBytes < 128 * 1024) {
              this.setTcpVideoStallPaused(session, false, `RTT recovered to ${Math.round(sample)} ms`);
            }
          }

          if (session.summary.role === 'host') {
            this.stepAdaptiveBitrate(session, session.writer.getStats().congested);
          }
          this.emitSessionStats(session);
        }
        break;
      }

      case MessageType.Hello:
      case MessageType.Challenge:
      case MessageType.AuthRequest:
      case MessageType.AuthResponse:
      case MessageType.SessionReady:
      case MessageType.OperatorCursor:
      case MessageType.TunnelOpened:
        break;

      default: {
        const _exhaustive: never = frame.type;
        void _exhaustive;
      }
    }
  }

  // --- Controller / Session Actions ---

  sendMouseInput(sessionId: string, ev: MouseInputEvent): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller' || !s.summary.capabilities.controlInput) return;
    if (s.udpChannel?.isConnected() && s.udpChannel.sendFrame(MessageType.MouseInput, ev)) return;
    s.writer.enqueue(MessageType.MouseInput, ev);
  }

  sendKeyInput(sessionId: string, ev: KeyInputEvent): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller' || !s.summary.capabilities.controlInput) {
      this.hooks.onDiagLog?.(
        'main',
        'warn',
        'input',
        `Controller dropped sendKeyInput ${ev.kind} ${ev.code} (hasSession=${Boolean(s)} role=${s?.summary.role ?? 'none'} controlInput=${s?.summary.capabilities.controlInput ?? false})`
      );
      return;
    }
    if (
      s.summary.capabilities.accessClipboard &&
      ev.kind === 'down' &&
      (ev.ctrl || ev.meta) &&
      (ev.code === 'KeyV' || ev.key.toLowerCase() === 'v')
    ) {
      this.syncClipboardNow();
    }
    // Always deliver keyboard events over reliable, strictly ordered TLS TCP (FramePriority.Input)
    // so modifier/key sequences can never be dropped or reordered by UDP P2P.
    this.hooks.onDiagLog?.(
      'main',
      'info',
      'input',
      `Controller tx KeyInput TCP ${ev.kind} code=${ev.code} ctrl=${ev.ctrl ? 1 : 0} alt=${ev.alt ? 1 : 0} shift=${ev.shift ? 1 : 0} meta=${ev.meta ? 1 : 0} swap=${ev.swapCmdCtrl ? 1 : 0}`
    );
    s.writer.enqueue(MessageType.KeyInput, ev);
  }

  sendSpecialKey(sessionId: string, action: SpecialKeyAction): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller' || !s.summary.capabilities.controlInput) {
      this.hooks.onDiagLog?.(
        'main',
        'warn',
        'input',
        `Controller dropped sendSpecialKey ${action} (hasSession=${Boolean(s)} role=${s?.summary.role ?? 'none'} controlInput=${s?.summary.capabilities.controlInput ?? false})`
      );
      return;
    }
    this.hooks.onDiagLog?.('main', 'info', 'input', `Controller tx SpecialKey TCP ${action}`);
    s.writer.enqueue(MessageType.SpecialKey, { action });
  }

  requestKeyframe(sessionId: string, displayIndex = 0): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller') return;
    s.writer.enqueue(MessageType.KeyframeRequest, { displayIndex });
  }

  requestDisplayResolution(sessionId: string, displayIndex: number, width: number, height: number): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller' || !s.summary.capabilities.controlInput) return;
    s.writer.enqueue(MessageType.DisplayModeRequest, { displayIndex, width, height });
  }

  restoreDisplayResolution(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller') return;
    s.writer.enqueue(MessageType.DisplayModeRestore, {});
  }

  selectDisplay(sessionId: string, displayIndex: number): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.summary.activeDisplayIndex = displayIndex;
    const displayIndices = Array.from(new Set([displayIndex, ...s.popoutDisplays]));
    s.writer.enqueue(MessageType.SelectDisplay, { displayIndex, displayIndices });
    this.emit('session-updated', { ...s.summary });
  }

  registerPopoutDisplay(sessionId: string, displayIndex: number): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.popoutDisplays.add(displayIndex);
    const displayIndices = Array.from(new Set([s.summary.activeDisplayIndex, ...s.popoutDisplays]));
    if (!s.socket.destroyed) {
      s.writer.enqueue(MessageType.SelectDisplay, {
        displayIndex: s.summary.activeDisplayIndex,
        displayIndices,
      });
    }
  }

  unregisterPopoutDisplay(sessionId: string, displayIndex: number): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.popoutDisplays.delete(displayIndex);
    const displayIndices = Array.from(new Set([s.summary.activeDisplayIndex, ...s.popoutDisplays]));
    if (!s.socket.destroyed) {
      s.writer.enqueue(MessageType.SelectDisplay, {
        displayIndex: s.summary.activeDisplayIndex,
        displayIndices,
      });
    }
  }

  switchPopoutDisplay(sessionId: string, prevDisplayIndex: number, nextDisplayIndex: number): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    if (prevDisplayIndex !== nextDisplayIndex) {
      s.popoutDisplays.delete(prevDisplayIndex);
    }
    s.popoutDisplays.add(nextDisplayIndex);
    const displayIndices = Array.from(new Set([s.summary.activeDisplayIndex, ...s.popoutDisplays]));
    if (!s.socket.destroyed) {
      s.writer.enqueue(MessageType.SelectDisplay, {
        displayIndex: s.summary.activeDisplayIndex,
        displayIndices,
      });
      s.writer.enqueue(MessageType.KeyframeRequest, { displayIndex: nextDisplayIndex });
    }
  }

  async collectEndToEndLogs(
    sessionId: string,
    localUiReport = ''
  ): Promise<{ bundle: string; remoteIncluded: boolean }> {
    const s = this.sessions.get(sessionId);
    const localMeta = this.hooks.getLocalDiagMeta?.() ?? {};
    const localLogs = this.hooks.getLocalDiagLogTail?.(220) ?? '';

    let peerMeta: Record<string, unknown> | undefined;
    let peerLogs = '';
    let remoteIncluded = false;
    let remoteNote = '';

    if (s && !s.socket.destroyed) {
      const requestId = crypto.randomBytes(8).toString('hex');
      const res = await new Promise<{ peerMeta?: Record<string, unknown>; peerLogs?: string; error?: string }>(
        (resolve) => {
          const timer = setTimeout(() => {
            s.pendingDiagLogRequests.delete(requestId);
            resolve({ error: 'Timed out waiting for remote peer logs (peer may be on an older OpenDesk version)' });
          }, 2500);
          timer.unref?.();
          s.pendingDiagLogRequests.set(requestId, (reply) => {
            clearTimeout(timer);
            resolve(reply);
          });
          s.writer.enqueue(MessageType.DiagLogsRequest, { requestId, maxLines: 220 });
        }
      );
      if (!res.error) {
        peerMeta = res.peerMeta;
        peerLogs = res.peerLogs ?? '';
        remoteIncluded = true;
      } else {
        remoteNote = res.error;
      }
    } else {
      remoteNote = 'Session is not connected.';
    }

    const lines: string[] = [
      '========================================================================',
      `OpenDesk End-to-End Diagnostic Bundle — ${new Date().toISOString()}`,
      '========================================================================',
      `Session: ${s ? `${s.summary.sessionId} | Local Role: ${s.summary.role} | Mode: ${s.summary.mode} | Peer: ${s.summary.peerAlias} (${s.summary.peerId}) @ ${s.summary.peerAddress}` : sessionId}`,
      `Local Device: ${JSON.stringify(localMeta)}`,
      peerMeta ? `Remote Device: ${JSON.stringify(peerMeta)}` : `Remote Device: (unavailable — ${remoteNote})`,
    ];

    if (localUiReport.trim()) {
      lines.push('', '--- LIVE SESSION TELEMETRY & TIMELINE ---', localUiReport.trim());
    }

    lines.push(
      '',
      `--- LOCAL DEVICE DIAGNOSTIC LOG (${String(localMeta.platform ?? process.platform)} · role=${s?.summary.role ?? 'unknown'}) ---`,
      localLogs.trim() || '(no local diagnostic log entries yet)',
      '',
      `--- REMOTE DEVICE DIAGNOSTIC LOG (${String(peerMeta?.platform ?? s?.summary.peerOs ?? 'unknown')} · role=${String(peerMeta?.role ?? (s?.summary.role === 'controller' ? 'host' : 'controller'))}) ---`,
      remoteIncluded ? peerLogs.trim() || '(remote log file empty)' : `(not available: ${remoteNote})`
    );

    return {
      bundle: lines.join('\n'),
      remoteIncluded,
    };
  }

  sendQualityConfig(
    sessionId: string,
    qualityPreset: QualityPreset,
    colorDepth: number,
    grayscale: boolean,
    codecMode?: CodecMode,
    targetFps?: TargetFps,
    autoBitrate?: boolean,
    targetBitrateKbps?: TargetBitrateKbps,
    transportPreference?: TransportPreference
  ): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.qualityPreset = qualityPreset;
    s.colorDepth = colorDepth;
    s.grayscale = grayscale;
    if (codecMode) s.codecMode = codecMode;
    if (targetFps) s.targetFps = targetFps;
    if (targetBitrateKbps !== undefined) {
      s.targetBitrateKbps = normalizeTargetBitrateKbps(targetBitrateKbps);
    }
    if (typeof autoBitrate === 'boolean') {
      s.autoBitrate = s.targetBitrateKbps === 'auto' ? autoBitrate : false;
    } else if (targetBitrateKbps !== undefined) {
      s.autoBitrate = s.targetBitrateKbps === 'auto';
    }
    if (transportPreference !== undefined) {
      const nextPref = normalizeTransportPreference(transportPreference);
      this.applyTransportPreference(s, nextPref);
    }
    s.writer.enqueue(MessageType.QualityConfig, {
      qualityPreset,
      colorDepth,
      grayscale,
      codecMode: s.codecMode,
      targetFps: s.targetFps,
      autoBitrate: s.autoBitrate,
      targetBitrateKbps: s.targetBitrateKbps,
      transportPreference: s.transportPreference,
    });
  }

  setAudioEnabled(sessionId: string, enabled: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.audioEnabled = enabled;
    s.writer.enqueue(MessageType.AudioControl, { enabled });
  }

  setRemoteInputLock(sessionId: string, locked: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.lockRemoteInput) return;
    s.summary.remoteInputLocked = locked;
    s.writer.enqueue(MessageType.RemoteInputLock, { locked });
    this.emit('session-updated', { ...s.summary });
  }

  setPrivacyMode(sessionId: string, enabled: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.enablePrivacyMode) return;
    s.summary.privacyMode = enabled;
    s.writer.enqueue(MessageType.PrivacyMode, { enabled });
    this.emit('session-updated', { ...s.summary });
  }

  requestSwitchSides(sessionId: string, proposedHostCapabilities?: CapabilityFlags): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    this.pendingOutgoingSwitchSides.set(sessionId, {
      proposedHostCapabilities: proposedHostCapabilities ? { ...proposedHostCapabilities } : undefined,
    });
    s.writer.enqueue(MessageType.SwitchSidesRequest, {});
  }

  resolveSwitchSides(requestId: string, accepted: boolean, capabilities?: CapabilityFlags): boolean {
    const pending = this.pendingSwitchSides.get(requestId);
    if (!pending) return false;
    clearTimeout(pending.timer);
    this.pendingSwitchSides.delete(requestId);

    const session = this.sessions.get(pending.request.sessionId);
    if (!session || session.socket.destroyed) return false;

    if (!accepted) {
      session.writer.enqueue(MessageType.SwitchSidesAccept, {
        accepted: false,
        reason: 'Switch sides declined by user',
      });
      return true;
    }

    const prevRole = session.summary.role;
    session.summary.role = pending.request.proposedRole;
    session.summary.activeDisplayIndex = 0;
    session.subscribedDisplays = new Set([0]);
    session.popoutDisplays.clear();
    this.syncCursorWatch();
    if (prevRole === 'host' && session.summary.role === 'controller') {
      session.summary.privacyMode = false;
      session.summary.remoteInputLocked = false;
      const remainingHosts = Array.from(this.sessions.values()).filter((x) => x.summary.role === 'host');
      if (remainingHosts.length === 0) {
        this.osBridge.setInputLock(false);
        this.hooks.setPrivacyCurtain(false);
        this.hooks.setSessionBorder(false);
      }
    }

    if (session.summary.role === 'host') {
      if (capabilities) {
        session.summary.capabilities = { ...capabilities };
      } else {
        session.summary.capabilities = { ...pending.request.capabilities };
      }
      session.summary.displays = this.hooks.getDisplays();
      session.writer.enqueue(MessageType.SwitchSidesAccept, {
        accepted: true,
        capabilities: session.summary.capabilities,
        displays: session.summary.displays,
      });
      session.writer.enqueue(MessageType.DisplayList, { displays: session.summary.displays });
    } else {
      session.writer.enqueue(MessageType.SwitchSidesAccept, { accepted: true });
    }

    this.emit('session-updated', { ...session.summary });
    this.emit('capture-demand-changed', this.getHostCaptureDemand());
    return true;
  }

  updateSessionCapabilities(sessionId: string, capabilities: CapabilityFlags): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.summary.capabilities = { ...capabilities };
    s.writer.enqueue(MessageType.CapabilitiesUpdate, { capabilities });
    this.emit('session-updated', { ...s.summary });
    this.emit('capture-demand-changed', this.getHostCaptureDemand());
  }

  sendChatMessage(sessionId: string, text: string): ChatMessage | null {
    const s = this.sessions.get(sessionId);
    if (!s || !text.trim()) return null;
    const identity = this.store.getIdentity();
    const message: ChatMessage = {
      id: crypto.randomUUID(),
      senderId: identity.numericId,
      senderAlias: identity.alias,
      text: text.trim(),
      timestamp: new Date().toISOString(),
    };
    s.writer.enqueue(MessageType.ChatMessage, message);
    this.emit('chat-message', { sessionId, message });
    return message;
  }

  sendWhiteboardStroke(sessionId: string, stroke: WhiteboardStroke): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useWhiteboard) return;
    s.writer.enqueue(MessageType.WhiteboardStroke, stroke);
  }

  clearWhiteboard(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.WhiteboardClear, {});
  }

  undoWhiteboard(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.WhiteboardUndo, {});
  }

  requestSysInfo(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.querySysInfo) return;
    s.writer.enqueue(MessageType.SysInfoRequest, {});
  }

  sendPowerAction(sessionId: string, action: 'restart' | 'restart-safemode'): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.triggerRestart) return;
    s.writer.enqueue(MessageType.PowerAction, { action });
  }

  requestRemoteElevation(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.ElevationRequest, {});
  }

  relayWakeOnLan(sessionId: string, macAddress: string, broadcastAddress = '255.255.255.255'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.WolRelayRequest, { macAddress, broadcastAddress });
  }

  sendRemotePrintPdf(sessionId: string, filePath: string): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useRemotePrint) return;
    const pdfBytes = fs.readFileSync(filePath);
    s.writer.enqueue(MessageType.RemotePrintJob, { fileName: path.basename(filePath) }, pdfBytes);
  }

  // --- Headless Real PTY Remote Terminal ---

  startRemoteTerminal(sessionId: string, terminalId = 'default', cols = 100, rows = 30): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.TerminalStart, { terminalId, cols, rows });
  }

  sendRemoteTerminalInput(sessionId: string, data: string, terminalId = 'default'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.TerminalInput, { terminalId, data });
  }

  resizeRemoteTerminal(sessionId: string, cols: number, rows: number, terminalId = 'default'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.TerminalResize, { terminalId, cols, rows });
  }

  stopRemoteTerminal(sessionId: string, terminalId = 'default'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.writer.enqueue(MessageType.TerminalStop, { terminalId });
  }

  private startHostTerminal(session: ActiveSessionInternal, terminalId: string, cols = 100, rows = 30): void {
    const existing = session.terminals.get(terminalId);
    if (existing) existing.kill();

    const pty = spawnHostPty(cols, rows);
    session.terminals.set(terminalId, pty);

    pty.on('data', (data: string) => {
      if (!session.socket.destroyed) {
        session.writer.enqueue(MessageType.TerminalOutput, { terminalId, data });
      }
    });
    pty.on('exit', (code: number) => {
      if (session.terminals.get(terminalId) === pty) {
        session.terminals.delete(terminalId);
      }
      if (!session.socket.destroyed) {
        session.writer.enqueue(MessageType.TerminalOutput, {
          terminalId,
          data: `\r\n[Terminal exited with code ${code ?? 0}]\r\n`,
        });
      }
    });
  }

  // --- File Transfer Engine (Root Jail + Recursive Folders + Resumable Offset) ---

  requestRemoteFileList(sessionId: string, dirPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.writer.enqueue(MessageType.FileListRequest, { requestId, dirPath });
    return requestId;
  }

  requestRemoteMkdir(sessionId: string, dirPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.writer.enqueue(MessageType.FileMkdirRequest, { requestId, dirPath });
    return requestId;
  }

  requestRemoteRename(sessionId: string, oldPath: string, newPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.writer.enqueue(MessageType.FileRenameRequest, { requestId, oldPath, newPath });
    return requestId;
  }

  requestRemoteDelete(sessionId: string, targetPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.writer.enqueue(MessageType.FileDeleteRequest, { requestId, targetPath });
    return requestId;
  }

  cancelFileTransfer(sessionId: string, transferId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    const out = s.activeOutgoingTransfers.get(transferId);
    if (out) {
      out.cancel();
      s.activeOutgoingTransfers.delete(transferId);
    }
    const dl = s.pendingFileDownloads.get(transferId);
    if (dl) {
      if (dl.fd !== null) {
        try {
          fs.closeSync(dl.fd);
        } catch {
          // ignore
        }
      }
      s.pendingFileDownloads.delete(transferId);
    }
    s.writer.enqueue(MessageType.FileTransferCancel, { transferId, reason: 'Cancelled by user' });
  }

  private queryRemoteUploadResumeOffset(session: ActiveSessionInternal, targetPath: string): Promise<number> {
    return new Promise<number>((resolve) => {
      const requestId = crypto.randomUUID();
      const timer = setTimeout(() => {
        session.pendingResumeQueries.delete(requestId);
        resolve(0);
      }, 3000);
      session.pendingResumeQueries.set(requestId, (offset) => {
        clearTimeout(timer);
        resolve(offset);
      });
      session.writer.enqueue(MessageType.FileResumeQuery, { requestId, targetPath });
    });
  }

  private requestRemoteFileTree(session: ActiveSessionInternal, dirPath: string): Promise<FileTreeEntry[]> {
    return new Promise<FileTreeEntry[]>((resolve, reject) => {
      const requestId = crypto.randomUUID();
      const timer = setTimeout(() => {
        session.pendingTreeRequests.delete(requestId);
        reject(new Error('Timed out listing remote folder tree'));
      }, 15_000);
      session.pendingTreeRequests.set(requestId, (entries, err) => {
        clearTimeout(timer);
        if (err) reject(new Error(err));
        else resolve(entries);
      });
      session.writer.enqueue(MessageType.FileTreeRequest, { requestId, dirPath });
    });
  }

  uploadFileToRemote(sessionId: string, localPath: string, remoteTargetDir: string): string {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useFileManager) throw new Error('File Manager not permitted');
    const stat = fs.statSync(localPath);
    const sep = s.summary.peerOs === 'win32' ? '\\' : '/';
    const cleanDir = remoteTargetDir.replace(/[\\/]+$/, '');

    if (stat.isDirectory()) {
      const batchId = crypto.randomUUID();
      void this.uploadFolderRecursive(s, localPath, `${cleanDir}${sep}${path.basename(localPath)}`, sep);
      return batchId;
    }

    const transferId = crypto.randomUUID();
    const targetPath = `${cleanDir}${sep}${path.basename(localPath)}`;
    if (stat.size > 256 * 1024) {
      void this.queryRemoteUploadResumeOffset(s, targetPath).then((resumeOffset) => {
        const validOffset = resumeOffset > 0 && resumeOffset < stat.size ? resumeOffset : 0;
        this.streamLocalFileToPeer(s, transferId, localPath, targetPath, 'upload', validOffset);
      });
    } else {
      this.streamLocalFileToPeer(s, transferId, localPath, targetPath, 'upload', 0);
    }
    return transferId;
  }

  private async uploadFolderRecursive(
    session: ActiveSessionInternal,
    localDir: string,
    remoteRootDir: string,
    remoteSep: string
  ): Promise<void> {
    session.writer.enqueue(MessageType.FileMkdirRequest, {
      requestId: crypto.randomUUID(),
      dirPath: remoteRootDir,
    });

    const walk = async (curLocal: string, curRemote: string) => {
      let dirents: fs.Dirent[];
      try {
        dirents = fs.readdirSync(curLocal, { withFileTypes: true });
      } catch {
        return;
      }
      for (const d of dirents) {
        if (session.socket.destroyed) return;
        const localChild = path.join(curLocal, d.name);
        const remoteChild = `${curRemote}${remoteSep}${d.name}`;
        if (d.isDirectory()) {
          session.writer.enqueue(MessageType.FileMkdirRequest, {
            requestId: crypto.randomUUID(),
            dirPath: remoteChild,
          });
          await walk(localChild, remoteChild);
        } else if (d.isFile()) {
          const transferId = crypto.randomUUID();
          const st = fs.statSync(localChild);
          const resumeOffset = st.size > 256 * 1024 ? await this.queryRemoteUploadResumeOffset(session, remoteChild) : 0;
          const validOffset = resumeOffset > 0 && resumeOffset < st.size ? resumeOffset : 0;
          await new Promise<void>((resolve) => {
            this.streamLocalFileToPeer(session, transferId, localChild, remoteChild, 'upload', validOffset, resolve);
          });
        }
      }
    };

    await walk(localDir, remoteRootDir);
  }

  downloadFileFromRemote(
    sessionId: string,
    remoteFilePath: string,
    localTargetDir: string,
    isDirectory = false
  ): string {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useFileManager) throw new Error('File Manager not permitted');

    if (isDirectory) {
      const batchId = crypto.randomUUID();
      void this.downloadFolderRecursive(s, remoteFilePath, localTargetDir);
      return batchId;
    }

    const transferId = crypto.randomUUID();
    const base = path.basename(remoteFilePath.split(/[\\/]/).pop() || 'download.bin') || 'download.bin';
    const localTargetPath = path.join(localTargetDir, base);
    const partPath = `${localTargetPath}.odpart`;

    let resumeOffset = 0;
    try {
      const st = fs.statSync(partPath);
      if (st.isFile() && st.size > 0) {
        resumeOffset = st.size;
      }
    } catch {
      resumeOffset = 0;
    }

    // Bind transferId -> localTargetPath locally; never trust targetPath echoed back by the remote peer!
    s.pendingFileDownloads.set(transferId, {
      localPath: localTargetPath,
      partPath,
      fd: null,
      received: resumeOffset,
      total: 0,
      resumeOffset,
    });
    s.writer.enqueue(MessageType.FileDownloadRequest, {
      transferId,
      remotePath: remoteFilePath,
      offset: resumeOffset,
    });
    return transferId;
  }

  private async downloadFolderRecursive(
    session: ActiveSessionInternal,
    remoteDirPath: string,
    localTargetDir: string
  ): Promise<void> {
    const folderName = path.basename(remoteDirPath.split(/[\\/]/).pop() || 'folder') || 'folder';
    const localBaseDir = path.join(localTargetDir, folderName);
    fs.mkdirSync(localBaseDir, { recursive: true });

    try {
      const entries = await this.requestRemoteFileTree(session, remoteDirPath);
      for (const entry of entries) {
        if (session.socket.destroyed) return;
        const safeRel = entry.relativePath
          .split(/[\\/]/)
          .filter((seg) => seg && seg !== '.' && seg !== '..')
          .join(path.sep);
        if (!safeRel) continue;
        const destPath = path.join(localBaseDir, safeRel);
        if (entry.isDirectory) {
          fs.mkdirSync(destPath, { recursive: true });
        } else {
          fs.mkdirSync(path.dirname(destPath), { recursive: true });
          const transferId = crypto.randomUUID();
          const partPath = `${destPath}.odpart`;
          let resumeOffset = 0;
          try {
            const st = fs.statSync(partPath);
            if (st.isFile() && st.size > 0) resumeOffset = st.size;
          } catch {
            resumeOffset = 0;
          }
          session.pendingFileDownloads.set(transferId, {
            localPath: destPath,
            partPath,
            fd: null,
            received: resumeOffset,
            total: entry.size,
            resumeOffset,
          });
          await new Promise<void>((resolve) => {
            const onProg = (p: { transferId: string; done: boolean }) => {
              if (p.transferId === transferId && p.done) {
                cleanup();
                resolve();
              }
            };
            const onErr = (p: { requestId: string; ok: boolean }) => {
              if (p.requestId === transferId && !p.ok) {
                cleanup();
                resolve();
              }
            };
            const cleanup = () => {
              this.off('file-transfer-progress', onProg);
              this.off('file-op-result', onErr);
            };
            this.on('file-transfer-progress', onProg);
            this.on('file-op-result', onErr);
            session.writer.enqueue(MessageType.FileDownloadRequest, {
              transferId,
              remotePath: entry.fullPath,
              offset: resumeOffset,
            });
          });
        }
      }
    } catch (err) {
      this.emit('file-op-result', {
        sessionId: session.summary.sessionId,
        requestId: crypto.randomUUID(),
        ok: false,
        error: (err as Error).message,
      });
    }
  }

  private handleFileListRequest(session: ActiveSessionInternal, requestId: string, dirPath: string): void {
    const allowedDirs = this.getActiveAllowedDirs(session);
    const resolved = dirPath || (allowedDirs.length > 0 ? allowedDirs[0] : os.homedir());

    if (!this.isHostPathPermitted(session, resolved)) {
      session.writer.enqueue(MessageType.FileListResponse, {
        requestId,
        dirPath: allowedDirs[0] || resolved,
        entries: [],
        error: 'Access denied: directory is outside configured File Manager allowed folders',
      });
      return;
    }

    try {
      const dirents = fs.readdirSync(resolved, { withFileTypes: true });
      const entries: FileEntry[] = [];
      for (const d of dirents) {
        const fullPath = path.join(resolved, d.name);
        if (allowedDirs.length > 0 && !this.isHostPathPermitted(session, fullPath)) {
          continue;
        }
        try {
          const stat = fs.statSync(fullPath);
          entries.push({
            name: d.name,
            path: fullPath,
            isDirectory: d.isDirectory(),
            size: d.isDirectory() ? 0 : stat.size,
            modifiedAt: stat.mtime.toISOString(),
          });
        } catch {
          // skip unreadable system entry
        }
      }
      entries.sort((a, b) => Number(b.isDirectory) - Number(a.isDirectory) || a.name.localeCompare(b.name));
      session.writer.enqueue(MessageType.FileListResponse, { requestId, dirPath: resolved, entries });
    } catch (err) {
      session.writer.enqueue(MessageType.FileListResponse, {
        requestId,
        dirPath: resolved,
        entries: [],
        error: (err as Error).message,
      });
    }
  }

  private handleFileTreeRequest(session: ActiveSessionInternal, requestId: string, dirPath: string): void {
    if (!dirPath || !this.isHostPathPermitted(session, dirPath)) {
      session.writer.enqueue(MessageType.FileTreeResponse, {
        requestId,
        entries: [],
        error: 'Access denied: folder is outside configured File Manager allowed folders',
      });
      return;
    }

    const entries: FileTreeEntry[] = [];
    const maxEntries = 5000;

    const walk = (curDir: string, relPrefix: string) => {
      if (entries.length >= maxEntries) return;
      let dirents: fs.Dirent[];
      try {
        dirents = fs.readdirSync(curDir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const d of dirents) {
        if (entries.length >= maxEntries) break;
        const fullPath = path.join(curDir, d.name);
        if (!this.isHostPathPermitted(session, fullPath)) continue;
        const relativePath = relPrefix ? `${relPrefix}/${d.name}` : d.name;
        if (d.isDirectory()) {
          entries.push({ relativePath, fullPath, isDirectory: true, size: 0 });
          walk(fullPath, relativePath);
        } else if (d.isFile()) {
          try {
            const st = fs.statSync(fullPath);
            entries.push({ relativePath, fullPath, isDirectory: false, size: st.size });
          } catch {
            // skip unreadable
          }
        }
      }
    };

    try {
      walk(dirPath, '');
      session.writer.enqueue(MessageType.FileTreeResponse, { requestId, entries });
    } catch (err) {
      session.writer.enqueue(MessageType.FileTreeResponse, {
        requestId,
        entries: [],
        error: (err as Error).message,
      });
    }
  }

  private streamLocalFileToPeer(
    session: ActiveSessionInternal,
    transferId: string,
    localPath: string,
    targetPath: string,
    direction: 'upload' | 'download',
    startOffset = 0,
    onFinished?: () => void
  ): void {
    let total = 0;
    let fd: number | null = null;
    try {
      const stat = fs.statSync(localPath);
      if (!stat.isFile()) {
        throw new Error('Target path is not a regular file');
      }
      total = stat.size;
      fd = fs.openSync(localPath, 'r');
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
      const message = (err as Error).message;
      if (!session.socket.destroyed) {
        session.writer.enqueue(MessageType.FileTransferCancel, { transferId, reason: message });
        session.writer.enqueue(MessageType.FileOpResult, { requestId: transferId, ok: false, error: message });
      }
      this.emit('file-op-result', {
        sessionId: session.summary.sessionId,
        requestId: transferId,
        ok: false,
        error: message,
      });
      onFinished?.();
      return;
    }

    const chunkSize = 64 * 1024;
    const buf = Buffer.allocUnsafe(chunkSize);
    let offset = Math.max(0, Math.min(startOffset, total));
    let cancelled = false;
    let cancelDrainWait: (() => void) | null = null;

    const cleanup = () => {
      session.activeOutgoingTransfers.delete(transferId);
      if (cancelDrainWait) {
        cancelDrainWait();
        cancelDrainWait = null;
      }
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
        fd = null;
      }
      onFinished?.();
    };

    session.activeOutgoingTransfers.set(transferId, {
      cancel: () => {
        cancelled = true;
        cleanup();
      },
    });

    const sendNext = () => {
      if (cancelled || fd === null || session.socket.destroyed) {
        cleanup();
        return;
      }

      let bytesRead = 0;
      try {
        bytesRead = offset < total ? fs.readSync(fd, buf, 0, chunkSize, offset) : 0;
      } catch (err) {
        const message = (err as Error).message;
        cleanup();
        if (!session.socket.destroyed) {
          session.writer.enqueue(MessageType.FileTransferCancel, { transferId, reason: message });
          session.writer.enqueue(MessageType.FileOpResult, { requestId: transferId, ok: false, error: message });
        }
        this.emit('file-op-result', {
          sessionId: session.summary.sessionId,
          requestId: transferId,
          ok: false,
          error: message,
        });
        return;
      }

      const chunkOffset = offset;
      offset += bytesRead;
      const done = offset >= total || bytesRead === 0;
      const payload = bytesRead === chunkSize ? Buffer.from(buf) : Buffer.from(buf.subarray(0, bytesRead));

      const frameMeta: Record<string, unknown> = {
        transferId,
        fileName: path.basename(localPath),
        direction,
        offset: chunkOffset,
        total,
        done,
      };
      if (direction === 'upload') {
        frameMeta.targetPath = targetPath;
      }

      const canContinue = session.writer.enqueue(MessageType.FileChunk, frameMeta, payload);

      this.emit('file-transfer-progress', {
        sessionId: session.summary.sessionId,
        transferId,
        fileName: path.basename(localPath),
        direction,
        transferred: offset,
        total,
        done,
      });

      if (done) {
        cleanup();
      } else if (!canContinue) {
        cancelDrainWait = session.writer.onceBulkDrain(() => {
          cancelDrainWait = null;
          if (!cancelled) sendNext();
        });
      } else {
        setImmediate(sendNext);
      }
    };

    sendNext();
  }

  private handleIncomingFileChunk(session: ActiveSessionInternal, frame: DecodedFrame): void {
    const transferId = String(frame.meta.transferId || '');
    const total = Number(frame.meta.total) || 0;
    const chunkOffset = Math.max(0, Number(frame.meta.offset) || 0);
    const done = Boolean(frame.meta.done);
    const direction = frame.meta.direction === 'download' ? 'download' : 'upload';
    if (!transferId) return;

    if (direction === 'download') {
      // Only accept download chunks for transfers explicitly initiated by THIS peer,
      // and ALWAYS write to our locally recorded partPath/localPath (never frame.meta.targetPath).
      const entry = session.pendingFileDownloads.get(transferId);
      if (!entry) {
        return;
      }
      entry.total = total;
      const fileName = path.basename(entry.localPath);

      try {
        if (entry.fd === null) {
          fs.mkdirSync(path.dirname(entry.partPath), { recursive: true });
          const resuming = entry.resumeOffset > 0 && chunkOffset === entry.resumeOffset && fs.existsSync(entry.partPath);
          entry.fd = fs.openSync(entry.partPath, resuming ? 'r+' : 'w');
          entry.received = resuming ? entry.resumeOffset : 0;
        }
        if (frame.binary.length > 0) {
          fs.writeSync(entry.fd, frame.binary, 0, frame.binary.length, chunkOffset);
          entry.received = Math.max(entry.received, chunkOffset + frame.binary.length);
        }
      } catch (err) {
        if (entry.fd !== null) {
          try {
            fs.closeSync(entry.fd);
          } catch {
            // ignore
          }
        }
        session.pendingFileDownloads.delete(transferId);
        if (!session.socket.destroyed) {
          session.writer.enqueue(MessageType.FileTransferCancel, { transferId });
        }
        this.emit('file-op-result', {
          sessionId: session.summary.sessionId,
          requestId: transferId,
          ok: false,
          error: (err as Error).message,
        });
        return;
      }

      if (done) {
        if (entry.fd !== null) {
          try {
            fs.closeSync(entry.fd);
          } catch {
            // ignore
          }
        }
        try {
          if (fs.existsSync(entry.partPath)) {
            fs.renameSync(entry.partPath, entry.localPath);
          }
        } catch {
          // ignore rename error
        }
        session.pendingFileDownloads.delete(transferId);
      }

      this.emit('file-transfer-progress', {
        sessionId: session.summary.sessionId,
        transferId,
        fileName,
        direction,
        transferred: entry.received,
        total,
        done,
      });
      return;
    }

    // direction === 'upload': ONLY the active host may receive uploaded files from the controller
    if (session.summary.role !== 'host') {
      return;
    }

    const targetPath = typeof frame.meta.targetPath === 'string' ? frame.meta.targetPath.trim() : '';
    if (!targetPath) return;

    if (!this.isHostPathPermitted(session, targetPath)) {
      if (!session.socket.destroyed) {
        session.writer.enqueue(MessageType.FileTransferCancel, {
          transferId,
          reason: 'Access denied: upload path is outside configured File Manager allowed folders',
        });
        session.writer.enqueue(MessageType.FileOpResult, {
          requestId: transferId,
          ok: false,
          error: 'Access denied: upload path is outside configured File Manager allowed folders',
        });
      }
      return;
    }

    const fileName = String(frame.meta.fileName || path.basename(targetPath));
    let entry = session.pendingFileUploads.get(transferId);
    try {
      if (!entry) {
        const partPath = `${targetPath}.odpart`;
        fs.mkdirSync(path.dirname(partPath), { recursive: true });
        const resuming = chunkOffset > 0 && fs.existsSync(partPath);
        const fd = fs.openSync(partPath, resuming ? 'r+' : 'w');
        entry = { targetPath, partPath, fd, received: resuming ? chunkOffset : 0, total };
        session.pendingFileUploads.set(transferId, entry);
      }
      if (frame.binary.length > 0) {
        fs.writeSync(entry.fd, frame.binary, 0, frame.binary.length, chunkOffset);
        entry.received = Math.max(entry.received, chunkOffset + frame.binary.length);
      }
    } catch (err) {
      if (entry) {
        try {
          fs.closeSync(entry.fd);
        } catch {
          // ignore
        }
        session.pendingFileUploads.delete(transferId);
      }
      if (!session.socket.destroyed) {
        session.writer.enqueue(MessageType.FileTransferCancel, { transferId });
        session.writer.enqueue(MessageType.FileOpResult, {
          requestId: transferId,
          ok: false,
          error: (err as Error).message,
        });
      }
      return;
    }

    if (done) {
      try {
        fs.closeSync(entry.fd);
      } catch {
        // ignore
      }
      try {
        if (fs.existsSync(entry.partPath)) {
          fs.renameSync(entry.partPath, entry.targetPath);
        }
      } catch {
        // ignore
      }
      session.pendingFileUploads.delete(transferId);
    }

    this.emit('file-transfer-progress', {
      sessionId: session.summary.sessionId,
      transferId,
      fileName,
      direction,
      transferred: entry.received,
      total,
      done,
    });
  }

  // --- TCP Tunneling ---

  async addForwardTunnel(
    sessionId: string,
    localHost: string,
    localPort: number,
    remoteHost: string,
    remotePort: number
  ): Promise<TcpTunnelRule> {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.createTcpTunnels) {
      throw new Error('TCP tunneling is not permitted for this session');
    }
    return await s.tunnels.addForwardTunnel(localHost, localPort, remoteHost, remotePort);
  }

  requestReverseTunnel(
    sessionId: string,
    remoteBindPort: number,
    localTargetHost: string,
    localTargetPort: number
  ): TcpTunnelRule {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.createTcpTunnels) {
      throw new Error('TCP tunneling is not permitted for this session');
    }
    return s.tunnels.requestReverseTunnel(remoteBindPort, localTargetHost, localTargetPort);
  }

  removeTunnel(sessionId: string, ruleId: string): void {
    this.sessions.get(sessionId)?.tunnels.removeTunnel(ruleId);
  }

  getTunnels(sessionId: string): TcpTunnelRule[] {
    return this.sessions.get(sessionId)?.tunnels.getRules() ?? [];
  }

  // --- Recording ---

  toggleRecording(sessionId: string, enabled: boolean): { recording: boolean; filePath?: string } {
    const s = this.sessions.get(sessionId);
    if (!s) return { recording: false };
    if (enabled && !s.recorder) {
      if (!s.summary.capabilities.recordSession && s.summary.direction === 'outgoing') {
        throw new Error('Session recording is disabled by host permissions');
      }
      s.recorder = new SessionRecorder(
        this.store.getRecordingsDir(),
        s.summary.peerId,
        s.summary.peerAlias,
        s.summary.direction
      );
      s.summary.recording = true;
      this.emit('session-updated', { ...s.summary });
      return { recording: true, filePath: s.recorder.filePath };
    }
    if (!enabled && s.recorder) {
      const info = s.recorder.stop();
      s.recorder = null;
      s.summary.recording = false;
      this.emit('session-updated', { ...s.summary });
      return { recording: false, filePath: info.filePath };
    }
    return { recording: Boolean(s.recorder) };
  }

  // --- Disconnect & Fail-Safe Teardown ---

  disconnectSession(sessionId: string, reason = 'Closed by user'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    try {
      if (!s.socket.destroyed) {
        s.socket.write(encodeFrame(MessageType.Disconnect, { reason }));
        s.socket.end();
      }
    } catch {
      // ignore
    }
    this.cleanupSession(sessionId, 'completed', reason);
  }

  addSessionComment(auditLogId: string, comment: string, tags: string[]): void {
    this.store.updateAuditLog(auditLogId, { comment, tags });
  }

  getAuditLogIdForSession(sessionId: string): string | undefined {
    return this.sessions.get(sessionId)?.auditLogId;
  }

  private cleanupSession(sessionId: string, status: 'completed' | 'error', reason?: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    this.sessions.delete(sessionId);

    if (s.pingTimer) {
      clearInterval(s.pingTimer);
      s.pingTimer = null;
    }
    if (s.udpChannel) {
      s.udpChannel.close();
      s.udpChannel = null;
    }
    s.writer.close();
    this.syncCapturePauseState();
    s.tunnels.closeAll();
    if (s.recorder) {
      s.recorder.stop();
      s.recorder = null;
    }
    for (const up of s.pendingFileUploads.values()) {
      try {
        fs.closeSync(up.fd);
      } catch {
        // ignore
      }
    }
    s.pendingFileUploads.clear();
    for (const dl of s.pendingFileDownloads.values()) {
      if (dl.fd !== null) {
        try {
          fs.closeSync(dl.fd);
        } catch {
          // ignore
        }
      }
    }
    s.pendingFileDownloads.clear();
    for (const cb of s.pendingResumeQueries.values()) cb(0);
    s.pendingResumeQueries.clear();
    for (const cb of s.pendingTreeRequests.values()) cb([], 'Session ended');
    s.pendingTreeRequests.clear();
    for (const cb of s.pendingDiagLogRequests.values()) cb({ error: 'Session ended' });
    s.pendingDiagLogRequests.clear();
    this.syncCursorWatch();
    for (const out of s.activeOutgoingTransfers.values()) {
      out.cancel();
    }
    s.activeOutgoingTransfers.clear();
    this.pendingOutgoingSwitchSides.delete(sessionId);
    for (const [reqId, pending] of this.pendingSwitchSides.entries()) {
      if (pending.request.sessionId === sessionId) {
        clearTimeout(pending.timer);
        this.pendingSwitchSides.delete(reqId);
        this.emit('switch-sides-expired', reqId);
      }
    }
    for (const proc of s.terminals.values()) {
      try {
        proc.kill();
      } catch {
        // ignore
      }
    }
    s.terminals.clear();

    if (!s.socket.destroyed) {
      s.socket.destroy();
    }

    const durationSec = Math.max(0, Math.round((Date.now() - s.startedMs) / 1000));
    this.store.updateAuditLog(s.auditLogId, {
      endedAt: new Date().toISOString(),
      durationSec,
      status,
      comment: reason,
    });

    // Fail-safe host restoration: restore input lock, privacy curtain, session border, display resolution, and optional OS lock
    const remainingHosts = Array.from(this.sessions.values()).filter((x) => x.summary.role === 'host');
    if (s.summary.role === 'host' && remainingHosts.length === 0) {
      this.osBridge.injectSpecialKey('release-keys');
      this.osBridge.setInputLock(false);
      this.hooks.setPrivacyCurtain(false);
      this.hooks.setSessionBorder(false);
      if (s.displayModeAdapted) {
        void this.osBridge.restoreDisplayResolution();
      }
      if (this.store.getSettings().lockOnDisconnect) {
        this.osBridge.lockWorkstation();
      }
    }

    this.emit('capture-demand-changed', this.getHostCaptureDemand());
    this.emit('session-ended', {
      sessionId,
      auditLogId: s.auditLogId,
      peerId: s.summary.peerId,
      peerAlias: s.summary.peerAlias,
      durationSec,
      reason,
    });
  }

  private safeGetClipboardText(): string {
    try {
      return this.hooks.getClipboardText() || '';
    } catch {
      return '';
    }
  }

  private hasLocalClipboardImage(): boolean {
    if (!this.hooks.getClipboardImagePng) return false;
    if (this.hooks.hasClipboardImage) {
      try {
        return this.hooks.hasClipboardImage();
      } catch {
        return false;
      }
    }
    return true;
  }

  private readLocalClipboardImageHash(): string {
    if (!this.hasLocalClipboardImage()) return '';
    if (this.hooks.getClipboardImageHash) {
      try {
        return this.hooks.getClipboardImageHash() || '';
      } catch {
        return '';
      }
    }
    if (!this.hooks.getClipboardImagePng) return '';
    try {
      const png = this.hooks.getClipboardImagePng();
      if (!png || png.length === 0 || png.length > MAX_CLIPBOARD_IMAGE_BYTES) return '';
      return crypto.createHash('sha256').update(png).digest('hex');
    } catch {
      return '';
    }
  }

  private pushCurrentClipboardToSession(session: ActiveSessionInternal): boolean {
    if (!session.summary.capabilities.accessClipboard || session.socket.destroyed) return false;
    const currentText = this.safeGetClipboardText();
    if (currentText.length > 0) {
      this.lastClipboard = currentText;
      this.lastClipboardImageHash = this.readLocalClipboardImageHash();
      session.writer.enqueue(MessageType.ClipboardText, { text: currentText });
      return true;
    }
    if (this.hooks.getClipboardImagePng && this.hasLocalClipboardImage()) {
      try {
        const imgPng = this.hooks.getClipboardImagePng();
        if (imgPng && imgPng.length > 0 && imgPng.length <= MAX_CLIPBOARD_IMAGE_BYTES) {
          const hash = this.readLocalClipboardImageHash() || crypto.createHash('sha256').update(imgPng).digest('hex');
          this.lastClipboard = '';
          this.lastClipboardImageHash = hash;
          this.lastAppliedImageHashes.clear();
          session.writer.enqueue(MessageType.ClipboardImage, { mime: 'image/png', size: imgPng.length }, imgPng);
          return true;
        }
      } catch {
        // ignore clipboard read errors
      }
    }
    return false;
  }

  private scheduleQuickClipboardSync(): void {
    for (const delayMs of [70, 220]) {
      const t = setTimeout(() => {
        this.clipboardQuickTimers.delete(t);
        this.syncClipboardNow();
      }, delayMs);
      t.unref?.();
      this.clipboardQuickTimers.add(t);
    }
  }

  /**
   * Immediately inspects local clipboard and broadcasts any changes (or forces a push when `forcePush` is true)
   * to connected peers with `accessClipboard` enabled.
   */
  syncClipboardNow(targetSessionId?: string, forcePush = false, checkImages = true): boolean {
    if (this.sessions.size === 0) return false;

    const targets = targetSessionId
      ? [this.sessions.get(targetSessionId)].filter((s): s is ActiveSessionInternal => Boolean(s))
      : Array.from(this.sessions.values());
    const eligible = targets.filter((s) => s.summary.capabilities.accessClipboard && !s.socket.destroyed);
    if (eligible.length === 0) return false;

    if (forcePush) {
      let pushed = false;
      for (const s of eligible) {
        if (this.pushCurrentClipboardToSession(s)) pushed = true;
      }
      return pushed;
    }

    const currentText = this.safeGetClipboardText();
    if (currentText !== this.lastClipboard) {
      this.lastClipboard = currentText;
      if (currentText.length > 0) {
        // Snapshot current image hash too (e.g. Word/Excel put both text + preview bitmap)
        // without broadcasting a competing image frame that would wipe out the text on the peer.
        this.lastClipboardImageHash = this.hasLocalClipboardImage() ? this.readLocalClipboardImageHash() : '';
        this.lastAppliedImageHashes.clear();
        for (const s of eligible) {
          s.writer.enqueue(MessageType.ClipboardText, { text: currentText });
        }
        return true;
      }
    }

    if (checkImages && this.hooks.getClipboardImagePng) {
      if (!this.hasLocalClipboardImage()) {
        this.lastClipboardImageHash = '';
        this.lastAppliedImageHashes.clear();
        return false;
      }

      if (this.hooks.getClipboardImageHash) {
        const fastHash = this.readLocalClipboardImageHash();
        if (!fastHash) {
          this.lastClipboardImageHash = '';
          this.lastAppliedImageHashes.clear();
          return false;
        }
        if (fastHash === this.lastClipboardImageHash || this.lastAppliedImageHashes.has(fastHash)) {
          return false;
        }
        try {
          const imgPng = this.hooks.getClipboardImagePng();
          if (imgPng && imgPng.length > 0 && imgPng.length <= MAX_CLIPBOARD_IMAGE_BYTES) {
            const pngHash = crypto.createHash('sha256').update(imgPng).digest('hex');
            if (this.lastAppliedImageHashes.has(pngHash)) {
              this.lastClipboardImageHash = fastHash;
              return false;
            }
            this.lastClipboardImageHash = fastHash;
            this.lastAppliedImageHashes.clear();
            for (const s of eligible) {
              s.writer.enqueue(MessageType.ClipboardImage, { mime: 'image/png', size: imgPng.length }, imgPng);
            }
            return true;
          }
        } catch {
          return false;
        }
      } else {
        try {
          const imgPng = this.hooks.getClipboardImagePng();
          if (!imgPng || imgPng.length === 0) {
            this.lastClipboardImageHash = '';
            this.lastAppliedImageHashes.clear();
            return false;
          }
          if (imgPng.length <= MAX_CLIPBOARD_IMAGE_BYTES) {
            const hash = crypto.createHash('sha256').update(imgPng).digest('hex');
            if (hash !== this.lastClipboardImageHash && !this.lastAppliedImageHashes.has(hash)) {
              this.lastClipboardImageHash = hash;
              this.lastAppliedImageHashes.clear();
              for (const s of eligible) {
                s.writer.enqueue(MessageType.ClipboardImage, { mime: 'image/png', size: imgPng.length }, imgPng);
              }
              return true;
            }
          }
        } catch {
          return false;
        }
      }
    }

    return false;
  }

  private startClipboardWatcher(): void {
    if (this.clipboardTimer) return;
    this.lastClipboard = this.safeGetClipboardText();
    this.lastClipboardImageHash = this.readLocalClipboardImageHash();
    this.clipboardPollTick = 0;
    // Poll text every 400ms and idle images every 3rd tick (~1.2s) to avoid heavy OS clipboard lock contention;
    // focus/blur, Ctrl+V/Cmd+V pre-paste, and Ctrl+C/Cmd+C post-copy still trigger instant checks.
    this.clipboardTimer = setInterval(() => {
      this.clipboardPollTick++;
      const checkImages = this.clipboardPollTick % 3 === 0;
      this.syncClipboardNow(undefined, false, checkImages);
    }, 400);
    this.clipboardTimer.unref?.();
  }
}
