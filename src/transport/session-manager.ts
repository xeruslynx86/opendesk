import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { ChildProcessWithoutNullStreams, spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import {
  ActiveSessionSummary,
  AudioChunkHeader,
  CapabilityFlags,
  ChatMessage,
  ConnectRequest,
  DisplayInfo,
  FileEntry,
  FrameHeader,
  IncomingConsentRequest,
  KeyInputEvent,
  MouseInputEvent,
  PlatformOS,
  QualityPreset,
  SessionMode,
  SpecialKeyAction,
  SystemInfoSnapshot,
  TcpTunnelRule,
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
import { defaultInteractiveCapabilities, evaluateAcl, intersectCapabilities } from '../domain/security';
import { normalizePlatform } from '../domain/keymap';
import { sendWakeOnLan } from '../domain/wol';
import { OpenDeskStore } from '../persistence/store';
import { connectToPeer, OpenDeskTlsServer } from './tls-transport';
import { TcpTunnelManager } from './tcp-tunnel';
import { SessionRecorder } from './recording';
import { OsInputBridge } from '../platform/os-bridge';
import { collectSystemInfo } from '../platform/sysinfo';

const OPERATOR_COLORS = ['#38bdf8', '#f472b6', '#4ade80', '#fbbf24', '#a78bfa', '#fb7185'];

export interface PendingConsentEntry {
  request: IncomingConsentRequest;
  resolve: (decision: { accepted: boolean; capabilities?: CapabilityFlags; trustPeer?: boolean }) => void;
  socket: tls.TLSSocket;
  peerPublicKeyPem: string;
}

interface ActiveSessionInternal {
  summary: ActiveSessionSummary;
  socket: tls.TLSSocket;
  decoder: FrameDecoder;
  tunnels: TcpTunnelManager;
  recorder: SessionRecorder | null;
  auditLogId: string;
  startedMs: number;
  pendingFileUploads: Map<string, { targetPath: string; fd: number; received: number; total: number }>;
  pendingFileDownloads: Map<string, { localPath: string; fd: number; received: number; total: number }>;
  terminals: Map<string, ChildProcessWithoutNullStreams>;
  qualityPreset: QualityPreset;
  colorDepth: number;
  grayscale: boolean;
  audioEnabled: boolean;
}

export interface SessionManagerHooks {
  getDisplays: () => DisplayInfo[];
  getClipboardText: () => string;
  setClipboardText: (text: string) => void;
  setPrivacyCurtain: (enabled: boolean) => void;
  setSessionBorder: (enabled: boolean, label?: string) => void;
  onRemotePrintJob: (job: { sessionId: string; fileName: string; pdfBytes: Buffer }) => void;
  getExecutableInfo: () => { execPath: string; args: string[] };
}

export class SessionManager extends EventEmitter {
  private readonly store: OpenDeskStore;
  private readonly osBridge: OsInputBridge;
  private readonly hooks: SessionManagerHooks;
  private tlsServer: OpenDeskTlsServer | null = null;
  private sessions = new Map<string, ActiveSessionInternal>();
  private pendingConsents = new Map<string, PendingConsentEntry>();
  private colorCursor = 0;
  private listenPort = 0;
  private lastClipboard = '';
  private clipboardTimer: NodeJS.Timeout | null = null;

  constructor(store: OpenDeskStore, osBridge: OsInputBridge, hooks: SessionManagerHooks) {
    super();
    this.store = store;
    this.osBridge = osBridge;
    this.hooks = hooks;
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
    for (const [reqId, pending] of this.pendingConsents.entries()) {
      pending.resolve({ accepted: false });
      pending.socket.destroy();
      this.pendingConsents.delete(reqId);
    }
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
    grayscale: boolean;
    audioNeeded: boolean;
  } {
    const hostSessions = Array.from(this.sessions.values()).filter(
      (s) => s.summary.role === 'host' && s.summary.mode === 'desktop'
    );
    if (hostSessions.length === 0) {
      return { needed: false, displayIndices: [], qualityPreset: 'balanced', grayscale: false, audioNeeded: false };
    }
    const indices = new Set<number>();
    let bestPreset: QualityPreset = 'fast';
    let grayscale = true;
    let audioNeeded = false;
    for (const s of hostSessions) {
      indices.add(s.summary.activeDisplayIndex);
      if (s.qualityPreset === 'best') bestPreset = 'best';
      else if (s.qualityPreset === 'balanced' && bestPreset === 'fast') bestPreset = 'balanced';
      if (!s.grayscale) grayscale = false;
      if (s.summary.capabilities.hearAudio && s.audioEnabled) audioNeeded = true;
    }
    return {
      needed: true,
      displayIndices: Array.from(indices),
      qualityPreset: bestPreset,
      grayscale,
      audioNeeded,
    };
  }

  /**
   * Broadcasts a captured frame from the host capture worker to all active host sessions viewing that display.
   */
  broadcastCapturedFrame(header: FrameHeader, imageBytes: Buffer): void {
    const encoded = encodeFrame(MessageType.ScreenFrame, header, imageBytes);
    for (const session of this.sessions.values()) {
      if (session.summary.role !== 'host' || session.summary.mode !== 'desktop') continue;
      if (session.summary.activeDisplayIndex !== header.displayIndex) continue;
      if (!session.socket.destroyed && session.socket.writableLength < 4 * 1024 * 1024) {
        session.socket.write(encoded);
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
      if (!session.socket.destroyed && session.socket.writableLength < 2 * 1024 * 1024) {
        session.socket.write(encoded);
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
    const clientChallenge = crypto.randomBytes(32);

    const waitNextFrame = <T = Record<string, unknown>>(timeoutMs = 60_000): Promise<DecodedFrame<T>> =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          cleanup();
          reject(new Error('Timed out waiting for remote peer response'));
        }, timeoutMs);

        const onData = (chunk: Buffer) => {
          try {
            const frames = decoder.push(chunk);
            if (frames.length > 0) {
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

    // 3. Sign server's challenge & send AuthRequest
    const serverChallenge = Buffer.from(challengeFrame.meta.challengeBase64, 'base64');
    const clientSig = signChallenge(identity.ed25519PrivateKeyPem, serverChallenge);

    socket.write(
      encodeFrame(MessageType.AuthRequest, {
        signature: clientSig,
        clientChallengeBase64: clientChallenge.toString('base64'),
        mode: req.mode,
        profileId: req.profileId || 'default',
        password: req.unattendedPassword || '',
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
      const code = authResp.meta.code ? `[${authResp.meta.code}] ` : '';
      throw new Error(`${code}${authResp.meta.reason || 'Remote host declined the connection'}`);
    }

    // Verify server's mutual Ed25519 signature
    if (!authResp.meta.serverSignature || !verifyChallenge(peerPubPem, clientChallenge, authResp.meta.serverSignature)) {
      socket.destroy();
      throw new Error('Remote host failed mutual Ed25519 signature verification');
    }

    // Record TOFU trust automatically on first successful verified outgoing session
    this.store.trustPeer({
      fingerprint: peerFingerprint,
      numericId: derivedPeerId,
      alias: challengeFrame.meta.alias,
    });
    this.store.touchAddressBookConnection(req.host, req.port);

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
    if (settings.autoRecordOutgoing && summary.capabilities.recordSession) {
      this.toggleRecording(sessionId, true);
    }

    // Send initial quality preference
    this.sendQualityConfig(sessionId, settings.qualityPreset, settings.colorDepth, settings.grayscale);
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

    const decision = await new Promise<{ accepted: boolean; capabilities?: CapabilityFlags; trustPeer?: boolean }>(
      (resolve) => {
        const timer = setTimeout(() => {
          this.pendingConsents.delete(requestId);
          this.emit('consent-expired', requestId);
          resolve({ accepted: false });
        }, 60_000);

        const cleanupResolve = (val: { accepted: boolean; capabilities?: CapabilityFlags; trustPeer?: boolean }) => {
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
      }
    );

    if (!decision.accepted || socket.destroyed) {
      rejectWith('Connection declined by remote user', 'REJECTED');
      return;
    }

    if (decision.trustPeer) {
      this.store.trustPeer({
        fingerprint: peerInfo.fingerprint,
        numericId: peerInfo.numericId,
        alias: peerInfo.alias,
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
    });
  }

  resolveConsent(
    requestId: string,
    accepted: boolean,
    capabilities?: CapabilityFlags,
    trustPeer?: boolean
  ): boolean {
    const entry = this.pendingConsents.get(requestId);
    if (!entry) return false;
    entry.resolve({ accepted, capabilities, trustPeer });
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
  }): void {
    const { socket, decoder, remoteAddress, peerInfo, serverSignature, mode, capabilities } = params;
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

    this.registerActiveSession(summary, socket, decoder, audit.id);
    if (settings.autoRecordIncoming) {
      this.toggleRecording(sessionId, true);
    }
    if (settings.showSessionBorder) {
      this.hooks.setSessionBorder(true, `${summary.peerAlias} (${summary.peerId})`);
    }
    this.emit('capture-demand-changed', this.getHostCaptureDemand());
  }

  private registerActiveSession(
    summary: ActiveSessionSummary,
    socket: tls.TLSSocket,
    decoder: FrameDecoder,
    auditLogId: string
  ): ActiveSessionInternal {
    const sendFrame = (type: MessageType, meta: object, binary?: Buffer) => {
      if (!socket.destroyed) {
        socket.write(encodeFrame(type, meta, binary));
      }
    };

    const tunnels = new TcpTunnelManager(sendFrame, (rules) => {
      this.emit('tunnels-updated', { sessionId: summary.sessionId, rules });
    });

    const session: ActiveSessionInternal = {
      summary,
      socket,
      decoder,
      tunnels,
      recorder: null,
      auditLogId,
      startedMs: Date.now(),
      pendingFileUploads: new Map(),
      pendingFileDownloads: new Map(),
      terminals: new Map(),
      qualityPreset: this.store.getSettings().qualityPreset,
      colorDepth: this.store.getSettings().colorDepth,
      grayscale: this.store.getSettings().grayscale,
      audioEnabled: this.store.getSettings().audioCaptureEnabled,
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

    const onEnd = () => {
      this.cleanupSession(summary.sessionId, 'completed');
    };
    socket.once('close', onEnd);
    socket.once('error', () => {
      this.cleanupSession(summary.sessionId, 'error');
    });

    this.emit('session-started', { ...summary });
    return session;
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
          const idx = Number(frame.meta.displayIndex) || 0;
          session.summary.activeDisplayIndex = idx;
          this.emit('capture-demand-changed', this.getHostCaptureDemand());
        }
        break;
      }

      case MessageType.QualityConfig: {
        if (session.summary.role === 'host') {
          session.qualityPreset = (frame.meta.qualityPreset as QualityPreset) || 'balanced';
          session.colorDepth = Number(frame.meta.colorDepth) || 32;
          session.grayscale = Boolean(frame.meta.grayscale);
          this.emit('capture-demand-changed', this.getHostCaptureDemand());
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
        if (session.summary.role === 'host' && cap.controlInput) {
          this.osBridge.injectKey(frame.meta as unknown as KeyInputEvent);
        }
        break;
      }

      case MessageType.SpecialKey: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const action = frame.meta.action as SpecialKeyAction;
          this.osBridge.injectSpecialKey(action);
        }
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
        // Flip roles live without tearing down the encrypted TLS session!
        session.summary.role = session.summary.role === 'host' ? 'controller' : 'host';
        if (session.summary.role === 'host') {
          session.summary.displays = this.hooks.getDisplays();
          session.socket.write(encodeFrame(MessageType.DisplayList, { displays: session.summary.displays }));
        }
        session.socket.write(encodeFrame(MessageType.SwitchSidesAccept, { accepted: true }));
        this.emit('session-updated', { ...session.summary });
        this.emit('capture-demand-changed', this.getHostCaptureDemand());
        break;
      }

      case MessageType.SwitchSidesAccept: {
        session.summary.role = session.summary.role === 'host' ? 'controller' : 'host';
        if (session.summary.role === 'host') {
          session.summary.displays = this.hooks.getDisplays();
          session.socket.write(encodeFrame(MessageType.DisplayList, { displays: session.summary.displays }));
        }
        this.emit('session-updated', { ...session.summary });
        this.emit('capture-demand-changed', this.getHostCaptureDemand());
        break;
      }

      case MessageType.ClipboardText: {
        if (cap.accessClipboard && typeof frame.meta.text === 'string') {
          this.lastClipboard = frame.meta.text;
          this.hooks.setClipboardText(frame.meta.text);
        }
        break;
      }

      case MessageType.FileListRequest: {
        if (cap.useFileManager) {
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
        if (cap.useFileManager) {
          try {
            fs.mkdirSync(String(frame.meta.dirPath), { recursive: true });
            session.socket.write(encodeFrame(MessageType.FileOpResult, { requestId: frame.meta.requestId, ok: true }));
          } catch (err) {
            session.socket.write(
              encodeFrame(MessageType.FileOpResult, {
                requestId: frame.meta.requestId,
                ok: false,
                error: (err as Error).message,
              })
            );
          }
        }
        break;
      }

      case MessageType.FileRenameRequest: {
        if (cap.useFileManager) {
          try {
            fs.renameSync(String(frame.meta.oldPath), String(frame.meta.newPath));
            session.socket.write(encodeFrame(MessageType.FileOpResult, { requestId: frame.meta.requestId, ok: true }));
          } catch (err) {
            session.socket.write(
              encodeFrame(MessageType.FileOpResult, {
                requestId: frame.meta.requestId,
                ok: false,
                error: (err as Error).message,
              })
            );
          }
        }
        break;
      }

      case MessageType.FileDeleteRequest: {
        if (cap.useFileManager) {
          try {
            fs.rmSync(String(frame.meta.targetPath), { recursive: true, force: true });
            session.socket.write(encodeFrame(MessageType.FileOpResult, { requestId: frame.meta.requestId, ok: true }));
          } catch (err) {
            session.socket.write(
              encodeFrame(MessageType.FileOpResult, {
                requestId: frame.meta.requestId,
                ok: false,
                error: (err as Error).message,
              })
            );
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
        if (cap.useFileManager) {
          this.streamLocalFileToPeer(
            session,
            String(frame.meta.transferId),
            String(frame.meta.remotePath),
            String(frame.meta.targetPath || ''),
            'download'
          );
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
              session.socket.write(encodeFrame(MessageType.SysInfoResponse, { info }));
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
          this.startHostTerminal(session, String(frame.meta.terminalId || 'default'));
        }
        break;
      }

      case MessageType.TerminalInput: {
        if (session.summary.role === 'host' && cap.controlInput) {
          const proc = session.terminals.get(String(frame.meta.terminalId || 'default'));
          if (proc && proc.stdin.writable) {
            proc.stdin.write(String(frame.meta.data || ''));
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
        session.socket.write(encodeFrame(MessageType.Pong, { ts: frame.meta.ts }));
        break;

      case MessageType.Pong:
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
    s.socket.write(encodeFrame(MessageType.MouseInput, ev));
  }

  sendKeyInput(sessionId: string, ev: KeyInputEvent): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller' || !s.summary.capabilities.controlInput) return;
    s.socket.write(encodeFrame(MessageType.KeyInput, ev));
  }

  sendSpecialKey(sessionId: string, action: SpecialKeyAction): void {
    const s = this.sessions.get(sessionId);
    if (!s || s.summary.role !== 'controller' || !s.summary.capabilities.controlInput) return;
    s.socket.write(encodeFrame(MessageType.SpecialKey, { action }));
  }

  selectDisplay(sessionId: string, displayIndex: number): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.summary.activeDisplayIndex = displayIndex;
    s.socket.write(encodeFrame(MessageType.SelectDisplay, { displayIndex }));
    this.emit('session-updated', { ...s.summary });
  }

  sendQualityConfig(sessionId: string, qualityPreset: QualityPreset, colorDepth: number, grayscale: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.qualityPreset = qualityPreset;
    s.colorDepth = colorDepth;
    s.grayscale = grayscale;
    s.socket.write(encodeFrame(MessageType.QualityConfig, { qualityPreset, colorDepth, grayscale }));
  }

  setAudioEnabled(sessionId: string, enabled: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.audioEnabled = enabled;
    s.socket.write(encodeFrame(MessageType.AudioControl, { enabled }));
  }

  setRemoteInputLock(sessionId: string, locked: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.lockRemoteInput) return;
    s.summary.remoteInputLocked = locked;
    s.socket.write(encodeFrame(MessageType.RemoteInputLock, { locked }));
    this.emit('session-updated', { ...s.summary });
  }

  setPrivacyMode(sessionId: string, enabled: boolean): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.enablePrivacyMode) return;
    s.summary.privacyMode = enabled;
    s.socket.write(encodeFrame(MessageType.PrivacyMode, { enabled }));
    this.emit('session-updated', { ...s.summary });
  }

  requestSwitchSides(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.SwitchSidesRequest, {}));
  }

  updateSessionCapabilities(sessionId: string, capabilities: CapabilityFlags): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.summary.capabilities = { ...capabilities };
    s.socket.write(encodeFrame(MessageType.CapabilitiesUpdate, { capabilities }));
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
    s.socket.write(encodeFrame(MessageType.ChatMessage, message));
    this.emit('chat-message', { sessionId, message });
    return message;
  }

  sendWhiteboardStroke(sessionId: string, stroke: WhiteboardStroke): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useWhiteboard) return;
    s.socket.write(encodeFrame(MessageType.WhiteboardStroke, stroke));
  }

  clearWhiteboard(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.WhiteboardClear, {}));
  }

  undoWhiteboard(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.WhiteboardUndo, {}));
  }

  requestSysInfo(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.querySysInfo) return;
    s.socket.write(encodeFrame(MessageType.SysInfoRequest, {}));
  }

  sendPowerAction(sessionId: string, action: 'restart' | 'restart-safemode'): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.triggerRestart) return;
    s.socket.write(encodeFrame(MessageType.PowerAction, { action }));
  }

  requestRemoteElevation(sessionId: string): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.ElevationRequest, {}));
  }

  relayWakeOnLan(sessionId: string, macAddress: string, broadcastAddress = '255.255.255.255'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.WolRelayRequest, { macAddress, broadcastAddress }));
  }

  sendRemotePrintPdf(sessionId: string, filePath: string): void {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useRemotePrint) return;
    const pdfBytes = fs.readFileSync(filePath);
    s.socket.write(
      encodeFrame(MessageType.RemotePrintJob, { fileName: path.basename(filePath) }, pdfBytes)
    );
  }

  // --- Headless Remote Terminal ---

  startRemoteTerminal(sessionId: string, terminalId = 'default'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.TerminalStart, { terminalId }));
  }

  sendRemoteTerminalInput(sessionId: string, data: string, terminalId = 'default'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.TerminalInput, { terminalId, data }));
  }

  stopRemoteTerminal(sessionId: string, terminalId = 'default'): void {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.socket.write(encodeFrame(MessageType.TerminalStop, { terminalId }));
  }

  private startHostTerminal(session: ActiveSessionInternal, terminalId: string): void {
    const existing = session.terminals.get(terminalId);
    if (existing) existing.kill();

    const shell =
      process.platform === 'win32'
        ? 'powershell.exe'
        : process.env.SHELL || '/bin/zsh';
    const args = process.platform === 'win32' ? ['-NoLogo', '-NoProfile'] : ['-i'];

    const proc = spawn(shell, args, {
      cwd: os.homedir(),
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    session.terminals.set(terminalId, proc);

    const emitOut = (buf: Buffer) => {
      if (!session.socket.destroyed) {
        session.socket.write(
          encodeFrame(MessageType.TerminalOutput, { terminalId, data: buf.toString('utf8') })
        );
      }
    };
    proc.stdout.on('data', emitOut);
    proc.stderr.on('data', emitOut);
    proc.on('exit', (code) => {
      session.terminals.delete(terminalId);
      emitOut(Buffer.from(`\r\n[Terminal exited with code ${code ?? 0}]\r\n`, 'utf8'));
    });
  }

  // --- File Transfer Engine ---

  requestRemoteFileList(sessionId: string, dirPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.socket.write(encodeFrame(MessageType.FileListRequest, { requestId, dirPath }));
    return requestId;
  }

  requestRemoteMkdir(sessionId: string, dirPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.socket.write(encodeFrame(MessageType.FileMkdirRequest, { requestId, dirPath }));
    return requestId;
  }

  requestRemoteRename(sessionId: string, oldPath: string, newPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.socket.write(encodeFrame(MessageType.FileRenameRequest, { requestId, oldPath, newPath }));
    return requestId;
  }

  requestRemoteDelete(sessionId: string, targetPath: string): string {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error('Session not found');
    const requestId = crypto.randomUUID();
    s.socket.write(encodeFrame(MessageType.FileDeleteRequest, { requestId, targetPath }));
    return requestId;
  }

  uploadFileToRemote(sessionId: string, localPath: string, remoteTargetDir: string): string {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useFileManager) throw new Error('File Manager not permitted');
    const transferId = crypto.randomUUID();
    const sep = s.summary.peerOs === 'win32' ? '\\' : '/';
    const cleanDir = remoteTargetDir.replace(/[\\/]+$/, '');
    const targetPath = `${cleanDir}${sep}${path.basename(localPath)}`;
    this.streamLocalFileToPeer(s, transferId, localPath, targetPath, 'upload');
    return transferId;
  }

  downloadFileFromRemote(sessionId: string, remoteFilePath: string, localTargetDir: string): string {
    const s = this.sessions.get(sessionId);
    if (!s || !s.summary.capabilities.useFileManager) throw new Error('File Manager not permitted');
    const transferId = crypto.randomUUID();
    const base = remoteFilePath.split(/[\\/]/).pop() || 'download.bin';
    const localTargetPath = path.join(localTargetDir, base);
    s.socket.write(
      encodeFrame(MessageType.FileDownloadRequest, {
        transferId,
        remotePath: remoteFilePath,
        targetPath: localTargetPath,
      })
    );
    return transferId;
  }

  private handleFileListRequest(session: ActiveSessionInternal, requestId: string, dirPath: string): void {
    const resolved = dirPath || os.homedir();
    try {
      const dirents = fs.readdirSync(resolved, { withFileTypes: true });
      const entries: FileEntry[] = [];
      for (const d of dirents) {
        const fullPath = path.join(resolved, d.name);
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
      session.socket.write(
        encodeFrame(MessageType.FileListResponse, { requestId, dirPath: resolved, entries })
      );
    } catch (err) {
      session.socket.write(
        encodeFrame(MessageType.FileListResponse, {
          requestId,
          dirPath: resolved,
          entries: [],
          error: (err as Error).message,
        })
      );
    }
  }

  private streamLocalFileToPeer(
    session: ActiveSessionInternal,
    transferId: string,
    localPath: string,
    targetPath: string,
    direction: 'upload' | 'download'
  ): void {
    const stat = fs.statSync(localPath);
    const total = stat.size;
    const chunkSize = 64 * 1024;
    const fd = fs.openSync(localPath, 'r');
    const buf = Buffer.allocUnsafe(chunkSize);
    let offset = 0;

    const sendNext = () => {
      if (session.socket.destroyed) {
        fs.closeSync(fd);
        return;
      }
      const bytesRead = fs.readSync(fd, buf, 0, chunkSize, offset);
      offset += bytesRead;
      const done = offset >= total;
      const payload = bytesRead === chunkSize ? Buffer.from(buf) : Buffer.from(buf.subarray(0, bytesRead));

      session.socket.write(
        encodeFrame(
          MessageType.FileChunk,
          {
            transferId,
            targetPath,
            fileName: path.basename(localPath),
            direction,
            offset: offset - bytesRead,
            total,
            done,
          },
          payload
        )
      );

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
        fs.closeSync(fd);
      } else {
        setImmediate(sendNext);
      }
    };

    sendNext();
  }

  private handleIncomingFileChunk(session: ActiveSessionInternal, frame: DecodedFrame): void {
    const transferId = String(frame.meta.transferId);
    const targetPath = String(frame.meta.targetPath);
    const fileName = String(frame.meta.fileName || path.basename(targetPath));
    const total = Number(frame.meta.total) || 0;
    const done = Boolean(frame.meta.done);
    const direction = frame.meta.direction === 'download' ? 'download' : 'upload';

    let entry = session.pendingFileUploads.get(transferId);
    if (!entry) {
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      const fd = fs.openSync(targetPath, 'w');
      entry = { targetPath, fd, received: 0, total };
      session.pendingFileUploads.set(transferId, entry);
    }

    if (frame.binary.length > 0) {
      fs.writeSync(entry.fd, frame.binary);
      entry.received += frame.binary.length;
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

    if (done) {
      fs.closeSync(entry.fd);
      session.pendingFileUploads.delete(transferId);
    }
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

    // Fail-safe host restoration: restore input lock, privacy curtain, session border, and optional OS lock
    const remainingHosts = Array.from(this.sessions.values()).filter((x) => x.summary.role === 'host');
    if (s.summary.role === 'host' && remainingHosts.length === 0) {
      this.osBridge.setInputLock(false);
      this.hooks.setPrivacyCurtain(false);
      this.hooks.setSessionBorder(false);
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

  private startClipboardWatcher(): void {
    if (this.clipboardTimer) return;
    this.lastClipboard = this.hooks.getClipboardText();
    this.clipboardTimer = setInterval(() => {
      if (this.sessions.size === 0) return;
      const current = this.hooks.getClipboardText();
      if (current && current !== this.lastClipboard) {
        this.lastClipboard = current;
        const frame = encodeFrame(MessageType.ClipboardText, { text: current });
        for (const s of this.sessions.values()) {
          if (s.summary.capabilities.accessClipboard && !s.socket.destroyed) {
            s.socket.write(frame);
          }
        }
      }
    }, 800);
  }
}
