import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import os from 'node:os';
import path from 'node:path';
import { OpenDeskStore } from '../src/persistence/store';
import { SessionManager, SessionManagerHooks } from '../src/transport/session-manager';
import { createOsInputBridge } from '../src/platform/os-bridge';
import { Win32InputBridge } from '../src/platform/win32-bridge';
import { computeTotpCode, generateSelfSignedTlsCert, hashPassword } from '../src/domain/crypto';
import { encodeFrame, MessageType } from '../src/domain/protocol';
import { screenSharingCapabilities } from '../src/domain/security';
import { RemoteCursorShape, SwitchSidesConsentRequest } from '../src/domain/types';
import { listRecordings, loadRecording } from '../src/transport/recording';
import { OpenDeskRelayServer } from '../relay/server';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeStubHooks(clipboardBox: { text: string }): SessionManagerHooks {
  return {
    getDisplays: () => [
      { id: 'disp-0', index: 0, name: 'Test Display', width: 1920, height: 1080, scaleFactor: 1, x: 0, y: 0, isPrimary: true },
    ],
    getClipboardText: () => clipboardBox.text,
    setClipboardText: (t: string) => {
      clipboardBox.text = t;
    },
    setPrivacyCurtain: () => {},
    setSessionBorder: () => {},
    onRemotePrintJob: () => {},
    getExecutableInfo: () => ({ execPath: process.execPath, args: [] }),
  };
}

test('End-to-End TLS 1.3 session: Unattended + TOTP 2FA, File Transfer, TCP Tunnel, Chat, Recording & Relay', async () => {
  const hostDir = makeTempDir('opendesk-host-');
  const clientDir = makeTempDir('opendesk-client-');

  const hostStore = new OpenDeskStore(hostDir, 'host-ws', true);
  const clientStore = new OpenDeskStore(clientDir, 'client-ws', true);

  // Configure Host on ephemeral port with Unattended Password + RFC 6238 TOTP 2FA
  hostStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
    totp: { ...hostStore.getSettings().totp, enabled: true },
  });
  const unattProfile = hostStore.getProfile('unattended')!;
  unattProfile.allowUnattended = true;
  unattProfile.requireTotp = true;
  unattProfile.passwordHash = hashPassword('s3cr3t-ops-pass');
  hostStore.upsertProfile(unattProfile);

  clientStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
  });

  const hostClip = { text: '' };
  const clientClip = { text: '' };

  const hostMgr = new SessionManager(hostStore, createOsInputBridge(true), makeStubHooks(hostClip));
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), makeStubHooks(clientClip));

  const hostPort = await hostMgr.startServer();
  await clientMgr.startServer();

  try {
    // 1. Reject missing TOTP code
    await assert.rejects(
      () =>
        clientMgr.connectOutgoing({
          host: '127.0.0.1',
          port: hostPort,
          mode: 'desktop',
          profileId: 'unattended',
          unattendedPassword: 's3cr3t-ops-pass',
        }),
      /TOTP_REQUIRED/
    );

    // 2. Connect successfully with valid password + valid RFC 6238 TOTP code
    const totpCode = computeTotpCode(hostStore.getSettings().totp.secretBase32);
    const session = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
      profileId: 'unattended',
      unattendedPassword: 's3cr3t-ops-pass',
      totpCode,
      expectedFingerprint: hostStore.getIdentity().fingerprint,
    });
    assert.equal(session.peerId, hostStore.getIdentity().numericId);
    assert.equal(session.role, 'controller');

    // 3. Test Real-Time Chat
    const receivedChat = new Promise<string>((resolve) => {
      hostMgr.once('chat-message', (p: { message: { text: string } }) => resolve(p.message.text));
    });
    clientMgr.sendChatMessage(session.sessionId, 'Hello over TLS 1.3!');
    assert.equal(await receivedChat, 'Hello over TLS 1.3!');

    // 4. Test Remote System Info
    const sysInfoPromise = new Promise<{ hostname: string }>((resolve) => {
      clientMgr.once('sysinfo-response', (p: { info: { hostname: string } }) => resolve(p.info));
    });
    clientMgr.requestSysInfo(session.sessionId);
    const info = await sysInfoPromise;
    assert.ok(info.hostname.length > 0);

    // 5. Test Encrypted File Upload byte-for-byte
    const srcFile = path.join(clientDir, 'payload.txt');
    const remoteDestDir = path.join(hostDir, 'uploads');
    fs.mkdirSync(remoteDestDir, { recursive: true });
    const sampleContent = 'OpenDesk E2EE file transfer verification payload '.repeat(2500);
    fs.writeFileSync(srcFile, sampleContent, 'utf8');

    const uploadDone = new Promise<void>((resolve) => {
      const handler = (p: { done: boolean; direction: string }) => {
        if (p.done && p.direction === 'upload') {
          hostMgr.off('file-transfer-progress', handler);
          resolve();
        }
      };
      hostMgr.on('file-transfer-progress', handler);
    });
    clientMgr.uploadFileToRemote(session.sessionId, srcFile, remoteDestDir);
    await uploadDone;
    assert.equal(fs.readFileSync(path.join(remoteDestDir, 'payload.txt'), 'utf8'), sampleContent);

    // 6. Test Encrypted L4 TCP Port Forwarding Tunnel
    const echoServer = net.createServer((sock) => {
      sock.on('data', (chunk) => sock.write(Buffer.concat([Buffer.from('ECHO:'), chunk])));
    });
    const echoPort = await new Promise<number>((resolve) => {
      echoServer.listen(0, '127.0.0.1', () => {
        const a = echoServer.address();
        resolve(typeof a === 'object' && a ? a.port : 0);
      });
    });

    const rule = await clientMgr.addForwardTunnel(session.sessionId, '127.0.0.1', 0, '127.0.0.1', echoPort);
    const tunneledReply = await new Promise<string>((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: rule.localPort }, () => {
        sock.write('PING_TUNNEL');
      });
      sock.once('data', (d) => {
        sock.end();
        resolve(d.toString('utf8'));
      });
      sock.once('error', reject);
    });
    assert.equal(tunneledReply, 'ECHO:PING_TUNNEL');
    echoServer.close();

    // 7. Test Session Recording (.odrec write & playback readback)
    const recStart = clientMgr.toggleRecording(session.sessionId, true);
    assert.equal(recStart.recording, true);
    const frameRecv = new Promise<void>((resolve) => clientMgr.once('screen-frame', () => resolve()));
    hostMgr.broadcastCapturedFrame(
      {
        displayIndex: 0,
        width: 1280,
        height: 720,
        tileX: 0,
        tileY: 0,
        tileWidth: 1280,
        tileHeight: 720,
        isFullFrame: true,
        format: 'webp',
        timestampMs: Date.now(),
        seq: 1,
      },
      Buffer.from([0x52, 0x49, 0x46, 0x46])
    );
    await frameRecv;
    const recStop = clientMgr.toggleRecording(session.sessionId, false);
    assert.equal(recStop.recording, false);
    const loadedRec = loadRecording(recStop.filePath!);
    assert.equal(loadedRec.frames.length, 1);
    const listedRecs = listRecordings(clientStore.getRecordingsDir());
    assert.equal(listedRecs.length, 1);
    assert.equal(listedRecs[0].frameCount, 1);
    // Verify O(1) footer trailer is written at end of .odrec file
    const rawRec = fs.readFileSync(recStop.filePath!);
    assert.equal(rawRec.subarray(rawRec.length - 16, rawRec.length - 12).toString('ascii'), 'ODFT');

    clientMgr.disconnectSession(session.sessionId);

    // 8. Test Optional Self-Hosted Zero-Trust Relay End-to-End TLS Tunnel
    const relay = new OpenDeskRelayServer({ host: '127.0.0.1', port: 0, sharedSecret: 'relay-key-123' });
    const relayPort = await relay.start();

    try {
      const hostRegistered = new Promise<void>((resolve) => {
        hostMgr.once('relay-status', (st: { connected: boolean }) => {
          if (st.connected) resolve();
        });
      });

      hostStore.updateSettings({
        relay: { enabled: true, host: '127.0.0.1', port: relayPort, useTls: false, sharedSecret: 'relay-key-123' },
      });
      hostMgr.updateNetworkConfig();
      await hostRegistered;

      clientStore.updateSettings({
        relay: { enabled: true, host: '127.0.0.1', port: relayPort, useTls: false, sharedSecret: 'relay-key-123' },
      });

      const relayedSession = await clientMgr.connectOutgoing({
        host: hostStore.getIdentity().numericId,
        port: 47690,
        useRelay: true,
        targetId: hostStore.getIdentity().numericId,
        mode: 'file-transfer',
        profileId: 'unattended',
        unattendedPassword: 's3cr3t-ops-pass',
        totpCode: computeTotpCode(hostStore.getSettings().totp.secretBase32),
      });

      assert.equal(relayedSession.peerId, hostStore.getIdentity().numericId);
      assert.ok(relayedSession.peerAddress.startsWith('relay://'));
      clientMgr.disconnectSession(relayedSession.sessionId);
    } finally {
      await relay.stop();
    }
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});

test('Security regressions: FileChunk path validation, SwitchSides consent, Multi-monitor popout, Relay Ed25519 + TLS', async () => {
  const hostDir = makeTempDir('opendesk-sec-host-');
  const clientDir = makeTempDir('opendesk-sec-client-');

  const hostStore = new OpenDeskStore(hostDir, 'sec-host', true);
  const clientStore = new OpenDeskStore(clientDir, 'sec-client', true);

  hostStore.updateSettings({ listenPort: 0, bindAddress: '127.0.0.1', lanDiscoveryEnabled: false });
  const unatt = hostStore.getProfile('unattended')!;
  unatt.allowUnattended = true;
  unatt.requireTotp = false;
  unatt.passwordHash = hashPassword('sec-test-pass');
  hostStore.upsertProfile(unatt);
  clientStore.updateSettings({ listenPort: 0, bindAddress: '127.0.0.1', lanDiscoveryEnabled: false });

  const hostMgr = new SessionManager(hostStore, createOsInputBridge(true), makeStubHooks({ text: '' }));
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), makeStubHooks({ text: '' }));
  const hostPort = await hostMgr.startServer();
  await clientMgr.startServer();

  try {
    const session = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
      profileId: 'unattended',
      unattendedPassword: 'sec-test-pass',
    });

    // 1. Legitimate download works without trusting remote targetPath
    const remoteFile = path.join(hostDir, 'secret-report.txt');
    const localDownloadDir = path.join(clientDir, 'downloads');
    fs.mkdirSync(localDownloadDir, { recursive: true });
    const fileBody = 'Verified download content '.repeat(1200);
    fs.writeFileSync(remoteFile, fileBody, 'utf8');

    const dlDone = new Promise<void>((resolve) => {
      const h = (p: { done: boolean; direction: string }) => {
        if (p.done && p.direction === 'download') {
          clientMgr.off('file-transfer-progress', h);
          resolve();
        }
      };
      clientMgr.on('file-transfer-progress', h);
    });
    clientMgr.downloadFileFromRemote(session.sessionId, remoteFile, localDownloadDir);
    await dlDone;
    assert.equal(fs.readFileSync(path.join(localDownloadDir, 'secret-report.txt'), 'utf8'), fileBody);

    // 2. Malicious unsolicited FileChunk from host cannot write arbitrary file on controller
    const evilPath = path.join(clientDir, 'pwned-by-host.txt');
    const hostActiveMap = (hostMgr as unknown as { sessions: Map<string, { socket: net.Socket }> }).sessions;
    const hostInternal = Array.from(hostActiveMap.values())[0];
    hostInternal.socket.write(
      encodeFrame(
        MessageType.FileChunk,
        {
          transferId: 'unsolicited-evil-id',
          targetPath: evilPath,
          fileName: 'pwned-by-host.txt',
          direction: 'download',
          offset: 0,
          total: 4,
          done: true,
        },
        Buffer.from('PWN!')
      )
    );
    hostInternal.socket.write(
      encodeFrame(
        MessageType.FileChunk,
        {
          transferId: 'unsolicited-upload-to-controller',
          targetPath: evilPath,
          fileName: 'pwned-by-host.txt',
          direction: 'upload',
          offset: 0,
          total: 4,
          done: true,
        },
        Buffer.from('PWN!')
      )
    );

    // 3. Missing file download on host does not crash or disconnect session
    const missingErr = new Promise<{ ok: boolean; error?: string }>((resolve) => {
      clientMgr.once('file-op-result', (res: { ok: boolean; error?: string }) => resolve(res));
    });
    clientMgr.downloadFileFromRemote(session.sessionId, path.join(hostDir, 'does-not-exist.bin'), localDownloadDir);
    const errRes = await missingErr;
    assert.equal(errRes.ok, false);
    assert.equal(fs.existsSync(evilPath), false);
    assert.equal(clientMgr.getActiveSessions().length, 1);

    // 4. Multi-monitor popout subscribes host capture demand to both Display 0 and Display 1
    const demandUpdated = new Promise<number[]>((resolve) => {
      const h = (d: { displayIndices: number[] }) => {
        if (d.displayIndices.length === 2) {
          hostMgr.off('capture-demand-changed', h);
          resolve(d.displayIndices);
        }
      };
      hostMgr.on('capture-demand-changed', h);
    });
    clientMgr.registerPopoutDisplay(session.sessionId, 1);
    assert.deepEqual(await demandUpdated, [0, 1]);

    const demandReduced = new Promise<number[]>((resolve) => {
      const h = (d: { displayIndices: number[] }) => {
        if (d.displayIndices.length === 1 && d.displayIndices[0] === 0) {
          hostMgr.off('capture-demand-changed', h);
          resolve(d.displayIndices);
        }
      };
      hostMgr.on('capture-demand-changed', h);
    });
    clientMgr.unregisterPopoutDisplay(session.sessionId, 1);
    assert.deepEqual(await demandReduced, [0]);

    // 5. SwitchSidesRequest requires explicit consent (declining preserves roles; accepting flips with chosen caps)
    const switchReqPromise = new Promise<SwitchSidesConsentRequest>((resolve) => {
      clientMgr.once('switch-sides-request', (req: SwitchSidesConsentRequest) => resolve(req));
    });
    const declinedPromise = new Promise<string>((resolve) => {
      hostMgr.once('switch-sides-declined', (p: { reason: string }) => resolve(p.reason));
    });
    hostMgr.requestSwitchSides(session.sessionId);
    const switchReq = await switchReqPromise;
    assert.equal(switchReq.proposedRole, 'host');
    // Must STILL be controller until explicitly accepted!
    assert.equal(clientMgr.getActiveSessions()[0].role, 'controller');

    clientMgr.resolveSwitchSides(switchReq.requestId, false);
    assert.ok((await declinedPromise).length > 0);
    assert.equal(clientMgr.getActiveSessions()[0].role, 'controller');
    assert.equal(hostMgr.getActiveSessions()[0].role, 'host');

    // Now accept SwitchSides with restricted view-only capabilities
    const switchReq2Promise = new Promise<SwitchSidesConsentRequest>((resolve) => {
      clientMgr.once('switch-sides-request', (req: SwitchSidesConsentRequest) => resolve(req));
    });
    const hostFlipped = new Promise<void>((resolve) => {
      hostMgr.once('session-updated', (s: { role: string }) => {
        if (s.role === 'controller') resolve();
      });
    });
    hostMgr.requestSwitchSides(session.sessionId);
    const switchReq2 = await switchReq2Promise;
    clientMgr.resolveSwitchSides(switchReq2.requestId, true, screenSharingCapabilities());
    await hostFlipped;
    assert.equal(clientMgr.getActiveSessions()[0].role, 'host');
    assert.equal(clientMgr.getActiveSessions()[0].capabilities.controlInput, false);
    assert.equal(hostMgr.getActiveSessions()[0].role, 'controller');

    clientMgr.disconnectSession(session.sessionId);

    // 6. Relay Ed25519 anti-hijack + outer TLS (`useTls: true`) + inner E2E TLS 1.3
    const relayCert = generateSelfSignedTlsCert('opendesk-relay-test');
    const tlsRelay = new OpenDeskRelayServer({
      host: '127.0.0.1',
      port: 0,
      sharedSecret: 'tls-relay-secret',
      tlsCertPem: relayCert.certPem,
      tlsKeyPem: relayCert.keyPem,
    });
    const tlsRelayPort = await tlsRelay.start();

    try {
      const relayPin = tlsRelay.getTlsCertSha256();
      assert.ok(relayPin && relayPin.length >= 64);

      // Strict default (rejectUnauthorized: true, no pin) rejects untrusted self-signed relay cert
      clientStore.updateSettings({
        relay: {
          enabled: true,
          host: '127.0.0.1',
          port: tlsRelayPort,
          useTls: true,
          rejectUnauthorized: true,
          pinnedCertSha256: '',
          sharedSecret: 'tls-relay-secret',
        },
      });
      await assert.rejects(
        () =>
          clientMgr.connectOutgoing({
            host: hostStore.getIdentity().numericId,
            port: 47690,
            useRelay: true,
            targetId: hostStore.getIdentity().numericId,
            mode: 'desktop',
            profileId: 'unattended',
            unattendedPassword: 'sec-test-pass',
          }),
        /certificate|TLS|verify|self-signed|unable/i
      );

      // Mismatched SHA-256 certificate pin must also be rejected
      clientStore.updateSettings({
        relay: {
          enabled: true,
          host: '127.0.0.1',
          port: tlsRelayPort,
          useTls: true,
          rejectUnauthorized: true,
          pinnedCertSha256: '00'.repeat(32),
          sharedSecret: 'tls-relay-secret',
        },
      });
      await assert.rejects(
        () =>
          clientMgr.connectOutgoing({
            host: hostStore.getIdentity().numericId,
            port: 47690,
            useRelay: true,
            targetId: hostStore.getIdentity().numericId,
            mode: 'desktop',
            profileId: 'unattended',
            unattendedPassword: 'sec-test-pass',
          }),
        /fingerprint mismatch/i
      );

      const hostRegistered = new Promise<void>((resolve) => {
        hostMgr.once('relay-status', (st: { connected: boolean }) => {
          if (st.connected) resolve();
        });
      });
      hostStore.updateSettings({
        relay: {
          enabled: true,
          host: '127.0.0.1',
          port: tlsRelayPort,
          useTls: true,
          rejectUnauthorized: true,
          pinnedCertSha256: relayPin,
          sharedSecret: 'tls-relay-secret',
        },
      });
      hostMgr.updateNetworkConfig();
      await hostRegistered;

      // Attacker attempting to hijack host's numericId with wrong Ed25519 key must be rejected
      const hijackResp = await new Promise<Record<string, unknown>>((resolve, reject) => {
        const sock = tls.connect({ host: '127.0.0.1', port: tlsRelayPort, rejectUnauthorized: false }, () => {
          sock.write(
            JSON.stringify({
              op: 'register',
              numericId: hostStore.getIdentity().numericId,
              alias: 'evil-hijack@local',
              publicKeyPem: clientStore.getIdentity().ed25519PublicKeyPem, // mismatched key!
              secret: 'tls-relay-secret',
            }) + '\n'
          );
        });
        let acc = '';
        sock.on('data', (c) => {
          acc += c.toString('utf8');
          if (acc.includes('\n')) {
            sock.destroy();
            resolve(JSON.parse(acc.trim()) as Record<string, unknown>);
          }
        });
        sock.once('error', reject);
      });
      assert.equal(hijackResp.ok, false);
      assert.equal(tlsRelay.getStats().registeredHosts, 1);

      // Legitimate controller connects over pinned outer-TLS relay + inner E2E TLS 1.3
      clientStore.updateSettings({
        relay: {
          enabled: true,
          host: '127.0.0.1',
          port: tlsRelayPort,
          useTls: true,
          rejectUnauthorized: true,
          pinnedCertSha256: relayPin,
          udpHolePunch: true,
          sharedSecret: 'tls-relay-secret',
        },
      });
      const tlsRelayedSession = await clientMgr.connectOutgoing({
        host: hostStore.getIdentity().numericId,
        port: 47690,
        useRelay: true,
        targetId: hostStore.getIdentity().numericId,
        mode: 'desktop',
        profileId: 'unattended',
        unattendedPassword: 'sec-test-pass',
      });
      assert.equal(tlsRelayedSession.peerId, hostStore.getIdentity().numericId);
      clientMgr.disconnectSession(tlsRelayedSession.sessionId);
    } finally {
      await tlsRelay.stop();
    }
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});

function withTimeout<T>(promise: Promise<T>, label: string, ms = 4000): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`Timed out after ${ms}ms waiting for: ${label}`)), ms);
    promise.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      }
    );
  });
}

test('OpenDesk v2 E2E: root jail, recursive folder & resume transfers, image clipboard, Switch Sides pre-consent, and UDP P2P punch', async () => {
  const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'od-v2-host-'));
  const clientDir = fs.mkdtempSync(path.join(os.tmpdir(), 'od-v2-client-'));
  const jailDir = path.join(hostDir, 'jail');
  const outsideDir = path.join(hostDir, 'outside');
  const clientWorkDir = path.join(clientDir, 'work');
  fs.mkdirSync(jailDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.mkdirSync(clientWorkDir, { recursive: true });
  fs.writeFileSync(path.join(outsideDir, 'forbidden.txt'), 'secret-outside');

  const hostStore = new OpenDeskStore(hostDir);
  const clientStore = new OpenDeskStore(clientDir);

  const unattProfile = hostStore.getProfile('unattended')!;
  unattProfile.allowUnattended = true;
  unattProfile.passwordHash = hashPassword('v2-pass');
  unattProfile.fileManagerAllowedDirs = [jailDir];
  hostStore.upsertProfile(unattProfile);
  hostStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
    autoRecordIncoming: false,
    autoRecordOutgoing: false,
    fileManagerAllowedDirs: [jailDir],
  });
  clientStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
    autoRecordIncoming: false,
    autoRecordOutgoing: false,
  });

  const hostClip = { text: '', png: null as Buffer | null };
  const clientClip = { text: '', png: null as Buffer | null };
  const hostMgr = new SessionManager(hostStore, createOsInputBridge(true), {
    ...makeStubHooks(hostClip),
    getClipboardImagePng: () => hostClip.png,
    setClipboardImagePng: (buf) => {
      hostClip.png = buf;
    },
  });
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), {
    ...makeStubHooks(clientClip),
    getClipboardImagePng: () => clientClip.png,
    setClipboardImagePng: (buf) => {
      clientClip.png = buf;
    },
  });

  const relay = new OpenDeskRelayServer({
    host: '127.0.0.1',
    port: 0,
    udpEnabled: true,
    sharedSecret: 'udp-punch-secret',
  });
  const relayPort = await relay.start();

  try {
    await hostMgr.startServer();
    await clientMgr.startServer();

    const hostReg = new Promise<void>((resolve) => {
      const h = (st: { connected: boolean }) => {
        if (st.connected) {
          hostMgr.off('relay-status', h);
          resolve();
        }
      };
      hostMgr.on('relay-status', h);
    });
    hostStore.updateSettings({
      relay: {
        enabled: true,
        host: '127.0.0.1',
        port: relayPort,
        useTls: false,
        udpHolePunch: true,
        sharedSecret: 'udp-punch-secret',
      },
    });
    clientStore.updateSettings({
      relay: {
        enabled: true,
        host: '127.0.0.1',
        port: relayPort,
        useTls: false,
        udpHolePunch: true,
        sharedSecret: 'udp-punch-secret',
      },
    });
    hostMgr.updateNetworkConfig();
    await withTimeout(hostReg, 'hostReg');

    const udpReady = new Promise<void>((resolve) => {
      const h = (st: { transportMode: string }) => {
        if (st.transportMode === 'udp-p2p') {
          clientMgr.off('session-stats', h);
          resolve();
        }
      };
      clientMgr.on('session-stats', h);
    });

    const session = await withTimeout(
      clientMgr.connectOutgoing({
        host: hostStore.getIdentity().numericId,
        port: 47690,
        useRelay: true,
        targetId: hostStore.getIdentity().numericId,
        mode: 'desktop',
        profileId: 'unattended',
        unattendedPassword: 'v2-pass',
      }),
      'connectOutgoing'
    );

    // 1. Relay UDP STUN hole-punching upgrades transportMode to 'udp-p2p'
    await withTimeout(udpReady, 'udpReady');
    assert.equal(clientMgr.getActiveSessions()[0].transportMode, 'udp-p2p');

    // Verify E2EE video frame flows cleanly over UDP P2P channel
    const frameReceived = new Promise<Buffer>((resolve) => {
      clientMgr.once('screen-frame', (p: { data: Buffer }) => resolve(p.data));
    });
    hostMgr.broadcastCapturedFrame(
      {
        displayIndex: 0,
        seq: 1,
        timestampMs: Date.now(),
        width: 640,
        height: 360,
        codec: 'h264',
        keyframe: true,
        byteLength: 1024,
      },
      Buffer.alloc(1024, 0xab)
    );
    const rxFrame = await withTimeout(frameReceived, 'frameReceived');
    assert.equal(rxFrame.length, 1024);
    assert.equal(rxFrame[0], 0xab);

    // 2. File Manager root jail blocks listing outside allowed directory
    const outsideListPromise = new Promise<{ error?: string }>((resolve) => {
      clientMgr.once('file-list-response', (r: { error?: string }) => resolve(r));
    });
    clientMgr.requestRemoteFileList(session.sessionId, outsideDir);
    const outsideList = await withTimeout(outsideListPromise, 'outsideList');
    assert.ok(outsideList.error && /Access denied.*outside/i.test(outsideList.error));

    // Listing inside jail succeeds
    const insideListPromise = new Promise<{ dirPath: string; error?: string }>((resolve) => {
      clientMgr.once('file-list-response', (r: { dirPath: string; error?: string }) => resolve(r));
    });
    clientMgr.requestRemoteFileList(session.sessionId, jailDir);
    const insideList = await withTimeout(insideListPromise, 'insideList');
    assert.equal(insideList.error, undefined);
    assert.equal(insideList.dirPath, jailDir);

    // 3. Recursive folder upload into jail
    const uploadFolder = path.join(clientWorkDir, 'bundle');
    fs.mkdirSync(path.join(uploadFolder, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(uploadFolder, 'a.txt'), 'alpha');
    fs.writeFileSync(path.join(uploadFolder, 'nested', 'b.txt'), 'beta-nested');

    const folderDone = new Promise<void>((resolve) => {
      let doneCount = 0;
      const h = (p: { fileName: string; done: boolean }) => {
        if (p.done && (p.fileName === 'a.txt' || p.fileName === 'b.txt')) {
          doneCount++;
          if (doneCount >= 2) {
            hostMgr.off('file-transfer-progress', h);
            resolve();
          }
        }
      };
      hostMgr.on('file-transfer-progress', h);
    });
    clientMgr.uploadFileToRemote(session.sessionId, uploadFolder, jailDir);
    await withTimeout(folderDone, 'folderDone');
    assert.equal(fs.readFileSync(path.join(jailDir, 'bundle', 'a.txt'), 'utf8'), 'alpha');
    assert.equal(fs.readFileSync(path.join(jailDir, 'bundle', 'nested', 'b.txt'), 'utf8'), 'beta-nested');

    // 4. Resumable .odpart download from offset
    const bigPayload = Buffer.alloc(192 * 1024);
    for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 31) & 0xff;
    const remoteBig = path.join(jailDir, 'big.bin');
    fs.writeFileSync(remoteBig, bigPayload);
    const localBig = path.join(clientWorkDir, 'big.bin');
    // Seed a partial .odpart with first 96 KB
    fs.writeFileSync(`${localBig}.odpart`, bigPayload.subarray(0, 96 * 1024));

    const resumeDone = new Promise<void>((resolve) => {
      const h = (p: { fileName: string; done: boolean }) => {
        if (p.fileName === 'big.bin' && p.done) {
          clientMgr.off('file-transfer-progress', h);
          resolve();
        }
      };
      clientMgr.on('file-transfer-progress', h);
    });
    clientMgr.downloadFileFromRemote(session.sessionId, remoteBig, clientWorkDir, false);
    await withTimeout(resumeDone, 'resumeDone');
    assert.equal(Buffer.compare(fs.readFileSync(localBig), bigPayload), 0);
    assert.equal(fs.existsSync(`${localBig}.odpart`), false);

    // 5. Image clipboard sync from host -> controller
    const samplePng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02, 0x03, 0x04]);
    hostClip.png = samplePng;
    await new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + 2500;
      const poll = setInterval(() => {
        if (clientClip.png && Buffer.compare(clientClip.png, samplePng) === 0) {
          clearInterval(poll);
          resolve();
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error('Image clipboard did not sync in time'));
        }
      }, 100);
    });

    // 6. Controller-initiated Switch Sides pre-consent with restricted capabilities
    const hostSwitchReq = new Promise<SwitchSidesConsentRequest>((resolve) => {
      hostMgr.once('switch-sides-request', (req: SwitchSidesConsentRequest) => resolve(req));
    });
    const clientFlipped = new Promise<void>((resolve) => {
      clientMgr.once('session-updated', (s: { role: string }) => {
        if (s.role === 'host') resolve();
      });
    });
    clientMgr.requestSwitchSides(session.sessionId, screenSharingCapabilities());
    const reqAtHost = await withTimeout(hostSwitchReq, 'hostSwitchReq');
    assert.equal(reqAtHost.proposedRole, 'controller');
    hostMgr.resolveSwitchSides(reqAtHost.requestId, true);
    await withTimeout(clientFlipped, 'clientFlipped');
    assert.equal(clientMgr.getActiveSessions()[0].role, 'host');
    assert.equal(clientMgr.getActiveSessions()[0].capabilities.controlInput, false);

    clientMgr.disconnectSession(session.sessionId);
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    await relay.stop();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});

test('Unattended Auto-Login: saved encrypted password reconnect & Trusted Ed25519 Key passwordless auto-accept', async () => {
  const hostDir = makeTempDir('opendesk-autologin-host-');
  const clientDir = makeTempDir('opendesk-autologin-client-');

  const hostStore = new OpenDeskStore(hostDir, 'host-ws', true);
  const clientStore = new OpenDeskStore(clientDir, 'client-ws', true);

  hostStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
  });
  const unatt = hostStore.getProfile('unattended')!;
  unatt.allowUnattended = true;
  unatt.requireTotp = false;
  unatt.passwordHash = hashPassword('auto-pass-2026');
  hostStore.upsertProfile(unatt);

  clientStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
  });

  const hostMgr = new SessionManager(hostStore, createOsInputBridge(true), makeStubHooks({ text: '' }));
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), makeStubHooks({ text: '' }));
  const hostPort = await hostMgr.startServer();
  await clientMgr.startServer();

  try {
    // 1. Connect once with rememberPassword=true
    const s1 = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
      unattendedPassword: 'auto-pass-2026',
      rememberPassword: true,
    });
    assert.ok(s1.sessionId);
    assert.equal(clientStore.getRecentConnections().length, 1);
    assert.equal(clientStore.getRecentConnections()[0].hasSavedPassword, true);
    clientMgr.disconnectSession(s1.sessionId);

    // 2. Reconnect WITHOUT passing unattendedPassword -> auto-logins seamlessly using saved credential!
    const s2 = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
    });
    assert.ok(s2.sessionId);
    clientMgr.disconnectSession(s2.sessionId);

    // 3. Clear saved password, enable Trusted Key passwordless auto-accept on Host -> zero consent dialog needed!
    clientStore.clearSavedPeerPassword({
      fingerprint: hostStore.getIdentity().fingerprint,
      host: '127.0.0.1',
      port: hostPort,
    });
    hostStore.trustPeer({
      fingerprint: clientStore.getIdentity().fingerprint,
      numericId: clientStore.getIdentity().numericId,
      alias: clientStore.getIdentity().alias,
      autoAcceptUnattended: true,
    });

    const s3 = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'terminal',
    });
    assert.equal(s3.mode, 'terminal');
    assert.equal(clientStore.getRecentConnections()[0].mode, 'terminal');
    clientMgr.disconnectSession(s3.sessionId);
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});

test('Win32InputBridge avoids ENAMETOOLONG by using a cached .ps1 file and skips spawning on no-op unlock', async () => {
  const bridge = new Win32InputBridge();
  // Disconnecting when input was never locked must NOT spawn PowerShell
  bridge.setInputLock(false);
  const scriptPath = bridge.ensureHelperScriptPath();
  assert.ok(scriptPath.endsWith('.ps1'));
  assert.ok(fs.existsSync(scriptPath));
  assert.ok(scriptPath.length < 512, 'Helper script file path must be short and well below Windows CreateProcessW limit');

  if (process.platform === 'win32') {
    bridge.start();
    // Wait briefly for powershell.exe -File to compile and emit READY without ENAMETOOLONG
    await new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + 12_000;
      const poll = setInterval(() => {
        const internal = bridge as unknown as { ready: boolean; proc: unknown };
        if (internal.ready) {
          clearInterval(poll);
          resolve();
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error('Win32InputBridge did not become READY in time'));
        }
      }, 100);
    });
    bridge.stop();
  }
});

test('Bidirectional live clipboard sync: initial sync, 2-way text/image, repeat-copy, and OS re-encoding loop prevention', async () => {
  const hostDir = makeTempDir('opendesk-clip-host-');
  const clientDir = makeTempDir('opendesk-clip-client-');

  const hostStore = new OpenDeskStore(hostDir, 'host-ws', true);
  const clientStore = new OpenDeskStore(clientDir, 'client-ws', true);

  hostStore.updateSettings({ listenPort: 0, bindAddress: '127.0.0.1', lanDiscoveryEnabled: false });
  const unatt = hostStore.getProfile('unattended')!;
  unatt.allowUnattended = true;
  unatt.requireTotp = false;
  unatt.passwordHash = hashPassword('clip-pass');
  hostStore.upsertProfile(unatt);

  clientStore.updateSettings({ listenPort: 0, bindAddress: '127.0.0.1', lanDiscoveryEnabled: false });

  // Simulate realistic OS clipboard behavior:
  // - writing text clears image
  // - writing image clears text AND re-encodes PNG bytes (like macOS TIFF->PNG / Windows DIB->PNG)
  const hostState = { text: '', png: null as Buffer | null, imageWrites: 0, textWrites: 0 };
  const clientState = { text: 'pre-existing-on-mac', png: null as Buffer | null, imageWrites: 0, textWrites: 0 };

  const makeOsClipboardHooks = (state: typeof hostState, reencodeTag: string): SessionManagerHooks => ({
    ...makeStubHooks(state),
    getClipboardText: () => state.text,
    setClipboardText: (t: string) => {
      state.textWrites++;
      // Simulate Windows CRLF normalization on host
      state.text = reencodeTag === 'win' ? t.replace(/\r?\n/g, '\r\n') : t;
      state.png = null;
    },
    hasClipboardImage: () => Boolean(state.png && state.png.length > 0),
    getClipboardImagePng: () => state.png,
    setClipboardImagePng: (buf: Buffer) => {
      state.imageWrites++;
      // Simulate OS re-encoding PNG bytes to different metadata bytes!
      state.png = Buffer.concat([buf, Buffer.from(`:${reencodeTag}`)]);
      state.text = '';
    },
  });

  const waitUntil = (pred: () => boolean, label: string, timeoutMs = 2500) =>
    new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + timeoutMs;
      const poll = setInterval(() => {
        if (pred()) {
          clearInterval(poll);
          resolve();
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error(`Timed out waiting for: ${label}`));
        }
      }, 30);
    });

  const hostMgr = new SessionManager(hostStore, createOsInputBridge(true), makeOsClipboardHooks(hostState, 'win'));
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), makeOsClipboardHooks(clientState, 'mac'));
  const hostPort = await hostMgr.startServer();

  try {
    // 1. Connect (note: clientMgr did NOT call startServer() - outgoing session must still start clipboard watcher!)
    const session = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
      unattendedPassword: 'clip-pass',
    });

    // Pre-existing controller clipboard syncs immediately to target on connect
    await waitUntil(() => hostState.text === 'pre-existing-on-mac', 'initial controller -> host clipboard sync');

    // 2. Host copies multiline text -> reflects on controller (even with CRLF normalization)
    hostState.text = 'line1\nline2-from-windows';
    await waitUntil(() => clientState.text === 'line1\nline2-from-windows', 'host -> controller text sync');

    // 3. Controller copies PNG image -> reflects on host WITHOUT causing an infinite echo loop despite re-encoding!
    const img1 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xaa, 0xbb, 0xcc]);
    clientState.text = '';
    clientState.png = img1;
    await waitUntil(() => Boolean(hostState.png && hostState.png.subarray(0, img1.length).equals(img1)), 'controller -> host image sync');

    const writesBefore = { host: hostState.imageWrites, client: clientState.imageWrites };
    await new Promise((r) => setTimeout(r, 550));
    assert.equal(hostState.imageWrites, writesBefore.host, 'Host image clipboard must not echo-loop');
    assert.equal(clientState.imageWrites, writesBefore.client, 'Client image clipboard must not echo-loop');

    // 4. Re-copying previously-seen text after an image MUST sync again!
    clientState.png = null;
    clientState.text = 'pre-existing-on-mac';
    await waitUntil(() => hostState.text === 'pre-existing-on-mac', 'repeat text copy after image sync');

    // 5. Re-copying previously-seen image on host -> reflects back on controller!
    hostState.text = '';
    hostState.png = img1;
    await waitUntil(
      () => Boolean(clientState.png && clientState.png.subarray(0, img1.length).equals(img1)),
      'host -> controller repeat image sync'
    );

    clientMgr.disconnectSession(session.sessionId);
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});

test('E2E: remote cursor shape sync, autonomous End-to-End logs, and independent popout display switching', async () => {
  const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-e2e-cur-host-'));
  const clientDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-e2e-cur-client-'));
  const hostStore = new OpenDeskStore(hostDir, 'e2e-cur-host', true);
  const clientStore = new OpenDeskStore(clientDir, 'e2e-cur-client', true);

  hostStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
    showSessionBorder: false,
  });
  const unatt = hostStore.getProfile('unattended')!;
  unatt.allowUnattended = true;
  unatt.requireTotp = false;
  unatt.passwordHash = hashPassword('cur-pass');
  hostStore.upsertProfile(unatt);
  clientStore.updateSettings({ listenPort: 0, bindAddress: '127.0.0.1', lanDiscoveryEnabled: false });

  const waitUntil = (pred: () => boolean, label: string, timeoutMs = 2500) =>
    new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + timeoutMs;
      const poll = setInterval(() => {
        if (pred()) {
          clearInterval(poll);
          resolve();
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error(`Timed out waiting for: ${label}`));
        }
      }, 25);
    });

  // Mock host bridge that can emit cursor shape changes and tracks cursorWatch state
  let cursorHandler: ((shape: RemoteCursorShape) => void) | null = null;
  let cursorWatchOn = false;
  const mockHostBridge = createOsInputBridge(true);
  mockHostBridge.setCursorShapeHandler = (h: ((shape: RemoteCursorShape) => void) | null) => {
    cursorHandler = h;
  };
  mockHostBridge.setCursorWatchEnabled = (en: boolean) => {
    cursorWatchOn = en;
  };

  const hostDisplays = [
    { id: 'd0', index: 0, name: 'Display 1', width: 1920, height: 1080, scaleFactor: 1, x: 0, y: 0, isPrimary: true },
    { id: 'd1', index: 1, name: 'Display 2', width: 1920, height: 1080, scaleFactor: 1, x: 1920, y: 0, isPrimary: false },
  ];

  const hostMgr = new SessionManager(hostStore, mockHostBridge, {
    ...makeStubHooks({ text: '' }),
    getDisplays: () => hostDisplays,
    getLocalDiagLogTail: () => '[HOST-LOG] Win32 helper READY\n[HOST-LOG] Display 1 cursor=never',
    getLocalDiagMeta: () => ({ version: '1.2.11', platform: 'win32', role: 'host' }),
  });
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), {
    ...makeStubHooks({ text: '' }),
    getLocalDiagLogTail: () => '[CLIENT-LOG] macOS controller connected',
    getLocalDiagMeta: () => ({ version: '1.2.11', platform: 'darwin', role: 'controller' }),
  });

  const receivedShapes: string[] = [];
  clientMgr.on('cursor-shape', (p: { sessionId: string; shape: string }) => {
    receivedShapes.push(p.shape);
  });

  const hostPort = await hostMgr.startServer();

  try {
    const session = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
      unattendedPassword: 'cur-pass',
    });

    await waitUntil(() => cursorWatchOn === true, 'host cursor watch enabled on connect');

    // 1. Live cursor shape sync from remote host to controller
    cursorHandler?.('text');
    cursorHandler?.('pointer');
    cursorHandler?.('wait');
    await waitUntil(
      () => receivedShapes.includes('text') && receivedShapes.includes('pointer') && receivedShapes.includes('wait'),
      'controller receives synced remote cursor shapes'
    );

    // 2. Autonomous End-to-End logs pull from controller fetches BOTH local + remote logs
    const e2e = await clientMgr.collectEndToEndLogs(session.sessionId, 'UI Report Sample');
    assert.equal(e2e.remoteIncluded, true);
    assert.ok(e2e.bundle.includes('[CLIENT-LOG] macOS controller connected'));
    assert.ok(e2e.bundle.includes('[HOST-LOG] Win32 helper READY'));
    assert.ok(e2e.bundle.includes('UI Report Sample'));

    // 3. Independent popout monitor switching leaves main window activeDisplayIndex untouched
    clientMgr.selectDisplay(session.sessionId, 0);
    clientMgr.registerPopoutDisplay(session.sessionId, 1);
    await waitUntil(() => {
      const demand = hostMgr.getHostCaptureDemand();
      return demand.displayIndices.includes(0) && demand.displayIndices.includes(1);
    }, 'both monitors captured simultaneously when popout is open');

    // Switch popout window from display 1 -> display 0 without changing main window's activeDisplayIndex
    clientMgr.switchPopoutDisplay(session.sessionId, 1, 0);
    const activeAfter = clientMgr.getActiveSessions().find((s) => s.sessionId === session.sessionId);
    assert.equal(activeAfter?.activeDisplayIndex, 0, 'main window display stays unchanged');

    // Switch popout window back to display 1 while main window stays on 0
    clientMgr.switchPopoutDisplay(session.sessionId, 0, 1);
    await waitUntil(() => {
      const demand = hostMgr.getHostCaptureDemand();
      return demand.displayIndices.includes(0) && demand.displayIndices.includes(1);
    }, 'popout independently switches back to monitor 2 while main stays on monitor 1');

    clientMgr.disconnectSession(session.sessionId);
    await waitUntil(() => cursorWatchOn === false, 'host cursor watch disabled on disconnect');
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});

test('E2E: direct session negotiates UDP P2P in Auto mode, switches live to TCP and back, and enforces manual bitrate', async () => {
  const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-e2e-mode-host-'));
  const clientDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-e2e-mode-client-'));
  const hostStore = new OpenDeskStore(hostDir);
  const clientStore = new OpenDeskStore(clientDir);

  hostStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
    showSessionBorder: false,
    transportPreference: 'auto',
  });
  clientStore.updateSettings({
    listenPort: 0,
    bindAddress: '127.0.0.1',
    lanDiscoveryEnabled: false,
    transportPreference: 'auto',
  });

  const hostUnattended = hostStore.getProfile('unattended')!;
  hostUnattended.allowUnattended = true;
  hostUnattended.requireTotp = false;
  hostUnattended.passwordHash = hashPassword('mode-pass');
  hostStore.upsertProfile(hostUnattended);

  const waitUntil = (pred: () => boolean, label: string, timeoutMs = 4000) =>
    new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + timeoutMs;
      const poll = setInterval(() => {
        if (pred()) {
          clearInterval(poll);
          resolve();
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error(`Timeout waiting for: ${label}`));
        }
      }, 25);
    });

  const hostMgr = new SessionManager(hostStore, createOsInputBridge(true), makeStubHooks({ text: '' }));
  const clientMgr = new SessionManager(clientStore, createOsInputBridge(true), makeStubHooks({ text: '' }));
  const hostPort = await hostMgr.startServer();

  try {
    const session = await clientMgr.connectOutgoing({
      host: '127.0.0.1',
      port: hostPort,
      mode: 'desktop',
      profileId: 'unattended',
      unattendedPassword: 'mode-pass',
    });

    // 1. Direct connection in Auto mode proactively upgrades to UDP P2P (no relay required!)
    await waitUntil(
      () => clientMgr.getActiveSessions()[0]?.transportMode === 'udp-p2p',
      'direct session upgrades to udp-p2p automatically'
    );

    // 2. Live switch to TCP + fixed 6000 kbps bitrate
    clientMgr.sendQualityConfig(session.sessionId, 'balanced', 32, false, 'auto', 'auto', false, 6000, 'tcp');
    await waitUntil(
      () =>
        clientMgr.getActiveSessions()[0]?.transportMode === 'tcp' &&
        hostMgr.getActiveSessions()[0]?.transportMode === 'tcp',
      'both ends switch live to tcp'
    );
    await waitUntil(
      () => hostMgr.getHostCaptureDemand().targetBitrateKbps === 6000,
      'host capture demand reflects manual 6000 kbps target bitrate'
    );

    // 3. Live switch back to UDP P2P + Auto bitrate
    clientMgr.sendQualityConfig(session.sessionId, 'balanced', 32, false, 'auto', 'auto', true, 'auto', 'udp-p2p');
    await waitUntil(
      () => clientMgr.getActiveSessions()[0]?.transportMode === 'udp-p2p',
      'session upgrades back to udp-p2p live'
    );
    await waitUntil(
      () => hostMgr.getHostCaptureDemand().targetBitrateKbps === 'auto',
      'host capture demand returns to auto bitrate'
    );

    clientMgr.disconnectSession(session.sessionId);
  } finally {
    await clientMgr.stopAll();
    await hostMgr.stopAll();
    fs.rmSync(hostDir, { recursive: true, force: true });
    fs.rmSync(clientDir, { recursive: true, force: true });
  }
});


