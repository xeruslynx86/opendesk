import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { OpenDeskStore } from '../src/persistence/store';
import { SessionManager, SessionManagerHooks } from '../src/transport/session-manager';
import { createOsInputBridge } from '../src/platform/os-bridge';
import { computeTotpCode, hashPassword } from '../src/domain/crypto';
import { loadRecording } from '../src/transport/recording';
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
