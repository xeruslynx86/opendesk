import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import {
  buildTotpUri,
  computePublicKeyFingerprint,
  computeTotpCode,
  deriveNumericId,
  generateIdentity,
  generateTotpSecret,
  hashPassword,
  signChallenge,
  verifyChallenge,
  verifyPassword,
  verifyTotpCode,
} from '../src/domain/crypto';
import { renderQrSvg } from '../src/domain/qr';
import { encodeFrame, FrameDecoder, MessageType } from '../src/domain/protocol';
import { evaluateAcl, isExactAllowedRoot, isPathWithinAllowedDirs } from '../src/domain/security';
import { applyCmdCtrlSwap, translateKeyForMac, translateKeyForWindows, Win32KeyTracker } from '../src/domain/keymap';
import { buildMagicPacket } from '../src/domain/wol';
import { parseCliArgs, parseOpenDeskTarget } from '../src/domain/uri';
import { parseSameUserProofFilename, parseTailscaleStatusJson } from '../src/transport/tailscale-discovery';
import { compareSemver } from '../src/domain/version';
import {
  classifyNetworkTier,
  createInitialNetworkAdaptState,
  formatBitrateKbps,
  formatTransportModeLabel,
  normalizeTargetBitrateKbps,
  normalizeTransportPreference,
  resolveTargetBitrateBps,
  stepNetworkAdaptation,
} from '../src/domain/network-adapt';
import { AudioJitterBuffer, AudioSilenceGate, buildAudioPlaybackWorkletSource } from '../src/domain/audio-jitter';
import {
  extractZipBufferToDir,
  resolveActiveLiveBundle,
  stageDirectoryAtomically,
  writeFileAtomically,
} from '../src/integrations/updater';
import { OpenDeskStore, SecretCipher } from '../src/persistence/store';
import { DiagFileLogger } from '../src/persistence/diag-logger';
import { computeWin32PhysicalPoint, Win32InputBridge } from '../src/platform/win32-bridge';
import { classifyMessagePriority, FramePriority, PrioritySocketWriter } from '../src/transport/priority-writer';
import { renderAnsiToHtml } from '../src/renderer/terminal-renderer';

test('Ed25519 identity, deterministic 9-digit ID, TLS cert, and challenge signatures', () => {
  const id = generateIdentity('ws-test');
  assert.match(id.numericId, /^\d{9}$/);
  assert.equal(deriveNumericId(id.ed25519PublicKeyPem), id.numericId);
  assert.equal(computePublicKeyFingerprint(id.ed25519PublicKeyPem), id.fingerprint);
  assert.ok(id.tlsCertPem.includes('BEGIN CERTIFICATE'));
  assert.ok(id.tlsKeyPem.includes('BEGIN PRIVATE KEY'));

  const challenge = Buffer.from('opendesk-mutual-auth-challenge');
  const sig = signChallenge(id.ed25519PrivateKeyPem, challenge);
  assert.equal(verifyChallenge(id.ed25519PublicKeyPem, challenge, sig), true);
  assert.equal(verifyChallenge(id.ed25519PublicKeyPem, Buffer.from('tampered'), sig), false);
});

test('scrypt password hashing and RFC 6238 TOTP + offline QR SVG', () => {
  const hash = hashPassword('correct-horse-battery-staple');
  assert.ok(hash.startsWith('scrypt$'));
  assert.equal(verifyPassword('correct-horse-battery-staple', hash), true);
  assert.equal(verifyPassword('wrong-password', hash), false);

  const secret = generateTotpSecret();
  const now = 1_750_000_000_000;
  const code = computeTotpCode(secret, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(secret, code, 1, now), true);
  assert.equal(verifyTotpCode(secret, '000000', 0, now), code === '000000');

  const uri = buildTotpUri(secret, 'alice@acme', 'OpenDesk');
  assert.ok(uri.startsWith('otpauth://totp/'));
  const svg = renderQrSvg(uri);
  assert.ok(svg.startsWith('<svg') && svg.includes('<rect'));
});

test('Binary FrameDecoder handles fragmented and coalesced streams cleanly', () => {
  const f1 = encodeFrame(MessageType.ChatMessage, { text: 'hello' });
  const f2 = encodeFrame(MessageType.ScreenFrame, { seq: 42 }, Buffer.from([1, 2, 3, 4, 5]));
  const combined = Buffer.concat([f1, f2]);

  const decoder = new FrameDecoder();
  const out = [];
  // Feed 3 bytes at a time to stress-test fragmentation
  for (let i = 0; i < combined.length; i += 3) {
    out.push(...decoder.push(combined.subarray(i, Math.min(combined.length, i + 3))));
  }

  assert.equal(out.length, 2);
  assert.equal(out[0].type, MessageType.ChatMessage);
  assert.equal(out[0].meta.text, 'hello');
  assert.equal(out[1].type, MessageType.ScreenFrame);
  assert.equal(out[1].meta.seq, 42);
  assert.deepEqual(Array.from(out[1].binary), [1, 2, 3, 4, 5]);
});

test('ACL evaluator handles CIDR, wildcard alias, fingerprint prefix, and deny precedence', () => {
  const peer = {
    numericId: '450123456',
    alias: 'workstation01@it-ops',
    fingerprint: 'AA:BB:CC:DD:EE:FF:11:22:33:44:55:66',
    remoteIp: '::ffff:10.8.0.42',
  };

  const allowCidr = evaluateAcl(
    true,
    [{ id: '1', label: 'WireGuard', pattern: '10.8.0.0/24', action: 'allow', enabled: true }],
    peer
  );
  assert.equal(allowCidr.allowed, true);

  const allowAlias = evaluateAcl(
    true,
    [{ id: '2', label: 'IT Ops', pattern: '*@it-ops', action: 'allow', enabled: true }],
    peer
  );
  assert.equal(allowAlias.allowed, true);

  const denyOverrides = evaluateAcl(
    true,
    [
      { id: '1', label: 'Allow WG', pattern: '10.8.0.0/24', action: 'allow', enabled: true },
      { id: '2', label: 'Block ID', pattern: '450*', action: 'deny', enabled: true },
    ],
    peer
  );
  assert.equal(denyOverrides.allowed, false);
});

test('Cross-OS keyboard translation, Wake-on-LAN packet, and URI/CLI parsing', () => {
  const winUnicode = translateKeyForWindows({
    kind: 'down',
    mode: 'translate',
    key: 'ü',
    code: 'BracketLeft',
    ctrl: false,
    alt: false,
    shift: false,
    meta: false,
    sourceOs: 'darwin',
  });
  assert.equal(winUnicode.unicodeChar, 'ü');

  const winScan = translateKeyForWindows({
    kind: 'down',
    mode: 'scancode',
    key: 'a',
    code: 'KeyA',
    ctrl: true,
    alt: false,
    shift: false,
    meta: false,
    sourceOs: 'darwin',
  });
  assert.equal(winScan.scanCode, 0x1e);

  const macMapped = translateKeyForMac({
    kind: 'down',
    mode: 'translate',
    key: 'c',
    code: 'KeyC',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    sourceOs: 'win32',
  });
  assert.equal(macMapped.macKeyCode, 0x08);
  assert.equal(macMapped.flags.command, true);

  const wol = buildMagicPacket('AA:BB:CC:DD:EE:FF');
  assert.equal(wol.length, 102);
  assert.deepEqual(Array.from(wol.subarray(0, 6)), [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
  assert.deepEqual(Array.from(wol.subarray(6, 12)), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

  const direct = parseOpenDeskTarget('opendesk://10.8.0.5:47690?mode=file-transfer');
  assert.equal(direct.host, '10.8.0.5');
  assert.equal(direct.port, 47690);
  assert.equal(direct.mode, 'file-transfer');
  assert.equal(direct.useRelay, false);

  const relayed = parseOpenDeskTarget('482 910 345');
  assert.equal(relayed.useRelay, true);
  assert.equal(relayed.targetId, '482910345');

  const cli = parseCliArgs(['--portable', '--connect', '10.0.0.2', '--file-transfer', '--tunnel', 'L:8080:127.0.0.1:80']);
  assert.equal(cli.portable, true);
  assert.equal(cli.mode, 'file-transfer');
  assert.equal(cli.tunnelSpecs.length, 1);
  assert.equal(cli.tunnelSpecs[0].localPort, 8080);
});

test('Tailscale / Headscale status JSON parser extracts self IPv4, MagicDNS, and sorted peers', () => {
  const sample = JSON.stringify({
    BackendState: 'Running',
    CurrentTailnet: { Name: 'my-tailnet.ts.net' },
    Self: {
      HostName: 'my-macbook',
      DNSName: 'my-macbook.my-tailnet.ts.net.',
      TailscaleIPs: ['fd7a:115c:a1e0::1', '100.88.10.2'],
    },
    Peer: {
      peer1: {
        ID: 'n1',
        HostName: 'home-pc',
        DNSName: 'home-pc.my-tailnet.ts.net.',
        TailscaleIPs: ['100.88.10.5', 'fd7a:115c:a1e0::5'],
        OS: 'windows',
        Online: true,
      },
      peer2: {
        ID: 'n2',
        HostName: 'nas-box',
        DNSName: 'nas-box.my-tailnet.ts.net.',
        TailscaleIPs: ['100.88.10.9'],
        OS: 'linux',
        Online: false,
      },
    },
  });

  const snap = parseTailscaleStatusJson(sample, 47690);
  assert.equal(snap.installed, true);
  assert.equal(snap.running, true);
  assert.equal(snap.selfIp, '100.88.10.2');
  assert.equal(snap.selfDnsName, 'my-macbook.my-tailnet.ts.net');
  assert.equal(snap.peers.length, 2);
  assert.equal(snap.peers[0].hostname, 'home-pc');
  assert.equal(snap.peers[0].ip, '100.88.10.5');
  assert.equal(snap.peers[0].online, true);
  assert.equal(snap.peers[1].hostname, 'nas-box');
  assert.equal(snap.peers[1].online, false);
});

test('File Manager root jail blocks traversal, sibling prefixes, and symlink escapes', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'od-jail-'));
  try {
    const allowed = path.join(root, 'allowed');
    const sibling = path.join(root, 'allowed2');
    const sub = path.join(allowed, 'sub');
    fs.mkdirSync(sub, { recursive: true });
    fs.mkdirSync(sibling, { recursive: true });

    const okFile = path.join(sub, 'doc.txt');
    const siblingFile = path.join(sibling, 'secret.txt');
    fs.writeFileSync(okFile, 'ok');
    fs.writeFileSync(siblingFile, 'no');

    assert.equal(isPathWithinAllowedDirs(allowed, [allowed]), true);
    assert.equal(isExactAllowedRoot(allowed, [allowed]), true);
    assert.equal(isPathWithinAllowedDirs(okFile, [allowed]), true);
    assert.equal(isExactAllowedRoot(okFile, [allowed]), false);
    // Sibling prefix confusion
    assert.equal(isPathWithinAllowedDirs(siblingFile, [allowed]), false);
    // Path traversal
    assert.equal(isPathWithinAllowedDirs(path.join(allowed, '..', 'allowed2', 'secret.txt'), [allowed]), false);
    // Non-existent new upload path inside allowed dir succeeds
    assert.equal(isPathWithinAllowedDirs(path.join(sub, 'new-upload.bin'), [allowed]), true);
    // Empty allowed list means unrestricted
    assert.equal(isPathWithinAllowedDirs(siblingFile, []), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Swap Cmd <-> Ctrl translates shortcuts cleanly for Windows and macOS', () => {
  const base = {
    kind: 'down' as const,
    mode: 'translate' as const,
    key: 'c',
    code: 'KeyC',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    swapCmdCtrl: true,
    sourceOs: 'darwin' as const,
  };
  const swapped = applyCmdCtrlSwap(base);
  assert.equal(swapped.ctrl, true);
  assert.equal(swapped.meta, false);

  const macFromWin = translateKeyForMac({
    ...base,
    ctrl: true,
    meta: false,
    sourceOs: 'win32',
  });
  assert.equal(macFromWin.flags.command, true);
  assert.equal(macFromWin.flags.control, false);

  const winMetaKey = translateKeyForWindows({
    ...base,
    key: 'Meta',
    code: 'MetaLeft',
  });
  assert.equal(winMetaKey.vk, 0xa2); // Left Ctrl
});

test('OpenDeskStore encrypts secrets at rest via SecretCipher and migrates plaintext stores', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'od-cipher-'));
  try {
    const store1 = new OpenDeskStore(dir);
    const origPriv = store1.getIdentity().ed25519PrivateKeyPem;
    const origTlsKey = store1.getIdentity().tlsKeyPem;
    store1.updateSettings({
      relay: {
        ...store1.getSettings().relay,
        sharedSecret: 'top-secret-relay-key',
      },
    });
    const rawBefore = fs.readFileSync(path.join(dir, 'opendesk-store.json'), 'utf8');
    assert.ok(rawBefore.includes('top-secret-relay-key'));

    const mockCipher: SecretCipher = {
      isAvailable: () => true,
      encrypt: (plain) => Buffer.from(`ENC:${plain}`, 'utf8').toString('base64'),
      decrypt: (blob) => {
        const dec = Buffer.from(blob, 'base64').toString('utf8');
        if (!dec.startsWith('ENC:')) throw new Error('bad cipher');
        return dec.slice(4);
      },
    };

    store1.attachSecretCipher(mockCipher);
    assert.equal(store1.isSecretStorageEncrypted(), true);
    const rawAfter = fs.readFileSync(path.join(dir, 'opendesk-store.json'), 'utf8');
    assert.ok(!rawAfter.includes('top-secret-relay-key'));
    assert.ok(!rawAfter.includes('BEGIN PRIVATE KEY'));
    assert.ok(rawAfter.includes('safeStorage:v1:'));

    // Reload from disk with same cipher and verify exact round-trip
    const store2 = new OpenDeskStore(dir);
    store2.attachSecretCipher(mockCipher);
    assert.equal(store2.getIdentity().ed25519PrivateKeyPem, origPriv);
    assert.equal(store2.getIdentity().tlsKeyPem, origTlsKey);
    assert.equal(store2.getSettings().relay.sharedSecret, 'top-secret-relay-key');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('PrioritySocketWriter schedules Input > Audio > Video > Bulk and drops stale non-keyframe video', () => {
  const chunks: Buffer[] = [];
  let allowWrite = false;
  let drainListener: (() => void) | null = null;
  const fakeSocket = new PassThrough();
  fakeSocket.write = ((chunk: Buffer) => {
    chunks.push(Buffer.from(chunk));
    return allowWrite;
  }) as unknown as typeof fakeSocket.write;
  fakeSocket.once = ((ev: string, fn: () => void) => {
    if (ev === 'drain') drainListener = fn;
    return fakeSocket;
  }) as unknown as typeof fakeSocket.once;

  let dropped = 0;
  const writer = new PrioritySocketWriter(fakeSocket, {
    maxQueuedVideoFrames: 2,
    onVideoFrameDropped: () => {
      dropped += 1;
    },
  });

  // First write triggers backpressure (returns false), so subsequent frames queue up
  writer.enqueue(MessageType.FileChunk, { id: 'bulk-0' });
  writer.enqueue(MessageType.FileChunk, { id: 'bulk-1' });
  writer.enqueue(MessageType.ScreenFrame, { seq: 1, keyframe: false });
  writer.enqueue(MessageType.ScreenFrame, { seq: 2, keyframe: false });
  writer.enqueue(MessageType.ScreenFrame, { seq: 3, keyframe: false }); // dropped due to congestion
  writer.enqueue(MessageType.AudioChunk, { seq: 10 });
  writer.enqueue(MessageType.MouseInput, { x: 0.5, y: 0.5 });

  assert.equal(dropped, 1);

  allowWrite = true;
  if (drainListener) (drainListener as () => void)();

  const decoder = new FrameDecoder();
  const frames = [];
  for (const c of chunks) frames.push(...decoder.push(c));
  const types = frames.map((f) => f.type);
  // First was bulk-0 (sent before backpressure), then Input -> Audio -> Video(1,2) -> Bulk(1)
  assert.deepEqual(types, [
    MessageType.FileChunk,
    MessageType.MouseInput,
    MessageType.AudioChunk,
    MessageType.ScreenFrame,
    MessageType.ScreenFrame,
    MessageType.FileChunk,
  ]);
  assert.equal(frames[3].meta.seq, 1);
  assert.equal(frames[4].meta.seq, 2);
});

test('renderAnsiToHtml renders ANSI SGR styles and escapes HTML safely', () => {
  const html = renderAnsiToHtml('\x1b[1;32mOK\x1b[0m <script>alert(1)</script>');
  assert.ok(html.includes('font-weight:700'));
  assert.ok(html.includes('#22c55e'));
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(!html.includes('<script>'));
});

test('OpenDeskStore persists recent connections, encrypts unattended auto-login credentials, and tracks trusted auto-accept', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-history-test-'));
  try {
    const mockCipher: SecretCipher = {
      isAvailable: () => true,
      encrypt: (plain) => Buffer.from(`ENC:${plain}`, 'utf8').toString('base64'),
      decrypt: (blob) => {
        const dec = Buffer.from(blob, 'base64').toString('utf8');
        if (!dec.startsWith('ENC:')) throw new Error('bad cipher');
        return dec.slice(4);
      },
    };

    const store = new OpenDeskStore(dir);
    store.attachSecretCipher(mockCipher);

    store.setSavedPeerPassword(
      { fingerprint: 'AA:BB:CC:11', host: '100.97.146.81', port: 47690 },
      'unattended-secret-pw-99'
    );

    store.recordRecentConnection({
      peerId: '123456789',
      peerAlias: 'osting@work',
      host: '100.97.146.81',
      port: 47690,
      useRelay: false,
      os: 'win32',
      mode: 'desktop',
      fingerprint: 'AA:BB:CC:11',
      lastConnectedAt: '2026-12-23T10:00:00.000Z',
    });

    // Reconnecting to the same peer deduplicates and updates timestamp/mode at the top
    store.recordRecentConnection({
      peerId: '987654321',
      peerAlias: 'macbook@home',
      host: '100.108.194.33',
      port: 47690,
      useRelay: false,
      os: 'darwin',
      mode: 'desktop',
      fingerprint: 'DD:EE:FF:22',
      lastConnectedAt: '2026-12-23T10:05:00.000Z',
    });
    store.recordRecentConnection({
      peerId: '123456789',
      peerAlias: 'osting-win@work',
      host: '100.97.146.81',
      port: 47690,
      useRelay: false,
      os: 'win32',
      mode: 'terminal',
      fingerprint: 'AA:BB:CC:11',
      lastConnectedAt: '2026-12-23T10:10:00.000Z',
    });

    const recent = store.getRecentConnections();
    assert.equal(recent.length, 2);
    assert.equal(recent[0].peerAlias, 'osting-win@work');
    assert.equal(recent[0].mode, 'terminal');
    assert.equal(recent[0].hasSavedPassword, true);
    assert.equal(recent[1].peerAlias, 'macbook@home');
    assert.equal(recent[1].hasSavedPassword, false);

    // Ensure raw JSON on disk NEVER stores plaintext saved unattended password
    const rawJson = fs.readFileSync(path.join(dir, 'opendesk-store.json'), 'utf8');
    assert.ok(!rawJson.includes('unattended-secret-pw-99'));

    // Reload from disk and verify password round-trips and trusted key auto-accept works
    const reloaded = new OpenDeskStore(dir);
    reloaded.attachSecretCipher(mockCipher);
    assert.equal(
      reloaded.getSavedPeerPassword({ fingerprint: 'AA:BB:CC:11' }),
      'unattended-secret-pw-99'
    );
    assert.equal(
      reloaded.getSavedPeerPassword({ host: '100.97.146.81', port: 47690 }),
      'unattended-secret-pw-99'
    );

    reloaded.trustPeer({
      fingerprint: 'DD:EE:FF:22',
      numericId: '987654321',
      alias: 'macbook@home',
      autoAcceptUnattended: true,
    });
    assert.equal(reloaded.isPeerAutoAcceptUnattended('DD:EE:FF:22'), true);
    reloaded.setTrustedPeerAutoAccept('DD:EE:FF:22', false);
    assert.equal(reloaded.isPeerAutoAcceptUnattended('DD:EE:FF:22'), false);

    reloaded.clearSavedPeerPassword({ fingerprint: 'AA:BB:CC:11', host: '100.97.146.81', port: 47690 });
    assert.equal(reloaded.getSavedPeerPassword({ fingerprint: 'AA:BB:CC:11' }), undefined);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('macOS Tailscale sameuserproof parser and semver comparison', () => {
  const proof = parseSameUserProofFilename('sameuserproof-52814-9f8e7d6c5b4a3210fedcba');
  assert.deepEqual(proof, { port: 52814, token: '9f8e7d6c5b4a3210fedcba' });
  assert.equal(parseSameUserProofFilename('unrelated-file.txt'), null);
  assert.equal(parseSameUserProofFilename('sameuserproof-0-abc'), null);

  assert.equal(compareSemver('1.2.0', '1.1.0'), 1);
  assert.equal(compareSemver('1.1.0', '1.1.0'), 0);
  assert.equal(compareSemver('v1.1.9', '1.2.0'), -1);
  assert.equal(compareSemver('2.0.0', '1.99.99'), 1);
});

test('OTA live bundle resolver validates Electron major and retires obsolete live overrides', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-ota-test-'));
  try {
    const verDir = path.join(dir, 'live-update', 'versions', '1.3.0', 'dist', 'main');
    fs.mkdirSync(verDir, { recursive: true });
    fs.writeFileSync(path.join(verDir, 'main.js'), '// live entry', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'live-update', 'active.json'),
      JSON.stringify({ version: '1.3.0', electronMajor: 35, sha256: 'abc', activatedAt: new Date().toISOString() }),
      'utf8'
    );

    // Compatible Electron major & newer version -> activates
    const active = resolveActiveLiveBundle(dir, '1.2.0', 35);
    assert.ok(active);
    assert.equal(active.version, '1.3.0');

    // Mismatched Electron major -> skipped safely
    assert.equal(resolveActiveLiveBundle(dir, '1.2.0', 36), null);

    // Newer binary installed (>= 1.3.0) -> retires and cleans up live-update folder
    assert.equal(resolveActiveLiveBundle(dir, '1.3.0', 35), null);
    assert.equal(fs.existsSync(path.join(dir, 'live-update')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('computeWin32PhysicalPoint maps mixed-DPI multi-monitor displays accurately without drift', () => {
  const displays = [
    {
      id: '1',
      index: 0,
      name: 'Primary 1440p @ 125%',
      width: 2048,
      height: 1152,
      scaleFactor: 1.25,
      x: 0,
      y: 0,
      physX: 0,
      physY: 0,
      physWidth: 2560,
      physHeight: 1440,
      isPrimary: true,
    },
    {
      id: '2',
      index: 1,
      name: 'Secondary 1080p Above @ 100%',
      width: 1920,
      height: 1080,
      scaleFactor: 1,
      x: 229,
      y: -1080,
      physX: 286,
      physY: -1080,
      physWidth: 1920,
      physHeight: 1080,
      isPrimary: false,
    },
  ];

  // Primary display corners map to exact physical pixels (0,0) and (2559,1439)
  assert.deepEqual(computeWin32PhysicalPoint({ displayIndex: 0, x: 0, y: 0 }, displays), { px: 0, py: 0 });
  assert.deepEqual(computeWin32PhysicalPoint({ displayIndex: 0, x: 1, y: 1 }, displays), { px: 2559, py: 1439 });
  assert.deepEqual(computeWin32PhysicalPoint({ displayIndex: 0, x: 0.5, y: 0.5 }, displays), { px: 1280, py: 720 });

  // Secondary display stacked above with negative Y maps to exact physical offset (286,-1080)..(2205,-1)
  assert.deepEqual(computeWin32PhysicalPoint({ displayIndex: 1, x: 0, y: 0 }, displays), { px: 286, py: -1080 });
  assert.deepEqual(computeWin32PhysicalPoint({ displayIndex: 1, x: 1, y: 1 }, displays), { px: 2205, py: -1 });

  // Fallback when physWidth/physHeight are absent still applies scaleFactor cleanly
  const fallbackOnly = [
    {
      id: '1',
      index: 0,
      name: 'Scaled Fallback',
      width: 1536,
      height: 864,
      scaleFactor: 1.25,
      x: 0,
      y: 0,
      isPrimary: true,
    },
  ];
  assert.deepEqual(computeWin32PhysicalPoint({ displayIndex: 0, x: 1, y: 1 }, fallbackOnly), { px: 1919, py: 1079 });
});

test('Win32InputBridge compiles C# Per-Monitor DPI v2 RunLoop and emits READY cleanly', async () => {
  if (process.platform !== 'win32') return;
  const bridge = new Win32InputBridge();
  const scriptPath = bridge.ensureHelperScriptPath();
  assert.ok(fs.existsSync(scriptPath));
  const content = fs.readFileSync(scriptPath, 'utf8');
  assert.ok(content.includes('SetProcessDpiAwarenessContext'));
  assert.ok(content.includes('[OpenDeskWin32]::RunLoop()'));

  // Spawn helper and confirm it compiles C# and reaches READY without error
  bridge.start();
  await new Promise<void>((resolve, reject) => {
    const deadline = Date.now() + 12_000;
    const check = () => {
      if ((bridge as unknown as { ready: boolean }).ready) {
        resolve();
        return;
      }
      if (Date.now() > deadline) {
        reject(new Error('Win32InputBridge did not reach READY within 12s'));
        return;
      }
      setTimeout(check, 50);
    };
    check();
  });
  bridge.stop();
});

test('OTA bootloader scrubs OPENDESK_LIVE_BOOTED so app.relaunch() never skips newer OTA bundles', () => {
  const mainSrc = fs.readFileSync(path.resolve('src/main/main.ts'), 'utf8');
  assert.ok(mainSrc.includes('delete process.env.OPENDESK_LIVE_BOOTED;'));
  assert.ok(mainSrc.includes('delete process.env.OPENDESK_LIVE_ROOT;'));
  assert.ok(mainSrc.includes('__OPENDESK_LIVE_BOOTED__'));
});

test('TargetFps persists independently from qualityPreset and DiagTelemetry uses non-blocking Bulk priority', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-fps-test-'));
  try {
    const store = new OpenDeskStore(dir);
    assert.equal(store.getSettings().targetFps, 'auto');
    assert.equal(store.getSettings().autoBitrate, true);
    store.updateSettings({ qualityPreset: 'best', targetFps: 60 });
    assert.equal(store.getSettings().qualityPreset, 'best');
    assert.equal(store.getSettings().targetFps, 60);
    store.updateSettings({ targetFps: 15 });
    assert.equal(store.getSettings().qualityPreset, 'best');
    assert.equal(store.getSettings().targetFps, 15);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  assert.equal(classifyMessagePriority(MessageType.DiagTelemetry), FramePriority.Bulk);
});

test('Win32KeyTracker self-heals stuck Win/Ctrl modifiers and matches KU/KK keyup cleanly', () => {
  const tracker = new Win32KeyTracker();

  // Simulate Mac -> Windows holding Cmd+Ctrl (swapped) and dropping both keyups after Space/desktop switch
  const d1 = tracker.process({
    kind: 'down',
    mode: 'translate',
    key: 'Meta',
    code: 'MetaLeft',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });
  assert.equal(d1.length, 1);
  assert.equal(d1[0].kind, 'kk');
  if (d1[0].kind === 'kk') assert.equal(d1[0].vk, 0xa2); // VK_LCONTROL

  const d2 = tracker.process({
    kind: 'down',
    mode: 'translate',
    key: 'Control',
    code: 'ControlLeft',
    ctrl: true,
    alt: false,
    shift: false,
    meta: true,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });
  assert.equal(d2.length, 1);
  if (d2[0].kind === 'kk') assert.equal(d2[0].vk, 0x5b); // VK_LWIN

  // Now user types normal 'a' with NO modifiers held (keyups for MetaLeft & ControlLeft were dropped)
  const typing = tracker.process({
    kind: 'down',
    mode: 'translate',
    key: 'a',
    code: 'KeyA',
    ctrl: false,
    alt: false,
    shift: false,
    meta: false,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });
  // Must release BOTH stuck VK_LWIN (0x5b) and VK_LCONTROL (0xa2) BEFORE typing 'a'
  const releasedVks = typing
    .filter((c): c is Extract<typeof c, { kind: 'kk' }> => c.kind === 'kk' && c.up)
    .map((c) => c.vk);
  assert.ok(releasedVks.includes(0x5b));
  assert.ok(releasedVks.includes(0xa2));
  const lastCmd = typing[typing.length - 1];
  assert.equal(lastCmd.kind, 'ku');
  if (lastCmd.kind === 'ku') {
    assert.equal(lastCmd.codeUnit, 'a'.charCodeAt(0));
    assert.equal(lastCmd.up, false);
  }

  // Test Cmd+C where user releases Cmd BEFORE releasing C (must still emit KK VK_C UP, not KU 'c' UP)
  tracker.process({
    kind: 'down',
    mode: 'translate',
    key: 'Meta',
    code: 'MetaLeft',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });
  const cDown = tracker.process({
    kind: 'down',
    mode: 'translate',
    key: 'c',
    code: 'KeyC',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });
  assert.ok(cDown.some((c) => c.kind === 'kk' && c.vk === 0x43 && !c.up));

  // Release MetaLeft first (swapped -> ControlLeft up)
  tracker.process({
    kind: 'up',
    mode: 'translate',
    key: 'Meta',
    code: 'MetaLeft',
    ctrl: false,
    alt: false,
    shift: false,
    meta: false,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });

  // Now release KeyC (meta is now false) — must emit KK VK_C UP, never mismatched KU UP
  const cUp = tracker.process({
    kind: 'up',
    mode: 'translate',
    key: 'c',
    code: 'KeyC',
    ctrl: false,
    alt: false,
    shift: false,
    meta: false,
    sourceOs: 'darwin',
    swapCmdCtrl: true,
  });
  assert.equal(cUp.length, 1);
  assert.equal(cUp[0].kind, 'kk');
  if (cUp[0].kind === 'kk') {
    assert.equal(cUp[0].vk, 0x43);
    assert.equal(cUp[0].up, true);
  }

  // releaseAll() flushes everything and emits OS-level release-all (RK)
  const flushed = tracker.releaseAll();
  assert.equal(flushed[flushed.length - 1].kind, 'release-all');
});

test('DiagFileLogger writes and tails structured diagnostic entries', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-diaglog-test-'));
  try {
    const logger = new DiagFileLogger(dir);
    logger.write('main', 'info', 'input', 'Win32Bridge READY elevated=True');
    logger.write('remote', 'error', 'input', 'SendInput sent=0 err=5 fg=Taskmgr');
    const tail = logger.readTail(10);
    assert.ok(tail.includes('[MAIN][INFO][input] Win32Bridge READY elevated=True'));
    assert.ok(tail.includes('[REMOTE][ERROR][input] SendInput sent=0 err=5 fg=Taskmgr'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('session-view modal guard ignores permanently mounted .modal-backdrop.hidden', () => {
  const src = fs.readFileSync(path.resolve('src/renderer/session-view.ts'), 'utf8');
  assert.ok(src.includes('.modal-backdrop:not(.hidden)'));
  assert.ok(!src.includes("querySelector('.modal-backdrop')"));
});

test('AnyDesk-style 1:1 key equivalence maps Cmd->Win and Control->Ctrl when swapCmdCtrl is false', () => {
  const cmdEv = translateKeyForWindows({
    kind: 'down',
    mode: 'translate',
    key: 'Meta',
    code: 'MetaLeft',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    swapCmdCtrl: false,
  });
  assert.equal(cmdEv.vk, 0x5b); // VK_LWIN

  const ctrlEv = translateKeyForWindows({
    kind: 'down',
    mode: 'translate',
    key: 'Control',
    code: 'ControlLeft',
    ctrl: true,
    alt: false,
    shift: false,
    meta: false,
    swapCmdCtrl: false,
  });
  assert.equal(ctrlEv.vk, 0xa2); // VK_LCONTROL

  const macCmdEv = translateKeyForMac({
    kind: 'down',
    mode: 'translate',
    key: 'Meta',
    code: 'MetaLeft',
    ctrl: false,
    alt: false,
    shift: false,
    meta: true,
    swapCmdCtrl: false,
  });
  assert.equal(macCmdEv.macKeyCode, 0x37); // kVK_Command
});

test('Upgraded configurable CodecMode values persist cleanly in OpenDeskStore', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-codec-test-'));
  try {
    const store = new OpenDeskStore(dir, 'codec-ws', 'CodecTest');
    for (const mode of ['h264-high', 'hevc', 'av1', 'h264', 'vp9', 'webp', 'auto'] as const) {
      store.updateSettings({ codecMode: mode });
      assert.equal(store.getSettings().codecMode, mode);
    }
    store.updateSettings({ codecMode: 'h264-high' });
    const reloaded = new OpenDeskStore(dir, 'codec-ws', 'CodecTest');
    assert.equal(reloaded.getSettings().codecMode, 'h264-high');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Auto Bitrate, Auto FPS, and Auto Codec adapt cleanly to network speed and respect manual locks', () => {
  assert.equal(classifyNetworkTier(15, false, 1024, false), 'excellent');
  assert.equal(classifyNetworkTier(60, false, 1024, false), 'good');
  assert.equal(classifyNetworkTier(120, false, 1024, false), 'moderate');
  assert.equal(classifyNetworkTier(210, false, 1024, false), 'constrained');
  assert.equal(classifyNetworkTier(25, true, 1024, false), 'constrained');

  let state = createInitialNetworkAdaptState('auto', 'auto', 1000);
  assert.equal(state.tier, 'good');
  assert.equal(state.effectiveFps, 30);
  assert.equal(state.effectiveCodec, 'h264-high');

  // 3 healthy probes at low RTT + cooldown upgrades to excellent -> 60 FPS, H.264 High, 100% bitrate
  let res = stepNetworkAdaptation(state, {
    nowMs: 4000,
    rttMs: 12,
    congested: false,
    socketQueueBytes: 0,
    droppedFrames: false,
    qualityPreset: 'best',
    targetFps: 'auto',
    codecMode: 'auto',
    autoBitrate: true,
  });
  state = res.nextState;
  res = stepNetworkAdaptation(state, {
    nowMs: 6000,
    rttMs: 14,
    congested: false,
    socketQueueBytes: 0,
    droppedFrames: false,
    qualityPreset: 'best',
    targetFps: 'auto',
    codecMode: 'auto',
    autoBitrate: true,
  });
  state = res.nextState;
  res = stepNetworkAdaptation(state, {
    nowMs: 9000,
    rttMs: 12,
    congested: false,
    socketQueueBytes: 0,
    droppedFrames: false,
    qualityPreset: 'best',
    targetFps: 'auto',
    codecMode: 'auto',
    autoBitrate: true,
  });
  state = res.nextState;
  assert.equal(state.tier, 'excellent');
  assert.equal(state.effectiveFps, 60);
  assert.equal(state.effectiveCodec, 'h264-high');
  assert.equal(state.bitrateFactor, 1.0);

  // Isolated frame drop at low RTT steps down 1 tier smoothly (not straight to 15 FPS) and adds backoff
  res = stepNetworkAdaptation(state, {
    nowMs: 12000,
    rttMs: 25,
    congested: false,
    socketQueueBytes: 120 * 1024,
    droppedFrames: true,
    qualityPreset: 'best',
    targetFps: 'auto',
    codecMode: 'auto',
    autoBitrate: true,
  });
  state = res.nextState;
  assert.equal(state.tier, 'good');
  assert.equal(state.effectiveFps, 30);
  assert.equal(state.effectiveCodec, 'h264-high');
  assert.equal(state.congestionBackoffCount, 1);

  // With backoff active, 3 healthy probes after only 7s must NOT re-probe too early (14s backoff cooldown)
  for (const t of [15000, 17000, 19000]) {
    res = stepNetworkAdaptation(state, {
      nowMs: t,
      rttMs: 20,
      congested: false,
      socketQueueBytes: 0,
      droppedFrames: false,
      qualityPreset: 'best',
      targetFps: 'auto',
      codecMode: 'auto',
      autoBitrate: true,
    });
    state = res.nextState;
  }
  assert.equal(state.tier, 'good');

  // Acute high-RTT / deep-queue stall drops straight to constrained -> 15 FPS, HW HEVC, low drain floor
  res = stepNetworkAdaptation(state, {
    nowMs: 23000,
    rttMs: 250,
    congested: true,
    socketQueueBytes: 600 * 1024,
    droppedFrames: true,
    qualityPreset: 'best',
    targetFps: 'auto',
    codecMode: 'auto',
    autoBitrate: true,
  });
  state = res.nextState;
  assert.equal(state.tier, 'constrained');
  assert.equal(state.effectiveFps, 15);
  assert.equal(state.effectiveCodec, 'hevc');
  assert.equal(state.bitrateFactor, 0.2);

  // Severe TCP stall (RTT >= 500 ms) squeezes bitrate even further so TCP send buffers drain
  res = stepNetworkAdaptation(state, {
    nowMs: 25000,
    rttMs: 850,
    congested: true,
    socketQueueBytes: 600 * 1024,
    droppedFrames: true,
    qualityPreset: 'best',
    targetFps: 'auto',
    codecMode: 'auto',
    autoBitrate: true,
  });
  assert.equal(res.nextState.tier, 'constrained');
  assert.equal(res.nextState.bitrateFactor, 0.14);

  // Explicit manual overrides (fixed 60 FPS, AV1 codec, autoBitrate off) must never be overridden
  res = stepNetworkAdaptation(state, {
    nowMs: 27000,
    rttMs: 260,
    congested: true,
    socketQueueBytes: 600 * 1024,
    droppedFrames: true,
    qualityPreset: 'best',
    targetFps: 60,
    codecMode: 'av1',
    autoBitrate: false,
  });
  assert.equal(res.nextState.effectiveFps, 60);
  assert.equal(res.nextState.effectiveCodec, 'av1');
  assert.equal(res.nextState.bitrateFactor, 1.0);
});

test('Network adaptation holds excellent tier across normal Tailscale RTT jitter (30-55 ms) without flapping', () => {
  let state = createInitialNetworkAdaptState(30, 'hevc', 1000);
  // Upgrade to excellent at 30 ms
  for (const t of [4000, 6000, 9000]) {
    state = stepNetworkAdaptation(state, {
      nowMs: t,
      rttMs: 30,
      congested: false,
      socketQueueBytes: 0,
      droppedFrames: false,
      qualityPreset: 'best',
      targetFps: 30,
      codecMode: 'hevc',
      autoBitrate: true,
    }).nextState;
  }
  assert.equal(state.tier, 'excellent');

  // Normal Tailscale WAN/Wi-Fi jitter (38..58 ms) must NOT demote excellent -> good
  for (const [t, rtt] of [
    [14000, 42],
    [16000, 54],
    [18000, 58],
    [20000, 48],
  ]) {
    const res = stepNetworkAdaptation(state, {
      nowMs: t,
      rttMs: rtt,
      congested: false,
      socketQueueBytes: 1024,
      droppedFrames: false,
      qualityPreset: 'best',
      targetFps: 30,
      codecMode: 'hevc',
      autoBitrate: true,
    });
    state = res.nextState;
    assert.equal(state.tier, 'excellent');
    assert.equal(res.bitrateChanged, false);
  }
});

test('PrioritySocketWriter suppresses undecodable post-drop deltas until keyframe and supports TCP stall pause', () => {
  const chunks: Buffer[] = [];
  let allowWrite = false;
  let drainListener: (() => void) | null = null;
  const fakeSocket = new PassThrough();
  fakeSocket.write = ((chunk: Buffer) => {
    chunks.push(Buffer.from(chunk));
    return allowWrite;
  }) as unknown as typeof fakeSocket.write;
  fakeSocket.once = ((ev: string, fn: () => void) => {
    if (ev === 'drain') drainListener = fn;
    return fakeSocket;
  }) as unknown as typeof fakeSocket.once;

  let dropCallbacks = 0;
  const writer = new PrioritySocketWriter(fakeSocket, {
    maxQueuedVideoFrames: 1,
    onVideoFrameDropped: () => {
      dropCallbacks += 1;
    },
  });

  // Trigger backpressure with first packet, queue 1 delta, then drop delta #2
  writer.enqueue(MessageType.Ping, { ts: 1 });
  writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 1, keyframe: false });
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 2, keyframe: false }), false);
  assert.equal(dropCallbacks, 1);

  // Even after socket drains, subsequent delta #3 for display 0 MUST be discarded until a keyframe arrives
  allowWrite = true;
  if (drainListener) (drainListener as () => void)();
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 3, keyframe: false }), false);
  assert.equal(dropCallbacks, 1); // no redundant drop callback spam

  // Keyframe #4 clears the gate, then delta #5 flows normally
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 4, keyframe: true }), true);
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 5, keyframe: false }), true);

  // Pausing video during a TCP RTT stall rejects both deltas AND keyframes, while Ping still flows
  writer.setVideoPaused(true);
  assert.equal(writer.isVideoPaused(), true);
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 6, keyframe: true }), false);
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 7, keyframe: false }), false);
  assert.equal(writer.enqueue(MessageType.Ping, { ts: 2 }), true);

  // Resuming video requires a keyframe first (post-stall delta #8 rejected, keyframe #9 accepted)
  writer.setVideoPaused(false);
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 8, keyframe: false }), false);
  assert.equal(writer.enqueue(MessageType.ScreenFrame, { displayIndex: 0, seq: 9, keyframe: true }), true);

  const decoder = new FrameDecoder();
  const frames = [];
  for (const c of chunks) frames.push(...decoder.push(c));
  const videoSeqs = frames.filter((f) => f.type === MessageType.ScreenFrame).map((f) => f.meta.seq);
  assert.deepEqual(videoSeqs, [1, 4, 5, 9]);
  assert.equal(frames.filter((f) => f.type === MessageType.Ping).length, 2);
});

test('AudioJitterBuffer absorbs bursty TCP jitter with zero underruns and click-free ramps', () => {
  const sr = 48000;
  const chunkFrames = 960; // 20ms
  const quantum = 128;
  const jb = new AudioJitterBuffer({ sampleRate: sr, baseTargetMs: 85, maxTargetMs: 170 });

  const makeTone = (val: number) => {
    const l = new Float32Array(chunkFrames).fill(val);
    const r = new Float32Array(chunkFrames).fill(-val);
    return { l, r };
  };

  // While priming (<85ms), output stays silent without reporting underruns
  const outL = new Float32Array(quantum);
  const outR = new Float32Array(quantum);
  for (let i = 0; i < 4; i++) {
    const { l, r } = makeTone(0.5);
    jb.push(l, r);
    jb.pull(outL, outR);
  }
  assert.equal(jb.getStats().priming, true);
  assert.equal(jb.getStats().underrunCount, 0);

  // Pushing 5th 20ms chunk crosses 85ms target -> playback starts smoothly with fade-in
  const fifth = makeTone(0.5);
  jb.push(fifth.l, fifth.r);
  jb.pull(outL, outR);
  assert.equal(jb.getStats().priming, false);
  assert.ok(outL[0] < 0.05 && outL[quantum - 1] > outL[0], 'expected smooth fade-in on playback start');

  // Simulate realistic bursty TCP arrival: 60ms of playback (22 quanta) followed by 3 back-to-back 20ms packets
  for (let cycle = 0; cycle < 20; cycle++) {
    for (let q = 0; q < 22; q++) {
      jb.pull(outL, outR);
    }
    for (let p = 0; p < 3; p++) {
      const t = makeTone(0.5);
      jb.push(t.l, t.r);
    }
  }
  assert.equal(jb.getStats().underrunCount, 0, '60ms TCP burst jitter must not cause audio underruns');

  // Drain buffer completely to simulate a severe stall -> click-free ramp down + adaptive cushion widening
  while (!jb.getStats().priming) {
    jb.pull(outL, outR);
  }
  assert.equal(jb.getStats().underrunCount, 1);
  assert.ok(jb.getStats().targetMs > 85, 'underrun must adaptively widen jitter cushion');

  // Push huge backlog (500ms with zero pulls) -> overflow trim keeps latency strictly bounded <= maxBufferMs (380ms)
  for (let i = 0; i < 25; i++) {
    const t = makeTone(0.25);
    jb.push(t.l, t.r);
  }
  assert.ok(jb.getStats().overflowTrimCount >= 1);
  assert.ok(jb.getStats().bufferedMs <= 380, 'overflow trim must keep latency bounded');

  // Verify gentle catch-up activates when above highWater and drains smoothly without underruns
  jb.pull(outL, outR);
  assert.equal(jb.getStats().catchingUp, true, 'expected gentle 1.03x catch-up when buffer exceeds high-water');

  // Worklet source string contains the registered processor name
  assert.match(buildAudioPlaybackWorkletSource(), /opendesk-audio-playback/);
});

test('AudioSilenceGate preserves soft endings via hangover tail before gating true silence', () => {
  const gate = new AudioSilenceGate(0.00015, 3);
  const loud = new Float32Array(960).fill(0.1);
  const silent = new Float32Array(960).fill(0);

  // Pure silence before any audio -> gated
  assert.equal(gate.shouldTransmit(silent, silent), false);

  // Active sound opens gate
  assert.equal(gate.shouldTransmit(loud, loud), true);

  // Next 3 quiet chunks stay open (hangover tail)
  assert.equal(gate.shouldTransmit(silent, silent), true);
  assert.equal(gate.shouldTransmit(silent, silent), true);
  assert.equal(gate.shouldTransmit(silent, silent), true);

  // 4th consecutive silent chunk closes gate cleanly
  assert.equal(gate.shouldTransmit(silent, silent), false);
});

test('OTA staging survives Windows Defender EPERM rename locks via retry and copy fallback', async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-ota-stage-test-'));
  try {
    // 1) Transient EPERM (2 failed renames, 3rd succeeds)
    const stage1 = path.join(base, '1.2.16.tmp-1');
    const final1 = path.join(base, '1.2.16-retry');
    fs.mkdirSync(path.join(stage1, 'dist', 'main'), { recursive: true });
    fs.writeFileSync(path.join(stage1, 'dist', 'main', 'main.js'), 'ok-retry');

    let attempts1 = 0;
    await stageDirectoryAtomically(stage1, final1, {
      maxRetries: 5,
      sleepMsFn: async () => {},
      renameFn: (src, dst) => {
        attempts1++;
        if (attempts1 <= 2) {
          const err = new Error(`EPERM: operation not permitted, rename '${src}' -> '${dst}'`) as NodeJS.ErrnoException;
          err.code = 'EPERM';
          throw err;
        }
        fs.renameSync(src, dst);
      },
    });
    assert.equal(attempts1, 3);
    assert.equal(fs.readFileSync(path.join(final1, 'dist', 'main', 'main.js'), 'utf8'), 'ok-retry');
    assert.equal(fs.existsSync(stage1), false);

    // 2) Persistent EPERM on rename -> falls back to recursive copy and succeeds even if cleanup throws EPERM
    const stage2 = path.join(base, '1.2.16.tmp-2');
    const final2 = path.join(base, '1.2.16-copy');
    fs.mkdirSync(path.join(stage2, 'dist', 'main'), { recursive: true });
    fs.writeFileSync(path.join(stage2, 'dist', 'main', 'main.js'), 'ok-copy');

    let attempts2 = 0;
    await stageDirectoryAtomically(stage2, final2, {
      maxRetries: 3,
      sleepMsFn: async () => {},
      renameFn: (src, dst) => {
        attempts2++;
        const err = new Error(`EPERM: operation not permitted, rename '${src}' -> '${dst}'`) as NodeJS.ErrnoException;
        err.code = 'EPERM';
        throw err;
      },
      rmFn: (target) => {
        if (target === stage2) {
          const err = new Error(`EPERM: locked cleanup ${target}`) as NodeJS.ErrnoException;
          err.code = 'EPERM';
          throw err;
        }
        fs.rmSync(target, { recursive: true, force: true });
      },
    });
    assert.equal(attempts2, 4); // initial + 3 retries
    assert.equal(fs.readFileSync(path.join(final2, 'dist', 'main', 'main.js'), 'utf8'), 'ok-copy');

    // 3) writeFileAtomically survives persistent EPERM on rename by falling back to direct write
    const pointerPath = path.join(base, 'active.json');
    await writeFileAtomically(pointerPath, '{"version":"1.2.16"}', {
      maxRetries: 2,
      sleepMsFn: async () => {},
      renameFn: (src, dst) => {
        const err = new Error(`EPERM: rename '${src}' -> '${dst}'`) as NodeJS.ErrnoException;
        err.code = 'EPERM';
        throw err;
      },
    });
    assert.equal(fs.readFileSync(pointerPath, 'utf8'), '{"version":"1.2.16"}');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('targetBitrateKbps, transportPreference normalization, bitrate resolution, and store persistence', () => {
  assert.equal(normalizeTargetBitrateKbps('auto'), 'auto');
  assert.equal(normalizeTargetBitrateKbps(undefined), 'auto');
  assert.equal(normalizeTargetBitrateKbps(3500), 3500);
  assert.equal(normalizeTargetBitrateKbps('10000'), 10000);
  assert.equal(normalizeTargetBitrateKbps(9999), 'auto');

  assert.equal(normalizeTransportPreference('auto'), 'auto');
  assert.equal(normalizeTransportPreference('udp-p2p'), 'udp-p2p');
  assert.equal(normalizeTransportPreference('tcp'), 'tcp');
  assert.equal(normalizeTransportPreference('invalid'), 'auto');

  assert.equal(formatBitrateKbps(0), '-- kbps');
  assert.equal(formatBitrateKbps(840), '840 kbps');
  assert.equal(formatBitrateKbps(3500), '3.5 Mbps');
  assert.equal(formatTransportModeLabel('udp-p2p'), 'UDP P2P');
  assert.equal(formatTransportModeLabel('tcp'), 'TCP');

  // Fixed manual bitrate overrides preset and adaptive factor
  assert.equal(resolveTargetBitrateBps('fast', 6000, true, 0.25), 6_000_000);
  assert.equal(resolveTargetBitrateBps('best', 1000, true, 1.0), 1_000_000);

  // Auto bitrate scales preset by adaptive factor with floor
  assert.equal(resolveTargetBitrateBps('best', 'auto', true, 0.5), 3_000_000);
  assert.equal(resolveTargetBitrateBps('balanced', 'auto', false, 0.25), 2_500_000);

  // Store defaults and persistence
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-transport-pref-'));
  try {
    const store1 = new OpenDeskStore(dir);
    assert.equal(store1.getSettings().targetBitrateKbps, 'auto');
    assert.equal(store1.getSettings().transportPreference, 'auto');

    store1.updateSettings({ targetBitrateKbps: 6000, transportPreference: 'udp-p2p' });

    const store2 = new OpenDeskStore(dir);
    assert.equal(store2.getSettings().targetBitrateKbps, 6000);
    assert.equal(store2.getSettings().transportPreference, 'udp-p2p');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});





