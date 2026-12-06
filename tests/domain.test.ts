import test from 'node:test';
import assert from 'node:assert/strict';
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
import { evaluateAcl } from '../src/domain/security';
import { translateKeyForMac, translateKeyForWindows } from '../src/domain/keymap';
import { buildMagicPacket } from '../src/domain/wol';
import { parseCliArgs, parseOpenDeskTarget } from '../src/domain/uri';
import { parseTailscaleStatusJson } from '../src/transport/tailscale-discovery';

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
