import crypto from 'node:crypto';
import os from 'node:os';
import { IdentityData } from './types';

// --- Minimal ASN.1 DER encoder for pure-Node self-signed X.509 v3 TLS certificates ---
// Eliminates any dependency on an external `openssl` CLI binary on Windows or macOS.

function derLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(buf: Buffer): Buffer {
  let clean = buf;
  while (clean.length > 1 && clean[0] === 0x00 && (clean[1] & 0x80) === 0) {
    clean = clean.subarray(1);
  }
  if (clean[0] & 0x80) {
    clean = Buffer.concat([Buffer.from([0x00]), clean]);
  }
  return derTag(0x02, clean);
}

function derSmallInt(value: number): Buffer {
  const bytes: number[] = [];
  let v = value;
  if (v === 0) return derInteger(Buffer.from([0]));
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return derInteger(Buffer.from(bytes));
}

function derBitString(content: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), content]));
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  const out: number[] = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const encoded: number[] = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derGeneralizedTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, '0');
  const yyyy = String(date.getUTCFullYear()).padStart(4, '0');
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x18, Buffer.from(`${yyyy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derName(cn: string): Buffer {
  const attr = derSequence([derOid('2.5.4.3'), derUtf8String(cn)]);
  return derSequence([derSet([attr])]);
}

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * Generates an RSA-2048 self-signed X.509 v3 TLS certificate using Node's native crypto module.
 * Compatible with TLS 1.3 and TLS 1.2 on all platforms without requiring OpenSSL binaries.
 */
export function generateSelfSignedTlsCert(commonName: string): { certPem: string; keyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 0x01;

  // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
  const sigAlg = derSequence([derOid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00])]);

  const now = new Date();
  const notBefore = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  const notAfter = new Date(now.getTime() + 10 * 365 * 24 * 60 * 60 * 1000);

  const validity = derSequence([
    notBefore.getUTCFullYear() >= 2050 ? derGeneralizedTime(notBefore) : derUtcTime(notBefore),
    notAfter.getUTCFullYear() >= 2050 ? derGeneralizedTime(notAfter) : derUtcTime(notAfter),
  ]);

  const subject = derName(commonName);
  const version = derTag(0xa0, derSmallInt(2)); // v3

  const tbsCertificate = derSequence([
    version,
    derInteger(serial),
    sigAlg,
    subject,
    validity,
    subject,
    publicKey,
  ]);

  const signer = crypto.createSign('RSA-SHA256');
  signer.update(tbsCertificate);
  signer.end();
  const signature = signer.sign(privateKey);

  const fullCert = derSequence([tbsCertificate, sigAlg, derBitString(signature)]);
  return {
    certPem: toPem('CERTIFICATE', fullCert),
    keyPem: privateKey,
  };
}

/**
 * Computes a colon-separated SHA-256 fingerprint of an Ed25519 SPKI public key PEM.
 */
export function computePublicKeyFingerprint(publicKeyPem: string): string {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const der = keyObj.export({ type: 'spki', format: 'der' });
  const hash = crypto.createHash('sha256').update(der).digest('hex').toUpperCase();
  return hash.match(/.{1,2}/g)?.join(':') ?? hash;
}

/**
 * Deterministically derives a 9-digit OpenDesk numeric ID from an Ed25519 public key.
 * Range: 100000000 .. 999999999.
 */
export function deriveNumericId(publicKeyPem: string): string {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const der = keyObj.export({ type: 'spki', format: 'der' });
  const digest = crypto.createHash('sha256').update(der).digest();
  const num = digest.readUInt32BE(0);
  const nineDigit = 100_000_000 + (num % 900_000_000);
  return String(nineDigit);
}

export function formatNumericId(id: string): string {
  const clean = id.replace(/\D/g, '');
  if (clean.length === 9) {
    return `${clean.slice(0, 3)} ${clean.slice(3, 6)} ${clean.slice(6, 9)}`;
  }
  return id;
}

export function generateIdentity(workspaceId = 'default'): IdentityData {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const numericId = deriveNumericId(publicKey);
  const fingerprint = computePublicKeyFingerprint(publicKey);
  const safeHost = os.hostname().toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 24) || 'device';
  const alias = `${safeHost}@local`;
  const { certPem, keyPem } = generateSelfSignedTlsCert(`opendesk-${numericId}`);

  return {
    workspaceId,
    numericId,
    alias,
    ed25519PublicKeyPem: publicKey,
    ed25519PrivateKeyPem: privateKey,
    tlsCertPem: certPem,
    tlsKeyPem: keyPem,
    fingerprint,
    createdAt: new Date().toISOString(),
  };
}

export function signChallenge(privateKeyPem: string, challenge: Buffer): string {
  const signature = crypto.sign(null, challenge, privateKeyPem);
  return signature.toString('base64');
}

export function verifyChallenge(publicKeyPem: string, challenge: Buffer, signatureBase64: string): boolean {
  try {
    const sig = Buffer.from(signatureBase64, 'base64');
    return crypto.verify(null, challenge, publicKeyPem, sig);
  } catch {
    return false;
  }
}

// --- Password Hashing (scrypt, salted, timing-safe) ---

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const [, salt, hexHash] = parts;
  const derived = crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(hexHash, 'hex');
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

// --- RFC 6238 TOTP (Pure TypeScript, Zero External Server or Dependencies) ---

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(str: string): Buffer {
  const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret(numBytes = 20): string {
  return base32Encode(crypto.randomBytes(numBytes));
}

export function computeTotpCode(secretBase32: string, timestampMs = Date.now(), stepSec = 30, digits = 6): string {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

export function verifyTotpCode(
  secretBase32: string,
  code: string,
  windowSteps = 1,
  timestampMs = Date.now(),
  stepSec = 30
): boolean {
  const cleaned = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(cleaned)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = computeTotpCode(secretBase32, timestampMs + delta * stepSec * 1000, stepSec, 6);
    if (crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(cleaned))) {
      return true;
    }
  }
  return false;
}

export function buildTotpUri(secretBase32: string, accountName: string, issuer = 'OpenDesk'): string {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}
