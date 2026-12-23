import net from 'node:net';
import tls from 'node:tls';
import dgram from 'node:dgram';
import fs from 'node:fs';
import crypto from 'node:crypto';

interface RegisteredHost {
  numericId: string;
  alias: string;
  publicKeyPem: string;
  controlSocket: net.Socket;
  registeredAt: number;
}

interface PendingPair {
  token: string;
  controllerSocket: net.Socket;
  timer: NodeJS.Timeout;
}

interface UdpPeerEndpoint {
  ip: string;
  port: number;
  ts: number;
}

interface UdpPunchRoom {
  host?: UdpPeerEndpoint;
  controller?: UdpPeerEndpoint;
  updatedAt: number;
}

export interface RelayServerOptions {
  host?: string;
  port?: number;
  sharedSecret?: string;
  tlsCertPem?: string;
  tlsKeyPem?: string;
  tlsCertPath?: string;
  tlsKeyPath?: string;
  udpEnabled?: boolean;
  udpPort?: number;
}

function deriveNumericIdFromPem(publicKeyPem: string): string | null {
  try {
    const keyObj = crypto.createPublicKey(publicKeyPem);
    if (keyObj.asymmetricKeyType !== 'ed25519') return null;
    const der = keyObj.export({ type: 'spki', format: 'der' });
    const digest = crypto.createHash('sha256').update(der).digest();
    const num = digest.readUInt32BE(0);
    return String(100_000_000 + (num % 900_000_000));
  } catch {
    return null;
  }
}

function verifySecretTimingSafe(expected: string, provided: unknown): boolean {
  if (!expected) return true;
  if (typeof provided !== 'string') return false;
  const a = crypto.createHash('sha256').update(expected, 'utf8').digest();
  const b = crypto.createHash('sha256').update(provided, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * OpenDesk Zero-Trust Self-Hosted Rendezvous & Relay Server.
 *
 * Security model:
 * - Supports optional outer TLS (`tlsCertPem`/`tlsKeyPem` or `OPENDESK_RELAY_TLS_CERT`/`OPENDESK_RELAY_TLS_KEY`)
 *   so relay secrets and routing metadata are never exposed in plaintext.
 * - Requires Ed25519 challenge-response proof of key ownership before registering a numeric ID or alias,
 *   preventing unauthorized ID/alias hijacking or DoS kicks.
 * - Once paired, pipes raw TCP bytes blindly between Controller and Host.
 * - Controller and Host immediately perform End-to-End TLS 1.3 + Ed25519 key verification
 *   through the piped tunnel, so this relay CANNOT inspect or tamper with session traffic.
 */
export class OpenDeskRelayServer {
  private readonly host: string;
  private readonly port: number;
  private readonly sharedSecret: string;
  private readonly tlsCertPem: string | null;
  private readonly tlsKeyPem: string | null;
  private readonly udpEnabled: boolean;
  private readonly requestedUdpPort?: number;
  private server: net.Server | tls.Server | null = null;
  private udpSocket: dgram.Socket | null = null;
  private boundUdpPort: number | null = null;
  private udpCleanupTimer: NodeJS.Timeout | null = null;
  private udpPunchRooms = new Map<string, UdpPunchRoom>();
  private hostsById = new Map<string, RegisteredHost>();
  private aliasToId = new Map<string, string>();
  private pendingPairs = new Map<string, PendingPair>();
  private activeSockets = new Set<net.Socket>();

  constructor(options: RelayServerOptions = {}) {
    this.host = options.host ?? process.env.OPENDESK_RELAY_HOST ?? '0.0.0.0';
    this.port = options.port ?? Number(process.env.OPENDESK_RELAY_PORT || 47691);
    this.sharedSecret = options.sharedSecret ?? process.env.OPENDESK_RELAY_SECRET ?? '';
    this.udpEnabled = options.udpEnabled ?? process.env.OPENDESK_RELAY_UDP !== '0';
    this.requestedUdpPort = options.udpPort;

    const certPath = options.tlsCertPath ?? process.env.OPENDESK_RELAY_TLS_CERT ?? '';
    const keyPath = options.tlsKeyPath ?? process.env.OPENDESK_RELAY_TLS_KEY ?? '';
    this.tlsCertPem = options.tlsCertPem ?? (certPath ? fs.readFileSync(certPath, 'utf8') : null);
    this.tlsKeyPem = options.tlsKeyPem ?? (keyPath ? fs.readFileSync(keyPath, 'utf8') : null);
  }

  isTlsEnabled(): boolean {
    return Boolean(this.tlsCertPem && this.tlsKeyPem);
  }

  getTlsCertSha256(): string | null {
    if (!this.tlsCertPem) return null;
    try {
      const x509 = new crypto.X509Certificate(this.tlsCertPem);
      return x509.fingerprint256;
    } catch {
      return null;
    }
  }

  getUdpPort(): number | null {
    return this.boundUdpPort;
  }

  async start(): Promise<number> {
    const boundPort = await new Promise<number>((resolve, reject) => {
      if (this.tlsCertPem && this.tlsKeyPem) {
        this.server = tls.createServer(
          {
            cert: this.tlsCertPem,
            key: this.tlsKeyPem,
            minVersion: 'TLSv1.2',
          },
          (socket) => this.handleConnection(socket)
        );
      } else {
        this.server = net.createServer((socket) => this.handleConnection(socket));
      }
      this.server.on('error', reject);
      this.server.listen(this.port, this.host, () => {
        const addr = this.server?.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : this.port;
        resolve(actualPort);
      });
    });

    if (this.udpEnabled) {
      await this.startUdpRendezvous(this.requestedUdpPort ?? boundPort);
    }

    return boundPort;
  }

  private async startUdpRendezvous(targetPort: number): Promise<void> {
    const bindPort = (port: number) =>
      new Promise<number>((resolve, reject) => {
        const sock = dgram.createSocket('udp4');
        const onErr = (err: Error) => {
          sock.close();
          reject(err);
        };
        sock.once('error', onErr);
        sock.bind(port, this.host, () => {
          sock.off('error', onErr);
          sock.on('error', () => {
            // swallow transient ICMP errors
          });
          sock.on('message', (msg, rinfo) => this.handleUdpPacket(msg, rinfo));
          this.udpSocket = sock;
          resolve(sock.address().port);
        });
      });

    try {
      this.boundUdpPort = await bindPort(targetPort);
    } catch {
      try {
        this.boundUdpPort = await bindPort(0);
      } catch {
        this.boundUdpPort = null;
      }
    }

    if (this.udpSocket) {
      this.udpCleanupTimer = setInterval(() => {
        const cutoff = Date.now() - 30_000;
        for (const [token, room] of this.udpPunchRooms.entries()) {
          if (room.updatedAt < cutoff) {
            this.udpPunchRooms.delete(token);
          }
        }
      }, 15_000);
      this.udpCleanupTimer.unref();
    }
  }

  private sendUdpJson(payload: object, port: number, address: string): void {
    if (!this.udpSocket) return;
    const buf = Buffer.from(JSON.stringify(payload), 'utf8');
    this.udpSocket.send(buf, port, address);
  }

  private handleUdpPacket(msg: Buffer, rinfo: dgram.RemoteInfo): void {
    if (msg.length === 0 || msg.length > 2048) return;
    let data: Record<string, unknown>;
    try {
      data = JSON.parse(msg.toString('utf8')) as Record<string, unknown>;
    } catch {
      return;
    }

    if (!verifySecretTimingSafe(this.sharedSecret, data.secret)) {
      return;
    }

    const op = String(data.op || '');
    if (op === 'stun-query') {
      this.sendUdpJson(
        {
          op: 'stun-reply',
          nonce: typeof data.nonce === 'string' ? data.nonce : '',
          publicIp: rinfo.address,
          publicPort: rinfo.port,
        },
        rinfo.port,
        rinfo.address
      );
      return;
    }

    if (op === 'stun') {
      const token = typeof data.token === 'string' ? data.token.trim() : '';
      const role = data.role === 'host' ? 'host' : data.role === 'controller' ? 'controller' : null;
      if (!token || token.length > 128 || !role) return;

      const now = Date.now();
      const room: UdpPunchRoom = this.udpPunchRooms.get(token) ?? { updatedAt: now };
      room[role] = { ip: rinfo.address, port: rinfo.port, ts: now };
      room.updatedAt = now;
      this.udpPunchRooms.set(token, room);

      this.sendUdpJson(
        {
          op: 'stun-ack',
          token,
          publicIp: rinfo.address,
          publicPort: rinfo.port,
        },
        rinfo.port,
        rinfo.address
      );

      if (room.host && room.controller) {
        this.sendUdpJson(
          {
            op: 'peer-endpoint',
            token,
            peerRole: 'controller',
            ip: room.controller.ip,
            port: room.controller.port,
          },
          room.host.port,
          room.host.ip
        );
        this.sendUdpJson(
          {
            op: 'peer-endpoint',
            token,
            peerRole: 'host',
            ip: room.host.ip,
            port: room.host.port,
          },
          room.controller.port,
          room.controller.ip
        );
      }
    }
  }

  async stop(): Promise<void> {
    if (this.udpCleanupTimer) {
      clearInterval(this.udpCleanupTimer);
      this.udpCleanupTimer = null;
    }
    if (this.udpSocket) {
      const sock = this.udpSocket;
      this.udpSocket = null;
      this.boundUdpPort = null;
      await new Promise<void>((resolve) => sock.close(() => resolve()));
    }
    this.udpPunchRooms.clear();
    for (const host of this.hostsById.values()) {
      host.controlSocket.destroy();
    }
    this.hostsById.clear();
    this.aliasToId.clear();
    for (const pending of this.pendingPairs.values()) {
      clearTimeout(pending.timer);
      pending.controllerSocket.destroy();
    }
    this.pendingPairs.clear();
    for (const sock of this.activeSockets) {
      sock.destroy();
    }
    this.activeSockets.clear();
    await new Promise<void>((resolve) => {
      if (!this.server) return resolve();
      this.server.close(() => resolve());
      this.server = null;
    });
  }

  getStats(): { registeredHosts: number; pendingPairs: number; tls: boolean; udpPort: number | null; certSha256: string | null } {
    return {
      registeredHosts: this.hostsById.size,
      pendingPairs: this.pendingPairs.size,
      tls: this.isTlsEnabled(),
      udpPort: this.boundUdpPort,
      certSha256: this.getTlsCertSha256(),
    };
  }

  private handleConnection(socket: net.Socket): void {
    this.activeSockets.add(socket);
    socket.once('close', () => this.activeSockets.delete(socket));
    socket.setNoDelay(true);
    let buffer: Buffer = Buffer.alloc(0);

    const onData = (chunk: Buffer) => {
      buffer = buffer.length > 0 ? Buffer.concat([buffer, chunk]) : chunk;
      const nlIndex = buffer.indexOf(0x0a);
      if (nlIndex === -1) {
        if (buffer.length > 16384) {
          socket.destroy();
        }
        return;
      }

      const line = buffer.subarray(0, nlIndex).toString('utf8').trim();
      const remainder = buffer.subarray(nlIndex + 1);
      socket.off('data', onData);

      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(line) as Record<string, unknown>;
      } catch {
        socket.end(JSON.stringify({ ok: false, error: 'Invalid JSON handshake' }) + '\n');
        return;
      }

      if (!verifySecretTimingSafe(this.sharedSecret, msg.secret)) {
        socket.end(JSON.stringify({ ok: false, error: 'Invalid relay secret' }) + '\n');
        return;
      }

      const op = String(msg.op || '');
      if (op === 'register') {
        this.handleRegister(socket, msg, remainder);
      } else if (op === 'dial') {
        this.handleDial(socket, msg);
      } else if (op === 'accept') {
        this.handleAccept(socket, msg, remainder);
      } else if (op === 'status') {
        socket.end(JSON.stringify({ ok: true, stats: this.getStats() }) + '\n');
      } else {
        socket.end(JSON.stringify({ ok: false, error: `Unknown op: ${op}` }) + '\n');
      }
    };

    socket.on('data', onData);
    socket.on('error', () => {
      // swallow connection reset noise
    });
  }

  private handleRegister(socket: net.Socket, msg: Record<string, unknown>, initialRemainder: Buffer): void {
    const numericId = String(msg.numericId || '').replace(/\D/g, '');
    const alias = String(msg.alias || '').trim().toLowerCase();
    const publicKeyPem = typeof msg.publicKeyPem === 'string' ? msg.publicKeyPem : '';

    if (!numericId || !publicKeyPem) {
      socket.end(JSON.stringify({ ok: false, error: 'numericId and Ed25519 publicKeyPem required' }) + '\n');
      return;
    }

    const derivedId = deriveNumericIdFromPem(publicKeyPem);
    if (!derivedId || derivedId !== numericId) {
      socket.end(JSON.stringify({ ok: false, error: 'numericId does not match Ed25519 publicKeyPem' }) + '\n');
      return;
    }

    // Prevent alias hijacking by a different identity
    if (alias) {
      const existingOwner = this.aliasToId.get(alias);
      if (existingOwner && existingOwner !== numericId && this.hostsById.has(existingOwner)) {
        socket.end(JSON.stringify({ ok: false, error: `Alias "${alias}" is already registered by another peer` }) + '\n');
        return;
      }
    }

    // Issue random challenge nonce to prove ownership of Ed25519 private key before modifying host table
    const nonce = crypto.randomBytes(32);
    const challengeBase64 = nonce.toString('base64');
    socket.write(JSON.stringify({ ok: true, challenge: challengeBase64 }) + '\n');

    let verifyBuf: Buffer = initialRemainder.length > 0 ? Buffer.from(initialRemainder) : Buffer.alloc(0);
    const timeout = setTimeout(() => {
      socket.off('data', onVerifyData);
      if (!socket.destroyed) {
        socket.end(JSON.stringify({ ok: false, error: 'Timed out waiting for Ed25519 registration proof' }) + '\n');
      }
    }, 10_000);

    const onVerifyData = (chunk: Buffer) => {
      verifyBuf = verifyBuf.length > 0 ? Buffer.concat([verifyBuf, chunk]) : chunk;
      const nlIdx = verifyBuf.indexOf(0x0a);
      if (nlIdx === -1) {
        if (verifyBuf.length > 8192) {
          clearTimeout(timeout);
          socket.off('data', onVerifyData);
          socket.destroy();
        }
        return;
      }

      clearTimeout(timeout);
      socket.off('data', onVerifyData);

      const line = verifyBuf.subarray(0, nlIdx).toString('utf8').trim();
      const postVerifyRemainder = verifyBuf.subarray(nlIdx + 1);

      let proof: Record<string, unknown>;
      try {
        proof = JSON.parse(line) as Record<string, unknown>;
      } catch {
        socket.end(JSON.stringify({ ok: false, error: 'Invalid registration verification JSON' }) + '\n');
        return;
      }

      const sigBase64 = typeof proof.signature === 'string' ? proof.signature : '';
      let verified = false;
      try {
        verified =
          proof.op === 'register-verify' &&
          sigBase64.length > 0 &&
          crypto.verify(null, nonce, publicKeyPem, Buffer.from(sigBase64, 'base64'));
      } catch {
        verified = false;
      }

      if (!verified) {
        socket.end(JSON.stringify({ ok: false, error: 'Ed25519 registration signature verification failed' }) + '\n');
        return;
      }

      // Re-check alias ownership after async wait
      if (alias) {
        const currentOwner = this.aliasToId.get(alias);
        if (currentOwner && currentOwner !== numericId && this.hostsById.has(currentOwner)) {
          socket.end(JSON.stringify({ ok: false, error: `Alias "${alias}" is already registered by another peer` }) + '\n');
          return;
        }
      }

      const previous = this.hostsById.get(numericId);
      if (previous) {
        if (previous.alias && this.aliasToId.get(previous.alias) === numericId) {
          this.aliasToId.delete(previous.alias);
        }
        previous.controlSocket.destroy();
      }

      const entry: RegisteredHost = {
        numericId,
        alias,
        publicKeyPem,
        controlSocket: socket,
        registeredAt: Date.now(),
      };
      this.hostsById.set(numericId, entry);
      if (alias) this.aliasToId.set(alias, numericId);

      socket.write(JSON.stringify({ ok: true, registered: numericId }) + '\n');

      // Keep-alive ping handler
      let keepaliveBuf = postVerifyRemainder.toString('utf8');
      const processKeepalive = () => {
        while (keepaliveBuf.includes('\n')) {
          const idx = keepaliveBuf.indexOf('\n');
          const kline = keepaliveBuf.slice(0, idx).trim();
          keepaliveBuf = keepaliveBuf.slice(idx + 1);
          if (kline === 'PING') {
            socket.write('PONG\n');
          }
        }
      };
      if (keepaliveBuf.length > 0) processKeepalive();

      socket.on('data', (c) => {
        keepaliveBuf += c.toString('utf8');
        processKeepalive();
      });

      const cleanup = () => {
        const current = this.hostsById.get(numericId);
        if (current && current.controlSocket === socket) {
          this.hostsById.delete(numericId);
          if (alias && this.aliasToId.get(alias) === numericId) {
            this.aliasToId.delete(alias);
          }
        }
      };
      socket.on('close', cleanup);
      socket.on('error', cleanup);
    };

    socket.on('data', onVerifyData);
    socket.once('close', () => clearTimeout(timeout));
    if (verifyBuf.length > 0 && verifyBuf.includes(0x0a)) {
      onVerifyData(Buffer.alloc(0));
    }
  }

  private handleDial(controllerSocket: net.Socket, msg: Record<string, unknown>): void {
    const rawTarget = String(msg.target || '').trim();
    const normalizedDigits = rawTarget.replace(/\s+/g, '');
    const targetId = this.hostsById.has(normalizedDigits)
      ? normalizedDigits
      : this.aliasToId.get(rawTarget.toLowerCase());

    if (!targetId) {
      controllerSocket.end(JSON.stringify({ ok: false, error: `Peer "${rawTarget}" is offline on relay` }) + '\n');
      return;
    }

    const host = this.hostsById.get(targetId);
    if (!host || host.controlSocket.destroyed) {
      controllerSocket.end(JSON.stringify({ ok: false, error: `Peer "${rawTarget}" disconnected` }) + '\n');
      return;
    }

    const token = crypto.randomBytes(16).toString('hex');
    const timer = setTimeout(() => {
      const pending = this.pendingPairs.get(token);
      if (pending) {
        this.pendingPairs.delete(token);
        pending.controllerSocket.end(
          JSON.stringify({ ok: false, error: 'Timed out waiting for host relay accept' }) + '\n'
        );
      }
    }, 15_000);

    this.pendingPairs.set(token, { token, controllerSocket, timer });
    controllerSocket.on('close', () => {
      const pending = this.pendingPairs.get(token);
      if (pending) {
        clearTimeout(pending.timer);
        this.pendingPairs.delete(token);
      }
    });

    host.controlSocket.write(JSON.stringify({ op: 'incoming', token }) + '\n');
  }

  private handleAccept(hostSocket: net.Socket, msg: Record<string, unknown>, remainder: Buffer): void {
    const token = String(msg.token || '');
    const pending = this.pendingPairs.get(token);
    if (!pending) {
      hostSocket.end(JSON.stringify({ ok: false, error: 'Unknown or expired relay token' }) + '\n');
      return;
    }

    clearTimeout(pending.timer);
    this.pendingPairs.delete(token);

    const { controllerSocket } = pending;
    if (controllerSocket.destroyed) {
      hostSocket.destroy();
      return;
    }

    // Signal both ends that raw opaque piping begins immediately after newline
    hostSocket.write(JSON.stringify({ ok: true, paired: true }) + '\n');
    controllerSocket.write(JSON.stringify({ ok: true, paired: true }) + '\n');

    if (remainder.length > 0) {
      controllerSocket.write(remainder);
    }

    // Zero-trust blind byte forwarding
    hostSocket.pipe(controllerSocket);
    controllerSocket.pipe(hostSocket);

    const teardown = () => {
      if (!hostSocket.destroyed) hostSocket.destroy();
      if (!controllerSocket.destroyed) controllerSocket.destroy();
    };
    hostSocket.on('close', teardown);
    controllerSocket.on('close', teardown);
    hostSocket.on('error', teardown);
    controllerSocket.on('error', teardown);
  }
}

// Run directly when executed as standalone server
if (require.main === module) {
  const relay = new OpenDeskRelayServer();
  relay
    .start()
    .then((boundPort) => {
      const fp = relay.getTlsCertSha256();
      const udpPort = relay.getUdpPort();
      console.log(
        `[OpenDesk Relay] Zero-trust rendezvous & relay listening on TCP ${boundPort}${udpPort ? ` + UDP STUN ${udpPort}` : ''} (TLS: ${relay.isTlsEnabled() ? 'ON' : 'OFF'})`
      );
      if (fp) {
        console.log(`[OpenDesk Relay] TLS Cert SHA-256 Pin: ${fp}`);
      }
    })
    .catch((err) => {
      console.error('[OpenDesk Relay] Failed to start:', err);
      process.exit(1);
    });
}
