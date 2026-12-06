import net from 'node:net';
import crypto from 'node:crypto';

interface RegisteredHost {
  numericId: string;
  alias: string;
  controlSocket: net.Socket;
  registeredAt: number;
}

interface PendingPair {
  token: string;
  controllerSocket: net.Socket;
  timer: NodeJS.Timeout;
}

export interface RelayServerOptions {
  host?: string;
  port?: number;
  sharedSecret?: string;
}

/**
 * OpenDesk Zero-Trust Self-Hosted Rendezvous & Relay Server.
 *
 * Security model:
 * - Only sees routing metadata (numeric ID / optional alias) during initial rendezvous.
 * - Once paired, pipes raw TCP bytes blindly between Controller and Host.
 * - Controller and Host immediately perform End-to-End TLS 1.3 + Ed25519 key verification
 *   through the piped tunnel, so this relay CANNOT inspect or tamper with session traffic.
 */
export class OpenDeskRelayServer {
  private readonly host: string;
  private readonly port: number;
  private readonly sharedSecret: string;
  private server: net.Server | null = null;
  private hostsById = new Map<string, RegisteredHost>();
  private aliasToId = new Map<string, string>();
  private pendingPairs = new Map<string, PendingPair>();

  constructor(options: RelayServerOptions = {}) {
    this.host = options.host ?? process.env.OPENDESK_RELAY_HOST ?? '0.0.0.0';
    this.port = options.port ?? Number(process.env.OPENDESK_RELAY_PORT || 47691);
    this.sharedSecret = options.sharedSecret ?? process.env.OPENDESK_RELAY_SECRET ?? '';
  }

  async start(): Promise<number> {
    return await new Promise<number>((resolve, reject) => {
      this.server = net.createServer((socket) => this.handleConnection(socket));
      this.server.on('error', reject);
      this.server.listen(this.port, this.host, () => {
        const addr = this.server?.address();
        const boundPort = typeof addr === 'object' && addr ? addr.port : this.port;
        resolve(boundPort);
      });
    });
  }

  async stop(): Promise<void> {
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
    await new Promise<void>((resolve) => {
      if (!this.server) return resolve();
      this.server.close(() => resolve());
      this.server = null;
    });
  }

  getStats(): { registeredHosts: number; pendingPairs: number } {
    return {
      registeredHosts: this.hostsById.size,
      pendingPairs: this.pendingPairs.size,
    };
  }

  private handleConnection(socket: net.Socket): void {
    socket.setNoDelay(true);
    let buffer = '';

    const onData = (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      const nlIndex = buffer.indexOf('\n');
      if (nlIndex === -1) {
        if (buffer.length > 8192) {
          socket.destroy();
        }
        return;
      }

      const line = buffer.slice(0, nlIndex).trim();
      const remainder = buffer.slice(nlIndex + 1);
      socket.off('data', onData);

      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(line) as Record<string, unknown>;
      } catch {
        socket.end(JSON.stringify({ ok: false, error: 'Invalid JSON handshake' }) + '\n');
        return;
      }

      if (this.sharedSecret && msg.secret !== this.sharedSecret) {
        socket.end(JSON.stringify({ ok: false, error: 'Invalid relay secret' }) + '\n');
        return;
      }

      const op = String(msg.op || '');
      if (op === 'register') {
        this.handleRegister(socket, msg);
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

  private handleRegister(socket: net.Socket, msg: Record<string, unknown>): void {
    const numericId = String(msg.numericId || '').replace(/\D/g, '');
    const alias = String(msg.alias || '').trim().toLowerCase();
    if (!numericId) {
      socket.end(JSON.stringify({ ok: false, error: 'numericId required' }) + '\n');
      return;
    }

    const previous = this.hostsById.get(numericId);
    if (previous) {
      previous.controlSocket.destroy();
      if (previous.alias) this.aliasToId.delete(previous.alias);
    }

    const entry: RegisteredHost = {
      numericId,
      alias,
      controlSocket: socket,
      registeredAt: Date.now(),
    };
    this.hostsById.set(numericId, entry);
    if (alias) this.aliasToId.set(alias, numericId);

    socket.write(JSON.stringify({ ok: true, registered: numericId }) + '\n');

    // Keep-alive ping handler
    let keepaliveBuf = '';
    socket.on('data', (chunk) => {
      keepaliveBuf += chunk.toString('utf8');
      while (keepaliveBuf.includes('\n')) {
        const idx = keepaliveBuf.indexOf('\n');
        const line = keepaliveBuf.slice(0, idx).trim();
        keepaliveBuf = keepaliveBuf.slice(idx + 1);
        if (line === 'PING') {
          socket.write('PONG\n');
        }
      }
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

  private handleAccept(hostSocket: net.Socket, msg: Record<string, unknown>, remainder: string): void {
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
      controllerSocket.write(Buffer.from(remainder, 'utf8'));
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
      console.log(`[OpenDesk Relay] Zero-trust rendezvous & relay listening on port ${boundPort}`);
    })
    .catch((err) => {
      console.error('[OpenDesk Relay] Failed to start:', err);
      process.exit(1);
    });
}
