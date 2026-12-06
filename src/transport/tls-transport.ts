import net from 'node:net';
import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import { IdentityData, ProxyConfig, RelayConfig } from '../domain/types';

export interface TlsConnectOptions {
  host: string;
  port: number;
  identity: IdentityData;
  proxy?: ProxyConfig;
  relay?: RelayConfig;
  useRelay?: boolean;
  targetId?: string;
  timeoutMs?: number;
}

/**
 * Establishes a raw TCP socket through an optional HTTP CONNECT or SOCKS5 proxy.
 */
async function openRawSocket(
  targetHost: string,
  targetPort: number,
  proxy?: ProxyConfig,
  timeoutMs = 10_000
): Promise<net.Socket> {
  if (!proxy || proxy.mode === 'none' || !proxy.host) {
    return await new Promise<net.Socket>((resolve, reject) => {
      const sock = net.createConnection({ host: targetHost, port: targetPort });
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error(`Connection timed out to ${targetHost}:${targetPort}`));
      }, timeoutMs);
      sock.once('connect', () => {
        clearTimeout(timer);
        sock.setNoDelay(true);
        resolve(sock);
      });
      sock.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  if (proxy.mode === 'http') {
    const sock = await openRawSocket(proxy.host, proxy.port, undefined, timeoutMs);
    return await new Promise<net.Socket>((resolve, reject) => {
      const headers = [`CONNECT ${targetHost}:${targetPort} HTTP/1.1`, `Host: ${targetHost}:${targetPort}`];
      if (proxy.username) {
        const token = Buffer.from(`${proxy.username}:${proxy.password ?? ''}`).toString('base64');
        headers.push(`Proxy-Authorization: Basic ${token}`);
      }
      sock.write(`${headers.join('\r\n')}\r\n\r\n`);

      let resp = '';
      const onData = (chunk: Buffer) => {
        resp += chunk.toString('utf8');
        if (resp.includes('\r\n\r\n')) {
          sock.off('data', onData);
          const statusLine = resp.split('\r\n')[0] || '';
          if (/HTTP\/1\.[01]\s+200/i.test(statusLine)) {
            resolve(sock);
          } else {
            sock.destroy();
            reject(new Error(`HTTP proxy CONNECT failed: ${statusLine}`));
          }
        }
      };
      sock.on('data', onData);
      sock.once('error', reject);
    });
  }

  // SOCKS5 (RFC 1928 + RFC 1929 username/password)
  const sock = await openRawSocket(proxy.host, proxy.port, undefined, timeoutMs);
  const readBytes = (count: number) =>
    new Promise<Buffer>((resolve, reject) => {
      let buf = Buffer.alloc(0);
      const onData = (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= count) {
          sock.off('data', onData);
          resolve(buf.subarray(0, count));
        }
      };
      sock.on('data', onData);
      sock.once('error', reject);
    });

  const hasAuth = Boolean(proxy.username);
  sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
  const greeting = await readBytes(2);
  if (greeting[0] !== 0x05 || greeting[1] === 0xff) {
    sock.destroy();
    throw new Error('SOCKS5 proxy rejected authentication methods');
  }

  if (greeting[1] === 0x02) {
    const u = Buffer.from(proxy.username || '', 'utf8');
    const p = Buffer.from(proxy.password || '', 'utf8');
    sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
    const authResp = await readBytes(2);
    if (authResp[1] !== 0x00) {
      sock.destroy();
      throw new Error('SOCKS5 authentication failed');
    }
  }

  const hostBuf = Buffer.from(targetHost, 'utf8');
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(targetPort, 0);
  sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));

  const replyHead = await readBytes(4);
  if (replyHead[1] !== 0x00) {
    sock.destroy();
    throw new Error(`SOCKS5 connect failed (code ${replyHead[1]})`);
  }
  if (replyHead[3] === 0x01) await readBytes(6);
  else if (replyHead[3] === 0x04) await readBytes(18);
  else if (replyHead[3] === 0x03) {
    const lenBuf = await readBytes(1);
    await readBytes(lenBuf[0] + 2);
  }
  return sock;
}

function readJsonLine(sock: net.Socket, timeoutMs = 15_000): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let acc = '';
    const timer = setTimeout(() => {
      sock.off('data', onData);
      reject(new Error('Timed out waiting for relay handshake'));
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      acc += chunk.toString('utf8');
      const idx = acc.indexOf('\n');
      if (idx !== -1) {
        clearTimeout(timer);
        sock.off('data', onData);
        const line = acc.slice(0, idx).trim();
        const extra = acc.slice(idx + 1);
        if (extra.length > 0) {
          sock.unshift(Buffer.from(extra, 'utf8'));
        }
        try {
          resolve(JSON.parse(line) as Record<string, unknown>);
        } catch (err) {
          reject(err);
        }
      }
    };
    sock.on('data', onData);
    sock.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

/**
 * Connects to a remote OpenDesk host over TLS 1.3 (Direct IP / WireGuard / Proxy / Zero-Trust Relay).
 * Peer identity is verified at the application layer via Ed25519 challenge-response + TOFU key pinning,
 * so self-signed TLS certificates are accepted at the X.509 layer.
 */
export async function connectToPeer(options: TlsConnectOptions): Promise<tls.TLSSocket> {
  const timeoutMs = options.timeoutMs ?? 12_000;
  let underlyingSocket: net.Socket;

  if (options.useRelay) {
    if (!options.relay?.enabled || !options.relay.host) {
      throw new Error('Self-hosted relay is not configured. Configure it in Settings -> Network, or connect via Direct IP.');
    }
    const relaySock = await openRawSocket(options.relay.host, options.relay.port, options.proxy, timeoutMs);
    relaySock.write(
      JSON.stringify({
        op: 'dial',
        target: options.targetId || options.host,
        secret: options.relay.sharedSecret || '',
      }) + '\n'
    );
    const resp = await readJsonLine(relaySock, timeoutMs);
    if (!resp.ok) {
      relaySock.destroy();
      throw new Error(String(resp.error || 'Relay rejected dial request'));
    }
    underlyingSocket = relaySock;
  } else {
    underlyingSocket = await openRawSocket(options.host, options.port, options.proxy, timeoutMs);
  }

  return await new Promise<tls.TLSSocket>((resolve, reject) => {
    const tlsSock = tls.connect({
      socket: underlyingSocket,
      cert: options.identity.tlsCertPem,
      key: options.identity.tlsKeyPem,
      rejectUnauthorized: false,
      minVersion: 'TLSv1.2',
    });

    const timer = setTimeout(() => {
      tlsSock.destroy();
      reject(new Error('TLS handshake timed out'));
    }, timeoutMs);

    tlsSock.once('secureConnect', () => {
      clearTimeout(timer);
      tlsSock.setNoDelay(true);
      resolve(tlsSock);
    });

    tlsSock.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

export async function probeTcpPeer(host: string, port: number, timeoutMs = 1500): Promise<boolean> {
  return await new Promise<boolean>((resolve) => {
    const sock = net.createConnection({ host, port });
    const done = (ok: boolean) => {
      sock.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    sock.once('connect', () => {
      clearTimeout(timer);
      done(true);
    });
    sock.once('error', () => {
      clearTimeout(timer);
      done(false);
    });
  });
}

export class OpenDeskTlsServer extends EventEmitter {
  private tlsServer: tls.Server | null = null;
  private relayControlSocket: net.Socket | null = null;
  private relayKeepaliveTimer: NodeJS.Timeout | null = null;
  private relayReconnectTimer: NodeJS.Timeout | null = null;
  private identity: IdentityData;
  private relayConfig: RelayConfig;
  private proxyConfig: ProxyConfig;
  private stopped = false;

  constructor(identity: IdentityData, relayConfig: RelayConfig, proxyConfig: ProxyConfig) {
    super();
    this.identity = identity;
    this.relayConfig = relayConfig;
    this.proxyConfig = proxyConfig;
  }

  async start(bindAddress: string, port: number): Promise<number> {
    this.stopped = false;
    const boundPort = await new Promise<number>((resolve, reject) => {
      this.tlsServer = tls.createServer(
        {
          cert: this.identity.tlsCertPem,
          key: this.identity.tlsKeyPem,
          requestCert: false,
          rejectUnauthorized: false,
          minVersion: 'TLSv1.2',
        },
        (tlsSocket) => {
          tlsSocket.setNoDelay(true);
          this.emit('connection', tlsSocket, tlsSocket.remoteAddress || 'unknown', 'direct');
        }
      );

      this.tlsServer.on('error', reject);
      this.tlsServer.listen(port, bindAddress, () => {
        const addr = this.tlsServer?.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : port;
        resolve(actualPort);
      });
    });

    if (this.relayConfig.enabled && this.relayConfig.host) {
      this.connectRelayControl();
    }

    return boundPort;
  }

  updateRelayConfig(relayConfig: RelayConfig, proxyConfig: ProxyConfig): void {
    this.relayConfig = relayConfig;
    this.proxyConfig = proxyConfig;
    this.disconnectRelayControl();
    if (!this.stopped && this.relayConfig.enabled && this.relayConfig.host) {
      this.connectRelayControl();
    }
  }

  private disconnectRelayControl(): void {
    if (this.relayKeepaliveTimer) {
      clearInterval(this.relayKeepaliveTimer);
      this.relayKeepaliveTimer = null;
    }
    if (this.relayReconnectTimer) {
      clearTimeout(this.relayReconnectTimer);
      this.relayReconnectTimer = null;
    }
    if (this.relayControlSocket) {
      this.relayControlSocket.destroy();
      this.relayControlSocket = null;
    }
  }

  private connectRelayControl(): void {
    if (this.stopped || !this.relayConfig.enabled || !this.relayConfig.host) return;
    openRawSocket(this.relayConfig.host, this.relayConfig.port, this.proxyConfig, 10_000)
      .then((sock) => {
        if (this.stopped) {
          sock.destroy();
          return;
        }
        this.relayControlSocket = sock;
        sock.write(
          JSON.stringify({
            op: 'register',
            numericId: this.identity.numericId,
            alias: this.identity.alias,
            secret: this.relayConfig.sharedSecret || '',
          }) + '\n'
        );

        let buf = '';
        sock.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          while (buf.includes('\n')) {
            const idx = buf.indexOf('\n');
            const line = buf.slice(0, idx).trim();
            buf = buf.slice(idx + 1);
            if (!line || line === 'PONG') continue;
            try {
              const msg = JSON.parse(line) as Record<string, unknown>;
              if (msg.ok && msg.registered) {
                this.emit('relay-status', { connected: true, host: this.relayConfig.host });
              } else if (msg.op === 'incoming' && typeof msg.token === 'string') {
                void this.acceptRelayedConnection(msg.token);
              }
            } catch {
              // ignore malformed relay line
            }
          }
        });

        this.relayKeepaliveTimer = setInterval(() => {
          if (!sock.destroyed) sock.write('PING\n');
        }, 25_000);

        const scheduleReconnect = () => {
          this.emit('relay-status', { connected: false, host: this.relayConfig.host });
          this.disconnectRelayControl();
          if (!this.stopped && this.relayConfig.enabled) {
            this.relayReconnectTimer = setTimeout(() => this.connectRelayControl(), 5000);
          }
        };
        sock.once('close', scheduleReconnect);
        sock.once('error', scheduleReconnect);
      })
      .catch(() => {
        this.emit('relay-status', { connected: false, host: this.relayConfig.host });
        if (!this.stopped && this.relayConfig.enabled) {
          this.relayReconnectTimer = setTimeout(() => this.connectRelayControl(), 5000);
        }
      });
  }

  private async acceptRelayedConnection(token: string): Promise<void> {
    try {
      const sock = await openRawSocket(this.relayConfig.host, this.relayConfig.port, this.proxyConfig, 10_000);
      sock.write(
        JSON.stringify({
          op: 'accept',
          token,
          secret: this.relayConfig.sharedSecret || '',
        }) + '\n'
      );
      const resp = await readJsonLine(sock, 10_000);
      if (!resp.ok) {
        sock.destroy();
        return;
      }

      // Upgrade raw relayed socket directly into a server-side End-to-End TLS 1.3 socket
      const tlsSocket = new tls.TLSSocket(sock, {
        isServer: true,
        cert: this.identity.tlsCertPem,
        key: this.identity.tlsKeyPem,
        requestCert: false,
        rejectUnauthorized: false,
        minVersion: 'TLSv1.2',
      });

      tlsSocket.once('secure', () => {
        tlsSocket.setNoDelay(true);
        this.emit('connection', tlsSocket, `relay://${this.relayConfig.host}`, 'relay');
      });
      tlsSocket.once('error', () => {
        tlsSocket.destroy();
      });
    } catch {
      // ignore failed relay accept
    }
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.disconnectRelayControl();
    await new Promise<void>((resolve) => {
      if (!this.tlsServer) return resolve();
      this.tlsServer.close(() => resolve());
      this.tlsServer = null;
    });
  }
}
