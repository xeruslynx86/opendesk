import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import stream from 'node:stream';
import { EventEmitter } from 'node:events';
import { IdentityData, ProxyConfig, RelayConfig } from '../domain/types';
import { signChallenge } from '../domain/crypto';

export function normalizeCertSha256(fp?: string): string {
  return (fp || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

export function formatCertSha256(hex: string): string {
  return hex.match(/.{1,2}/g)?.join(':') || hex;
}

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
        sock.setKeepAlive(true, 10_000);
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

/**
 * Opens a connection to the self-hosted relay server, wrapping it in outer TLS when `relay.useTls` is enabled
 * so `sharedSecret` and routing metadata are encrypted in transit.
 *
 * Security policy:
 * - If `relay.pinnedCertSha256` is configured, verifies the relay peer certificate's exact SHA-256 fingerprint
 *   (enabling secure self-signed VPS certs without trusting arbitrary MitM certs).
 * - Otherwise defaults to strict CA verification (`rejectUnauthorized: true`) unless explicitly disabled.
 */
async function openRelaySocket(
  relay: RelayConfig,
  proxy?: ProxyConfig,
  timeoutMs = 10_000
): Promise<net.Socket | tls.TLSSocket> {
  const raw = await openRawSocket(relay.host, relay.port, proxy, timeoutMs);
  if (!relay.useTls) {
    return raw;
  }

  const pinnedHex = normalizeCertSha256(relay.pinnedCertSha256);
  const strictCa = pinnedHex.length > 0 ? false : (relay.rejectUnauthorized ?? true);

  return await new Promise<tls.TLSSocket>((resolve, reject) => {
    const servername = net.isIP(relay.host) ? undefined : relay.host;
    const tlsSock = tls.connect({
      socket: raw,
      servername,
      rejectUnauthorized: strictCa,
      minVersion: 'TLSv1.2',
    });

    const timer = setTimeout(() => {
      tlsSock.destroy();
      reject(new Error(`Relay TLS handshake timed out (${relay.host}:${relay.port})`));
    }, timeoutMs);

    tlsSock.once('secureConnect', () => {
      clearTimeout(timer);
      if (pinnedHex.length > 0) {
        const peerCert = tlsSock.getPeerCertificate(true);
        const actualHex = peerCert && peerCert.raw
          ? crypto.createHash('sha256').update(peerCert.raw).digest('hex').toUpperCase()
          : '';
        if (!actualHex || actualHex !== pinnedHex) {
          tlsSock.destroy();
          reject(
            new Error(
              `SECURITY ALERT: Relay TLS certificate fingerprint mismatch! Expected ${formatCertSha256(pinnedHex)}, got ${actualHex ? formatCertSha256(actualHex) : 'none'}`
            )
          );
          return;
        }
      }
      tlsSock.setNoDelay(true);
      resolve(tlsSock);
    });

    tlsSock.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

/**
 * Wraps an outer TLSSocket in a plain Duplex stream so Node's inner End-to-End TLS 1.3 socket
 * does not collide with the outer TLSSocket's internal TLSWrap handle.
 */
function wrapForNestedTls(sock: net.Socket | tls.TLSSocket): stream.Duplex {
  if (!(sock instanceof tls.TLSSocket)) {
    return sock;
  }
  const bridge = new stream.Duplex({
    read() {
      sock.resume();
    },
    write(chunk, encoding, callback) {
      if (sock.destroyed) {
        callback(new Error('Relay TLS socket closed'));
        return;
      }
      sock.write(chunk, encoding, callback);
    },
    final(callback) {
      sock.end(callback);
    },
    destroy(err, callback) {
      if (!sock.destroyed) sock.destroy(err ?? undefined);
      callback(err);
    },
  });

  sock.on('data', (chunk: Buffer) => {
    if (!bridge.push(chunk)) {
      sock.pause();
    }
  });
  sock.on('end', () => bridge.push(null));
  sock.on('close', () => {
    if (!bridge.destroyed) bridge.destroy();
  });
  sock.on('error', (err) => bridge.destroy(err));
  return bridge;
}

function readJsonLine(sock: net.Socket, timeoutMs = 15_000): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let acc: Buffer = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.off('data', onData);
      reject(new Error('Timed out waiting for relay handshake'));
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      acc = acc.length > 0 ? Buffer.concat([acc, chunk]) : chunk;
      const idx = acc.indexOf(0x0a);
      if (idx !== -1) {
        clearTimeout(timer);
        sock.off('data', onData);
        const line = acc.subarray(0, idx).toString('utf8').trim();
        const extra = acc.subarray(idx + 1);
        if (extra.length > 0) {
          sock.unshift(extra);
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
  let underlyingStream: stream.Duplex;

  if (options.useRelay) {
    if (!options.relay?.enabled || !options.relay.host) {
      throw new Error('Self-hosted relay is not configured. Configure it in Settings -> Network, or connect via Direct IP.');
    }
    const relaySock = await openRelaySocket(options.relay, options.proxy, timeoutMs);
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
    underlyingStream = wrapForNestedTls(relaySock);
  } else {
    underlyingStream = await openRawSocket(options.host, options.port, options.proxy, timeoutMs);
  }

  return await new Promise<tls.TLSSocket>((resolve, reject) => {
    const tlsSock = tls.connect({
      socket: underlyingStream,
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
      if (typeof tlsSock.setNoDelay === 'function') {
        try {
          tlsSock.setNoDelay(true);
        } catch {
          // nested Duplex stream has no TCP handle
        }
      }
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
  private relayControlSocket: net.Socket | tls.TLSSocket | null = null;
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
          tlsSocket.setKeepAlive(true, 10_000);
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
    openRelaySocket(this.relayConfig, this.proxyConfig, 10_000)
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
            publicKeyPem: this.identity.ed25519PublicKeyPem,
            secret: this.relayConfig.sharedSecret || '',
          }) + '\n'
        );

        let buf = '';
        sock.on('data', (chunk: Buffer) => {
          buf += chunk.toString('utf8');
          while (buf.includes('\n')) {
            const idx = buf.indexOf('\n');
            const line = buf.slice(0, idx).trim();
            buf = buf.slice(idx + 1);
            if (!line || line === 'PONG') continue;
            try {
              const msg = JSON.parse(line) as Record<string, unknown>;
              if (msg.ok && typeof msg.challenge === 'string') {
                const nonce = Buffer.from(msg.challenge, 'base64');
                const signature = signChallenge(this.identity.ed25519PrivateKeyPem, nonce);
                sock.write(
                  JSON.stringify({
                    op: 'register-verify',
                    signature,
                  }) + '\n'
                );
              } else if (msg.ok && msg.registered) {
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
      const sock = await openRelaySocket(this.relayConfig, this.proxyConfig, 10_000);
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

      // Upgrade relayed stream directly into a server-side End-to-End TLS 1.3 socket
      const innerStream = wrapForNestedTls(sock);
      const tlsSocket = new tls.TLSSocket(innerStream, {
        isServer: true,
        cert: this.identity.tlsCertPem,
        key: this.identity.tlsKeyPem,
        requestCert: false,
        rejectUnauthorized: false,
        minVersion: 'TLSv1.2',
      });

      tlsSocket.once('secure', () => {
        if (typeof tlsSocket.setNoDelay === 'function') {
          try {
            tlsSocket.setNoDelay(true);
          } catch {
            // nested Duplex stream has no TCP handle
          }
        }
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
