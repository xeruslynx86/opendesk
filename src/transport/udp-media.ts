import dgram from 'node:dgram';
import crypto from 'node:crypto';
import os from 'node:os';
import { EventEmitter } from 'node:events';
import { DecodedFrame, encodeFrame, FrameDecoder, MessageType } from '../domain/protocol';

const MAGIC = Buffer.from('ODU1', 'ascii');
const MAX_UDP_PAYLOAD = 1180; // Safe below standard 1280-1500 WAN MTU after IP+UDP+GCM overhead
const MAX_FRAGMENTS = 64;     // Up to ~75 KB per UDP frame; larger keyframes fall back to TCP

const PKT_KIND_PROBE = 0x01;
const PKT_KIND_PROBE_ACK = 0x02;
const PKT_KIND_FRAME = 0x03;
const PKT_KIND_KEEPALIVE = 0x04;

export interface UdpCandidate {
  ip: string;
  port: number;
}

export interface UdpMediaChannelOptions {
  role: 'host' | 'controller';
  sessionKey: Buffer; // 32-byte AES-256-GCM key exchanged over E2E TLS
  punchToken: string;
  relayHost?: string;
  relayUdpPort?: number;
  relaySecret?: string;
}

interface ReassemblyEntry {
  totalFragments: number;
  receivedCount: number;
  parts: Array<Buffer | undefined>;
  createdAt: number;
}

/**
 * Authenticated, E2E AES-256-GCM encrypted UDP P2P side-channel with STUN/ICE-style hole punching
 * through OpenDesk's self-hosted relay.
 *
 * - Exchanges endpoints via the relay's UDP STUN rendezvous (plus local LAN candidates).
 * - Sends encrypted probe packets simultaneously from both peers to punch NAT pinholes.
 * - Once verified via authenticated PROBE_ACK, carries latency-sensitive Input, Audio, and
 *   small/medium Video frames directly peer-to-peer with zero TCP head-of-line blocking and
 *   zero relay bandwidth consumption.
 * - Automatically falls back to the TCP TLS channel if NAT is symmetric or if UDP path drops.
 */
export class UdpMediaChannel extends EventEmitter {
  private readonly role: 'host' | 'controller';
  private readonly sessionKey: Buffer;
  private readonly punchToken: string;
  private readonly relayHost?: string;
  private readonly relayUdpPort?: number;
  private readonly relaySecret?: string;

  private socket: dgram.Socket | null = null;
  private localPort = 0;
  private publicCandidate: UdpCandidate | null = null;
  private peerCandidates = new Map<string, UdpCandidate>();
  private activePeer: UdpCandidate | null = null;
  private connected = false;
  private closed = false;

  private txMsgId = 1;
  private txNonceCounter = 1;
  private reassembly = new Map<number, ReassemblyEntry>();
  private lastRxMs = 0;
  private punchTimer: NodeJS.Timeout | null = null;
  private punchDeadlineTimer: NodeJS.Timeout | null = null;
  private keepaliveTimer: NodeJS.Timeout | null = null;

  constructor(options: UdpMediaChannelOptions) {
    super();
    this.role = options.role;
    this.sessionKey = options.sessionKey;
    this.punchToken = options.punchToken;
    this.relayHost = options.relayHost;
    this.relayUdpPort = options.relayUdpPort;
    this.relaySecret = options.relaySecret;
  }

  isConnected(): boolean {
    return this.connected && !this.closed && this.activePeer !== null;
  }

  getActivePeer(): UdpCandidate | null {
    return this.activePeer ? { ...this.activePeer } : null;
  }

  async start(): Promise<{ localPort: number; candidates: UdpCandidate[] }> {
    if (this.closed) throw new Error('UDP media channel already closed');

    this.socket = dgram.createSocket('udp4');
    this.socket.on('error', () => {
      // swallow transient ICMP unreachable errors during NAT punching
    });
    this.socket.on('message', (msg, rinfo) => this.handlePacket(msg, rinfo));

    await new Promise<void>((resolve, reject) => {
      this.socket!.once('error', reject);
      this.socket!.bind(0, '0.0.0.0', () => {
        this.socket!.off('error', reject);
        this.localPort = this.socket!.address().port;
        resolve();
      });
    });

    const candidates: UdpCandidate[] = [];
    for (const ifaces of Object.values(os.networkInterfaces())) {
      for (const info of ifaces ?? []) {
        if (info.family === 'IPv4' && !info.internal) {
          candidates.push({ ip: info.address, port: this.localPort });
        }
      }
    }
    // Include loopback candidate so local/unit tests and localhost hops work too
    candidates.push({ ip: '127.0.0.1', port: this.localPort });

    // Query relay UDP STUN rendezvous if configured
    if (this.relayHost && this.relayUdpPort) {
      const observed = await this.queryRelayStun(1200);
      if (observed) {
        this.publicCandidate = observed;
        candidates.unshift(observed);
      }
    }

    return { localPort: this.localPort, candidates };
  }

  private queryRelayStun(timeoutMs: number): Promise<UdpCandidate | null> {
    if (!this.socket || !this.relayHost || !this.relayUdpPort) {
      return Promise.resolve(null);
    }
    return new Promise<UdpCandidate | null>((resolve) => {
      let settled = false;
      const done = (val: UdpCandidate | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearInterval(retry);
        this.off('stun-ack', onAck);
        resolve(val);
      };

      const onAck = (cand: UdpCandidate) => done(cand);
      this.on('stun-ack', onAck);

      const sendStun = () => {
        if (!this.socket || this.closed) return;
        const payload = Buffer.from(
          JSON.stringify({
            op: 'stun',
            token: this.punchToken,
            role: this.role,
            secret: this.relaySecret || '',
          }),
          'utf8'
        );
        this.socket.send(payload, this.relayUdpPort!, this.relayHost!);
      };

      sendStun();
      const retry = setInterval(sendStun, 250);
      const timer = setTimeout(() => done(this.publicCandidate), timeoutMs);
    });
  }

  addPeerCandidates(candidates: UdpCandidate[]): void {
    if (this.closed) return;
    for (const c of candidates) {
      if (!c.ip || !c.port) continue;
      this.peerCandidates.set(`${c.ip}:${c.port}`, { ip: c.ip, port: c.port });
    }
    if (!this.connected && this.peerCandidates.size > 0) {
      this.startHolePunching();
    }
  }

  private startHolePunching(): void {
    if (this.punchTimer || this.closed || this.connected) return;

    const sendProbes = () => {
      if (this.closed || this.connected || !this.socket) return;
      // Refresh relay STUN mapping as well so relay can echo peer's observed endpoint
      if (this.relayHost && this.relayUdpPort) {
        const stunBuf = Buffer.from(
          JSON.stringify({
            op: 'stun',
            token: this.punchToken,
            role: this.role,
            secret: this.relaySecret || '',
          }),
          'utf8'
        );
        this.socket.send(stunBuf, this.relayUdpPort, this.relayHost);
      }
      const probePayload = Buffer.from(this.punchToken, 'utf8');
      for (const cand of this.peerCandidates.values()) {
        this.sendEncryptedDatagram(PKT_KIND_PROBE, 0, 0, 1, probePayload, cand);
      }
    };

    sendProbes();
    this.punchTimer = setInterval(sendProbes, 150);
    this.punchDeadlineTimer = setTimeout(() => {
      this.stopHolePunching();
      if (!this.connected && !this.closed) {
        this.emit('punch-timeout');
      }
    }, 3500);
  }

  private stopHolePunching(): void {
    if (this.punchTimer) {
      clearInterval(this.punchTimer);
      this.punchTimer = null;
    }
    if (this.punchDeadlineTimer) {
      clearTimeout(this.punchDeadlineTimer);
      this.punchDeadlineTimer = null;
    }
  }

  /**
   * Attempts to transmit a framed OpenDesk message over the direct P2P UDP tunnel.
   * Returns `true` if sent over UDP, or `false` if the frame is too large or UDP is not active
   * (caller should fall back to the TCP TLS PrioritySocketWriter).
   */
  sendFrame(type: MessageType, meta: object = {}, binary?: Buffer): boolean {
    if (!this.isConnected() || !this.activePeer) return false;
    const encoded = encodeFrame(type, meta, binary);
    return this.sendEncodedFrame(encoded);
  }

  sendEncodedFrame(encoded: Buffer): boolean {
    if (!this.isConnected() || !this.activePeer) return false;
    const totalFragments = Math.ceil(encoded.length / MAX_UDP_PAYLOAD);
    if (totalFragments === 0 || totalFragments > MAX_FRAGMENTS) {
      return false;
    }
    const msgId = (this.txMsgId = (this.txMsgId + 1) & 0xffffffff);
    for (let i = 0; i < totalFragments; i++) {
      const start = i * MAX_UDP_PAYLOAD;
      const end = Math.min(encoded.length, start + MAX_UDP_PAYLOAD);
      const slice = encoded.subarray(start, end);
      this.sendEncryptedDatagram(PKT_KIND_FRAME, msgId, i, totalFragments, slice, this.activePeer);
    }
    return true;
  }

  private sendEncryptedDatagram(
    kind: number,
    msgId: number,
    fragIdx: number,
    fragTotal: number,
    payload: Buffer,
    target: UdpCandidate
  ): void {
    if (!this.socket || this.closed) return;
    // Construct 12-byte unique IV: [1B role][3B random][4B counter][4B timeLow]
    const iv = Buffer.allocUnsafe(12);
    iv.writeUInt8(this.role === 'host' ? 1 : 2, 0);
    crypto.randomFillSync(iv, 1, 3);
    const counter = (this.txNonceCounter = (this.txNonceCounter + 1) >>> 0);
    iv.writeUInt32BE(counter, 4);
    iv.writeUInt32BE(Date.now() >>> 0, 8);

    const innerHeader = Buffer.allocUnsafe(7);
    innerHeader.writeUInt8(kind, 0);
    innerHeader.writeUInt32BE(msgId >>> 0, 1);
    innerHeader.writeUInt8(fragIdx & 0xff, 5);
    innerHeader.writeUInt8(fragTotal & 0xff, 6);

    const plaintext = Buffer.concat([innerHeader, payload]);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.sessionKey, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    const packet = Buffer.concat([MAGIC, iv, tag, encrypted]);
    this.socket.send(packet, target.port, target.ip);
  }

  private handlePacket(msg: Buffer, rinfo: dgram.RemoteInfo): void {
    if (this.closed || msg.length < 4) return;

    // 1. Check if this is a JSON control reply from the relay's UDP STUN rendezvous
    if (msg[0] === 0x7b /* '{' */) {
      try {
        const ctrl = JSON.parse(msg.toString('utf8')) as Record<string, unknown>;
        if (ctrl.op === 'stun-ack' && typeof ctrl.publicIp === 'string' && typeof ctrl.publicPort === 'number') {
          this.publicCandidate = { ip: ctrl.publicIp, port: ctrl.publicPort };
          this.emit('stun-ack', this.publicCandidate);
        } else if (
          ctrl.op === 'peer-endpoint' &&
          ctrl.token === this.punchToken &&
          typeof ctrl.ip === 'string' &&
          typeof ctrl.port === 'number'
        ) {
          this.addPeerCandidates([{ ip: ctrl.ip, port: ctrl.port }]);
        }
      } catch {
        // ignore invalid json
      }
      return;
    }

    // 2. Verify authenticated E2E AES-256-GCM datagram
    if (msg.length < 4 + 12 + 16 + 7) return;
    if (!msg.subarray(0, 4).equals(MAGIC)) return;

    const iv = msg.subarray(4, 16);
    const tag = msg.subarray(16, 32);
    const ciphertext = msg.subarray(32);

    let plaintext: Buffer;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', this.sessionKey, iv);
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      // Drop spoofed or corrupted packet silently
      return;
    }

    if (plaintext.length < 7) return;
    const kind = plaintext.readUInt8(0);
    const msgId = plaintext.readUInt32BE(1);
    const fragIdx = plaintext.readUInt8(5);
    const fragTotal = plaintext.readUInt8(6);
    const payload = plaintext.subarray(7);

    this.lastRxMs = Date.now();
    const sender: UdpCandidate = { ip: rinfo.address, port: rinfo.port };

    if (kind === PKT_KIND_PROBE) {
      if (payload.toString('utf8') !== this.punchToken) return;
      this.sendEncryptedDatagram(PKT_KIND_PROBE_ACK, 0, 0, 1, payload, sender);
      this.markConnected(sender);
      return;
    }

    if (kind === PKT_KIND_PROBE_ACK) {
      if (payload.toString('utf8') !== this.punchToken) return;
      this.markConnected(sender);
      return;
    }

    if (kind === PKT_KIND_KEEPALIVE) {
      return;
    }

    if (kind === PKT_KIND_FRAME) {
      if (!this.connected) {
        this.markConnected(sender);
      }
      if (fragTotal <= 1) {
        this.decodeAndEmitFrame(payload);
        return;
      }
      if (fragTotal > MAX_FRAGMENTS || fragIdx >= fragTotal) return;

      let entry = this.reassembly.get(msgId);
      if (!entry) {
        entry = {
          totalFragments: fragTotal,
          receivedCount: 0,
          parts: new Array(fragTotal),
          createdAt: Date.now(),
        };
        this.reassembly.set(msgId, entry);
      }
      if (!entry.parts[fragIdx]) {
        entry.parts[fragIdx] = Buffer.from(payload);
        entry.receivedCount++;
      }
      if (entry.receivedCount === entry.totalFragments) {
        this.reassembly.delete(msgId);
        const full = Buffer.concat(entry.parts as Buffer[]);
        this.decodeAndEmitFrame(full);
      }

      // Sweep stale partial frames older than 1.5s
      if (this.reassembly.size > 32) {
        const cutoff = Date.now() - 1500;
        for (const [k, v] of this.reassembly.entries()) {
          if (v.createdAt < cutoff) this.reassembly.delete(k);
        }
      }
    }
  }

  private decodeAndEmitFrame(buf: Buffer): void {
    try {
      const dec = new FrameDecoder();
      const frames: DecodedFrame[] = dec.push(buf);
      for (const f of frames) {
        this.emit('frame', f);
      }
    } catch {
      // ignore malformed datagram frame
    }
  }

  private markConnected(peer: UdpCandidate): void {
    const firstConnect = !this.connected;
    this.activePeer = peer;
    this.connected = true;
    this.lastRxMs = Date.now();
    this.stopHolePunching();

    if (firstConnect) {
      this.startKeepalive();
      this.emit('connected', peer);
    }
  }

  private startKeepalive(): void {
    if (this.keepaliveTimer) return;
    this.keepaliveTimer = setInterval(() => {
      if (this.closed || !this.connected || !this.activePeer) return;
      // Send keepalive packet to keep NAT pinhole open
      this.sendEncryptedDatagram(PKT_KIND_KEEPALIVE, 0, 0, 1, Buffer.alloc(0), this.activePeer);
      // If peer has gone silent for > 6 seconds, gracefully fall back to TCP TLS
      if (Date.now() - this.lastRxMs > 6000) {
        this.connected = false;
        this.emit('fallback-tcp');
      }
    }, 1500);
    this.keepaliveTimer.unref();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.connected = false;
    this.stopHolePunching();
    if (this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
    this.reassembly.clear();
    if (this.socket) {
      try {
        this.socket.close();
      } catch {
        // ignore
      }
      this.socket = null;
    }
  }
}
