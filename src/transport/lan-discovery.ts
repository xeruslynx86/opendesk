import dgram from 'node:dgram';
import os from 'node:os';
import { EventEmitter } from 'node:events';
import { DiscoveredPeer, IdentityData } from '../domain/types';
import { normalizePlatform } from '../domain/keymap';

const DISCOVERY_MAGIC = 'OPENDESK_LAN_V1';
const DISCOVERY_PORT = 47692;
const PEER_TTL_MS = 16_000;

export class LanDiscoveryService extends EventEmitter {
  private socket: dgram.Socket | null = null;
  private broadcastTimer: NodeJS.Timeout | null = null;
  private pruneTimer: NodeJS.Timeout | null = null;
  private peers = new Map<string, DiscoveredPeer>();
  private identity: IdentityData;
  private listenPort: number;

  constructor(identity: IdentityData, listenPort: number) {
    super();
    this.identity = identity;
    this.listenPort = listenPort;
  }

  start(): void {
    if (this.socket) return;
    try {
      const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this.socket = sock;

      sock.on('error', () => {
        // Non-fatal if another instance holds UDP broadcast port
      });

      sock.on('message', (msg, rinfo) => {
        try {
          const parsed = JSON.parse(msg.toString('utf8')) as Record<string, unknown>;
          if (parsed.magic !== DISCOVERY_MAGIC) return;
          const numericId = String(parsed.numericId || '');
          if (!numericId || numericId === this.identity.numericId) return;

          const peer: DiscoveredPeer = {
            numericId,
            alias: String(parsed.alias || numericId),
            hostname: String(parsed.hostname || rinfo.address),
            ip: rinfo.address,
            port: Number(parsed.port) || 47690,
            os: normalizePlatform(String(parsed.os || 'unknown')),
            fingerprint: String(parsed.fingerprint || ''),
            lastSeenMs: Date.now(),
          };
          this.peers.set(numericId, peer);
          this.emit('peers-changed', this.getPeers());
        } catch {
          // ignore non-OpenDesk UDP chatter
        }
      });

      sock.bind(DISCOVERY_PORT, () => {
        try {
          sock.setBroadcast(true);
        } catch {
          // ignore
        }
        this.broadcastAnnouncement();
        this.broadcastTimer = setInterval(() => this.broadcastAnnouncement(), 4000);
        this.pruneTimer = setInterval(() => this.pruneStalePeers(), 5000);
      });
    } catch {
      // ignore UDP bind failure
    }
  }

  private broadcastAnnouncement(): void {
    if (!this.socket) return;
    const payload = Buffer.from(
      JSON.stringify({
        magic: DISCOVERY_MAGIC,
        numericId: this.identity.numericId,
        alias: this.identity.alias,
        hostname: os.hostname(),
        port: this.listenPort,
        os: process.platform,
        fingerprint: this.identity.fingerprint,
      }),
      'utf8'
    );

    const targets = new Set<string>(['255.255.255.255']);
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces)) {
      for (const entry of entries ?? []) {
        if (entry.family === 'IPv4' && !entry.internal && entry.netmask) {
          const ipParts = entry.address.split('.').map(Number);
          const maskParts = entry.netmask.split('.').map(Number);
          if (ipParts.length === 4 && maskParts.length === 4) {
            const bcast = ipParts.map((b, i) => (b | (~maskParts[i] & 0xff))).join('.');
            targets.add(bcast);
          }
        }
      }
    }

    for (const addr of targets) {
      try {
        this.socket.send(payload, 0, payload.length, DISCOVERY_PORT, addr);
      } catch {
        // ignore unreachable interface
      }
    }
  }

  private pruneStalePeers(): void {
    const now = Date.now();
    let changed = false;
    for (const [id, peer] of this.peers.entries()) {
      if (now - peer.lastSeenMs > PEER_TTL_MS) {
        this.peers.delete(id);
        changed = true;
      }
    }
    if (changed) {
      this.emit('peers-changed', this.getPeers());
    }
  }

  getPeers(): DiscoveredPeer[] {
    return Array.from(this.peers.values()).sort((a, b) => a.hostname.localeCompare(b.hostname));
  }

  updateIdentity(identity: IdentityData, listenPort: number): void {
    this.identity = identity;
    this.listenPort = listenPort;
  }

  stop(): void {
    if (this.broadcastTimer) {
      clearInterval(this.broadcastTimer);
      this.broadcastTimer = null;
    }
    if (this.pruneTimer) {
      clearInterval(this.pruneTimer);
      this.pruneTimer = null;
    }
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
