import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { TailscalePeer, TailscaleStatusSnapshot } from '../domain/types';
import { probeTcpPeer } from './tls-transport';

interface RawTailscaleNode {
  ID?: string;
  HostName?: string;
  DNSName?: string;
  TailscaleIPs?: string[];
  OS?: string;
  Online?: boolean;
  LastSeen?: string;
}

interface RawTailscaleStatus {
  BackendState?: string;
  CurrentTailnet?: { Name?: string };
  Self?: RawTailscaleNode;
  Peer?: Record<string, RawTailscaleNode>;
}

function pickIpv4(ips?: string[]): string {
  if (!Array.isArray(ips) || ips.length === 0) return '';
  return ips.find((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip)) ?? ips[0] ?? '';
}

function cleanDnsName(dns?: string): string {
  return (dns || '').replace(/\.+$/, '');
}

/**
 * Pure parser for `tailscale status --json` output (compatible with both Tailscale and self-hosted Headscale).
 */
export function parseTailscaleStatusJson(rawJson: string, defaultPort: number): TailscaleStatusSnapshot {
  const parsed = JSON.parse(rawJson) as RawTailscaleStatus;
  const backendState = String(parsed.BackendState || 'Unknown');
  const running = backendState === 'Running';

  const selfIp = pickIpv4(parsed.Self?.TailscaleIPs) || undefined;
  const selfDnsName = cleanDnsName(parsed.Self?.DNSName) || undefined;
  const selfHostname = parsed.Self?.HostName || undefined;
  const tailnetName = parsed.CurrentTailnet?.Name || undefined;

  const peers: TailscalePeer[] = [];
  for (const [key, node] of Object.entries(parsed.Peer ?? {})) {
    const ip = pickIpv4(node.TailscaleIPs);
    if (!ip) continue;
    const dnsName = cleanDnsName(node.DNSName);
    const hostname = node.HostName || dnsName.split('.')[0] || ip;
    peers.push({
      id: node.ID || key,
      hostname,
      dnsName,
      ip,
      os: String(node.OS || 'unknown').toLowerCase(),
      online: Boolean(node.Online),
      openDeskReachable: false,
      port: defaultPort,
      lastSeen: node.LastSeen,
    });
  }

  peers.sort((a, b) => Number(b.online) - Number(a.online) || a.hostname.localeCompare(b.hostname));

  return {
    installed: true,
    running,
    backendState,
    selfIp,
    selfDnsName,
    selfHostname,
    tailnetName,
    peers,
    checkedAt: new Date().toISOString(),
  };
}

export function resolveTailscaleCliPath(): string | null {
  const candidates: string[] = [];
  if (process.platform === 'win32') {
    candidates.push(
      'C:\\Program Files\\Tailscale\\tailscale.exe',
      'C:\\Program Files (x86)\\Tailscale\\tailscale.exe',
      'tailscale.exe'
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Tailscale.app/Contents/MacOS/Tailscale',
      '/opt/homebrew/bin/tailscale',
      '/usr/local/bin/tailscale',
      'tailscale'
    );
  } else {
    candidates.push('/usr/bin/tailscale', '/usr/local/bin/tailscale', 'tailscale');
  }

  for (const c of candidates) {
    if (c.includes('/') || c.includes('\\')) {
      if (fs.existsSync(c)) return c;
    } else {
      return c;
    }
  }
  return null;
}

export class TailscaleDiscoveryService extends EventEmitter {
  private timer: NodeJS.Timeout | null = null;
  private refreshing = false;
  private openDeskPort: number;
  private snapshot: TailscaleStatusSnapshot = {
    installed: false,
    running: false,
    backendState: 'NotDetected',
    peers: [],
    checkedAt: new Date().toISOString(),
  };

  constructor(openDeskPort: number) {
    super();
    this.openDeskPort = openDeskPort;
  }

  getSnapshot(): TailscaleStatusSnapshot {
    return this.snapshot;
  }

  setOpenDeskPort(port: number): void {
    this.openDeskPort = port;
  }

  start(): void {
    if (this.timer) return;
    void this.refresh();
    this.timer = setInterval(() => {
      void this.refresh();
    }, 15_000);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async refresh(): Promise<TailscaleStatusSnapshot> {
    if (this.refreshing) return this.snapshot;
    this.refreshing = true;
    try {
      const cli = resolveTailscaleCliPath();
      if (!cli) {
        this.snapshot = {
          installed: false,
          running: false,
          backendState: 'NotInstalled',
          peers: [],
          checkedAt: new Date().toISOString(),
        };
        this.emit('status-changed', this.snapshot);
        return this.snapshot;
      }

      const rawJson = await new Promise<string | null>((resolve) => {
        execFile(cli, ['status', '--json'], { windowsHide: true, timeout: 4000, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
          if (err || !stdout.trim()) return resolve(null);
          resolve(stdout);
        });
      });

      if (!rawJson) {
        this.snapshot = {
          installed: false,
          running: false,
          backendState: 'Unavailable',
          peers: [],
          checkedAt: new Date().toISOString(),
        };
        this.emit('status-changed', this.snapshot);
        return this.snapshot;
      }

      const parsed = parseTailscaleStatusJson(rawJson, this.openDeskPort);

      // Actively probe online Tailnet peers for a listening OpenDesk port (750ms timeout)
      if (parsed.running && parsed.peers.length > 0) {
        const onlinePeers = parsed.peers.filter((p) => p.online).slice(0, 32);
        await Promise.all(
          onlinePeers.map(async (peer) => {
            peer.openDeskReachable = await probeTcpPeer(peer.ip, peer.port, 750);
          })
        );
        parsed.peers.sort(
          (a, b) =>
            Number(b.openDeskReachable) - Number(a.openDeskReachable) ||
            Number(b.online) - Number(a.online) ||
            a.hostname.localeCompare(b.hostname)
        );
      }

      this.snapshot = parsed;
      this.emit('status-changed', this.snapshot);
      return this.snapshot;
    } catch {
      return this.snapshot;
    } finally {
      this.refreshing = false;
    }
  }
}
