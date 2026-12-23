import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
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
  Active?: boolean;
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
 * Parses macOS Tailscale App Store / Network Extension `sameuserproof-<port>-<token>` filenames.
 */
export function parseSameUserProofFilename(fileName: string): { port: number; token: string } | null {
  const m = /^sameuserproof-(\d+)-([A-Za-z0-9_-]+)$/.exec(fileName.trim());
  if (!m) return null;
  const port = Number.parseInt(m[1], 10);
  const token = m[2];
  if (!Number.isFinite(port) || port <= 0 || port > 65535 || !token) return null;
  return { port, token };
}

/**
 * Pure parser for `tailscale status --json` or `/localapi/v0/status` output
 * (compatible with Tailscale macOS App Store, Standalone, Windows, Linux, and Headscale).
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
    // Some LocalAPI versions report Active=true even when Online is omitted
    const online = node.Online !== undefined ? Boolean(node.Online) : Boolean(node.Active);
    peers.push({
      id: node.ID || key,
      hostname,
      dnsName,
      ip,
      os: String(node.OS || 'unknown').toLowerCase(),
      online,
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

export function resolveTailscaleCliCandidates(): string[] {
  const candidates: string[] = [];
  if (process.platform === 'win32') {
    candidates.push(
      'C:\\Program Files\\Tailscale\\tailscale.exe',
      'C:\\Program Files (x86)\\Tailscale\\tailscale.exe',
      path.join(process.env.LOCALAPPDATA || '', 'Tailscale', 'tailscale.exe'),
      'tailscale.exe'
    );
  } else if (process.platform === 'darwin') {
    // Prefer dedicated CLI shims before the GUI bundle binary
    candidates.push(
      '/opt/homebrew/bin/tailscale',
      '/usr/local/bin/tailscale',
      '/Library/Tailscale/tailscale',
      '/Applications/Tailscale.app/Contents/MacOS/Tailscale',
      path.join(os.homedir(), 'Applications', 'Tailscale.app', 'Contents', 'MacOS', 'Tailscale'),
      'tailscale'
    );
  } else {
    candidates.push('/usr/bin/tailscale', '/usr/local/bin/tailscale', '/snap/bin/tailscale', 'tailscale');
  }

  const out: string[] = [];
  for (const c of candidates) {
    if (!c) continue;
    if (c.includes('/') || c.includes('\\')) {
      if (fs.existsSync(c)) out.push(c);
    } else {
      out.push(c);
    }
  }
  return out;
}

export function resolveTailscaleCliPath(): string | null {
  return resolveTailscaleCliCandidates()[0] ?? null;
}

function httpGetJson(options: http.RequestOptions, timeoutMs = 2500): Promise<string | null> {
  return new Promise((resolve) => {
    const req = http.get(options, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        resolve(null);
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total <= 8 * 1024 * 1024) {
          chunks.push(chunk);
        }
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8').trim();
        resolve(text.startsWith('{') ? text : null);
      });
      res.on('error', () => resolve(null));
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      resolve(null);
    });
    req.on('error', () => resolve(null));
  });
}

async function queryMacLocalApi(): Promise<string | null> {
  if (process.platform !== 'darwin') return null;
  const groupBase = path.join(os.homedir(), 'Library', 'Group Containers');
  if (!fs.existsSync(groupBase)) return null;

  let containerDirs: string[] = [];
  try {
    containerDirs = fs
      .readdirSync(groupBase)
      .filter((name) => name.toLowerCase().includes('tailscale'))
      .map((name) => path.join(groupBase, name));
  } catch {
    return null;
  }

  const proofs: Array<{ port: number; token: string; mtimeMs: number }> = [];
  for (const dir of containerDirs) {
    try {
      for (const fname of fs.readdirSync(dir)) {
        const parsed = parseSameUserProofFilename(fname);
        if (!parsed) continue;
        const stat = fs.statSync(path.join(dir, fname));
        proofs.push({ ...parsed, mtimeMs: stat.mtimeMs });
      }
    } catch {
      // ignore unreadable group container
    }
  }

  proofs.sort((a, b) => b.mtimeMs - a.mtimeMs);
  for (const proof of proofs) {
    const auth = Buffer.from(`:${proof.token}`, 'utf8').toString('base64');
    const json = await httpGetJson({
      host: '127.0.0.1',
      port: proof.port,
      path: '/localapi/v0/status',
      headers: {
        Authorization: `Basic ${auth}`,
        'Sec-Tailscale': 'localapi',
      },
    });
    if (json) return json;
  }

  return null;
}

async function queryUnixSocketLocalApi(): Promise<string | null> {
  if (process.platform === 'win32') return null;
  const sockets = [
    '/var/run/tailscale/tailscaled.sock',
    '/run/tailscale/tailscaled.sock',
    '/tmp/tailscaled.sock',
  ];
  for (const sockPath of sockets) {
    if (!fs.existsSync(sockPath)) continue;
    const json = await httpGetJson({
      socketPath: sockPath,
      path: '/localapi/v0/status',
      headers: {
        Host: 'local-tailscaled.sock',
        'Sec-Tailscale': 'localapi',
      },
    });
    if (json) return json;
  }
  return null;
}

async function queryCliCandidates(): Promise<{ json: string | null; hadInstalledBinary: boolean }> {
  const candidates = resolveTailscaleCliCandidates();
  let hadInstalledBinary =
    process.platform === 'darwin' && fs.existsSync('/Applications/Tailscale.app');

  const augmentedEnv = {
    ...process.env,
    PATH:
      process.platform === 'win32'
        ? process.env.PATH
        : ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin', process.env.PATH || '']
            .filter(Boolean)
            .join(':'),
  };

  for (const cli of candidates) {
    if (cli.includes('/') || cli.includes('\\')) {
      hadInstalledBinary = true;
    }
    const raw = await new Promise<string | null>((resolve) => {
      execFile(
        cli,
        ['status', '--json'],
        { windowsHide: true, timeout: 4500, maxBuffer: 8 * 1024 * 1024, env: augmentedEnv },
        (err, stdout) => {
          const trimmed = (stdout || '').trim();
          if (trimmed.startsWith('{') && trimmed.includes('"BackendState"')) {
            return resolve(trimmed);
          }
          if (err) return resolve(null);
          resolve(null);
        }
      );
    });
    if (raw) {
      return { json: raw, hadInstalledBinary: true };
    }
  }

  return { json: null, hadInstalledBinary };
}

async function probePeerResilient(ip: string, port: number): Promise<boolean> {
  if (await probeTcpPeer(ip, port, 2200)) return true;
  // Cold DERP wake-up on Tailscale can drop or delay the very first SYN; retry once quickly
  await new Promise((r) => setTimeout(r, 150));
  return await probeTcpPeer(ip, port, 1600);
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
      let rawJson: string | null = null;
      let source: TailscaleStatusSnapshot['source'] = undefined;

      // 1. macOS LocalAPI (works natively with Mac App Store & Standalone Network Extension without CLI)
      rawJson = await queryMacLocalApi();
      if (rawJson) {
        source = 'localapi';
      }

      // 2. Unix socket LocalAPI (Linux / macOS tailscaled daemon)
      if (!rawJson) {
        rawJson = await queryUnixSocketLocalApi();
        if (rawJson) source = 'unix-socket';
      }

      // 3. Multi-path CLI fallback
      let hadInstalledBinary = false;
      if (!rawJson) {
        const cliRes = await queryCliCandidates();
        rawJson = cliRes.json;
        hadInstalledBinary = cliRes.hadInstalledBinary;
        if (rawJson) source = 'cli';
      }

      if (!rawJson) {
        this.snapshot = {
          installed: hadInstalledBinary,
          running: false,
          backendState: hadInstalledBinary ? 'Unavailable' : 'NotInstalled',
          peers: [],
          checkedAt: new Date().toISOString(),
          diagnosticMessage: hadInstalledBinary
            ? 'Tailscale app detected, but its background tunnel is not running yet. Open Tailscale and click Connect.'
            : undefined,
        };
        this.emit('status-changed', this.snapshot);
        return this.snapshot;
      }

      const parsed = parseTailscaleStatusJson(rawJson, this.openDeskPort);
      parsed.source = source;

      // Actively probe online Tailnet peers for a listening OpenDesk port (DERP-resilient timeout)
      if (parsed.running && parsed.peers.length > 0) {
        const onlinePeers = parsed.peers.filter((p) => p.online).slice(0, 32);
        await Promise.all(
          onlinePeers.map(async (peer) => {
            peer.openDeskReachable = await probePeerResilient(peer.ip, peer.port);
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
