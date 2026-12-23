import path from 'node:path';
import { AclRule, CapabilityFlags, PermissionProfile } from './types';

export function fullCapabilities(): CapabilityFlags {
  return {
    hearAudio: true,
    controlInput: true,
    accessClipboard: true,
    useFileManager: true,
    lockRemoteInput: true,
    triggerRestart: true,
    useWhiteboard: true,
    createTcpTunnels: true,
    enablePrivacyMode: true,
    recordSession: true,
    showOperatorCursor: true,
    querySysInfo: true,
    useRemotePrint: true,
  };
}

export function screenSharingCapabilities(): CapabilityFlags {
  return {
    hearAudio: true,
    controlInput: false,
    accessClipboard: false,
    useFileManager: false,
    lockRemoteInput: false,
    triggerRestart: false,
    useWhiteboard: true,
    createTcpTunnels: false,
    enablePrivacyMode: false,
    recordSession: false,
    showOperatorCursor: true,
    querySysInfo: false,
    useRemotePrint: false,
  };
}

export function defaultInteractiveCapabilities(): CapabilityFlags {
  return {
    hearAudio: true,
    controlInput: true,
    accessClipboard: true,
    useFileManager: true,
    lockRemoteInput: false,
    triggerRestart: false,
    useWhiteboard: true,
    createTcpTunnels: false,
    enablePrivacyMode: false,
    recordSession: true,
    showOperatorCursor: true,
    querySysInfo: true,
    useRemotePrint: false,
  };
}

export function createBuiltInProfiles(): PermissionProfile[] {
  return [
    {
      id: 'default',
      name: 'Default',
      builtIn: true,
      allowUnattended: false,
      requireTotp: false,
      capabilities: defaultInteractiveCapabilities(),
    },
    {
      id: 'full-access',
      name: 'Full Access',
      builtIn: true,
      allowUnattended: false,
      requireTotp: false,
      capabilities: fullCapabilities(),
    },
    {
      id: 'screen-sharing',
      name: 'Screen Sharing (View Only)',
      builtIn: true,
      allowUnattended: false,
      requireTotp: false,
      capabilities: screenSharingCapabilities(),
    },
    {
      id: 'unattended',
      name: 'Unattended Access',
      builtIn: true,
      allowUnattended: false, // Becomes active once user sets an unattended password
      requireTotp: false,
      capabilities: fullCapabilities(),
    },
  ];
}

function wildcardToRegex(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function ipv4ToUint32(ip: string): number | null {
  const clean = ip.replace(/^::ffff:/i, '');
  const parts = clean.split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    acc = (acc << 8) | n;
  }
  return acc >>> 0;
}

function matchCidr(ip: string, cidr: string): boolean {
  const [net, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(net);
  if (ipNum === null || netNum === null) return false;
  if (prefix === 0) return true;
  const mask = (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export interface PeerIdentityContext {
  numericId: string;
  alias: string;
  fingerprint: string;
  remoteIp: string;
}

export function matchesAclPattern(pattern: string, peer: PeerIdentityContext): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) return false;

  const cleanIp = peer.remoteIp.replace(/^::ffff:/i, '');

  // CIDR notation check
  if (trimmed.includes('/')) {
    return matchCidr(cleanIp, trimmed);
  }

  // Fingerprint exact or prefix match (normalized without colons)
  const normPat = trimmed.replace(/:/g, '').toUpperCase();
  const normFp = peer.fingerprint.replace(/:/g, '').toUpperCase();
  if (/^[0-9A-F]{12,64}$/.test(normPat) && normFp.startsWith(normPat)) {
    return true;
  }

  // Exact IP match
  if (trimmed === cleanIp) {
    return true;
  }

  // Wildcard match against numeric ID or alias
  const re = wildcardToRegex(trimmed);
  return re.test(peer.numericId) || re.test(peer.alias);
}

/**
 * Evaluates ACL rules.
 * - If ACL is disabled, all peers are allowed.
 * - Explicit deny rules take precedence over allow rules.
 * - When ACL is enabled, at least one allow rule must match.
 */
export function evaluateAcl(
  aclEnabled: boolean,
  rules: AclRule[],
  peer: PeerIdentityContext
): { allowed: boolean; reason?: string } {
  if (!aclEnabled) {
    return { allowed: true };
  }

  const activeRules = rules.filter((r) => r.enabled);
  for (const rule of activeRules) {
    if (rule.action === 'deny' && matchesAclPattern(rule.pattern, peer)) {
      return { allowed: false, reason: `Blocked by ACL rule "${rule.label}" (${rule.pattern})` };
    }
  }

  for (const rule of activeRules) {
    if (rule.action === 'allow' && matchesAclPattern(rule.pattern, peer)) {
      return { allowed: true };
    }
  }

  return { allowed: false, reason: 'Peer not present in ACL allowlist' };
}

export function intersectCapabilities(a: CapabilityFlags, b: CapabilityFlags): CapabilityFlags {
  return {
    hearAudio: a.hearAudio && b.hearAudio,
    controlInput: a.controlInput && b.controlInput,
    accessClipboard: a.accessClipboard && b.accessClipboard,
    useFileManager: a.useFileManager && b.useFileManager,
    lockRemoteInput: a.lockRemoteInput && b.lockRemoteInput,
    triggerRestart: a.triggerRestart && b.triggerRestart,
    useWhiteboard: a.useWhiteboard && b.useWhiteboard,
    createTcpTunnels: a.createTcpTunnels && b.createTcpTunnels,
    enablePrivacyMode: a.enablePrivacyMode && b.enablePrivacyMode,
    recordSession: a.recordSession && b.recordSession,
    showOperatorCursor: a.showOperatorCursor && b.showOperatorCursor,
    querySysInfo: a.querySysInfo && b.querySysInfo,
    useRemotePrint: a.useRemotePrint && b.useRemotePrint,
  };
}

export interface PathJailOptions {
  platform?: NodeJS.Platform;
  resolveRealPath?: (p: string) => string;
}

function resolveWithNearestRealAncestor(target: string, resolveRealPath?: (p: string) => string): string {
  const abs = path.resolve(target);
  if (!resolveRealPath) return abs;

  const missingSegments: string[] = [];
  let cursor = abs;
  while (true) {
    try {
      const real = resolveRealPath(cursor);
      return missingSegments.length > 0 ? path.join(real, ...missingSegments.reverse()) : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return abs;
      }
      missingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function normalizePathForCompare(p: string, platform: NodeJS.Platform): string {
  const resolved = path.resolve(p);
  const trimmed =
    resolved.length > 1 && /[\\/]$/.test(resolved) && !/^[a-zA-Z]:[\\/]$/.test(resolved)
      ? resolved.replace(/[\\/]+$/, '')
      : resolved;
  return platform === 'win32' ? trimmed.toLowerCase() : trimmed;
}

/**
 * Checks whether `targetPath` is inside one of the host's configured File Manager allowed folders.
 * When `allowedDirs` is empty/undefined, access is unrestricted (returns true).
 * Resolves `..` traversal and follows symlinks via `resolveRealPath` to prevent jail escapes.
 */
export function isPathWithinAllowedDirs(
  targetPath: string,
  allowedDirs?: string[],
  options: PathJailOptions = {}
): boolean {
  const cleaned = (allowedDirs ?? []).map((d) => d.trim()).filter(Boolean);
  if (cleaned.length === 0) return true;
  if (!targetPath || !targetPath.trim()) return false;

  const platform = options.platform ?? process.platform;
  const resolvedTarget = normalizePathForCompare(
    resolveWithNearestRealAncestor(targetPath, options.resolveRealPath),
    platform
  );

  for (const root of cleaned) {
    const resolvedRoot = normalizePathForCompare(
      resolveWithNearestRealAncestor(root, options.resolveRealPath),
      platform
    );
    if (resolvedTarget === resolvedRoot) return true;
    const prefix = resolvedRoot.endsWith(path.sep) ? resolvedRoot : `${resolvedRoot}${path.sep}`;
    if (resolvedTarget.startsWith(prefix)) return true;
  }

  return false;
}

export function isExactAllowedRoot(
  targetPath: string,
  allowedDirs?: string[],
  options: PathJailOptions = {}
): boolean {
  const cleaned = (allowedDirs ?? []).map((d) => d.trim()).filter(Boolean);
  if (cleaned.length === 0 || !targetPath) return false;
  const platform = options.platform ?? process.platform;
  const resolvedTarget = normalizePathForCompare(
    resolveWithNearestRealAncestor(targetPath, options.resolveRealPath),
    platform
  );
  return cleaned.some(
    (root) =>
      normalizePathForCompare(resolveWithNearestRealAncestor(root, options.resolveRealPath), platform) ===
      resolvedTarget
  );
}
