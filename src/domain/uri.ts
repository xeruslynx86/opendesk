import { ConnectRequest, SessionMode } from './types';

export const DEFAULT_OPENDESK_PORT = 47690;

/**
 * Parses an OpenDesk target string or URI:
 *   - `192.168.1.50`
 *   - `192.168.1.50:47690`
 *   - `[fd00::1]:47690`
 *   - `workstation.lan`
 *   - `482910345` (9-digit ID via configured self-hosted relay)
 *   - `finance-ws01@acme` (alias via configured self-hosted relay)
 *   - `opendesk://10.0.0.5:47690?mode=file-transfer`
 *   - `opendesk:482910345`
 */
export function parseOpenDeskTarget(rawInput: string, defaultPort = DEFAULT_OPENDESK_PORT): ConnectRequest {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Target address or ID cannot be empty');
  }

  let mode: SessionMode = 'desktop';
  let expectedFingerprint: string | undefined;
  let body = trimmed;

  if (/^opendesk:/i.test(body)) {
    const withoutScheme = body.replace(/^opendesk:(\/\/)?/i, '');
    const [addrPart, queryPart] = withoutScheme.split('?');
    body = addrPart.replace(/\/+$/, '');
    if (queryPart) {
      const params = new URLSearchParams(queryPart);
      const qMode = params.get('mode');
      if (qMode === 'file-transfer' || qMode === 'desktop' || qMode === 'terminal') {
        mode = qMode;
      }
      const fp = params.get('fp') ?? params.get('fingerprint');
      if (fp) expectedFingerprint = fp;
    }
  }

  // 9-digit numeric ID (with optional spaces) or alias@namespace -> relay lookup
  const compactDigits = body.replace(/\s+/g, '');
  if (/^\d{9,10}$/.test(compactDigits)) {
    return {
      host: compactDigits,
      port: defaultPort,
      useRelay: true,
      targetId: compactDigits,
      mode,
      expectedFingerprint,
    };
  }

  if (/^[a-z0-9._-]+@[a-z0-9._-]+$/i.test(body)) {
    return {
      host: body,
      port: defaultPort,
      useRelay: true,
      targetId: body,
      mode,
      expectedFingerprint,
    };
  }

  // IPv6 bracketed `[addr]:port`
  const v6Match = /^\[([^\]]+)\](?::(\d+))?$/.exec(body);
  if (v6Match) {
    const port = v6Match[2] ? Number(v6Match[2]) : defaultPort;
    return { host: v6Match[1], port, useRelay: false, mode, expectedFingerprint };
  }

  // host:port
  const lastColon = body.lastIndexOf(':');
  if (lastColon > 0 && body.indexOf(':') === lastColon) {
    const host = body.slice(0, lastColon);
    const port = Number(body.slice(lastColon + 1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid port in "${trimmed}"`);
    }
    return { host, port, useRelay: false, mode, expectedFingerprint };
  }

  return {
    host: body,
    port: defaultPort,
    useRelay: false,
    mode,
    expectedFingerprint,
  };
}

export interface ParsedCliArgs {
  portable: boolean;
  headlessService: boolean;
  getId: boolean;
  getAlias: boolean;
  getFingerprint: boolean;
  getStatus: boolean;
  setPasswordStdin: boolean;
  profileId?: string;
  connectTarget?: string;
  mode: SessionMode;
  fullscreen: boolean;
  tunnelSpecs: Array<{
    direction: 'forward' | 'reverse';
    localPort: number;
    remoteHost: string;
    remotePort: number;
  }>;
  shortcutFile?: string;
  dataDir?: string;
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    portable: false,
    headlessService: false,
    getId: false,
    getAlias: false,
    getFingerprint: false,
    getStatus: false,
    setPasswordStdin: false,
    mode: 'desktop',
    fullscreen: false,
    tunnelSpecs: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--portable') result.portable = true;
    else if (arg === '--service') result.headlessService = true;
    else if (arg === '--get-id') result.getId = true;
    else if (arg === '--get-alias') result.getAlias = true;
    else if (arg === '--get-fingerprint') result.getFingerprint = true;
    else if (arg === '--get-status') result.getStatus = true;
    else if (arg === '--set-password') result.setPasswordStdin = true;
    else if (arg === '--file-transfer') result.mode = 'file-transfer';
    else if (arg === '--terminal') result.mode = 'terminal';
    else if (arg === '--fullscreen') result.fullscreen = true;
    else if (arg === '--profile' && argv[i + 1]) result.profileId = argv[++i];
    else if (arg === '--data-dir' && argv[i + 1]) result.dataDir = argv[++i];
    else if (arg === '--connect' && argv[i + 1]) result.connectTarget = argv[++i];
    else if (arg === '--tunnel' && argv[i + 1]) {
      // format: L:8080:127.0.0.1:80 or R:9000:127.0.0.1:3000
      const spec = argv[++i];
      const parts = spec.split(':');
      if (parts.length === 4) {
        result.tunnelSpecs.push({
          direction: parts[0].toUpperCase() === 'R' ? 'reverse' : 'forward',
          localPort: Number(parts[1]),
          remoteHost: parts[2],
          remotePort: Number(parts[3]),
        });
      }
    } else if (/^opendesk:/i.test(arg)) {
      result.connectTarget = arg;
    } else if (arg.endsWith('.opendesk')) {
      result.shortcutFile = arg;
    }
  }

  return result;
}
