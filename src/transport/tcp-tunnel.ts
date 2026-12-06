import net from 'node:net';
import crypto from 'node:crypto';
import { MessageType } from '../domain/protocol';
import { TcpTunnelRule } from '../domain/types';

export type SendFrameFn = (type: MessageType, meta: object, binary?: Buffer) => void;

interface ActiveListener {
  rule: TcpTunnelRule;
  server: net.Server;
}

/**
 * Manages encrypted Layer-4 Forward & Reverse TCP port forwarding
 * multiplexed over a single OpenDesk TLS session.
 */
export class TcpTunnelManager {
  private readonly sendFrame: SendFrameFn;
  private listeners = new Map<string, ActiveListener>();
  private sockets = new Map<string, { socket: net.Socket; ruleId?: string }>();
  private onRulesChanged?: (rules: TcpTunnelRule[]) => void;

  constructor(sendFrame: SendFrameFn, onRulesChanged?: (rules: TcpTunnelRule[]) => void) {
    this.sendFrame = sendFrame;
    this.onRulesChanged = onRulesChanged;
  }

  getRules(): TcpTunnelRule[] {
    return Array.from(this.listeners.values()).map((l) => ({ ...l.rule }));
  }

  async addForwardTunnel(localHost: string, localPort: number, remoteHost: string, remotePort: number): Promise<TcpTunnelRule> {
    const id = crypto.randomUUID();
    const rule: TcpTunnelRule = {
      id,
      direction: 'forward',
      localHost: localHost || '127.0.0.1',
      localPort,
      remoteHost: remoteHost || '127.0.0.1',
      remotePort,
      active: false,
      bytesIn: 0,
      bytesOut: 0,
    };

    const server = net.createServer((clientSocket) => {
      const streamId = crypto.randomUUID();
      clientSocket.setNoDelay(true);
      this.sockets.set(streamId, { socket: clientSocket, ruleId: id });

      this.sendFrame(MessageType.TunnelOpen, {
        streamId,
        targetHost: rule.remoteHost,
        targetPort: rule.remotePort,
      });

      clientSocket.on('data', (chunk) => {
        rule.bytesOut += chunk.length;
        this.sendFrame(MessageType.TunnelData, { streamId }, chunk);
      });

      const cleanup = () => {
        if (this.sockets.has(streamId)) {
          this.sockets.delete(streamId);
          this.sendFrame(MessageType.TunnelClose, { streamId });
        }
      };
      clientSocket.once('close', cleanup);
      clientSocket.once('error', cleanup);
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(rule.localPort, rule.localHost, () => {
        const addr = server.address();
        if (typeof addr === 'object' && addr) {
          rule.localPort = addr.port;
        }
        rule.active = true;
        resolve();
      });
    });

    this.listeners.set(id, { rule, server });
    this.emitChanged();
    return { ...rule };
  }

  requestReverseTunnel(remoteBindPort: number, localTargetHost: string, localTargetPort: number): TcpTunnelRule {
    const id = crypto.randomUUID();
    const rule: TcpTunnelRule = {
      id,
      direction: 'reverse',
      localHost: localTargetHost || '127.0.0.1',
      localPort: localTargetPort,
      remoteHost: '127.0.0.1',
      remotePort: remoteBindPort,
      active: true,
      bytesIn: 0,
      bytesOut: 0,
    };
    this.sendFrame(MessageType.TunnelReverseBind, {
      ruleId: id,
      bindHost: '127.0.0.1',
      bindPort: remoteBindPort,
      targetHost: rule.localHost,
      targetPort: rule.localPort,
    });
    return rule;
  }

  removeTunnel(ruleId: string): void {
    const entry = this.listeners.get(ruleId);
    if (entry) {
      entry.server.close();
      this.listeners.delete(ruleId);
      this.emitChanged();
    }
  }

  handleRemoteOpen(streamId: string, targetHost: string, targetPort: number): void {
    const sock = net.createConnection({ host: targetHost, port: targetPort });
    sock.setNoDelay(true);
    this.sockets.set(streamId, { socket: sock });

    sock.once('connect', () => {
      this.sendFrame(MessageType.TunnelOpened, { streamId, ok: true });
    });

    sock.on('data', (chunk) => {
      this.sendFrame(MessageType.TunnelData, { streamId }, chunk);
    });

    const closeHandler = (err?: Error) => {
      if (this.sockets.has(streamId)) {
        this.sockets.delete(streamId);
        this.sendFrame(MessageType.TunnelClose, { streamId, error: err?.message });
      }
    };
    sock.once('close', () => closeHandler());
    sock.once('error', (err) => closeHandler(err));
  }

  handleRemoteReverseBind(bindHost: string, bindPort: number, targetHost: string, targetPort: number): void {
    void this.addForwardTunnel(bindHost || '127.0.0.1', bindPort, targetHost || '127.0.0.1', targetPort).catch(
      () => {
        // bind failed on remote
      }
    );
  }

  handleData(streamId: string, data: Buffer): void {
    const entry = this.sockets.get(streamId);
    if (!entry || entry.socket.destroyed) return;
    if (entry.ruleId) {
      const listener = this.listeners.get(entry.ruleId);
      if (listener) listener.rule.bytesIn += data.length;
    }
    entry.socket.write(data);
  }

  handleClose(streamId: string): void {
    const entry = this.sockets.get(streamId);
    if (!entry) return;
    this.sockets.delete(streamId);
    if (!entry.socket.destroyed) {
      entry.socket.end();
    }
  }

  closeAll(): void {
    for (const listener of this.listeners.values()) {
      listener.server.close();
    }
    this.listeners.clear();
    for (const entry of this.sockets.values()) {
      entry.socket.destroy();
    }
    this.sockets.clear();
    this.emitChanged();
  }

  private emitChanged(): void {
    if (this.onRulesChanged) {
      this.onRulesChanged(this.getRules());
    }
  }
}
