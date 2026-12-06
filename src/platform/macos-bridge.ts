import { ChildProcessWithoutNullStreams, spawn, execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DisplayInfo, KeyInputEvent, MouseInputEvent, SpecialKeyAction } from '../domain/types';
import { translateKeyForMac } from '../domain/keymap';

/**
 * macOS native input & TCC bridge.
 * Uses the bundled Swift CoreGraphics/Accessibility helper (`opendesk-helper`) when available,
 * or launches `swift deploy/macos/opendesk-helper.swift` in development.
 */
export class MacOsInputBridge {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private ready = false;
  private queue: string[] = [];

  private resolveHelperCommand(): { cmd: string; args: string[] } | null {
    const candidates = [
      path.join(process.resourcesPath || '', 'deploy', 'macos', 'opendesk-helper'),
      path.join(process.cwd(), 'deploy', 'macos', 'opendesk-helper'),
    ];
    for (const bin of candidates) {
      if (bin && fs.existsSync(bin)) {
        return { cmd: bin, args: [] };
      }
    }
    const swiftSources = [
      path.join(process.resourcesPath || '', 'deploy', 'macos', 'opendesk-helper.swift'),
      path.join(process.cwd(), 'deploy', 'macos', 'opendesk-helper.swift'),
    ];
    for (const src of swiftSources) {
      if (src && fs.existsSync(src)) {
        return { cmd: 'swift', args: [src] };
      }
    }
    return null;
  }

  start(): void {
    if (this.proc || process.platform !== 'darwin') return;
    const resolved = this.resolveHelperCommand();
    if (!resolved) return;

    this.proc = spawn(resolved.cmd, resolved.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.proc.stdout.on('data', (chunk: Buffer) => {
      if (chunk.toString('utf8').includes('READY')) {
        this.ready = true;
        for (const line of this.queue) {
          this.proc?.stdin.write(line);
        }
        this.queue = [];
      }
    });
    this.proc.on('exit', () => {
      this.proc = null;
      this.ready = false;
    });
  }

  private send(payload: object): void {
    if (!this.proc) this.start();
    if (!this.proc) return;
    const line = JSON.stringify(payload) + '\n';
    if (this.ready && this.proc.stdin.writable) {
      this.proc.stdin.write(line);
    } else if (this.queue.length < 256) {
      this.queue.push(line);
    }
  }

  injectMouse(ev: MouseInputEvent, displays: DisplayInfo[]): void {
    const disp = displays[ev.displayIndex] ?? displays[0];
    if (!disp) return;
    const px = Math.round(disp.x + Math.max(0, Math.min(1, ev.x)) * disp.width);
    const py = Math.round(disp.y + Math.max(0, Math.min(1, ev.y)) * disp.height);

    switch (ev.kind) {
      case 'move':
        this.send({ op: 'move', x: px, y: py });
        break;
      case 'down':
        this.send({ op: 'mousedown', x: px, y: py, btn: ev.button ?? 'left' });
        break;
      case 'up':
        this.send({ op: 'mouseup', x: px, y: py, btn: ev.button ?? 'left' });
        break;
      case 'wheel':
        this.send({ op: 'wheel', deltaY: Math.round(-(ev.deltaY ?? 0) / 10), deltaX: 0 });
        break;
      case 'hwheel':
        this.send({ op: 'wheel', deltaY: 0, deltaX: Math.round(-(ev.deltaX ?? 0) / 10) });
        break;
      default: {
        const _exhaustive: never = ev.kind;
        throw new Error(`Unhandled mouse kind: ${String(_exhaustive)}`);
      }
    }
  }

  injectKey(ev: KeyInputEvent): void {
    const translated = translateKeyForMac(ev);
    this.send({
      op: 'key',
      keyCode: translated.macKeyCode ?? -1,
      unicode: translated.unicodeChar ?? '',
      down: ev.kind === 'down',
      cmd: translated.flags.command,
      opt: translated.flags.option,
      ctrl: translated.flags.control,
      shift: translated.flags.shift,
    });
  }

  injectSpecialKey(action: SpecialKeyAction): void {
    if (action === 'lock-screen') {
      this.lockWorkstation();
      return;
    }
    this.send({ op: 'special', action });
  }

  setInputLock(locked: boolean): void {
    this.send({ op: 'blockInput', locked });
  }

  lockWorkstation(): void {
    execFile('/usr/bin/pmset', ['displaysleepnow'], () => {
      // best effort lock
    });
  }

  async triggerPowerAction(action: 'restart' | 'restart-safemode'): Promise<{ ok: boolean; message: string }> {
    if (action === 'restart-safemode') {
      return { ok: false, message: 'Safe Mode with Networking reboot is Windows-specific' };
    }
    return await new Promise((resolve) => {
      execFile('/usr/bin/osascript', ['-e', 'tell application "System Events" to restart'], (err) => {
        resolve(err ? { ok: false, message: err.message } : { ok: true, message: 'macOS restart requested' });
      });
    });
  }

  async requestElevation(): Promise<{ ok: boolean; message: string }> {
    return {
      ok: false,
      message: 'On macOS, install OpenDesk as a LaunchDaemon via deploy/macos/com.opendesk.daemon.plist for root access.',
    };
  }

  stop(): void {
    if (this.proc) {
      try {
        this.proc.stdin.end();
        this.proc.kill();
      } catch {
        // ignore
      }
      this.proc = null;
      this.ready = false;
    }
  }
}
