import { ChildProcessWithoutNullStreams, spawn, execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DisplayInfo, KeyInputEvent, MouseInputEvent, RemoteCursorShape, SpecialKeyAction } from '../domain/types';
import { translateKeyForMac } from '../domain/keymap';
import type { BridgeDiagHandler, CursorShapeHandler } from './os-bridge';

let cachedAppleSilicon: boolean | null = null;

/**
 * Returns true when running on Apple Silicon hardware (even if the current process is translated via Rosetta 2).
 */
export function isAppleSiliconHardware(): boolean {
  if (process.platform !== 'darwin') return false;
  if (process.arch === 'arm64') return true;
  if (cachedAppleSilicon !== null) return cachedAppleSilicon;
  try {
    const out = execFileSync('/usr/sbin/sysctl', ['-n', 'hw.optional.arm64'], {
      encoding: 'utf8',
      timeout: 1500,
    }).trim();
    cachedAppleSilicon = out === '1';
  } catch {
    cachedAppleSilicon = false;
  }
  return cachedAppleSilicon;
}

/**
 * Returns true if OpenDesk is currently running an Intel x86_64 binary under Rosetta 2 on Apple Silicon.
 */
export function isRunningUnderRosetta(): boolean {
  return process.platform === 'darwin' && process.arch === 'x64' && isAppleSiliconHardware();
}

/**
 * macOS native input & TCC bridge.
 * Uses a native arm64/x86_64 compiled Swift helper (`opendesk-helper`), auto-compiling once into
 * `~/Library/Application Support/OpenDesk/bin/` with explicit `-target arm64-apple-macos12` on Apple Silicon
 * so macOS never triggers Rosetta/non-arm64 compatibility warnings.
 */
export class MacOsInputBridge {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private ready = false;
  private queue: string[] = [];
  private inputLocked = false;
  private resolutionAdapted = false;
  private stdoutBuf = '';
  private stderrBuf = '';
  private diagHandler: BridgeDiagHandler | null = null;
  private cursorShapeHandler: CursorShapeHandler | null = null;
  private cursorWatchEnabled = false;
  private pendingRes = new Map<string, (res: { ok: boolean; width?: number; height?: number; message?: string }) => void>();

  setDiagHandler(handler: BridgeDiagHandler | null): void {
    this.diagHandler = handler;
  }

  setCursorShapeHandler(handler: CursorShapeHandler | null): void {
    this.cursorShapeHandler = handler;
  }

  setCursorWatchEnabled(enabled: boolean): void {
    if (this.cursorWatchEnabled === enabled) return;
    this.cursorWatchEnabled = enabled;
    if (!enabled && !this.proc) return;
    this.send({ op: 'cursorWatch', enabled });
  }

  private emitDiag(level: 'info' | 'warn' | 'error', message: string): void {
    this.diagHandler?.(level, message);
  }

  private findSwiftSource(): string | null {
    const sources = [
      process.env.OPENDESK_LIVE_ROOT
        ? path.join(process.env.OPENDESK_LIVE_ROOT, 'deploy', 'macos', 'opendesk-helper.swift')
        : '',
      path.join(process.resourcesPath || '', 'deploy', 'macos', 'opendesk-helper.swift'),
      path.join(process.cwd(), 'deploy', 'macos', 'opendesk-helper.swift'),
    ];
    for (const src of sources) {
      if (src && fs.existsSync(src)) return src;
    }
    return null;
  }

  private ensureNativeHelperBinary(swiftSrc: string): string | null {
    try {
      const srcHash = crypto
        .createHash('sha256')
        .update(fs.readFileSync(swiftSrc))
        .digest('hex')
        .slice(0, 12);
      const archTag = isAppleSiliconHardware() ? 'arm64' : 'x86_64';
      const binDir = path.join(os.homedir(), 'Library', 'Application Support', 'OpenDesk', 'bin');
      fs.mkdirSync(binDir, { recursive: true });
      const cachedBin = path.join(binDir, `opendesk-helper-${archTag}-${srcHash}`);
      if (fs.existsSync(cachedBin)) {
        return cachedBin;
      }

      if (isAppleSiliconHardware()) {
        execFileSync(
          '/usr/bin/arch',
          ['-arm64', 'swiftc', '-O', '-target', 'arm64-apple-macos12', swiftSrc, '-o', cachedBin],
          { timeout: 25_000, stdio: 'ignore' }
        );
      } else {
        execFileSync('swiftc', ['-O', '-target', 'x86_64-apple-macos12', swiftSrc, '-o', cachedBin], {
          timeout: 25_000,
          stdio: 'ignore',
        });
      }
      fs.chmodSync(cachedBin, 0o755);
      return cachedBin;
    } catch {
      return null;
    }
  }

  private resolveHelperCommand(): { cmd: string; args: string[] } | null {
    const swiftSrc = this.findSwiftSource();

    // If not running from an OTA update override, check pre-bundled native binary first
    if (!process.env.OPENDESK_LIVE_ROOT) {
      const bundledBins = [
        path.join(process.resourcesPath || '', 'deploy', 'macos', 'opendesk-helper'),
        path.join(process.cwd(), 'deploy', 'macos', 'opendesk-helper'),
      ];
      for (const bin of bundledBins) {
        if (bin && fs.existsSync(bin)) {
          return { cmd: bin, args: [] };
        }
      }
    }

    if (swiftSrc) {
      const compiled = this.ensureNativeHelperBinary(swiftSrc);
      if (compiled) {
        return { cmd: compiled, args: [] };
      }
      if (isAppleSiliconHardware() && fs.existsSync('/usr/bin/arch')) {
        return { cmd: '/usr/bin/arch', args: ['-arm64', 'swift', swiftSrc] };
      }
      return { cmd: 'swift', args: [swiftSrc] };
    }
    return null;
  }

  start(): void {
    if (this.proc || process.platform !== 'darwin') return;
    const resolved = this.resolveHelperCommand();
    if (!resolved) return;

    try {
      this.proc = spawn(resolved.cmd, resolved.args, {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch {
      this.proc = null;
      this.ready = false;
      return;
    }
    this.proc.stdin.on('error', (err) => {
      this.emitDiag('warn', `[MacBridge] stdin error: ${err.message}`);
    });
    this.proc.on('error', (err) => {
      this.emitDiag('error', `[MacBridge] process error: ${err.message}`);
      this.proc = null;
      this.ready = false;
      this.inputLocked = false;
      for (const resolve of this.pendingRes.values()) {
        resolve({ ok: false, message: 'macOS helper process error' });
      }
      this.pendingRes.clear();
    });
    this.proc.stderr.on('data', (chunk: Buffer) => {
      this.stderrBuf += chunk.toString('utf8');
      while (this.stderrBuf.includes('\n')) {
        const idx = this.stderrBuf.indexOf('\n');
        const line = this.stderrBuf.slice(0, idx).trim();
        this.stderrBuf = this.stderrBuf.slice(idx + 1);
        if (line) this.emitDiag('error', `[MacBridge stderr] ${line}`);
      }
    });
    this.proc.stdout.on('data', (chunk: Buffer) => {
      this.stdoutBuf += chunk.toString('utf8');
      while (this.stdoutBuf.includes('\n')) {
        const idx = this.stdoutBuf.indexOf('\n');
        const line = this.stdoutBuf.slice(0, idx).trim();
        this.stdoutBuf = this.stdoutBuf.slice(idx + 1);
        if (line === 'READY') {
          this.ready = true;
          if (this.cursorWatchEnabled) {
            this.proc?.stdin.write(JSON.stringify({ op: 'cursorWatch', enabled: true }) + '\n');
          }
          const queuedCount = this.queue.length;
          for (const queued of this.queue) {
            this.proc?.stdin.write(queued);
          }
          this.queue = [];
          this.emitDiag('info', `[MacBridge] READY (flushed ${queuedCount} queued cmds)`);
        } else if (line.startsWith('CUR:')) {
          const shape = line.slice(4).trim() as RemoteCursorShape;
          if (shape) this.cursorShapeHandler?.(shape);
        } else if (line.startsWith('INFO:') || line.startsWith('LOG:')) {
          this.emitDiag('info', `[MacBridge] ${line.slice(line.indexOf(':') + 1)}`);
        } else if (line.startsWith('ERR:')) {
          this.emitDiag('error', `[MacBridge] ${line.slice(4)}`);
        } else if (line.startsWith('RES:')) {
          const parts = line.split(':');
          const reqId = parts[1];
          const status = parts[2];
          const detail = parts.slice(3).join(':');
          const resolver = this.pendingRes.get(reqId);
          if (resolver) {
            this.pendingRes.delete(reqId);
            if (status === 'OK') {
              const [wStr, hStr] = detail.split('x');
              this.resolutionAdapted = true;
              resolver({ ok: true, width: Number(wStr), height: Number(hStr) });
            } else {
              resolver({ ok: false, message: detail || status });
            }
          }
        }
      }
    });
    this.proc.on('exit', () => {
      this.proc = null;
      this.ready = false;
      this.inputLocked = false;
      for (const resolve of this.pendingRes.values()) {
        resolve({ ok: false, message: 'macOS helper exited' });
      }
      this.pendingRes.clear();
    });
  }

  private send(payload: object, isMove = false): void {
    if (!this.proc) this.start();
    if (!this.proc) return;
    const line = JSON.stringify(payload) + '\n';
    if (this.ready && this.proc.stdin.writable) {
      if (isMove && this.proc.stdin.writableLength > 4096) return;
      this.proc.stdin.write(line);
    } else if (isMove && this.queue.length > 0 && this.queue[this.queue.length - 1].includes('"op":"move"')) {
      this.queue[this.queue.length - 1] = line;
    } else if (this.queue.length < 256) {
      this.queue.push(line);
    }
  }

  injectMouse(ev: MouseInputEvent, displays: DisplayInfo[]): void {
    const disp = displays[ev.displayIndex] ?? displays[0];
    if (!disp) return;
    const nx = Math.max(0, Math.min(1, ev.x));
    const ny = Math.max(0, Math.min(1, ev.y));
    const px = Number((disp.x + nx * Math.max(1, disp.width - 1)).toFixed(2));
    const py = Number((disp.y + ny * Math.max(1, disp.height - 1)).toFixed(2));

    switch (ev.kind) {
      case 'move':
        this.send({ op: 'move', x: px, y: py }, true);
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
    if (!locked && !this.inputLocked) return;
    this.inputLocked = locked;
    this.send({ op: 'blockInput', locked });
  }

  lockWorkstation(): void {
    this.send({ op: 'special', action: 'lock-screen' });
    if (!this.ready) {
      execFile(
        '/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession',
        ['-suspend'],
        (err) => {
          if (err) {
            execFile('/usr/bin/pmset', ['displaysleepnow'], () => {
              // best effort fallback
            });
          }
        }
      );
    }
  }

  async setDisplayResolution(
    displayIndex: number,
    width: number,
    height: number
  ): Promise<{ ok: boolean; width?: number; height?: number; message?: string }> {
    const reqId = String(Date.now()) + '-' + Math.random().toString(36).slice(2, 6);
    return await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingRes.delete(reqId);
        resolve({ ok: false, message: 'Timed out adapting macOS display resolution' });
      }, 5000);
      this.pendingRes.set(reqId, (res) => {
        clearTimeout(timer);
        resolve(res);
      });
      this.send({
        op: 'setResolution',
        reqId,
        displayIndex,
        width: Math.max(800, Math.round(width)),
        height: Math.max(600, Math.round(height)),
      });
    });
  }

  async restoreDisplayResolution(): Promise<void> {
    if (!this.resolutionAdapted) return;
    this.resolutionAdapted = false;
    this.send({ op: 'restoreResolution' });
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
    if (this.resolutionAdapted) {
      void this.restoreDisplayResolution();
    }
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
