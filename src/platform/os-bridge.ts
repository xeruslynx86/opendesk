import { DisplayInfo, KeyInputEvent, MouseInputEvent, SpecialKeyAction } from '../domain/types';
import { Win32InputBridge } from './win32-bridge';
import { MacOsInputBridge } from './macos-bridge';

export interface OsInputBridge {
  start(): void;
  injectMouse(ev: MouseInputEvent, displays: DisplayInfo[]): void;
  injectKey(ev: KeyInputEvent): void;
  injectSpecialKey(action: SpecialKeyAction): void;
  setInputLock(locked: boolean): void;
  lockWorkstation(): void;
  triggerPowerAction(action: 'restart' | 'restart-safemode'): Promise<{ ok: boolean; message: string }>;
  requestElevation(executablePath: string, args: string[]): Promise<{ ok: boolean; message: string }>;
  stop(): void;
}

class NoopInputBridge implements OsInputBridge {
  start(): void {}
  injectMouse(): void {}
  injectKey(): void {}
  injectSpecialKey(): void {}
  setInputLock(): void {}
  lockWorkstation(): void {}
  async triggerPowerAction(): Promise<{ ok: boolean; message: string }> {
    return { ok: false, message: 'Power actions not supported on this platform' };
  }
  async requestElevation(): Promise<{ ok: boolean; message: string }> {
    return { ok: false, message: 'Elevation helper not available on this platform' };
  }
  stop(): void {}
}

export function createOsInputBridge(disabled = false): OsInputBridge {
  if (disabled) return new NoopInputBridge();
  if (process.platform === 'win32') return new Win32InputBridge();
  if (process.platform === 'darwin') return new MacOsInputBridge();
  return new NoopInputBridge();
}
