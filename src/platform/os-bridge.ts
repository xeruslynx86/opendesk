import { DisplayInfo, KeyInputEvent, MouseInputEvent, RemoteCursorShape, SpecialKeyAction } from '../domain/types';
import { Win32InputBridge } from './win32-bridge';
import { MacOsInputBridge } from './macos-bridge';

export interface DisplayResolutionResult {
  ok: boolean;
  width?: number;
  height?: number;
  message?: string;
}

export type BridgeDiagHandler = (level: 'info' | 'warn' | 'error', message: string) => void;
export type CursorShapeHandler = (shape: RemoteCursorShape) => void;

export interface OsInputBridge {
  start(): void;
  setDiagHandler?(handler: BridgeDiagHandler | null): void;
  setCursorShapeHandler?(handler: CursorShapeHandler | null): void;
  setCursorWatchEnabled?(enabled: boolean): void;
  injectMouse(ev: MouseInputEvent, displays: DisplayInfo[]): void;
  injectKey(ev: KeyInputEvent): void;
  injectSpecialKey(action: SpecialKeyAction): void;
  setInputLock(locked: boolean): void;
  lockWorkstation(): void;
  setDisplayResolution(displayIndex: number, width: number, height: number): Promise<DisplayResolutionResult>;
  restoreDisplayResolution(): Promise<void>;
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
  async setDisplayResolution(): Promise<DisplayResolutionResult> {
    return { ok: false, message: 'Display resolution adaptation not supported on this platform' };
  }
  async restoreDisplayResolution(): Promise<void> {}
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
