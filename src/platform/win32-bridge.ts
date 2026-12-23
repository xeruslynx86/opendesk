import { ChildProcessWithoutNullStreams, spawn, execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DisplayInfo, KeyInputEvent, MouseInputEvent, SpecialKeyAction } from '../domain/types';
import { translateKeyForWindows } from '../domain/keymap';

const WIN32_HELPER_PS1 = `
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class OpenDeskWin32 {
    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT {
        public uint type;
        public InputUnion U;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct InputUnion {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", SetLastError = true)]
    public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    public static extern bool BlockInput(bool fBlockIt);

    [DllImport("user32.dll")]
    public static extern bool LockWorkStation();

    [DllImport("sas.dll")]
    public static extern void SendSAS(bool asUser);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DEVMODE {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string dmDeviceName;
        public ushort dmSpecVersion;
        public ushort dmDriverVersion;
        public ushort dmSize;
        public ushort dmDriverExtra;
        public uint dmFields;
        public int dmPositionX;
        public int dmPositionY;
        public uint dmDisplayOrientation;
        public uint dmDisplayFixedOutput;
        public short dmColor;
        public short dmDuplex;
        public short dmYResolution;
        public short dmTTOption;
        public short dmCollate;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string dmFormName;
        public ushort dmLogPixels;
        public uint dmBitsPerPel;
        public uint dmPelsWidth;
        public uint dmPelsHeight;
        public uint dmDisplayFlags;
        public uint dmDisplayFrequency;
        public uint dmICMMethod;
        public uint dmICMIntent;
        public uint dmMediaType;
        public uint dmDitherType;
        public uint dmReserved1;
        public uint dmReserved2;
        public uint dmPanningWidth;
        public uint dmPanningHeight;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DISPLAY_DEVICE {
        public int cb;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string DeviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string DeviceString;
        public uint StateFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string DeviceID;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string DeviceKey;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool EnumDisplayDevicesW(string lpDevice, uint iDevNum, ref DISPLAY_DEVICE lpDisplayDevice, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool EnumDisplaySettingsW(string lpszDeviceName, int iModeNum, ref DEVMODE lpDevMode);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int ChangeDisplaySettingsExW(string lpszDeviceName, ref DEVMODE lpDevMode, IntPtr hwnd, uint dwflags, IntPtr lParam);

    private static string savedDeviceName = null;
    private static DEVMODE savedDevMode;
    private static bool hasSavedMode = false;

    public static string GetDisplayDeviceName(int displayIndex) {
        int activeIdx = 0;
        for (uint i = 0; i < 32; i++) {
            DISPLAY_DEVICE dd = new DISPLAY_DEVICE();
            dd.cb = Marshal.SizeOf(typeof(DISPLAY_DEVICE));
            if (!EnumDisplayDevicesW(null, i, ref dd, 0)) break;
            if ((dd.StateFlags & 0x1) != 0) { // DISPLAY_DEVICE_ATTACHED_TO_DESKTOP
                if (activeIdx == displayIndex) return dd.DeviceName;
                activeIdx++;
            }
        }
        return null;
    }

    public static string SetBestResolution(int displayIndex, int reqW, int reqH) {
        string devName = GetDisplayDeviceName(displayIndex);
        DEVMODE current = new DEVMODE();
        current.dmSize = (ushort)Marshal.SizeOf(typeof(DEVMODE));
        if (!EnumDisplaySettingsW(devName, -1, ref current)) return "ERR:ENUM_CURRENT";
        if (!hasSavedMode) {
            savedDeviceName = devName;
            savedDevMode = current;
            hasSavedMode = true;
        }
        DEVMODE best = current;
        double bestScore = double.MaxValue;
        bool found = false;
        double targetAspect = (double)reqW / Math.Max(1, reqH);
        for (int i = 0; i < 512; i++) {
            DEVMODE mode = new DEVMODE();
            mode.dmSize = (ushort)Marshal.SizeOf(typeof(DEVMODE));
            if (!EnumDisplaySettingsW(devName, i, ref mode)) break;
            if (mode.dmPelsWidth < 800 || mode.dmPelsHeight < 600) continue;
            if (mode.dmBitsPerPel < 32) continue;
            double aspect = (double)mode.dmPelsWidth / Math.Max(1, mode.dmPelsHeight);
            double score = Math.Abs((int)mode.dmPelsWidth - reqW) + Math.Abs((int)mode.dmPelsHeight - reqH) + Math.Abs(aspect - targetAspect) * 600.0;
            if (mode.dmDisplayFrequency >= 60) score -= 5.0;
            if (score < bestScore) {
                bestScore = score;
                best = mode;
                found = true;
            }
        }
        if (!found) return "ERR:NO_MODE";
        best.dmFields = 0x00080000 | 0x00100000; // DM_PELSWIDTH | DM_PELSHEIGHT
        int res = ChangeDisplaySettingsExW(devName, ref best, IntPtr.Zero, 0, IntPtr.Zero);
        if (res != 0) return "ERR:CHANGE_" + res;
        return "OK:" + best.dmPelsWidth + "x" + best.dmPelsHeight;
    }

    public static void RestoreResolution() {
        if (!hasSavedMode) return;
        DEVMODE orig = savedDevMode;
        orig.dmFields = 0x00080000 | 0x00100000;
        ChangeDisplaySettingsExW(savedDeviceName, ref orig, IntPtr.Zero, 0, IntPtr.Zero);
        hasSavedMode = false;
    }

    public const uint INPUT_MOUSE = 0;
    public const uint INPUT_KEYBOARD = 1;

    public const uint MOUSEEVENTF_MOVE = 0x0001;
    public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    public const uint MOUSEEVENTF_LEFTUP = 0x0004;
    public const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    public const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    public const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    public const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
    public const uint MOUSEEVENTF_XDOWN = 0x0080;
    public const uint MOUSEEVENTF_XUP = 0x0100;
    public const uint MOUSEEVENTF_WHEEL = 0x0800;
    public const uint MOUSEEVENTF_HWHEEL = 0x1000;
    public const uint MOUSEEVENTF_ABSOLUTE = 0x8000;
    public const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;

    public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint KEYEVENTF_UNICODE = 0x0004;
    public const uint KEYEVENTF_SCANCODE = 0x0008;

    public static void MoveMouseAbs(int px, int py) {
        int vx = GetSystemMetrics(76); // SM_XVIRTUALSCREEN
        int vy = GetSystemMetrics(77); // SM_YVIRTUALSCREEN
        int vw = Math.Max(1, GetSystemMetrics(78)); // SM_CXVIRTUALSCREEN
        int vh = Math.Max(1, GetSystemMetrics(79)); // SM_CYVIRTUALSCREEN

        int normX = (int)Math.Round(((double)(px - vx) * 65535.0) / Math.Max(1, vw - 1));
        int normY = (int)Math.Round(((double)(py - vy) * 65535.0) / Math.Max(1, vh - 1));

        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].U.mi.dx = normX;
        inputs[0].U.mi.dy = normY;
        inputs[0].U.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
        SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void MouseButton(uint flags, uint mouseData) {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].U.mi.dwFlags = flags;
        inputs[0].U.mi.mouseData = mouseData;
        SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void KeyEvent(ushort vk, ushort scan, uint flags) {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].U.ki.wVk = vk;
        inputs[0].U.ki.wScan = scan;
        inputs[0].U.ki.dwFlags = flags;
        SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void KeyUnicode(ushort ch, bool up) {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].U.ki.wVk = 0;
        inputs[0].U.ki.wScan = ch;
        inputs[0].U.ki.dwFlags = KEYEVENTF_UNICODE | (up ? KEYEVENTF_KEYUP : 0);
        SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void KeyCombo(ushort[] vks) {
        foreach (var vk in vks) KeyEvent(vk, 0, 0);
        for (int i = vks.Length - 1; i >= 0; i--) KeyEvent(vks[i], 0, KEYEVENTF_KEYUP);
    }
}
"@

[Console]::Out.WriteLine("READY")
[Console]::Out.Flush()

while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ($line -eq "") { continue }
    try {
        $cmd = $line | ConvertFrom-Json
        switch ($cmd.op) {
            "move" {
                [OpenDeskWin32]::MoveMouseAbs([int]$cmd.x, [int]$cmd.y)
            }
            "mousedown" {
                [OpenDeskWin32]::MoveMouseAbs([int]$cmd.x, [int]$cmd.y)
                switch ($cmd.btn) {
                    "right"   { [OpenDeskWin32]::MouseButton(0x0008, 0) }
                    "middle"  { [OpenDeskWin32]::MouseButton(0x0020, 0) }
                    "back"    { [OpenDeskWin32]::MouseButton(0x0080, 1) }
                    "forward" { [OpenDeskWin32]::MouseButton(0x0080, 2) }
                    default   { [OpenDeskWin32]::MouseButton(0x0002, 0) }
                }
            }
            "mouseup" {
                [OpenDeskWin32]::MoveMouseAbs([int]$cmd.x, [int]$cmd.y)
                switch ($cmd.btn) {
                    "right"   { [OpenDeskWin32]::MouseButton(0x0010, 0) }
                    "middle"  { [OpenDeskWin32]::MouseButton(0x0040, 0) }
                    "back"    { [OpenDeskWin32]::MouseButton(0x0100, 1) }
                    "forward" { [OpenDeskWin32]::MouseButton(0x0100, 2) }
                    default   { [OpenDeskWin32]::MouseButton(0x0004, 0) }
                }
            }
            "wheel" {
                [OpenDeskWin32]::MouseButton(0x0800, [uint32]([int]$cmd.delta -band 0xFFFFFFFF))
            }
            "hwheel" {
                [OpenDeskWin32]::MouseButton(0x1000, [uint32]([int]$cmd.delta -band 0xFFFFFFFF))
            }
            "key" {
                if ($cmd.unicode) {
                    $ch = [uint16][char]$cmd.unicode[0]
                    [OpenDeskWin32]::KeyUnicode($ch, [bool]$cmd.up)
                } elseif ($cmd.useScan -and $cmd.scan -gt 0) {
                    $flags = [uint32]0x0008
                    if ($cmd.ext) { $flags = $flags -bor 0x0001 }
                    if ($cmd.up)  { $flags = $flags -bor 0x0002 }
                    [OpenDeskWin32]::KeyEvent(0, [uint16]$cmd.scan, $flags)
                } elseif ($cmd.vk -gt 0) {
                    $flags = [uint32]0
                    if ($cmd.ext) { $flags = $flags -bor 0x0001 }
                    if ($cmd.up)  { $flags = $flags -bor 0x0002 }
                    [OpenDeskWin32]::KeyEvent([uint16]$cmd.vk, [uint16]$cmd.scan, $flags)
                }
            }
            "special" {
                switch ($cmd.action) {
                    "ctrl-alt-del"  { try { [OpenDeskWin32]::SendSAS($false) } catch {} }
                    "alt-tab"       { [OpenDeskWin32]::KeyCombo([uint16[]]@(0x12, 0x09)) }
                    "win-cmd"       { [OpenDeskWin32]::KeyCombo([uint16[]]@(0x5B)) }
                    "print-screen"  { [OpenDeskWin32]::KeyCombo([uint16[]]@(0x2C)) }
                    "lock-screen"   { [OpenDeskWin32]::LockWorkStation() | Out-Null }
                    "task-manager"  { [OpenDeskWin32]::KeyCombo([uint16[]]@(0x11, 0x10, 0x1B)) }
                }
            }
            "blockInput" {
                [OpenDeskWin32]::BlockInput([bool]$cmd.locked) | Out-Null
            }
            "setResolution" {
                $r = [OpenDeskWin32]::SetBestResolution([int]$cmd.displayIndex, [int]$cmd.width, [int]$cmd.height)
                [Console]::Out.WriteLine("RES:$($cmd.reqId):$r")
                [Console]::Out.Flush()
            }
            "restoreResolution" {
                [OpenDeskWin32]::RestoreResolution()
            }
        }
    } catch {}
}
`;

export class Win32InputBridge {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private ready = false;
  private queue: string[] = [];
  private inputLocked = false;
  private resolutionAdapted = false;
  private pendingRes = new Map<string, (res: { ok: boolean; width?: number; height?: number; message?: string }) => void>();
  private stdoutBuf = '';

  private scriptPath: string | null = null;

  ensureHelperScriptPath(): string {
    if (this.scriptPath && fs.existsSync(this.scriptPath)) {
      return this.scriptPath;
    }
    const hash = crypto.createHash('sha256').update(WIN32_HELPER_PS1, 'utf8').digest('hex').slice(0, 12);
    const target = path.join(os.tmpdir(), `opendesk-win32-helper-${hash}.ps1`);
    try {
      if (!fs.existsSync(target)) {
        const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmp, WIN32_HELPER_PS1, 'utf8');
        try {
          fs.renameSync(tmp, target);
        } catch {
          try {
            fs.unlinkSync(tmp);
          } catch {
            // ignore
          }
          if (!fs.existsSync(target)) {
            fs.writeFileSync(target, WIN32_HELPER_PS1, 'utf8');
          }
        }
      }
      this.scriptPath = target;
      return target;
    } catch {
      const fallback = path.join(os.tmpdir(), `opendesk-win32-helper-${process.pid}-${hash}.ps1`);
      fs.writeFileSync(fallback, WIN32_HELPER_PS1, 'utf8');
      this.scriptPath = fallback;
      return fallback;
    }
  }

  private resetProcessState(reason: string): void {
    this.proc = null;
    this.ready = false;
    this.inputLocked = false;
    for (const resolve of this.pendingRes.values()) {
      resolve({ ok: false, message: reason });
    }
    this.pendingRes.clear();
  }

  start(): void {
    if (this.proc) return;
    let helperScript: string;
    try {
      helperScript = this.ensureHelperScriptPath();
    } catch {
      return;
    }

    try {
      this.proc = spawn(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', helperScript],
        {
          windowsHide: true,
          stdio: ['pipe', 'pipe', 'pipe'],
        }
      );
    } catch {
      this.resetProcessState('Failed to spawn Win32 helper');
      return;
    }

    this.proc.stdin.on('error', () => {
      // Ignore EPIPE if helper exits while stdin is being flushed
    });

    this.proc.on('error', () => {
      this.resetProcessState('Win32 helper process error');
    });

    this.proc.stdout.on('data', (chunk: Buffer) => {
      this.stdoutBuf += chunk.toString('utf8');
      while (this.stdoutBuf.includes('\n')) {
        const idx = this.stdoutBuf.indexOf('\n');
        const line = this.stdoutBuf.slice(0, idx).trim();
        this.stdoutBuf = this.stdoutBuf.slice(idx + 1);
        if (line === 'READY') {
          this.ready = true;
          for (const queued of this.queue) {
            this.proc?.stdin.write(queued);
          }
          this.queue = [];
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
      this.resetProcessState('Win32 helper exited');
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
        this.send({ op: 'wheel', delta: Math.round(-(ev.deltaY ?? 0)) });
        break;
      case 'hwheel':
        this.send({ op: 'hwheel', delta: Math.round(ev.deltaX ?? 0) });
        break;
      default: {
        const _exhaustive: never = ev.kind;
        throw new Error(`Unhandled mouse kind: ${String(_exhaustive)}`);
      }
    }
  }

  injectKey(ev: KeyInputEvent): void {
    const translated = translateKeyForWindows(ev);
    const up = ev.kind === 'up';
    if (translated.unicodeChar) {
      this.send({ op: 'key', unicode: translated.unicodeChar, up });
    } else if (translated.vk || translated.scanCode) {
      this.send({
        op: 'key',
        vk: translated.vk ?? 0,
        scan: translated.scanCode ?? 0,
        ext: Boolean(translated.extended),
        useScan: ev.mode === 'scancode',
        up,
      });
    }
  }

  injectSpecialKey(action: SpecialKeyAction): void {
    this.send({ op: 'special', action });
  }

  setInputLock(locked: boolean): void {
    if (!locked && !this.inputLocked) return;
    this.inputLocked = locked;
    this.send({ op: 'blockInput', locked });
  }

  lockWorkstation(): void {
    this.send({ op: 'special', action: 'lock-screen' });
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
        resolve({ ok: false, message: 'Timed out adapting Windows display resolution' });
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
    if (action === 'restart') {
      return await new Promise((resolve) => {
        execFile('shutdown.exe', ['/r', '/t', '3', '/c', 'OpenDesk remote restart'], (err) => {
          resolve(err ? { ok: false, message: err.message } : { ok: true, message: 'Restart initiated' });
        });
      });
    }

    return await new Promise((resolve) => {
      execFile('bcdedit.exe', ['/set', '{current}', 'safeboot', 'network'], (err) => {
        if (err) {
          resolve({
            ok: false,
            message: `Safe Mode requires elevated service privileges: ${err.message}`,
          });
          return;
        }
        execFile('shutdown.exe', ['/r', '/t', '3', '/c', 'OpenDesk Safe Mode with Networking reboot'], (err2) => {
          resolve(
            err2
              ? { ok: false, message: err2.message }
              : { ok: true, message: 'Rebooting into Safe Mode with Networking' }
          );
        });
      });
    });
  }

  async requestElevation(executablePath: string, args: string[]): Promise<{ ok: boolean; message: string }> {
    return await new Promise((resolve) => {
      const argList = args.map((a) => `'${a.replace(/'/g, "''")}'`).join(',');
      const psCmd = argList
        ? `Start-Process -FilePath '${executablePath.replace(/'/g, "''")}' -ArgumentList @(${argList}) -Verb RunAs`
        : `Start-Process -FilePath '${executablePath.replace(/'/g, "''")}' -Verb RunAs`;
      execFile('powershell.exe', ['-NoProfile', '-Command', psCmd], { windowsHide: true }, (err) => {
        resolve(
          err
            ? { ok: false, message: `UAC elevation canceled or failed: ${err.message}` }
            : { ok: true, message: 'Elevated OpenDesk instance requested via UAC' }
        );
      });
    });
  }

  stop(): void {
    if (this.inputLocked) {
      this.setInputLock(false);
    }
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
