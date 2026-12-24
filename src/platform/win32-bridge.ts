import { ChildProcessWithoutNullStreams, spawn, execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DisplayInfo, KeyInputEvent, MouseInputEvent, RemoteCursorShape, SpecialKeyAction } from '../domain/types';
import { Win32KeyCommand, Win32KeyTracker } from '../domain/keymap';
import type { BridgeDiagHandler, CursorShapeHandler } from './os-bridge';

const WIN32_HELPER_PS1 = `
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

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
    public static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    public static extern uint MapVirtualKeyW(uint uCode, uint uMapType);

    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();

    [DllImport("user32.dll")]
    public static extern bool BlockInput(bool fBlockIt);

    [DllImport("user32.dll")]
    public static extern bool LockWorkStation();

    [DllImport("sas.dll")]
    public static extern void SendSAS(bool asUser);

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT {
        public int x;
        public int y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CURSORINFO {
        public int cbSize;
        public int flags;
        public IntPtr hCursor;
        public POINT ptScreenPos;
    }

    [DllImport("user32.dll")]
    public static extern bool GetCursorInfo(ref CURSORINFO pci);

    [DllImport("user32.dll")]
    public static extern IntPtr LoadCursor(IntPtr hInstance, IntPtr lpCursorName);

    [DllImport("user32.dll")]
    public static extern IntPtr CreateCursor(
        IntPtr hInst,
        int xHotSpot,
        int yHotSpot,
        int nWidth,
        int nHeight,
        byte[] pvANDPlane,
        byte[] pvXORPlane
    );

    [DllImport("user32.dll")]
    public static extern bool SetSystemCursor(IntPtr hcur, uint id);

    [DllImport("user32.dll")]
    public static extern bool SystemParametersInfo(uint uiAction, uint uiParam, IntPtr pvParam, uint fWinIni);

    private static readonly object StdoutLock = new object();
    private static readonly object CursorBlankLock = new object();
    private static volatile bool CursorWatchEnabled = false;
    private static volatile bool CursorForceEmit = false;
    private static bool SystemCursorsHidden = false;

    private static readonly uint[] AllSystemCursorIds = new uint[] {
        32512, // OCR_NORMAL
        32513, // OCR_IBEAM
        32514, // OCR_WAIT
        32515, // OCR_CROSS
        32516, // OCR_UP
        32642, // OCR_SIZENWSE
        32643, // OCR_SIZENESW
        32644, // OCR_SIZEWE
        32645, // OCR_SIZENS
        32646, // OCR_SIZEALL
        32648, // OCR_NO
        32649, // OCR_HAND
        32650, // OCR_APPSTARTING
        32651  // OCR_HELP
    };

    public static void HideSystemCursors() {
        lock (CursorBlankLock) {
            if (SystemCursorsHidden) return;
            byte[] andMask = new byte[128];
            for (int i = 0; i < andMask.Length; i++) andMask[i] = 0xFF;
            byte[] xorMask = new byte[128];
            int hidden = 0;
            foreach (uint ocrId in AllSystemCursorIds) {
                try {
                    IntPtr blank = CreateCursor(IntPtr.Zero, 0, 0, 32, 32, andMask, xorMask);
                    if (blank != IntPtr.Zero && SetSystemCursor(blank, ocrId)) {
                        hidden++;
                    }
                } catch {}
            }
            if (hidden > 0) {
                SystemCursorsHidden = true;
            }
            WriteOut("INFO:CursorBlanking hidden=" + hidden + "/" + AllSystemCursorIds.Length);
        }
    }

    public static void RestoreSystemCursors() {
        lock (CursorBlankLock) {
            if (!SystemCursorsHidden) return;
            SystemCursorsHidden = false;
            bool ok = false;
            try {
                // SPI_SETCURSORS (0x0057) reloads all standard OS cursors immediately
                ok = SystemParametersInfo(0x0057, 0, IntPtr.Zero, 0);
            } catch {}
            WriteOut("INFO:CursorBlanking restored=" + ok);
        }
    }

    private static void WriteOut(string msg) {
        lock (StdoutLock) {
            Console.Out.WriteLine(msg);
            Console.Out.Flush();
        }
    }

    private static readonly Dictionary<IntPtr, string> StockCursors = new Dictionary<IntPtr, string>();

    private static void InitStockCursors() {
        StockCursors.Clear();
        Action<int, string> reg = (idc, name) => {
            IntPtr h = LoadCursor(IntPtr.Zero, new IntPtr(idc));
            if (h != IntPtr.Zero && !StockCursors.ContainsKey(h)) {
                StockCursors[h] = name;
            }
        };
        reg(32512, "default");     // IDC_ARROW
        reg(32513, "text");        // IDC_IBEAM
        reg(32514, "wait");        // IDC_WAIT
        reg(32515, "crosshair");   // IDC_CROSS
        reg(32642, "nwse-resize"); // IDC_SIZENWSE
        reg(32643, "nesw-resize"); // IDC_SIZENESW
        reg(32644, "ew-resize");   // IDC_SIZEWE
        reg(32645, "ns-resize");   // IDC_SIZENS
        reg(32646, "move");        // IDC_SIZEALL
        reg(32648, "not-allowed"); // IDC_NO
        reg(32649, "pointer");     // IDC_HAND
        reg(32650, "progress");    // IDC_APPSTARTING
        reg(32651, "help");        // IDC_HELP
    }

    private static string DetectCursorShape() {
        CURSORINFO ci = new CURSORINFO();
        ci.cbSize = Marshal.SizeOf(typeof(CURSORINFO));
        if (!GetCursorInfo(ref ci)) return "default";
        if ((ci.flags & 0x00000001) == 0) return "none"; // CURSOR_SHOWING not set
        string shape;
        if (StockCursors.TryGetValue(ci.hCursor, out shape)) return shape;
        return "default";
    }

    private static void StartCursorWatchThread() {
        InitStockCursors();
        Thread t = new Thread(() => {
            string lastShape = "";
            while (true) {
                if (!CursorWatchEnabled) {
                    Thread.Sleep(150);
                    continue;
                }
                try {
                    string shape = DetectCursorShape();
                    if (CursorForceEmit || shape != lastShape) {
                        CursorForceEmit = false;
                        lastShape = shape;
                        WriteOut("CUR:" + shape);
                    }
                } catch {}
                Thread.Sleep(33);
            }
        });
        t.IsBackground = true;
        t.Start();
    }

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

    public static void EnablePerMonitorDpi() {
        try {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
            if (!SetProcessDpiAwarenessContext(new IntPtr(-4))) {
                SetProcessDPIAware();
            }
        } catch {
            try { SetProcessDPIAware(); } catch {}
        }
    }

    public static string GetDisplayDeviceName(int displayIndex) {
        int activeIdx = 0;
        for (uint i = 0; i < 32; i++) {
            DISPLAY_DEVICE dd = new DISPLAY_DEVICE();
            dd.cb = Marshal.SizeOf(typeof(DISPLAY_DEVICE));
            if (!EnumDisplayDevicesW(null, i, ref dd, 0)) break;
            if ((dd.StateFlags & 0x1) != 0) {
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
        best.dmFields = 0x00080000 | 0x00100000;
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

    private static readonly int INPUT_SIZE = Marshal.SizeOf(typeof(INPUT));

    public static void MoveMouseAbs(int px, int py) {
        int vx = GetSystemMetrics(76); // SM_XVIRTUALSCREEN (physical under Per-Monitor V2)
        int vy = GetSystemMetrics(77); // SM_YVIRTUALSCREEN
        int vw = Math.Max(1, GetSystemMetrics(78)); // SM_CXVIRTUALSCREEN
        int vh = Math.Max(1, GetSystemMetrics(79)); // SM_CYVIRTUALSCREEN

        int normX = (int)Math.Round(((double)(px - vx) * 65535.0) / Math.Max(1, vw - 1));
        int normY = (int)Math.Round(((double)(py - vy) * 65535.0) / Math.Max(1, vh - 1));
        if (normX < 0) normX = 0; else if (normX > 65535) normX = 65535;
        if (normY < 0) normY = 0; else if (normY > 65535) normY = 65535;

        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].U.mi.dx = normX;
        inputs[0].U.mi.dy = normY;
        inputs[0].U.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
        SendInput(1, inputs, INPUT_SIZE);
    }

    public static void MouseButton(uint flags, uint mouseData) {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_MOUSE;
        inputs[0].U.mi.dwFlags = flags;
        inputs[0].U.mi.mouseData = mouseData;
        SendInput(1, inputs, INPUT_SIZE);
    }

    public static string GetForegroundProcessName() {
        try {
            IntPtr hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return "none";
            uint pid = 0;
            GetWindowThreadProcessId(hwnd, out pid);
            if (pid == 0) return "pid0";
            using (Process p = Process.GetProcessById((int)pid)) {
                return p.ProcessName;
            }
        } catch {
            return "unknown";
        }
    }

    public static string GetModifierSnapshot() {
        List<string> active = new List<string>();
        if ((GetAsyncKeyState(0x5B) & 0x8000) != 0) active.Add("LW");
        if ((GetAsyncKeyState(0x5C) & 0x8000) != 0) active.Add("RW");
        if ((GetAsyncKeyState(0xA2) & 0x8000) != 0) active.Add("LC");
        if ((GetAsyncKeyState(0xA3) & 0x8000) != 0) active.Add("RC");
        if ((GetAsyncKeyState(0xA4) & 0x8000) != 0) active.Add("LA");
        if ((GetAsyncKeyState(0xA5) & 0x8000) != 0) active.Add("RA");
        if ((GetAsyncKeyState(0xA0) & 0x8000) != 0) active.Add("LS");
        if ((GetAsyncKeyState(0xA1) & 0x8000) != 0) active.Add("RS");
        return active.Count == 0 ? "none" : string.Join(",", active.ToArray());
    }

    public static uint KeyEvent(ushort vk, ushort scan, uint flags, out int err) {
        ushort resolvedScan = scan;
        if (resolvedScan == 0 && vk > 0 && (flags & KEYEVENTF_UNICODE) == 0) {
            resolvedScan = (ushort)MapVirtualKeyW(vk, 0);
        }
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].U.ki.wVk = vk;
        inputs[0].U.ki.wScan = resolvedScan;
        inputs[0].U.ki.dwFlags = flags;
        uint sent = SendInput(1, inputs, INPUT_SIZE);
        err = sent == 0 ? Marshal.GetLastWin32Error() : 0;
        return sent;
    }

    public static uint KeyUnicode(ushort ch, bool up, out int err) {
        INPUT[] inputs = new INPUT[1];
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].U.ki.wVk = 0;
        inputs[0].U.ki.wScan = ch;
        inputs[0].U.ki.dwFlags = KEYEVENTF_UNICODE | (up ? KEYEVENTF_KEYUP : 0);
        uint sent = SendInput(1, inputs, INPUT_SIZE);
        err = sent == 0 ? Marshal.GetLastWin32Error() : 0;
        return sent;
    }

    public static void KeyCombo(ushort[] vks) {
        int err;
        foreach (var vk in vks) KeyEvent(vk, 0, 0, out err);
        for (int i = vks.Length - 1; i >= 0; i--) KeyEvent(vks[i], 0, KEYEVENTF_KEYUP, out err);
    }

    public static uint KeyComboExt(ushort[] vks, bool[] exts, int holdMs, out int lastErr) {
        uint totalSent = 0;
        lastErr = 0;
        int err;
        for (int i = 0; i < vks.Length; i++) {
            uint flags = (i < exts.Length && exts[i]) ? KEYEVENTF_EXTENDEDKEY : 0;
            uint s = KeyEvent(vks[i], 0, flags, out err);
            totalSent += s;
            if (err != 0) lastErr = err;
        }
        if (holdMs > 0) Thread.Sleep(holdMs);
        for (int i = vks.Length - 1; i >= 0; i--) {
            uint flags = KEYEVENTF_KEYUP | ((i < exts.Length && exts[i]) ? KEYEVENTF_EXTENDEDKEY : 0);
            uint s = KeyEvent(vks[i], 0, flags, out err);
            totalSent += s;
            if (err != 0) lastErr = err;
        }
        return totalSent;
    }

    public static int ReleaseAllModifiers() {
        ushort[] mods = new ushort[] { 0x5B, 0x5C, 0xA2, 0xA3, 0xA4, 0xA5, 0xA0, 0xA1, 0x11, 0x12, 0x10 };
        bool winWasDown = ((GetAsyncKeyState(0x5B) & 0x8000) != 0) || ((GetAsyncKeyState(0x5C) & 0x8000) != 0);
        int err;
        int count = 0;
        if (winWasDown) {
            // Suppress Start Menu popup when releasing a stuck Windows key
            KeyEvent(0xFF, 0, 0, out err);
            KeyEvent(0xFF, 0, KEYEVENTF_KEYUP, out err);
        }
        foreach (var vk in mods) {
            if ((GetAsyncKeyState(vk) & 0x8000) != 0) {
                bool ext = (vk == 0x5B || vk == 0x5C || vk == 0xA3 || vk == 0xA5);
                KeyEvent(vk, 0, KEYEVENTF_KEYUP | (ext ? KEYEVENTF_EXTENDEDKEY : 0), out err);
                count++;
            }
        }
        return count;
    }

    private static int ParseInt(string s) {
        int v;
        return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : 0;
    }

    public static void RunLoop() {
        EnablePerMonitorDpi();
        int initialReleased = ReleaseAllModifiers();
        bool isElevated = false;
        try {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent()) {
                isElevated = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
        } catch {}
        StartCursorWatchThread();
        AppDomain.CurrentDomain.ProcessExit += (s, e) => { RestoreSystemCursors(); };
        Console.CancelKeyPress += (s, e) => { RestoreSystemCursors(); };
        WriteOut("INFO:Win32 helper started elevated=" + isElevated + " pid=" + Process.GetCurrentProcess().Id + " initialReleasedMods=" + initialReleased + " mods=" + GetModifierSnapshot());
        WriteOut("READY");

        try {
        string line;
        while ((line = Console.In.ReadLine()) != null) {
            if (line.Length == 0) continue;
            try {
                string[] p = line.Split('\t');
                string op = p[0];
                if (op == "MV" && p.Length >= 3) {
                    MoveMouseAbs(ParseInt(p[1]), ParseInt(p[2]));
                } else if (op == "MD" && p.Length >= 4) {
                    MoveMouseAbs(ParseInt(p[1]), ParseInt(p[2]));
                    switch (p[3]) {
                        case "right":   MouseButton(MOUSEEVENTF_RIGHTDOWN, 0); break;
                        case "middle":  MouseButton(MOUSEEVENTF_MIDDLEDOWN, 0); break;
                        case "back":    MouseButton(MOUSEEVENTF_XDOWN, 1); break;
                        case "forward": MouseButton(MOUSEEVENTF_XDOWN, 2); break;
                        default:        MouseButton(MOUSEEVENTF_LEFTDOWN, 0); break;
                    }
                } else if (op == "MU" && p.Length >= 4) {
                    MoveMouseAbs(ParseInt(p[1]), ParseInt(p[2]));
                    switch (p[3]) {
                        case "right":   MouseButton(MOUSEEVENTF_RIGHTUP, 0); break;
                        case "middle":  MouseButton(MOUSEEVENTF_MIDDLEUP, 0); break;
                        case "back":    MouseButton(MOUSEEVENTF_XUP, 1); break;
                        case "forward": MouseButton(MOUSEEVENTF_XUP, 2); break;
                        default:        MouseButton(MOUSEEVENTF_LEFTUP, 0); break;
                    }
                } else if (op == "WH" && p.Length >= 2) {
                    MouseButton(MOUSEEVENTF_WHEEL, unchecked((uint)ParseInt(p[1])));
                } else if (op == "HW" && p.Length >= 2) {
                    MouseButton(MOUSEEVENTF_HWHEEL, unchecked((uint)ParseInt(p[1])));
                } else if (op == "KU" && p.Length >= 3) {
                    ushort ch = (ushort)ParseInt(p[1]);
                    bool up = p[2] == "1";
                    int err;
                    uint sent = KeyUnicode(ch, up, out err);
                    if (sent == 0 || !up) {
                        WriteOut((sent == 0 ? "ERR:" : "LOG:") + "KU ch=" + ch + " up=" + (up ? 1 : 0) + " sent=" + sent + " err=" + err + " fg=" + GetForegroundProcessName() + " mods=" + GetModifierSnapshot());
                    }
                } else if (op == "KK" && p.Length >= 6) {
                    ushort vk = (ushort)ParseInt(p[1]);
                    ushort scan = (ushort)ParseInt(p[2]);
                    bool ext = p[3] == "1";
                    bool useScan = p[4] == "1";
                    bool up = p[5] == "1";
                    uint sent = 0;
                    int err = 0;
                    if (useScan && scan > 0) {
                        uint flags = KEYEVENTF_SCANCODE | (ext ? KEYEVENTF_EXTENDEDKEY : 0) | (up ? KEYEVENTF_KEYUP : 0);
                        sent = KeyEvent(0, scan, flags, out err);
                    } else if (vk > 0) {
                        uint flags = (ext ? KEYEVENTF_EXTENDEDKEY : 0) | (up ? KEYEVENTF_KEYUP : 0);
                        sent = KeyEvent(vk, scan, flags, out err);
                    }
                    WriteOut((sent == 0 ? "ERR:" : "LOG:") + "KK vk=0x" + vk.ToString("X2") + " scan=0x" + scan.ToString("X2") + " ext=" + (ext ? 1 : 0) + " up=" + (up ? 1 : 0) + " sent=" + sent + " err=" + err + " fg=" + GetForegroundProcessName() + " mods=" + GetModifierSnapshot());
                } else if (op == "RK") {
                    int rel = ReleaseAllModifiers();
                    WriteOut("LOG:RK released=" + rel + " fg=" + GetForegroundProcessName() + " mods=" + GetModifierSnapshot());
                } else if (op == "SP" && p.Length >= 2) {
                    int spErr = 0;
                    uint spSent = 0;
                    switch (p[1]) {
                        case "ctrl-alt-del": try { SendSAS(false); } catch {} break;
                        case "alt-tab":      KeyCombo(new ushort[] { 0x12, 0x09 }); break;
                        case "win-cmd":      spSent = KeyComboExt(new ushort[] { 0x5B }, new bool[] { true }, 15, out spErr); break;
                        case "print-screen": spSent = KeyComboExt(new ushort[] { 0x2C }, new bool[] { true }, 15, out spErr); break;
                        case "lock-screen":  LockWorkStation(); break;
                        case "task-manager": KeyCombo(new ushort[] { 0x11, 0x10, 0x1B }); break;
                        case "desktop-left":
                            ReleaseAllModifiers();
                            spSent = KeyComboExt(new ushort[] { 0x5B, 0xA2, 0x25 }, new bool[] { true, false, true }, 25, out spErr);
                            break;
                        case "desktop-right":
                            ReleaseAllModifiers();
                            spSent = KeyComboExt(new ushort[] { 0x5B, 0xA2, 0x27 }, new bool[] { true, false, true }, 25, out spErr);
                            break;
                        case "release-keys":
                            ReleaseAllModifiers();
                            break;
                    }
                    WriteOut((spErr != 0 ? "ERR:" : "LOG:") + "SP act=" + p[1] + " sent=" + spSent + " err=" + spErr + " fg=" + GetForegroundProcessName() + " mods=" + GetModifierSnapshot());
                } else if (op == "BL" && p.Length >= 2) {
                    BlockInput(p[1] == "1");
                } else if (op == "CW" && p.Length >= 2) {
                    bool en = p[1] == "1";
                    CursorWatchEnabled = en;
                    if (en) {
                        HideSystemCursors();
                        CursorForceEmit = true;
                    } else {
                        RestoreSystemCursors();
                    }
                } else if (op == "SR" && p.Length >= 5) {
                    string r = SetBestResolution(ParseInt(p[2]), ParseInt(p[3]), ParseInt(p[4]));
                    WriteOut("RES:" + p[1] + ":" + r);
                } else if (op == "RR") {
                    RestoreResolution();
                }
            } catch {}
        }
        } finally {
            RestoreSystemCursors();
        }
    }
}
"@
[OpenDeskWin32]::RunLoop()
`;

/**
 * Maps normalized display coordinates (0..1) to exact Win32 physical screen pixels,
 * honoring per-monitor DPI scaling and multi-monitor virtual desktop offsets.
 */
export function computeWin32PhysicalPoint(
  ev: Pick<MouseInputEvent, 'x' | 'y' | 'displayIndex'>,
  displays: DisplayInfo[]
): { px: number; py: number } | null {
  const disp = displays[ev.displayIndex] ?? displays[0];
  if (!disp) return null;
  const nx = Math.max(0, Math.min(1, ev.x));
  const ny = Math.max(0, Math.min(1, ev.y));
  const baseX = disp.physX ?? disp.x;
  const baseY = disp.physY ?? disp.y;
  const baseW = disp.physWidth ?? Math.round(disp.width * (disp.scaleFactor || 1));
  const baseH = disp.physHeight ?? Math.round(disp.height * (disp.scaleFactor || 1));
  return {
    px: Math.round(baseX + nx * Math.max(1, baseW - 1)),
    py: Math.round(baseY + ny * Math.max(1, baseH - 1)),
  };
}

export class Win32InputBridge {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private ready = false;
  private queue: string[] = [];
  private inputLocked = false;
  private resolutionAdapted = false;
  private pendingRes = new Map<string, (res: { ok: boolean; width?: number; height?: number; message?: string }) => void>();
  private stdoutBuf = '';
  private stderrBuf = '';
  private scriptPath: string | null = null;
  private readonly keyTracker = new Win32KeyTracker();
  private diagHandler: BridgeDiagHandler | null = null;
  private cursorShapeHandler: CursorShapeHandler | null = null;
  private cursorWatchEnabled = false;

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
    this.sendLine(`CW\t${enabled ? '1' : '0'}`);
  }

  private emitDiag(level: 'info' | 'warn' | 'error', message: string): void {
    this.diagHandler?.(level, message);
  }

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

    this.proc.stdin.on('error', (err) => {
      this.emitDiag('warn', `[Win32Bridge] stdin error: ${err.message}`);
    });

    this.proc.on('error', (err) => {
      this.emitDiag('error', `[Win32Bridge] process error: ${err.message}`);
      this.resetProcessState('Win32 helper process error');
    });

    this.proc.stderr.on('data', (chunk: Buffer) => {
      this.stderrBuf += chunk.toString('utf8');
      while (this.stderrBuf.includes('\n')) {
        const idx = this.stderrBuf.indexOf('\n');
        const line = this.stderrBuf.slice(0, idx).trim();
        this.stderrBuf = this.stderrBuf.slice(idx + 1);
        if (line) this.emitDiag('error', `[Win32Bridge stderr] ${line}`);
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
            this.proc?.stdin.write('CW\t1\n');
          }
          const queuedCount = this.queue.length;
          for (const queued of this.queue) {
            this.proc?.stdin.write(queued);
          }
          this.queue = [];
          this.emitDiag('info', `[Win32Bridge] READY (flushed ${queuedCount} queued cmds)`);
        } else if (line.startsWith('CUR:')) {
          const shape = line.slice(4).trim() as RemoteCursorShape;
          if (shape) this.cursorShapeHandler?.(shape);
        } else if (line.startsWith('INFO:')) {
          this.emitDiag('info', `[Win32Bridge] ${line.slice(5)}`);
        } else if (line.startsWith('LOG:')) {
          this.emitDiag('info', `[Win32Bridge] ${line.slice(4)}`);
        } else if (line.startsWith('ERR:')) {
          this.emitDiag('error', `[Win32Bridge] ${line.slice(4)}`);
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

    this.proc.on('exit', (code, signal) => {
      this.emitDiag('warn', `[Win32Bridge] exited code=${code ?? 'null'} signal=${signal ?? 'none'}`);
      this.resetProcessState('Win32 helper exited');
    });
  }

  private sendLine(commandLine: string, isMove = false): void {
    if (!this.proc) this.start();
    if (!this.proc) return;
    const line = `${commandLine}\n`;
    if (this.ready && this.proc.stdin.writable) {
      // Drop stale move if stdin kernel pipe is temporarily backpressured
      if (isMove && this.proc.stdin.writableLength > 4096) return;
      this.proc.stdin.write(line);
    } else if (isMove && this.queue.length > 0 && this.queue[this.queue.length - 1].startsWith('MV\t')) {
      this.queue[this.queue.length - 1] = line;
    } else if (this.queue.length < 256) {
      this.queue.push(line);
    }
  }

  injectMouse(ev: MouseInputEvent, displays: DisplayInfo[]): void {
    const pt = computeWin32PhysicalPoint(ev, displays);
    if (!pt) return;

    switch (ev.kind) {
      case 'move':
        this.sendLine(`MV\t${pt.px}\t${pt.py}`, true);
        break;
      case 'down':
        this.sendLine(`MD\t${pt.px}\t${pt.py}\t${ev.button ?? 'left'}`);
        break;
      case 'up':
        this.sendLine(`MU\t${pt.px}\t${pt.py}\t${ev.button ?? 'left'}`);
        break;
      case 'wheel':
        this.sendLine(`WH\t${Math.round(-(ev.deltaY ?? 0))}`);
        break;
      case 'hwheel':
        this.sendLine(`HW\t${Math.round(ev.deltaX ?? 0)}`);
        break;
      default: {
        const _exhaustive: never = ev.kind;
        throw new Error(`Unhandled mouse kind: ${String(_exhaustive)}`);
      }
    }
  }

  private emitKeyCommands(cmds: Win32KeyCommand[]): void {
    for (const cmd of cmds) {
      switch (cmd.kind) {
        case 'ku':
          this.sendLine(`KU\t${cmd.codeUnit}\t${cmd.up ? '1' : '0'}`);
          break;
        case 'kk':
          this.sendLine(
            `KK\t${cmd.vk}\t${cmd.scan}\t${cmd.ext ? '1' : '0'}\t${cmd.useScan ? '1' : '0'}\t${cmd.up ? '1' : '0'}`
          );
          break;
        case 'release-all':
          this.sendLine('RK');
          break;
        default: {
          const _exhaustive: never = cmd;
          throw new Error(`Unhandled key command: ${String(_exhaustive)}`);
        }
      }
    }
  }

  injectKey(ev: KeyInputEvent): void {
    this.emitKeyCommands(this.keyTracker.process(ev));
  }

  injectSpecialKey(action: SpecialKeyAction): void {
    if (action === 'release-keys') {
      this.emitKeyCommands(this.keyTracker.releaseAll());
      return;
    }
    if (action === 'desktop-left' || action === 'desktop-right') {
      // Clear any held modifiers in tracker before C# runs atomic ReleaseAllModifiers + Win+Ctrl+Arrow
      this.emitKeyCommands(this.keyTracker.releaseAll());
    }
    this.sendLine(`SP\t${action}`);
  }

  setInputLock(locked: boolean): void {
    if (!locked && !this.inputLocked) return;
    this.inputLocked = locked;
    this.sendLine(`BL\t${locked ? '1' : '0'}`);
  }

  lockWorkstation(): void {
    this.sendLine('SP\tlock-screen');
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
      this.sendLine(`SR\t${reqId}\t${displayIndex}\t${Math.max(800, Math.round(width))}\t${Math.max(600, Math.round(height))}`);
    });
  }

  async restoreDisplayResolution(): Promise<void> {
    if (!this.resolutionAdapted) return;
    this.resolutionAdapted = false;
    this.sendLine('RR');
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
    if (this.proc && this.ready) {
      this.emitKeyCommands(this.keyTracker.releaseAll());
    }
    if (this.cursorWatchEnabled) {
      this.setCursorWatchEnabled(false);
    }
    if (this.inputLocked) {
      this.setInputLock(false);
    }
    if (this.resolutionAdapted) {
      void this.restoreDisplayResolution();
    }
    if (this.proc) {
      const p = this.proc;
      this.proc = null;
      this.ready = false;
      try {
        p.stdin.end();
      } catch {
        // ignore
      }
      // Give the helper a brief moment to execute RestoreSystemCursors() on EOF before force-killing
      const killTimer = setTimeout(() => {
        try {
          if (!p.killed) p.kill();
        } catch {
          // ignore
        }
      }, 200);
      killTimer.unref?.();
    }
  }
}
