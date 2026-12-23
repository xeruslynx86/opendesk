// OpenDesk Privileged Windows Session-0 Service Host (NT AUTHORITY\SYSTEM)
// Compiles with built-in .NET Framework 4 csc.exe (zero external SDK required):
//   csc.exe /nologo /optimize+ /reference:System.ServiceProcess.dll /out:OpenDeskServiceHost.exe OpenDeskService.cs
//
// Responsibilities:
// 1. Speaks native Windows Service Control Manager (SCM) lifecycle (OnStart, OnStop, OnSessionChange).
// 2. Monitors WTSGetActiveConsoleSessionId() and duplicates a SYSTEM primary token into the active
//    interactive console session (TokenSessionId) via CreateProcessAsUserW on "winsta0\default".
// 3. Keeps OpenDesk running as SYSTEM inside the active desktop session so UAC Secure Desktop prompts,
//    Windows Login/Lock screens, and SendSAS (Ctrl+Alt+Del) work reliably for unattended access.

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;

namespace OpenDesk.ServiceHost {
    public class OpenDeskWindowsService : ServiceBase {
        private readonly string _openDeskExe;
        private readonly string _dataDir;
        private Thread _watchdogThread;
        private volatile bool _stopping;
        private uint _currentChildSessionId = 0xFFFFFFFF;
        private int _currentChildPid = -1;
        private readonly object _sync = new object();

        public OpenDeskWindowsService(string openDeskExe, string dataDir) {
            ServiceName = "OpenDeskService";
            CanStop = true;
            CanShutdown = true;
            CanHandleSessionChangeEvent = true;
            _openDeskExe = openDeskExe;
            _dataDir = dataDir;
        }

        protected override void OnStart(string[] args) {
            _stopping = false;
            _watchdogThread = new Thread(WatchdogLoop) { IsBackground = true };
            _watchdogThread.Start();
        }

        protected override void OnStop() {
            _stopping = true;
            TerminateChild();
            if (_watchdogThread != null && _watchdogThread.IsAlive) {
                _watchdogThread.Join(3000);
            }
        }

        protected override void OnShutdown() {
            OnStop();
        }

        protected override void OnSessionChange(SessionChangeDescription changeDescription) {
            // Re-evaluate console session whenever logon/logoff/connect/disconnect/lock/unlock occurs
            if (changeDescription.Reason == SessionChangeReason.ConsoleConnect ||
                changeDescription.Reason == SessionChangeReason.SessionLogon ||
                changeDescription.Reason == SessionChangeReason.SessionLogoff) {
                EnsureHelperInActiveSession(true);
            }
        }

        private void WatchdogLoop() {
            while (!_stopping) {
                try {
                    EnsureHelperInActiveSession(false);
                } catch {
                    // keep service alive even during transient boot/session transitions
                }
                for (int i = 0; i < 20 && !_stopping; i++) {
                    Thread.Sleep(150);
                }
            }
        }

        private void EnsureHelperInActiveSession(bool forceRespawnOnSwitch) {
            lock (_sync) {
                if (_stopping) return;
                uint activeSession = NativeMethods.WTSGetActiveConsoleSessionId();
                if (activeSession == 0xFFFFFFFF) return;

                bool childAlive = false;
                if (_currentChildPid > 0) {
                    try {
                        Process p = Process.GetProcessById(_currentChildPid);
                        childAlive = !p.HasExited;
                    } catch {
                        childAlive = false;
                    }
                }

                if (childAlive && _currentChildSessionId == activeSession && !forceRespawnOnSwitch) {
                    return;
                }

                if (childAlive && _currentChildSessionId != activeSession) {
                    TerminateChildLocked();
                }

                if (!childAlive || _currentChildSessionId != activeSession) {
                    if (!File.Exists(_openDeskExe)) return;
                    Directory.CreateDirectory(_dataDir);
                    string cmdLine = "\"" + _openDeskExe + "\" --service --data-dir \"" + _dataDir + "\"";
                    int pid = LaunchSystemProcessInSession(activeSession, cmdLine);
                    if (pid > 0) {
                        _currentChildPid = pid;
                        _currentChildSessionId = activeSession;
                    }
                }
            }
        }

        private void TerminateChild() {
            lock (_sync) {
                TerminateChildLocked();
            }
        }

        private void TerminateChildLocked() {
            if (_currentChildPid > 0) {
                try {
                    Process p = Process.GetProcessById(_currentChildPid);
                    if (!p.HasExited) {
                        p.Kill();
                        p.WaitForExit(2000);
                    }
                } catch {
                    // ignore
                }
            }
            _currentChildPid = -1;
            _currentChildSessionId = 0xFFFFFFFF;
        }

        private static int LaunchSystemProcessInSession(uint sessionId, string commandLine) {
            IntPtr currentToken = IntPtr.Zero;
            IntPtr dupToken = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;
            try {
                if (!NativeMethods.OpenProcessToken(
                    NativeMethods.GetCurrentProcess(),
                    NativeMethods.TOKEN_ALL_ACCESS,
                    out currentToken)) {
                    return -1;
                }

                if (!NativeMethods.DuplicateTokenEx(
                    currentToken,
                    NativeMethods.MAXIMUM_ALLOWED,
                    IntPtr.Zero,
                    NativeMethods.SecurityImpersonation,
                    NativeMethods.TokenPrimary,
                    out dupToken)) {
                    return -1;
                }

                uint targetSession = sessionId;
                int sessionSize = Marshal.SizeOf(typeof(uint));
                IntPtr sessionPtr = Marshal.AllocHGlobal(sessionSize);
                try {
                    Marshal.WriteInt32(sessionPtr, (int)targetSession);
                    if (!NativeMethods.SetTokenInformation(
                        dupToken,
                        NativeMethods.TokenSessionId,
                        sessionPtr,
                        (uint)sessionSize)) {
                        return -1;
                    }
                } finally {
                    Marshal.FreeHGlobal(sessionPtr);
                }

                NativeMethods.CreateEnvironmentBlock(out envBlock, dupToken, false);

                NativeMethods.STARTUPINFO si = new NativeMethods.STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(NativeMethods.STARTUPINFO));
                si.lpDesktop = "winsta0\\default";

                NativeMethods.PROCESS_INFORMATION pi;
                uint creationFlags = NativeMethods.NORMAL_PRIORITY_CLASS | NativeMethods.CREATE_NEW_CONSOLE;
                if (envBlock != IntPtr.Zero) {
                    creationFlags |= NativeMethods.CREATE_UNICODE_ENVIRONMENT;
                }

                bool created = NativeMethods.CreateProcessAsUserW(
                    dupToken,
                    null,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    creationFlags,
                    envBlock,
                    Path.GetDirectoryName(commandLine.Trim('"').Split('"')[0]),
                    ref si,
                    out pi);

                if (!created) return -1;

                NativeMethods.CloseHandle(pi.hThread);
                NativeMethods.CloseHandle(pi.hProcess);
                return pi.dwProcessId;
            } finally {
                if (envBlock != IntPtr.Zero) NativeMethods.DestroyEnvironmentBlock(envBlock);
                if (dupToken != IntPtr.Zero) NativeMethods.CloseHandle(dupToken);
                if (currentToken != IntPtr.Zero) NativeMethods.CloseHandle(currentToken);
            }
        }

        public static void Main(string[] args) {
            string exePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "OpenDesk.exe");
            string dataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "OpenDesk"
            );

            for (int i = 0; i < args.Length; i++) {
                if (args[i] == "--exe" && i + 1 < args.Length) {
                    exePath = args[++i];
                } else if (args[i] == "--data-dir" && i + 1 < args.Length) {
                    dataDir = args[++i];
                }
            }

            ServiceBase.Run(new OpenDeskWindowsService(exePath, dataDir));
        }
    }

    internal static class NativeMethods {
        public const uint TOKEN_ALL_ACCESS = 0xF01FF;
        public const uint MAXIMUM_ALLOWED = 0x2000000;
        public const int SecurityImpersonation = 2;
        public const int TokenPrimary = 1;
        public const int TokenSessionId = 12;
        public const uint NORMAL_PRIORITY_CLASS = 0x00000020;
        public const uint CREATE_NEW_CONSOLE = 0x00000010;
        public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        public static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool DuplicateTokenEx(
            IntPtr hExistingToken,
            uint dwDesiredAccess,
            IntPtr lpTokenAttributes,
            int ImpersonationLevel,
            int TokenType,
            out IntPtr phNewToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool SetTokenInformation(
            IntPtr TokenHandle,
            int TokenInformationClass,
            IntPtr TokenInformation,
            uint TokenInformationLength);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool CreateProcessAsUserW(
            IntPtr hToken,
            string lpApplicationName,
            string lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);
    }
}
