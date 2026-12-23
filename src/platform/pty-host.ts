import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ChildProcessWithoutNullStreams, execFileSync, spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';

export interface PtyHostSession extends EventEmitter {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  kill(): void;
  readonly isRealPty: boolean;
}

const UNIX_PTY_BRIDGE_PY = `
import os, sys, pty, fcntl, termios, struct, select, json, signal, base64

cols = int(sys.argv[1]) if len(sys.argv) > 1 else 100
rows = int(sys.argv[2]) if len(sys.argv) > 2 else 30
shell = os.environ.get("SHELL") or "/bin/zsh"
if not os.path.exists(shell):
    shell = "/bin/sh"

pid, master_fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.environ["COLORTERM"] = "truecolor"
    try:
        os.chdir(os.path.expanduser("~"))
    except Exception:
        pass
    os.execvp(shell, [shell, "-i"])

def set_size(fd, c, r):
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", max(4, r), max(10, c), 0, 0))
    except Exception:
        pass

set_size(master_fd, cols, rows)
stdin_fd = sys.stdin.fileno()
stdout_fd = sys.stdout.fileno()
in_buf = b""

while True:
    try:
        rlist, _, _ = select.select([master_fd, stdin_fd], [], [], 0.25)
    except Exception:
        break

    if master_fd in rlist:
        try:
            data = os.read(master_fd, 4096)
            if not data:
                break
            os.write(stdout_fd, data)
        except OSError:
            break

    if stdin_fd in rlist:
        try:
            chunk = os.read(stdin_fd, 4096)
            if not chunk:
                break
            in_buf += chunk
            while b"\\n" in in_buf:
                line, in_buf = in_buf.split(b"\\n", 1)
                if not line.strip():
                    continue
                try:
                    cmd = json.loads(line.decode("utf-8"))
                    op = cmd.get("op")
                    if op == "in":
                        raw = base64.b64decode(cmd.get("b64", ""))
                        if raw:
                            os.write(master_fd, raw)
                    elif op == "resize":
                        set_size(master_fd, int(cmd.get("cols", 100)), int(cmd.get("rows", 30)))
                except Exception:
                    pass
        except OSError:
            break

    try:
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            break
    except ChildProcessError:
        break

try:
    os.kill(pid, signal.SIGHUP)
except Exception:
    pass
`;

// Compact, zero-dependency Windows ConPTY helper compiled once via built-in .NET csc.exe
const WIN32_CONPTY_CS = `
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;

class OpenDeskConPty {
    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    const int PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016;
    const uint STARTF_USESTDHANDLES = 0x00000100;

    [StructLayout(LayoutKind.Sequential)]
    struct COORD { public short X; public short Y; }

    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFOEX {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern int CreatePseudoConsole(COORD size, IntPtr hInput, IntPtr hOutput, uint dwFlags, out IntPtr phPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern int ResizePseudoConsole(IntPtr hPC, COORD size);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern void ClosePseudoConsole(IntPtr hPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    static int Main(string[] args) {
        short cols = args.Length > 0 ? short.Parse(args[0]) : (short)100;
        short rows = args.Length > 1 ? short.Parse(args[1]) : (short)30;
        string cmdLine = args.Length > 2 ? args[2] : "powershell.exe -NoLogo";

        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
        IntPtr inRead, inWrite, outRead, outWrite;
        if (!CreatePipe(out inRead, out inWrite, ref sa, 0) || !CreatePipe(out outRead, out outWrite, ref sa, 0)) {
            return 2;
        }

        IntPtr hPC;
        int hr = CreatePseudoConsole(new COORD { X = cols, Y = rows }, inRead, outWrite, 0, out hPC);
        if (hr != 0) {
            return 3;
        }

        IntPtr attrSize = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
        IntPtr attrList = Marshal.AllocHGlobal(attrSize);
        InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize);
        UpdateProcThreadAttribute(attrList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero);

        STARTUPINFOEX si = new STARTUPINFOEX();
        si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
        si.lpAttributeList = attrList;

        PROCESS_INFORMATION pi;
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        bool ok = CreateProcessW(null, cmdLine, IntPtr.Zero, IntPtr.Zero, false, EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, home, ref si, out pi);
        DeleteProcThreadAttributeList(attrList);
        Marshal.FreeHGlobal(attrList);
        CloseHandle(inRead);
        CloseHandle(outWrite);

        if (!ok) {
            ClosePseudoConsole(hPC);
            return 4;
        }

        Stream stdout = Console.OpenStandardOutput();
        Thread outThread = new Thread(() => {
            byte[] buf = new byte[4096];
            uint read;
            while (ReadFile(outRead, buf, (uint)buf.Length, out read, IntPtr.Zero) && read > 0) {
                stdout.Write(buf, 0, (int)read);
                stdout.Flush();
            }
        });
        outThread.IsBackground = true;
        outThread.Start();

        Thread inThread = new Thread(() => {
            string line;
            while ((line = Console.ReadLine()) != null) {
                if (line.StartsWith("I:")) {
                    try {
                        byte[] raw = Convert.FromBase64String(line.Substring(2));
                        uint written;
                        WriteFile(inWrite, raw, (uint)raw.Length, out written, IntPtr.Zero);
                    } catch {}
                } else if (line.StartsWith("R:")) {
                    try {
                        string[] parts = line.Substring(2).Split(',');
                        short c = Math.Max((short)10, short.Parse(parts[0]));
                        short r = Math.Max((short)4, short.Parse(parts[1]));
                        ResizePseudoConsole(hPC, new COORD { X = c, Y = r });
                    } catch {}
                }
            }
            try { TerminateProcess(pi.hProcess, 0); } catch {}
        });
        inThread.IsBackground = true;
        inThread.Start();

        WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
        ClosePseudoConsole(hPC);
        CloseHandle(inWrite);
        CloseHandle(outRead);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }
}
`;

let cachedWinConPtyExe: string | null = null;
let winConPtyCompileAttempted = false;

function resolveWinConPtyHelper(): string | null {
  if (process.platform !== 'win32') return null;
  if (cachedWinConPtyExe && fs.existsSync(cachedWinConPtyExe)) return cachedWinConPtyExe;
  if (winConPtyCompileAttempted) return null;
  winConPtyCompileAttempted = true;

  const windir = process.env.SystemRoot || 'C:\\Windows';
  const cscCandidates = [
    path.join(windir, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'),
    path.join(windir, 'Microsoft.NET', 'Framework', 'v4.0.30319', 'csc.exe'),
  ];
  const csc = cscCandidates.find((p) => fs.existsSync(p));
  if (!csc) return null;

  const outExe = path.join(os.tmpdir(), 'opendesk-conpty-v2.exe');
  if (fs.existsSync(outExe)) {
    cachedWinConPtyExe = outExe;
    return outExe;
  }

  const srcFile = path.join(os.tmpdir(), 'opendesk-conpty-v2.cs');
  try {
    fs.writeFileSync(srcFile, WIN32_CONPTY_CS, 'utf8');
    execFileSync(csc, ['/nologo', '/optimize+', '/target:exe', `/out:${outExe}`, srcFile], {
      windowsHide: true,
      timeout: 15_000,
    });
    try {
      fs.unlinkSync(srcFile);
    } catch {
      // ignore
    }
    if (fs.existsSync(outExe)) {
      cachedWinConPtyExe = outExe;
      return outExe;
    }
  } catch {
    // fallback to piped shell
  }
  return null;
}

class FramedPtyWrapper extends EventEmitter implements PtyHostSession {
  readonly isRealPty: boolean;
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly mode: 'win-conpty' | 'unix-py' | 'pipe';

  constructor(proc: ChildProcessWithoutNullStreams, mode: 'win-conpty' | 'unix-py' | 'pipe') {
    super();
    this.proc = proc;
    this.mode = mode;
    this.isRealPty = mode !== 'pipe';

    const onChunk = (buf: Buffer) => this.emit('data', buf.toString('utf8'));
    proc.stdout.on('data', onChunk);
    proc.stderr.on('data', onChunk);
    proc.on('exit', (code) => this.emit('exit', code ?? 0));
    proc.on('error', () => this.emit('exit', 1));
  }

  write(data: string): void {
    if (!this.proc.stdin.writable) return;
    if (this.mode === 'win-conpty') {
      const b64 = Buffer.from(data, 'utf8').toString('base64');
      this.proc.stdin.write(`I:${b64}\n`);
    } else if (this.mode === 'unix-py') {
      const b64 = Buffer.from(data, 'utf8').toString('base64');
      this.proc.stdin.write(JSON.stringify({ op: 'in', b64 }) + '\n');
    } else {
      this.proc.stdin.write(data);
    }
  }

  resize(cols: number, rows: number): void {
    if (!this.proc.stdin.writable) return;
    const c = Math.max(10, Math.min(400, Math.round(cols)));
    const r = Math.max(4, Math.min(200, Math.round(rows)));
    if (this.mode === 'win-conpty') {
      this.proc.stdin.write(`R:${c},${r}\n`);
    } else if (this.mode === 'unix-py') {
      this.proc.stdin.write(JSON.stringify({ op: 'resize', cols: c, rows: r }) + '\n');
    }
  }

  kill(): void {
    try {
      this.proc.stdin.end();
      this.proc.kill();
    } catch {
      // ignore
    }
  }
}

/**
 * Spawns an interactive remote terminal using a true OS PTY when available:
 * - Windows: Win32 ConPTY (`CreatePseudoConsole`) via lightweight cached .NET helper.
 * - macOS / Linux: `python3` stdlib `pty.openpty()` with full `TIOCSWINSZ` resize support.
 * - Fallback: piped shell (`powershell.exe` / `$SHELL`) if neither PTY backend is available.
 */
export function spawnHostPty(cols = 100, rows = 30): PtyHostSession {
  if (process.platform === 'win32') {
    const conptyExe = resolveWinConPtyHelper();
    if (conptyExe) {
      const proc = spawn(conptyExe, [String(cols), String(rows), 'powershell.exe -NoLogo'], {
        cwd: os.homedir(),
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      return new FramedPtyWrapper(proc, 'win-conpty');
    }
    const proc = spawn('powershell.exe', ['-NoLogo', '-NoProfile'], {
      cwd: os.homedir(),
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return new FramedPtyWrapper(proc, 'pipe');
  }

  const pyCandidates = ['/usr/bin/python3', '/opt/homebrew/bin/python3', 'python3'];
  const pyBin = pyCandidates.find((p) => p === 'python3' || fs.existsSync(p));
  if (pyBin) {
    try {
      const proc = spawn(pyBin, ['-u', '-c', UNIX_PTY_BRIDGE_PY, String(cols), String(rows)], {
        cwd: os.homedir(),
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      return new FramedPtyWrapper(proc, 'unix-py');
    } catch {
      // fall through to piped shell
    }
  }

  const shell = process.env.SHELL || '/bin/zsh';
  const proc = spawn(shell, ['-i'], {
    cwd: os.homedir(),
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  return new FramedPtyWrapper(proc, 'pipe');
}
