import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';

export interface ServiceStatus {
  platform: NodeJS.Platform;
  installed: boolean;
  running: boolean;
  mode: 'portable' | 'installed-service';
  details: string;
}

export async function getServiceStatus(portableMode: boolean): Promise<ServiceStatus> {
  if (portableMode) {
    return {
      platform: process.platform,
      installed: false,
      running: false,
      mode: 'portable',
      details: 'Running in Portable mode (no background daemon or system writes).',
    };
  }

  if (process.platform === 'win32') {
    return await new Promise((resolve) => {
      execFile('sc.exe', ['query', 'OpenDeskService'], { windowsHide: true }, (err, stdout) => {
        if (err) {
          resolve({
            platform: 'win32',
            installed: false,
            running: false,
            mode: 'portable',
            details: 'OpenDesk Windows Service is not installed (running in user session mode).',
          });
          return;
        }
        const running = /STATE\s*:\s*4\s+RUNNING/i.test(stdout);
        resolve({
          platform: 'win32',
          installed: true,
          running,
          mode: 'installed-service',
          details: running
            ? 'OpenDeskService is installed and running under LocalSystem.'
            : 'OpenDeskService is installed but currently stopped.',
        });
      });
    });
  }

  if (process.platform === 'darwin') {
    const plistExists = fs.existsSync('/Library/LaunchDaemons/com.opendesk.daemon.plist');
    return {
      platform: 'darwin',
      installed: plistExists,
      running: plistExists,
      mode: plistExists ? 'installed-service' : 'portable',
      details: plistExists
        ? 'OpenDesk LaunchDaemon is installed in /Library/LaunchDaemons.'
        : 'Running in standard macOS user session (LaunchDaemon not installed).',
    };
  }

  return {
    platform: process.platform,
    installed: false,
    running: false,
    mode: 'portable',
    details: 'User session mode.',
  };
}

export function resolveDeployAssetPath(...segments: string[]): string {
  if (process.env.OPENDESK_LIVE_ROOT) {
    const liveDeploy = path.join(process.env.OPENDESK_LIVE_ROOT, 'deploy', ...segments);
    if (fs.existsSync(liveDeploy)) return liveDeploy;
  }
  const packaged = path.join(process.resourcesPath || '', 'deploy', ...segments);
  if (fs.existsSync(packaged)) return packaged;
  return path.join(process.cwd(), 'deploy', ...segments);
}

export async function runWindowsServiceAction(
  action: 'install' | 'uninstall',
  executablePath: string
): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== 'win32') {
    return { ok: false, message: 'Windows Service actions are only available on Windows.' };
  }
  const scriptName = action === 'install' ? 'install-service.ps1' : 'uninstall-service.ps1';
  const scriptPath = resolveDeployAssetPath('windows', scriptName);
  if (!fs.existsSync(scriptPath)) {
    return { ok: false, message: `Deploy script not found: ${scriptPath}` };
  }

  return await new Promise((resolve) => {
    const escapedScript = scriptPath.replace(/'/g, "''");
    const escapedExe = executablePath.replace(/'/g, "''");
    const psCmd = `Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','${escapedScript}','-ExecutablePath','${escapedExe}') -Verb RunAs -Wait`;
    execFile('powershell.exe', ['-NoProfile', '-Command', psCmd], { windowsHide: true }, (err) => {
      if (err) {
        resolve({ ok: false, message: `Elevated service ${action} failed or canceled: ${err.message}` });
      } else {
        resolve({
          ok: true,
          message:
            action === 'install'
              ? 'OpenDesk Session-0 SYSTEM Service installed and started.'
              : 'OpenDesk Windows Service removed.',
        });
      }
    });
  });
}
