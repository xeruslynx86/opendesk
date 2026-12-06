import os from 'node:os';
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { DisplayInfo, SystemInfoSnapshot } from '../domain/types';
import { normalizePlatform } from '../domain/keymap';

async function getDisks(): Promise<SystemInfoSnapshot['disks']> {
  if (process.platform === 'win32') {
    return await new Promise((resolve) => {
      execFile(
        'powershell.exe',
        [
          '-NoProfile',
          '-Command',
          'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,Size,FreeSpace,FileSystem | ConvertTo-Json -Compress',
        ],
        { windowsHide: true, timeout: 4000 },
        (err, stdout) => {
          if (err || !stdout.trim()) return resolve([]);
          try {
            const parsed = JSON.parse(stdout);
            const arr = Array.isArray(parsed) ? parsed : [parsed];
            resolve(
              arr.map((d: Record<string, unknown>) => ({
                mount: String(d.DeviceID || ''),
                sizeBytes: Number(d.Size) || 0,
                freeBytes: Number(d.FreeSpace) || 0,
                fsType: String(d.FileSystem || ''),
              }))
            );
          } catch {
            resolve([]);
          }
        }
      );
    });
  }

  return await new Promise((resolve) => {
    execFile('df', ['-kP'], { timeout: 3000 }, (err, stdout) => {
      if (err || !stdout) return resolve([]);
      const lines = stdout.trim().split('\n').slice(1);
      const disks: SystemInfoSnapshot['disks'] = [];
      for (const line of lines) {
        const cols = line.trim().split(/\s+/);
        if (cols.length >= 6 && cols[5].startsWith('/')) {
          disks.push({
            mount: cols[5],
            sizeBytes: Number(cols[1]) * 1024,
            freeBytes: Number(cols[3]) * 1024,
            fsType: cols[0],
          });
        }
      }
      resolve(disks.slice(0, 12));
    });
  });
}

async function checkElevated(): Promise<boolean> {
  if (process.platform === 'win32') {
    return await new Promise((resolve) => {
      execFile('net.exe', ['session'], { windowsHide: true, timeout: 2000 }, (err) => {
        resolve(!err);
      });
    });
  }
  return typeof process.getuid === 'function' ? process.getuid() === 0 : false;
}

function checkMacTcc(): SystemInfoSnapshot['tccPermissions'] | undefined {
  if (process.platform !== 'darwin') return undefined;
  let fullDisk: 'granted' | 'denied' | 'unknown' = 'unknown';
  try {
    // Probing a TCC-protected directory tells us whether Full Disk Access is granted
    const safariDir = `${os.homedir()}/Library/Safari`;
    if (fs.existsSync(safariDir)) {
      fs.readdirSync(safariDir);
      fullDisk = 'granted';
    }
  } catch {
    fullDisk = 'denied';
  }
  return {
    screenRecording: 'unknown',
    accessibility: 'unknown',
    fullDiskAccess: fullDisk,
  };
}

export async function collectSystemInfo(
  displays: DisplayInfo[],
  portableMode: boolean
): Promise<SystemInfoSnapshot> {
  const cpus = os.cpus();
  const netIfaces = os.networkInterfaces();
  const interfaces: SystemInfoSnapshot['networkInterfaces'] = [];
  for (const [name, entries] of Object.entries(netIfaces)) {
    for (const entry of entries ?? []) {
      if (entry.family === 'IPv4' || entry.family === 'IPv6') {
        interfaces.push({
          name,
          address: entry.address,
          mac: entry.mac,
          family: String(entry.family),
          internal: entry.internal,
        });
      }
    }
  }

  const [disks, elevated] = await Promise.all([getDisks(), checkElevated()]);

  return {
    hostname: os.hostname(),
    osPlatform: normalizePlatform(process.platform),
    osRelease: os.release(),
    osVersion: typeof os.version === 'function' ? os.version() : os.release(),
    arch: os.arch(),
    cpuModel: cpus[0]?.model || 'Unknown CPU',
    cpuCores: cpus.length,
    totalMemoryBytes: os.totalmem(),
    freeMemoryBytes: os.freemem(),
    uptimeSeconds: Math.round(os.uptime()),
    displays,
    networkInterfaces: interfaces,
    disks,
    serviceMode: portableMode ? 'portable' : 'installed-service',
    elevated,
    tccPermissions: checkMacTcc(),
  };
}
