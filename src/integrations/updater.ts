import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { UpdateStatus } from '../domain/types';
import { compareSemver, OtaManifest } from '../domain/version';
import { isAppleSiliconHardware, isRunningUnderRosetta } from '../platform/macos-bridge';

const GITHUB_RELEASES_API = 'https://api.github.com/repos/xeruslynx86/opendesk/releases/latest';

interface GitHubAsset {
  name: string;
  browser_download_url: string;
  size: number;
}

interface GitHubRelease {
  tag_name: string;
  name?: string;
  body?: string;
  html_url?: string;
  assets?: GitHubAsset[];
}

export interface ActiveLivePointer {
  version: string;
  electronMajor: number;
  sha256: string;
  activatedAt: string;
}

export interface UpdaterHooks {
  dataDir: string;
  currentVersion: string;
  bundledVersion?: string;
  electronMajor: number;
  portableMode: boolean;
  relaunchApp: () => void;
  quitForExternalUpdate: () => void;
}

/**
 * Minimum installed Windows base binary version that includes the fixed OTA relaunch
 * bootloader and Administrator execution manifest. Older installed Windows binaries
 * automatically perform a one-time silent in-place binary upgrade instead of OTA.
 */
export const MIN_WIN32_BUNDLED_VERSION_FOR_OTA = '1.2.4';

/**
 * Pure Node.js ZIP extractor (DEFLATE + STORED) with strict Zip-Slip path traversal protection.
 */
export function extractZipBufferToDir(zipBuf: Buffer, destDir: string): void {
  const absDest = path.resolve(destDir);
  fs.mkdirSync(absDest, { recursive: true });

  // Locate End of Central Directory (0x06054b50) from end of buffer
  let eocdOffset = -1;
  const minPos = Math.max(0, zipBuf.length - 65557);
  for (let i = zipBuf.length - 22; i >= minPos; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Invalid ZIP archive: End of Central Directory not found');
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  let ptr = cdOffset;
  for (let idx = 0; idx < totalEntries; idx++) {
    if (ptr + 46 > zipBuf.length || zipBuf.readUInt32LE(ptr) !== 0x02014b50) {
      throw new Error('Corrupt ZIP Central Directory entry');
    }
    const compressionMethod = zipBuf.readUInt16LE(ptr + 10);
    const compressedSize = zipBuf.readUInt32LE(ptr + 20);
    const uncompressedSize = zipBuf.readUInt32LE(ptr + 24);
    const nameLen = zipBuf.readUInt16LE(ptr + 28);
    const extraLen = zipBuf.readUInt16LE(ptr + 30);
    const commentLen = zipBuf.readUInt16LE(ptr + 32);
    const externalAttr = zipBuf.readUInt32LE(ptr + 38);
    const localHeaderOffset = zipBuf.readUInt32LE(ptr + 42);

    const rawName = zipBuf.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf8');
    ptr += 46 + nameLen + extraLen + commentLen;

    const normalizedRel = rawName.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normalizedRel) continue;

    const outPath = path.resolve(absDest, normalizedRel);
    if (outPath !== absDest && !outPath.startsWith(absDest + path.sep)) {
      throw new Error(`Blocked unsafe ZIP path traversal: ${rawName}`);
    }

    if (normalizedRel.endsWith('/')) {
      fs.mkdirSync(outPath, { recursive: true });
      continue;
    }

    if (localHeaderOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Invalid local ZIP header for ${normalizedRel}`);
    }
    const localNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataSlice = zipBuf.subarray(dataStart, dataStart + compressedSize);

    let content: Buffer;
    if (compressionMethod === 0) {
      content = Buffer.from(dataSlice);
    } else if (compressionMethod === 8) {
      content = zlib.inflateRawSync(dataSlice);
    } else {
      throw new Error(`Unsupported ZIP compression method ${compressionMethod} for ${normalizedRel}`);
    }

    if (content.length !== uncompressedSize) {
      throw new Error(`Size mismatch extracting ${normalizedRel}`);
    }

    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    const unixMode = (externalAttr >>> 16) & 0o777;
    const isExec = (unixMode & 0o111) !== 0;
    fs.writeFileSync(outPath, content, { mode: isExec ? 0o755 : 0o644 });
  }
}

const RETRYABLE_WIN_FS_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);

function isRetryableFsLockError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  return Boolean(code && RETRYABLE_WIN_FS_CODES.has(code));
}

function defaultSleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface AtomicFsOptions {
  maxRetries?: number;
  renameFn?: (src: string, dst: string) => void;
  copyFn?: (src: string, dst: string) => void;
  rmFn?: (target: string) => void;
  sleepMsFn?: (ms: number) => Promise<void>;
}

/**
 * Moves a staged directory into its final version path safely on Windows/macOS.
 * Windows Defender / Search Indexer routinely holds brief FILE_SHARE_READ scan handles
 * on freshly extracted `.js` files, causing `MoveFileExW` (`fs.renameSync`) on the parent
 * directory to fail with `EPERM`/`EBUSY`. Retries with backoff, then falls back to a
 * recursive copy (which succeeds even while Defender holds shared read handles) plus
 * best-effort cleanup of the temp staging directory.
 */
export async function stageDirectoryAtomically(
  stageDir: string,
  finalDir: string,
  opts: AtomicFsOptions = {}
): Promise<void> {
  const maxRetries = opts.maxRetries ?? 12;
  const renameFn = opts.renameFn ?? ((src, dst) => fs.renameSync(src, dst));
  const copyFn = opts.copyFn ?? ((src, dst) => fs.cpSync(src, dst, { recursive: true, force: true }));
  const rmFn =
    opts.rmFn ??
    ((target) => fs.rmSync(target, { recursive: true, force: true, maxRetries: 6, retryDelay: 120 }));
  const sleepMs = opts.sleepMsFn ?? defaultSleepMs;

  if (fs.existsSync(finalDir)) {
    rmFn(finalDir);
  }

  let lastErr: unknown = null;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      renameFn(stageDir, finalDir);
      return;
    } catch (err) {
      lastErr = err;
      if (!isRetryableFsLockError(err)) {
        throw err;
      }
      if (attempt < maxRetries) {
        await sleepMs(100 + attempt * 50);
      }
    }
  }

  // Fallback when an AV scanner keeps a shared-read handle open on stageDir past retry budget:
  // copying does not require an exclusive directory move lock on stageDir.
  try {
    if (fs.existsSync(finalDir)) {
      rmFn(finalDir);
    }
    copyFn(stageDir, finalDir);
  } catch (copyErr) {
    throw lastErr instanceof Error ? lastErr : copyErr;
  }

  try {
    rmFn(stageDir);
  } catch {
    // Best-effort cleanup; stale *.tmp-* folders are pruned on subsequent updates.
  }
}

/**
 * Atomically writes a small JSON/config file with Windows Defender `EPERM`/`EBUSY` retry
 * and direct-write fallback so active.json activation never fails transiently.
 */
export async function writeFileAtomically(
  filePath: string,
  content: string,
  opts: AtomicFsOptions = {}
): Promise<void> {
  const maxRetries = opts.maxRetries ?? 8;
  const renameFn = opts.renameFn ?? ((src, dst) => fs.renameSync(src, dst));
  const sleepMs = opts.sleepMsFn ?? defaultSleepMs;

  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, content, 'utf8');

  let lastErr: unknown = null;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      renameFn(tmpPath, filePath);
      return;
    } catch (err) {
      lastErr = err;
      if (!isRetryableFsLockError(err)) {
        try {
          fs.rmSync(tmpPath, { force: true });
        } catch {
          // ignore
        }
        throw err;
      }
      if (attempt < maxRetries) {
        await sleepMs(80 + attempt * 40);
      }
    }
  }

  // Fallback: direct overwrite of target pointer file + best-effort temp removal
  try {
    fs.writeFileSync(filePath, content, 'utf8');
  } catch (writeErr) {
    throw lastErr instanceof Error ? lastErr : writeErr;
  }
  try {
    fs.rmSync(tmpPath, { force: true });
  } catch {
    // ignore
  }
}

function pruneStaleTempStageDirs(versionsDir: string): void {
  try {
    if (!fs.existsSync(versionsDir)) return;
    for (const entry of fs.readdirSync(versionsDir)) {
      if (!entry.includes('.tmp-')) continue;
      try {
        fs.rmSync(path.join(versionsDir, entry), { recursive: true, force: true });
      } catch {
        // ignore still-locked temp folders
      }
    }
  } catch {
    // ignore
  }
}

/**
 * Checks whether a validated OTA live bundle newer than `bundledVersion` is staged in `<dataDir>/live-update`.
 * If the bundled binary is already >= the staged OTA version, cleans up the obsolete live-update pointer.
 */
export function resolveActiveLiveBundle(
  dataDir: string,
  bundledVersion: string,
  currentElectronMajor: number
): { rootDir: string; version: string } | null {
  const liveBase = path.join(dataDir, 'live-update');
  const pointerPath = path.join(liveBase, 'active.json');
  if (!fs.existsSync(pointerPath)) return null;

  try {
    const pointer = JSON.parse(fs.readFileSync(pointerPath, 'utf8')) as ActiveLivePointer;
    if (!pointer || !pointer.version) return null;

    // If user later installed a full binary >= live bundle, retire the live override cleanly
    if (compareSemver(bundledVersion, pointer.version) >= 0) {
      fs.rmSync(liveBase, { recursive: true, force: true });
      return null;
    }

    if (pointer.electronMajor !== currentElectronMajor) {
      return null;
    }

    const rootDir = path.join(liveBase, 'versions', pointer.version);
    const mainEntry = path.join(rootDir, 'dist', 'main', 'main.js');
    if (!fs.existsSync(mainEntry)) {
      return null;
    }

    return { rootDir, version: pointer.version };
  } catch {
    return null;
  }
}

function httpsGetBuffer(
  url: string,
  userAgent: string,
  onProgress?: (transferred: number, total: number) => void,
  redirectsLeft = 6
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (redirectsLeft < 0) {
      reject(new Error('Too many HTTP redirects while downloading update'));
      return;
    }
    const req = https.get(
      url,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json, application/octet-stream, */*',
        },
        timeout: 30_000,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();
          const nextUrl = new URL(res.headers.location, url).toString();
          void httpsGetBuffer(nextUrl, userAgent, onProgress, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error(`Update HTTP request failed (${status})`));
          return;
        }

        const total = Number.parseInt(String(res.headers['content-length'] || '0'), 10) || 0;
        let transferred = 0;
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => {
          transferred += chunk.length;
          chunks.push(chunk);
          onProgress?.(transferred, total);
        });
        res.on('end', () => resolve(Buffer.concat(chunks)));
        res.on('error', reject);
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('Update request timed out'));
    });
    req.on('error', reject);
  });
}

function httpsDownloadToFile(
  url: string,
  destPath: string,
  userAgent: string,
  onProgress?: (transferred: number, total: number) => void,
  redirectsLeft = 6
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (redirectsLeft < 0) {
      reject(new Error('Too many HTTP redirects while downloading installer'));
      return;
    }
    const req = https.get(
      url,
      {
        headers: {
          'User-Agent': userAgent,
        },
        timeout: 60_000,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();
          const nextUrl = new URL(res.headers.location, url).toString();
          void httpsDownloadToFile(nextUrl, destPath, userAgent, onProgress, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error(`Update download failed (HTTP ${status})`));
          return;
        }

        const total = Number.parseInt(String(res.headers['content-length'] || '0'), 10) || 0;
        let transferred = 0;
        const out = fs.createWriteStream(destPath);
        res.on('data', (chunk: Buffer) => {
          transferred += chunk.length;
          onProgress?.(transferred, total);
        });
        res.pipe(out);
        out.on('finish', () => {
          out.close(() => resolve());
        });
        out.on('error', (err) => {
          res.destroy();
          reject(err);
        });
        res.on('error', (err) => {
          out.destroy();
          reject(err);
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('Update download timed out'));
    });
    req.on('error', reject);
  });
}

export class OpenDeskUpdater extends EventEmitter {
  private readonly hooks: UpdaterHooks;
  private status: UpdateStatus;
  private pendingOtaAsset: { zipAsset: GitHubAsset; manifest: OtaManifest } | null = null;
  private pendingBinaryAsset: GitHubAsset | null = null;
  private busy = false;

  constructor(hooks: UpdaterHooks) {
    super();
    this.hooks = hooks;
    const rosetta = isRunningUnderRosetta();
    this.status = {
      stage: rosetta ? 'available' : 'idle',
      currentVersion: hooks.currentVersion,
      rosettaDetected: rosetta,
      deliveryKind: rosetta ? 'binary-inplace' : undefined,
      message: rosetta
        ? 'Running Intel (x64) build under Rosetta — click Update to switch to native Apple Silicon (arm64).'
        : undefined,
    };
  }

  getStatus(): UpdateStatus {
    return { ...this.status };
  }

  private setStatus(patch: Partial<UpdateStatus>): UpdateStatus {
    this.status = {
      ...this.status,
      ...patch,
      currentVersion: this.hooks.currentVersion,
    };
    this.emit('status-changed', this.getStatus());
    return this.getStatus();
  }

  private pickPlatformBinaryAsset(assets: GitHubAsset[]): GitHubAsset | null {
    if (process.platform === 'darwin') {
      const wantArm64 = isAppleSiliconHardware() || process.arch === 'arm64';
      if (wantArm64) {
        return (
          assets.find((a) => /mac-arm64\.zip$/i.test(a.name)) ??
          assets.find((a) => /mac.*universal\.zip$/i.test(a.name)) ??
          null
        );
      }
      return (
        assets.find((a) => /mac-x64\.zip$/i.test(a.name)) ??
        assets.find((a) => /mac.*universal\.zip$/i.test(a.name)) ??
        null
      );
    }

    if (process.platform === 'win32') {
      const isPortableExe = Boolean(process.env.PORTABLE_EXECUTABLE_FILE) || this.hooks.portableMode;
      if (isPortableExe) {
        return assets.find((a) => /portable.*\.exe$/i.test(a.name)) ?? null;
      }
      return (
        assets.find((a) => /setup.*\.exe$/i.test(a.name) && !a.name.endsWith('.blockmap')) ??
        assets.find((a) => /\.exe$/i.test(a.name) && !/portable/i.test(a.name)) ??
        null
      );
    }

    return null;
  }

  async checkForUpdates(): Promise<UpdateStatus> {
    if (this.busy) return this.getStatus();
    this.busy = true;
    const ua = `OpenDesk/${this.hooks.currentVersion}`;
    const rosetta = isRunningUnderRosetta();

    this.setStatus({
      stage: 'checking',
      rosettaDetected: rosetta,
      message: 'Checking GitHub Releases for updates…',
      progressPercent: undefined,
    });

    try {
      const raw = await httpsGetBuffer(GITHUB_RELEASES_API, ua);
      const release = JSON.parse(raw.toString('utf8')) as GitHubRelease;
      const latestVersion = String(release.tag_name || '').replace(/^v/i, '').trim();
      const assets = release.assets ?? [];

      this.pendingOtaAsset = null;
      this.pendingBinaryAsset = null;

      if (!latestVersion) {
        return this.setStatus({
          stage: 'up-to-date',
          checkedAt: new Date().toISOString(),
          message: 'No published releases found yet.',
        });
      }

      const bundledVer = this.hooks.bundledVersion || this.hooks.currentVersion;
      const needsWinBaseUpgrade =
        process.platform === 'win32' &&
        !this.hooks.portableMode &&
        compareSemver(bundledVer, MIN_WIN32_BUNDLED_VERSION_FOR_OTA) < 0;

      const isNewer = compareSemver(latestVersion, this.hooks.currentVersion) > 0;
      if (!isNewer && !rosetta && !needsWinBaseUpgrade) {
        return this.setStatus({
          stage: 'up-to-date',
          latestVersion,
          releaseUrl: release.html_url,
          checkedAt: new Date().toISOString(),
          message: `OpenDesk v${this.hooks.currentVersion} is up to date.`,
        });
      }

      // Prefer fast ~350 KB OTA live bundle when base binary is already modern and not migrating Rosetta
      if (!rosetta && !needsWinBaseUpgrade) {
        const otaZip = assets.find((a) => a.name === `opendesk-ota-${latestVersion}.zip`);
        const otaJson = assets.find((a) => a.name === `opendesk-ota-${latestVersion}.json`);
        if (otaZip && otaJson) {
          try {
            const manifestBuf = await httpsGetBuffer(otaJson.browser_download_url, ua);
            const manifest = JSON.parse(manifestBuf.toString('utf8')) as OtaManifest;
            if (
              manifest.version === latestVersion &&
              manifest.electronMajor === this.hooks.electronMajor &&
              manifest.sha256
            ) {
              this.pendingOtaAsset = { zipAsset: otaZip, manifest };
              return this.setStatus({
                stage: 'available',
                latestVersion,
                releaseNotes: release.body,
                releaseUrl: release.html_url,
                deliveryKind: 'ota-live',
                totalBytes: otaZip.size,
                checkedAt: new Date().toISOString(),
                message: `Update v${latestVersion} ready (${(otaZip.size / 1024 / 1024).toFixed(1)} MB live update — no reinstall needed).`,
              });
            }
          } catch {
            // Fall through to full in-place binary replacement
          }
        }
      }

      const binAsset = this.pickPlatformBinaryAsset(assets);
      if (!binAsset) {
        return this.setStatus({
          stage: 'available',
          latestVersion,
          releaseUrl: release.html_url,
          checkedAt: new Date().toISOString(),
          message: `v${latestVersion} is available on GitHub Releases.`,
        });
      }

      this.pendingBinaryAsset = binAsset;
      return this.setStatus({
        stage: 'available',
        latestVersion,
        releaseNotes: release.body,
        releaseUrl: release.html_url,
        deliveryKind: 'binary-inplace',
        rosettaDetected: rosetta,
        totalBytes: binAsset.size,
        checkedAt: new Date().toISOString(),
        message: rosetta
          ? `Native Apple Silicon (arm64) v${latestVersion} ready — upgrades in place without uninstalling.`
          : `Update v${latestVersion} ready — upgrades in place without uninstalling.`,
      });
    } catch (err) {
      return this.setStatus({
        stage: 'error',
        checkedAt: new Date().toISOString(),
        message: `Update check failed: ${(err as Error).message}`,
      });
    } finally {
      this.busy = false;
    }
  }

  async installUpdate(): Promise<UpdateStatus> {
    if (this.busy) return this.getStatus();
    if (!this.pendingOtaAsset && !this.pendingBinaryAsset) {
      await this.checkForUpdates();
    }
    if (!this.pendingOtaAsset && !this.pendingBinaryAsset) {
      return this.getStatus();
    }

    this.busy = true;
    const ua = `OpenDesk/${this.hooks.currentVersion}`;
    try {
      // --- Path A: Instant ~1.2 MB OTA Live Bundle (Zero Installer, Zero macOS TCC Reset) ---
      if (this.pendingOtaAsset) {
        const { zipAsset, manifest } = this.pendingOtaAsset;
        this.setStatus({
          stage: 'downloading',
          deliveryKind: 'ota-live',
          progressPercent: 0,
          transferredBytes: 0,
          totalBytes: zipAsset.size,
          message: `Downloading v${manifest.version} live bundle…`,
        });

        const zipBuf = await httpsGetBuffer(zipAsset.browser_download_url, ua, (transferred, total) => {
          const denom = total || zipAsset.size || 1;
          this.setStatus({
            stage: 'downloading',
            transferredBytes: transferred,
            totalBytes: denom,
            progressPercent: Math.min(100, Math.round((transferred / denom) * 100)),
          });
        });

        this.setStatus({
          stage: 'applying',
          progressPercent: 100,
          message: 'Verifying SHA-256 signature and staging live bundle…',
        });

        const actualSha = crypto.createHash('sha256').update(zipBuf).digest('hex');
        if (actualSha.toLowerCase() !== manifest.sha256.toLowerCase()) {
          throw new Error('OTA bundle SHA-256 checksum mismatch — aborted for security');
        }

        const versionsDir = path.join(this.hooks.dataDir, 'live-update', 'versions');
        pruneStaleTempStageDirs(versionsDir);
        const stageDir = path.join(versionsDir, `${manifest.version}.tmp-${Date.now()}`);
        const finalDir = path.join(versionsDir, manifest.version);

        extractZipBufferToDir(zipBuf, stageDir);
        await stageDirectoryAtomically(stageDir, finalDir);

        const pointer: ActiveLivePointer = {
          version: manifest.version,
          electronMajor: manifest.electronMajor,
          sha256: actualSha,
          activatedAt: new Date().toISOString(),
        };
        const pointerPath = path.join(this.hooks.dataDir, 'live-update', 'active.json');
        await writeFileAtomically(pointerPath, JSON.stringify(pointer, null, 2));

        this.setStatus({
          stage: 'ready-to-restart',
          message: `Updated to v${manifest.version} — restarting OpenDesk…`,
        });

        setTimeout(() => {
          this.hooks.relaunchApp();
        }, 350);
        return this.getStatus();
      }

      // --- Path B: Full In-Place Binary Replacement (No Manual Uninstall/Reinstall) ---
      const binAsset = this.pendingBinaryAsset!;
      const latestVersion = this.status.latestVersion || 'latest';
      const tmpDownload = path.join(os.tmpdir(), `opendesk-update-${Date.now()}-${binAsset.name.replace(/[^a-zA-Z0-9._-]/g, '_')}`);

      this.setStatus({
        stage: 'downloading',
        deliveryKind: 'binary-inplace',
        progressPercent: 0,
        transferredBytes: 0,
        totalBytes: binAsset.size,
        message: `Downloading ${binAsset.name}…`,
      });

      await httpsDownloadToFile(binAsset.browser_download_url, tmpDownload, ua, (transferred, total) => {
        const denom = total || binAsset.size || 1;
        this.setStatus({
          stage: 'downloading',
          transferredBytes: transferred,
          totalBytes: denom,
          progressPercent: Math.min(100, Math.round((transferred / denom) * 100)),
        });
      });

      this.setStatus({
        stage: 'applying',
        progressPercent: 100,
        message: `Applying v${latestVersion} in place and restarting…`,
      });

      if (process.platform === 'darwin') {
        this.applyMacAppBundleInPlace(tmpDownload);
      } else if (process.platform === 'win32') {
        this.applyWindowsInPlace(tmpDownload);
      } else {
        throw new Error('Automatic binary replacement is supported on Windows and macOS');
      }

      this.setStatus({
        stage: 'ready-to-restart',
        message: `Restarting into OpenDesk v${latestVersion}…`,
      });

      setTimeout(() => {
        this.hooks.quitForExternalUpdate();
      }, 400);
      return this.getStatus();
    } catch (err) {
      return this.setStatus({
        stage: 'error',
        message: `Update failed: ${(err as Error).message}`,
      });
    } finally {
      this.busy = false;
    }
  }

  private applyMacAppBundleInPlace(zipPath: string): void {
    // Derive current .app path, defaulting to /Applications/OpenDesk.app if running from DMG/translocation
    let targetApp = '/Applications/OpenDesk.app';
    const appIdx = process.execPath.indexOf('.app/Contents/MacOS/');
    if (appIdx > 0) {
      const candidate = process.execPath.slice(0, appIdx + 4);
      if (!candidate.startsWith('/Volumes/') && !candidate.includes('/AppTranslocation/')) {
        targetApp = candidate;
      }
    }

    const stageDir = path.join(os.tmpdir(), `opendesk-mac-stage-${Date.now()}`);
    const scriptPath = path.join(os.tmpdir(), `opendesk-mac-updater-${Date.now()}.sh`);
    const pid = process.pid;

    const script = `#!/bin/bash
set -e
for i in $(seq 1 50); do
  if ! kill -0 ${pid} 2>/dev/null; then break; fi
  sleep 0.25
done
mkdir -p "${stageDir}"
/usr/bin/ditto -x -k "${zipPath}" "${stageDir}"
if [ -d "${stageDir}/OpenDesk.app" ]; then
  rm -rf "${targetApp}"
  /usr/bin/ditto "${stageDir}/OpenDesk.app" "${targetApp}"
  /usr/bin/xattr -cr "${targetApp}" || true
  HELPER_SRC="${targetApp}/Contents/Resources/deploy/macos/opendesk-helper.swift"
  HELPER_BIN="${targetApp}/Contents/Resources/deploy/macos/opendesk-helper"
  if command -v swiftc >/dev/null 2>&1 && [ -f "$HELPER_SRC" ]; then
    if [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then
      /usr/bin/arch -arm64 swiftc -O -target arm64-apple-macos12 "$HELPER_SRC" -o "$HELPER_BIN" && chmod +x "$HELPER_BIN" || true
    else
      swiftc -O -target x86_64-apple-macos12 "$HELPER_SRC" -o "$HELPER_BIN" || true
    fi
  fi
  /usr/bin/codesign --force --deep --sign - "${targetApp}" || true
fi
rm -rf "${stageDir}" "${zipPath}" "${scriptPath}" || true
/usr/bin/open "${targetApp}"
`;

    fs.writeFileSync(scriptPath, script, { mode: 0o755 });
    const child = spawn('/bin/bash', [scriptPath], {
      detached: true,
      stdio: 'ignore',
    });
    child.unref();
  }

  private applyWindowsInPlace(downloadedExe: string): void {
    const pid = process.pid;
    const portableTarget = process.env.PORTABLE_EXECUTABLE_FILE;
    const psScriptPath = path.join(os.tmpdir(), `opendesk-win-updater-${Date.now()}.ps1`);
    const esc = (s: string) => s.replace(/'/g, "''");

    let psBody: string;
    if (portableTarget) {
      // Portable mode: wait for process + wrapper to unlock original .exe, overwrite in place, relaunch
      psBody = `
$ErrorActionPreference = 'SilentlyContinue'
for ($i = 0; $i -lt 60; $i++) {
  if (-not (Get-Process -Id ${pid} -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 300
}
for ($retry = 0; $retry -lt 40; $retry++) {
  try {
    Copy-Item -LiteralPath '${esc(downloadedExe)}' -Destination '${esc(portableTarget)}' -Force -ErrorAction Stop
    break
  } catch {
    Start-Sleep -Milliseconds 500
  }
}
Remove-Item -LiteralPath '${esc(downloadedExe)}' -Force -ErrorAction SilentlyContinue
Start-Process -FilePath '${esc(portableTarget)}'
Remove-Item -LiteralPath '${esc(psScriptPath)}' -Force -ErrorAction SilentlyContinue
`;
    } else {
      // Installed NSIS mode: silent /S /D=<installDir> upgrade directly over the existing install folder
      const installedExe = process.execPath;
      const installDir = path.dirname(installedExe);
      psBody = `
$ErrorActionPreference = 'SilentlyContinue'
for ($i = 0; $i -lt 60; $i++) {
  if (-not (Get-Process -Id ${pid} -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 250
}
Get-Process -Name 'OpenDesk' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$argStr = '/S /D=${esc(installDir)}'
if ($isAdmin) {
  Start-Process -FilePath '${esc(downloadedExe)}' -ArgumentList $argStr -Wait
} else {
  Start-Process -FilePath '${esc(downloadedExe)}' -ArgumentList $argStr -Verb RunAs -Wait
}
Remove-Item -LiteralPath '${esc(downloadedExe)}' -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath '${esc(installedExe)}') {
  Start-Process -FilePath '${esc(installedExe)}'
}
Remove-Item -LiteralPath '${esc(psScriptPath)}' -Force -ErrorAction SilentlyContinue
`;
    }

    fs.writeFileSync(psScriptPath, psBody, 'utf8');
    const child = spawn(
      'powershell.exe',
      ['-NoProfile', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', psScriptPath],
      {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
      }
    );
    child.unref();
  }
}
