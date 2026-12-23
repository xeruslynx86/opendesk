import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { downloadArtifact } = require('@electron/get');
const asar = require('@electron/asar');

const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8'));
const electronVersion = JSON.parse(
  fs.readFileSync(path.resolve('node_modules/electron/package.json'), 'utf8')
).version;

function copyDirRecursive(src, dest, skipPrefix = null) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dest, entry.name);
    if (skipPrefix && s.startsWith(skipPrefix)) continue;
    if (entry.isDirectory()) {
      copyDirRecursive(s, d, skipPrefix);
    } else {
      fs.copyFileSync(s, d);
    }
  }
}

async function main() {
  const includeX64 = process.argv.includes('--include-x64');
  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opendesk-asar-'));
  const asarPath = path.join(stageDir, 'app.asar');
  const appStage = path.join(stageDir, 'app');

  try {
    copyDirRecursive(path.resolve('dist'), path.join(appStage, 'dist'), path.resolve('dist', 'relay'));
    fs.copyFileSync(path.resolve('package.json'), path.join(appStage, 'package.json'));
    await asar.createPackage(appStage, asarPath);
    console.log(`[pack-mac] Created fresh app.asar (${(fs.statSync(asarPath).size / 1024).toFixed(1)} KB)`);

    // Default strictly to native Apple Silicon arm64 so macOS never triggers Rosetta deprecation warnings
    const arches = includeX64 ? ['arm64', 'x64'] : ['arm64'];
    for (const arch of arches) {
      const electronZip = await downloadArtifact({
        version: electronVersion,
        artifactName: 'electron',
        platform: 'darwin',
        arch,
      });

      const outZip = path.resolve('release', `OpenDesk-${pkg.version}-mac-${arch}.zip`);
      execFileSync(
        'python',
        [
          path.resolve('scripts/pack-mac-from-win.py'),
          electronZip,
          asarPath,
          path.resolve('build-resources/icon.icns'),
          path.resolve('build-resources/icon.png'),
          path.resolve('deploy'),
          outZip,
          arch,
        ],
        { stdio: 'inherit' }
      );
    }
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[pack-mac] Failed:', err);
  process.exit(1);
});
