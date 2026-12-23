import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8'));
const electronVersion = JSON.parse(
  fs.readFileSync(path.resolve('node_modules/electron/package.json'), 'utf8')
).version;
const electronMajor = Number.parseInt(String(electronVersion).split('.')[0], 10) || 35;

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function collectFiles(rootDir, prefix, skipDir = null, out = []) {
  for (const ent of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, ent.name);
    if (skipDir && full === skipDir) continue;
    const rel = `${prefix}/${ent.name}`.replace(/^\/+/, '');
    if (ent.isDirectory()) {
      collectFiles(full, rel, skipDir, out);
    } else {
      out.push({ full, arcName: rel });
    }
  }
  return out;
}

/**
 * Pure Node.js standard ZIP writer (DEFLATE) for cross-platform OTA live bundles.
 */
function buildZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const item of entries) {
    const nameBuf = Buffer.from(item.arcName, 'utf8');
    const raw = item.data;
    const compressed = zlib.deflateRawSync(raw, { level: 9 });
    const crc = crc32(raw);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // signature
    localHeader.writeUInt16LE(20, 4);         // version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6);     // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8);          // method 8 = deflate
    localHeader.writeUInt16LE(0, 10);         // mod time
    localHeader.writeUInt16LE(0x21, 12);      // mod date
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(raw.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    const mode = item.executable ? 0o100755 : 0o100644;
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // Unix
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x21, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(raw.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE((mode << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function main() {
  const outDir = path.resolve('release');
  fs.mkdirSync(outDir, { recursive: true });

  const files = [
    { full: path.resolve('package.json'), arcName: 'package.json' },
    { full: path.resolve('build-resources/icon.png'), arcName: 'icon.png' },
    ...collectFiles(path.resolve('dist'), 'dist', path.resolve('dist', 'relay')),
    ...collectFiles(path.resolve('deploy'), 'deploy'),
  ];

  const entries = files
    .filter((f) => fs.existsSync(f.full))
    .map((f) => ({
      arcName: f.arcName.replace(/\\/g, '/'),
      data: fs.readFileSync(f.full),
      executable: /\.(sh|command|swift)$/i.test(f.arcName),
    }));

  const zipBuf = buildZipBuffer(entries);
  const sha256 = crypto.createHash('sha256').update(zipBuf).digest('hex');

  const zipPath = path.join(outDir, `opendesk-ota-${pkg.version}.zip`);
  const manifestPath = path.join(outDir, `opendesk-ota-${pkg.version}.json`);

  fs.writeFileSync(zipPath, zipBuf);
  const manifest = {
    version: pkg.version,
    electronMajor,
    sha256,
    sizeBytes: zipBuf.length,
    builtAt: new Date().toISOString(),
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  console.log(
    `[build-ota] Built ${path.basename(zipPath)} (${(zipBuf.length / 1024).toFixed(1)} KB, sha256=${sha256.slice(0, 16)}…)`
  );
}

main();
