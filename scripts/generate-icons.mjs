import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

// Pure-Node PNG / ICO / ICNS generator for OpenDesk app icon (zero native image tool deps)
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function renderOpenDeskPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const radius = size * 0.22;
  const cx = size / 2;
  const cy = size / 2;

  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0; // filter None
    for (let x = 0; x < size; x++) {
      const idx = rowStart + 1 + x * 4;

      // Rounded square SDF
      const qx = Math.abs(x + 0.5 - cx) - (size * 0.46 - radius);
      const qy = Math.abs(y + 0.5 - cy) - (size * 0.46 - radius);
      const dist = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - radius;

      if (dist > 0.75) {
        raw[idx] = 0;
        raw[idx + 1] = 0;
        raw[idx + 2] = 0;
        raw[idx + 3] = 0;
        continue;
      }

      const alpha = dist > -0.75 ? Math.round((0.75 - dist) / 1.5 * 255) : 255;

      // App-matched steel-blue gradient (#3e556f -> #6889ad)
      const t = (x + y) / (2 * size);
      let r = Math.round(62 + t * 42);
      let g = Math.round(85 + t * 52);
      let b = Math.round(111 + t * 62);

      // Subtle light steel inner rim so the icon reads crisply on dark taskbars & docks
      if (dist > -size * 0.032) {
        r = Math.min(255, r + 28);
        g = Math.min(255, g + 30);
        b = Math.min(255, b + 34);
      }

      // Stylized overlapping remote monitor frames (geometric "OpenDesk" mark)
      const nx = x / size;
      const ny = y / size;

      const inBackFrame =
        nx >= 0.21 && nx <= 0.67 && ny >= 0.23 && ny <= 0.57 &&
        !(nx >= 0.265 && nx <= 0.615 && ny >= 0.285 && ny <= 0.515);

      const inFrontFrame =
        nx >= 0.33 && nx <= 0.79 && ny >= 0.40 && ny <= 0.74 &&
        !(nx >= 0.385 && nx <= 0.735 && ny >= 0.455 && ny <= 0.685);

      const inStand = nx >= 0.49 && nx <= 0.63 && ny >= 0.74 && ny <= 0.805;
      const inSignalDot = Math.hypot(nx - 0.66, ny - 0.57) <= 0.056;

      if (inBackFrame) {
        r = 168; g = 197; b = 227; // harmonious bright steel-sky blue
      }
      if (inFrontFrame || inStand) {
        r = 240; g = 245; b = 250; // crisp ice-white
      }
      if (inSignalDot) {
        r = 143; g = 224; b = 184; // app mint-green live status dot
      }

      raw[idx] = r;
      raw[idx + 1] = g;
      raw[idx + 2] = b;
      raw[idx + 3] = alpha;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildIco(pngEntries) {
  const count = pngEntries.length;
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // ICON
  header.writeUInt16LE(count, 4);

  const dirEntries = [];
  let offset = 6 + count * 16;
  for (const { size, png } of pngEntries) {
    const dir = Buffer.alloc(16);
    dir[0] = size >= 256 ? 0 : size;
    dir[1] = size >= 256 ? 0 : size;
    dir[2] = 0;
    dir[3] = 0;
    dir.writeUInt16LE(1, 4);
    dir.writeUInt16LE(32, 6);
    dir.writeUInt32LE(png.length, 8);
    dir.writeUInt32LE(offset, 12);
    dirEntries.push(dir);
    offset += png.length;
  }
  return Buffer.concat([header, ...dirEntries, ...pngEntries.map((e) => e.png)]);
}

function buildIcns(png256, png512) {
  const chunks = [];
  for (const [ostype, data] of [
    ['ic08', png256],
    ['ic09', png512],
  ]) {
    const head = Buffer.alloc(8);
    head.write(ostype, 0, 4, 'ascii');
    head.writeUInt32BE(8 + data.length, 4);
    chunks.push(head, data);
  }
  const body = Buffer.concat(chunks);
  const top = Buffer.alloc(8);
  top.write('icns', 0, 4, 'ascii');
  top.writeUInt32BE(8 + body.length, 4);
  return Buffer.concat([top, body]);
}

const outDir = path.resolve('build-resources');
fs.mkdirSync(outDir, { recursive: true });

const png32 = renderOpenDeskPng(32);
const png64 = renderOpenDeskPng(64);
const png128 = renderOpenDeskPng(128);
const png256 = renderOpenDeskPng(256);
const png512 = renderOpenDeskPng(512);

fs.writeFileSync(path.join(outDir, 'icon.png'), png512);
fs.writeFileSync(
  path.join(outDir, 'icon.ico'),
  buildIco([
    { size: 32, png: png32 },
    { size: 64, png: png64 },
    { size: 128, png: png128 },
    { size: 256, png: png256 },
  ])
);
fs.writeFileSync(path.join(outDir, 'icon.icns'), buildIcns(png256, png512));

console.log('[generate-icons] Generated build-resources/icon.png, icon.ico, icon.icns');
