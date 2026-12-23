import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { FrameHeader, RecordingMetadata } from '../domain/types';

const FOOTER_MAGIC = Buffer.from('ODFT', 'ascii');
const FOOTER_SIZE = 16; // [4B 'ODFT'][4B uint32BE frameCount][8B doubleBE durationMs]

/**
 * OpenDesk `.odrec` compact session recording format:
 *   Line 1: JSON header { version: 1, id, peerId, peerAlias, direction, startedAt } + '\n'
 *   Followed by repeated binary records:
 *     [4 bytes uint32BE jsonMetaLen]
 *     [4 bytes uint32BE binaryLen]
 *     [jsonMetaLen bytes UTF-8 JSON { offsetMs, header: FrameHeader }]
 *     [binaryLen bytes raw compressed image or video frame]
 *   Footer trailer written on stop() for O(1) metadata listing:
 *     [4 bytes 'ODFT'][4 bytes uint32BE frameCount][8 bytes doubleBE durationMs]
 */
export class SessionRecorder {
  readonly id: string;
  readonly filePath: string;
  readonly startedAt: string;
  private readonly startedMs: number;
  private fd: number | null = null;
  private frameCount = 0;
  private lastOffsetMs = 0;

  constructor(
    recordingsDir: string,
    peerId: string,
    peerAlias: string,
    direction: 'incoming' | 'outgoing'
  ) {
    fs.mkdirSync(recordingsDir, { recursive: true });
    this.id = crypto.randomUUID();
    this.startedMs = Date.now();
    this.startedAt = new Date(this.startedMs).toISOString();
    const stamp = this.startedAt.replace(/[:.]/g, '-');
    const safePeer = (peerAlias || peerId).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32);
    this.filePath = path.join(recordingsDir, `opendesk-${stamp}-${safePeer}.odrec`);

    this.fd = fs.openSync(this.filePath, 'w');
    const headerLine =
      JSON.stringify({
        version: 1,
        id: this.id,
        peerId,
        peerAlias,
        direction,
        startedAt: this.startedAt,
      }) + '\n';
    fs.writeSync(this.fd, headerLine);
  }

  appendFrame(header: FrameHeader, imageBytes: Buffer): void {
    if (this.fd === null) return;
    const offsetMs = Math.max(0, Date.now() - this.startedMs);
    this.lastOffsetMs = offsetMs;
    const metaBuf = Buffer.from(
      JSON.stringify({
        offsetMs,
        header,
      }),
      'utf8'
    );
    const prefix = Buffer.allocUnsafe(8);
    prefix.writeUInt32BE(metaBuf.length, 0);
    prefix.writeUInt32BE(imageBytes.length, 4);
    fs.writeSync(this.fd, prefix);
    fs.writeSync(this.fd, metaBuf);
    fs.writeSync(this.fd, imageBytes);
    this.frameCount++;
  }

  stop(): { filePath: string; frameCount: number; durationMs: number } {
    const durationMs = this.frameCount > 0 ? this.lastOffsetMs : Math.max(0, Date.now() - this.startedMs);
    if (this.fd !== null) {
      const footer = Buffer.allocUnsafe(FOOTER_SIZE);
      FOOTER_MAGIC.copy(footer, 0);
      footer.writeUInt32BE(this.frameCount >>> 0, 4);
      footer.writeDoubleBE(durationMs, 8);
      fs.writeSync(this.fd, footer);
      fs.closeSync(this.fd);
      this.fd = null;
    }
    return {
      filePath: this.filePath,
      frameCount: this.frameCount,
      durationMs,
    };
  }
}

export interface DecodedRecordingFrame {
  offsetMs: number;
  header: FrameHeader;
  dataUrl: string;
}

export interface LoadedRecording {
  metadata: RecordingMetadata;
  frames: DecodedRecordingFrame[];
}

interface RecordingFileHeader {
  id: string;
  peerId: string;
  peerAlias: string;
  direction: 'incoming' | 'outgoing';
  startedAt: string;
}

function readHeaderLine(fd: number, fileSize: number): { header: RecordingFileHeader; dataStart: number } | null {
  const probeSize = Math.min(fileSize, 8192);
  if (probeSize <= 0) return null;
  const buf = Buffer.allocUnsafe(probeSize);
  const bytesRead = fs.readSync(fd, buf, 0, probeSize, 0);
  const nl = buf.subarray(0, bytesRead).indexOf(0x0a);
  if (nl === -1) return null;
  const header = JSON.parse(buf.subarray(0, nl).toString('utf8')) as RecordingFileHeader;
  return { header, dataStart: nl + 1 };
}

function readFooterTrailer(
  fd: number,
  fileSize: number,
  dataStart: number
): { frameCount: number; durationMs: number } | null {
  if (fileSize < dataStart + FOOTER_SIZE) return null;
  const tail = Buffer.allocUnsafe(FOOTER_SIZE);
  const bytesRead = fs.readSync(fd, tail, 0, FOOTER_SIZE, fileSize - FOOTER_SIZE);
  if (bytesRead !== FOOTER_SIZE) return null;
  if (!tail.subarray(0, 4).equals(FOOTER_MAGIC)) return null;
  const frameCount = tail.readUInt32BE(4);
  const durationMs = tail.readDoubleBE(8);
  if (!Number.isFinite(durationMs) || durationMs < 0) return null;
  return { frameCount, durationMs };
}

/**
 * Fallback scanner for legacy `.odrec` files without a footer trailer.
 * Seeks over binary frame payloads without loading image bytes into RAM.
 */
function scanRecordingSummary(fd: number, fileSize: number, dataStart: number): { frameCount: number; durationMs: number } {
  let pos = dataStart;
  let frameCount = 0;
  let lastOffsetMs = 0;
  const prefix = Buffer.allocUnsafe(8);

  while (pos + 8 <= fileSize) {
    const n = fs.readSync(fd, prefix, 0, 8, pos);
    if (n < 8) break;
    const metaLen = prefix.readUInt32BE(0);
    const binLen = prefix.readUInt32BE(4);
    pos += 8;
    if (metaLen > 1024 * 1024 || pos + metaLen + binLen > fileSize) break;
    const metaBuf = Buffer.allocUnsafe(metaLen);
    if (fs.readSync(fd, metaBuf, 0, metaLen, pos) < metaLen) break;
    const meta = JSON.parse(metaBuf.toString('utf8')) as { offsetMs: number };
    lastOffsetMs = meta.offsetMs;
    frameCount++;
    pos += metaLen + binLen;
  }

  return { frameCount, durationMs: lastOffsetMs };
}

export function listRecordings(recordingsDir: string): RecordingMetadata[] {
  if (!fs.existsSync(recordingsDir)) return [];
  const files = fs.readdirSync(recordingsDir).filter((f) => f.endsWith('.odrec'));
  const results: RecordingMetadata[] = [];

  for (const fileName of files) {
    const filePath = path.join(recordingsDir, fileName);
    let fd: number | null = null;
    try {
      fd = fs.openSync(filePath, 'r');
      const stat = fs.fstatSync(fd);
      const parsedHeader = readHeaderLine(fd, stat.size);
      if (!parsedHeader) continue;

      const footer = readFooterTrailer(fd, stat.size, parsedHeader.dataStart);
      const summary = footer ?? scanRecordingSummary(fd, stat.size, parsedHeader.dataStart);

      results.push({
        id: parsedHeader.header.id,
        filePath,
        fileName,
        peerId: parsedHeader.header.peerId,
        peerAlias: parsedHeader.header.peerAlias,
        direction: parsedHeader.header.direction,
        startedAt: parsedHeader.header.startedAt,
        durationMs: summary.durationMs,
        frameCount: summary.frameCount,
        sizeBytes: stat.size,
      });
    } catch {
      // skip corrupt recording
    } finally {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
    }
  }

  return results.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
}

export function loadRecording(filePath: string): LoadedRecording {
  const stat = fs.statSync(filePath);
  const raw = fs.readFileSync(filePath);
  const nl = raw.indexOf(0x0a);
  if (nl === -1) throw new Error('Invalid .odrec recording file');
  const header = JSON.parse(raw.subarray(0, nl).toString('utf8')) as RecordingFileHeader;

  const dataStart = nl + 1;
  const hasFooter =
    raw.length >= dataStart + FOOTER_SIZE &&
    raw.subarray(raw.length - FOOTER_SIZE, raw.length - FOOTER_SIZE + 4).equals(FOOTER_MAGIC);
  const dataEnd = hasFooter ? raw.length - FOOTER_SIZE : raw.length;

  const frames: DecodedRecordingFrame[] = [];
  let pos = dataStart;
  while (pos + 8 <= dataEnd) {
    const metaLen = raw.readUInt32BE(pos);
    const binLen = raw.readUInt32BE(pos + 4);
    pos += 8;
    if (pos + metaLen + binLen > dataEnd) break;
    const meta = JSON.parse(raw.subarray(pos, pos + metaLen).toString('utf8')) as {
      offsetMs: number;
      header: FrameHeader;
    };
    const imgBuf = raw.subarray(pos + metaLen, pos + metaLen + binLen);
    const mime =
      meta.header.format === 'png'
        ? 'image/png'
        : meta.header.format === 'webp'
          ? 'image/webp'
          : meta.header.format === 'jpeg'
            ? 'image/jpeg'
            : 'application/octet-stream';
    frames.push({
      offsetMs: meta.offsetMs,
      header: meta.header,
      dataUrl: `data:${mime};base64,${imgBuf.toString('base64')}`,
    });
    pos += metaLen + binLen;
  }

  const durationMs = frames.length > 0 ? frames[frames.length - 1].offsetMs : 0;
  return {
    metadata: {
      id: header.id,
      filePath,
      fileName: path.basename(filePath),
      peerId: header.peerId,
      peerAlias: header.peerAlias,
      direction: header.direction,
      startedAt: header.startedAt,
      durationMs,
      frameCount: frames.length,
      sizeBytes: stat.size,
    },
    frames,
  };
}
