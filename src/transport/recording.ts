import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { FrameHeader, RecordingMetadata } from '../domain/types';

/**
 * OpenDesk `.odrec` compact session recording format:
 *   Line 1: JSON header { version: 1, id, peerId, peerAlias, direction, startedAt } + '\n'
 *   Followed by repeated binary records:
 *     [4 bytes uint32BE jsonMetaLen]
 *     [4 bytes uint32BE binaryLen]
 *     [jsonMetaLen bytes UTF-8 JSON { offsetMs, header: FrameHeader }]
 *     [binaryLen bytes raw compressed image frame]
 */
export class SessionRecorder {
  readonly id: string;
  readonly filePath: string;
  readonly startedAt: string;
  private readonly startedMs: number;
  private fd: number | null = null;
  private frameCount = 0;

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
    const metaBuf = Buffer.from(
      JSON.stringify({
        offsetMs: Date.now() - this.startedMs,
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
    if (this.fd !== null) {
      fs.closeSync(this.fd);
      this.fd = null;
    }
    return {
      filePath: this.filePath,
      frameCount: this.frameCount,
      durationMs: Date.now() - this.startedMs,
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

export function listRecordings(recordingsDir: string): RecordingMetadata[] {
  if (!fs.existsSync(recordingsDir)) return [];
  const files = fs.readdirSync(recordingsDir).filter((f) => f.endsWith('.odrec'));
  const results: RecordingMetadata[] = [];

  for (const fileName of files) {
    const filePath = path.join(recordingsDir, fileName);
    try {
      const stat = fs.statSync(filePath);
      const raw = fs.readFileSync(filePath);
      const nl = raw.indexOf(0x0a);
      if (nl === -1) continue;
      const header = JSON.parse(raw.subarray(0, nl).toString('utf8')) as {
        id: string;
        peerId: string;
        peerAlias: string;
        direction: 'incoming' | 'outgoing';
        startedAt: string;
      };

      let pos = nl + 1;
      let frameCount = 0;
      let lastOffsetMs = 0;
      while (pos + 8 <= raw.length) {
        const metaLen = raw.readUInt32BE(pos);
        const binLen = raw.readUInt32BE(pos + 4);
        pos += 8;
        if (pos + metaLen + binLen > raw.length) break;
        const meta = JSON.parse(raw.subarray(pos, pos + metaLen).toString('utf8')) as { offsetMs: number };
        lastOffsetMs = meta.offsetMs;
        frameCount++;
        pos += metaLen + binLen;
      }

      results.push({
        id: header.id,
        filePath,
        fileName,
        peerId: header.peerId,
        peerAlias: header.peerAlias,
        direction: header.direction,
        startedAt: header.startedAt,
        durationMs: lastOffsetMs,
        frameCount,
        sizeBytes: stat.size,
      });
    } catch {
      // skip corrupt recording
    }
  }

  return results.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
}

export function loadRecording(filePath: string): LoadedRecording {
  const stat = fs.statSync(filePath);
  const raw = fs.readFileSync(filePath);
  const nl = raw.indexOf(0x0a);
  if (nl === -1) throw new Error('Invalid .odrec recording file');
  const header = JSON.parse(raw.subarray(0, nl).toString('utf8')) as {
    id: string;
    peerId: string;
    peerAlias: string;
    direction: 'incoming' | 'outgoing';
    startedAt: string;
  };

  const frames: DecodedRecordingFrame[] = [];
  let pos = nl + 1;
  while (pos + 8 <= raw.length) {
    const metaLen = raw.readUInt32BE(pos);
    const binLen = raw.readUInt32BE(pos + 4);
    pos += 8;
    if (pos + metaLen + binLen > raw.length) break;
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
          : 'image/jpeg';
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
