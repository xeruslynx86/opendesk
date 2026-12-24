import fs from 'node:fs';
import path from 'node:path';
import { SessionDiagEntry } from '../domain/types';

const MAX_LOG_BYTES = 2 * 1024 * 1024; // 2 MB per file (keeps .log + .log.1)

/**
 * Persistent rotating plain-text diagnostic logger stored under `<dataDir>/logs/opendesk-diag.log`.
 * Never throws on I/O errors so it can safely instrument hot paths like input and network diagnostics.
 */
export class DiagFileLogger {
  readonly logsDir: string;
  readonly logPath: string;
  private approxBytes = 0;

  constructor(dataDir: string) {
    this.logsDir = path.join(dataDir, 'logs');
    this.logPath = path.join(this.logsDir, 'opendesk-diag.log');
    try {
      fs.mkdirSync(this.logsDir, { recursive: true });
      if (fs.existsSync(this.logPath)) {
        this.approxBytes = fs.statSync(this.logPath).size;
      }
    } catch {
      // ignore fs initialization error
    }
  }

  write(
    side: 'local' | 'remote' | 'main',
    level: SessionDiagEntry['level'],
    category: SessionDiagEntry['category'],
    message: string
  ): void {
    try {
      const ts = new Date().toISOString();
      const line = `${ts} [${side.toUpperCase()}][${level.toUpperCase()}][${category}] ${message.replace(/[\r\n]+/g, ' ')}\n`;
      if (this.approxBytes > MAX_LOG_BYTES) {
        const rotated = `${this.logPath}.1`;
        try {
          if (fs.existsSync(rotated)) fs.unlinkSync(rotated);
          if (fs.existsSync(this.logPath)) fs.renameSync(this.logPath, rotated);
        } catch {
          // ignore rotation failure
        }
        this.approxBytes = 0;
      }
      fs.appendFileSync(this.logPath, line, 'utf8');
      this.approxBytes += Buffer.byteLength(line, 'utf8');
    } catch {
      // never disrupt runtime
    }
  }

  readTail(maxLines = 200): string {
    try {
      if (!fs.existsSync(this.logPath)) return '';
      const raw = fs.readFileSync(this.logPath, 'utf8');
      const lines = raw.split(/\r?\n/).filter(Boolean);
      return lines.slice(-maxLines).join('\n');
    } catch {
      return '';
    }
  }
}
