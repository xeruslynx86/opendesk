import { escapeHtml } from './utils';

const ANSI_16: string[] = [
  '#1e293b', '#ef4444', '#22c55e', '#eab308', '#3b82f6', '#a855f7', '#06b6d4', '#e2e8f0',
  '#64748b', '#f87171', '#4ade80', '#facc15', '#60a5fa', '#c084fc', '#22d3ee', '#ffffff',
];

function color256(n: number): string {
  if (n < 16) return ANSI_16[n] || '#e2e8f0';
  if (n >= 232) {
    const v = 8 + (n - 232) * 10;
    return `rgb(${v},${v},${v})`;
  }
  const idx = n - 16;
  const r = Math.floor(idx / 36);
  const g = Math.floor((idx % 36) / 6);
  const b = idx % 6;
  const c = (x: number) => (x === 0 ? 0 : 55 + x * 40);
  return `rgb(${c(r)},${c(g)},${c(b)})`;
}

/**
 * Lightweight zero-dependency ANSI/VT100 terminal renderer for OpenDesk's interactive PTY shell.
 * Handles SGR 16/256/truecolor styling, bold/underline, carriage returns, backspaces, clear screen,
 * and OSC title stripping.
 */
export function renderAnsiToHtml(raw: string): string {
  // Strip OSC sequences (e.g., window title `\x1b]0;...\x07` or `\x1b]...\x1b\\`)
  const cleaned = raw.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '');

  // Apply simple line-level terminal editing: clear screen (\x1b[2J), \r overwrite, \x08 backspace
  const lines: string[] = [''];
  let curLine = '';
  let i = 0;

  while (i < cleaned.length) {
    const ch = cleaned[i];
    if (ch === '\x1b' && cleaned[i + 1] === '[') {
      const end = cleaned.slice(i + 2).search(/[A-Za-z]/);
      if (end !== -1) {
        const seqEnd = i + 2 + end;
        const params = cleaned.slice(i + 2, seqEnd);
        const cmd = cleaned[seqEnd];
        if (cmd === 'J' && (params === '2' || params === '3')) {
          lines.length = 0;
          curLine = '';
        } else if (cmd === 'K') {
          // Erase to end of line (keep prefix)
        } else if (cmd === 'm') {
          curLine += cleaned.slice(i, seqEnd + 1);
        }
        i = seqEnd + 1;
        continue;
      }
    }

    if (ch === '\r') {
      if (cleaned[i + 1] === '\n') {
        lines.push(curLine);
        curLine = '';
        i += 2;
        continue;
      }
      // Carriage return without LF: overwrite current line
      curLine = '';
      i++;
      continue;
    }

    if (ch === '\n') {
      lines.push(curLine);
      curLine = '';
      i++;
      continue;
    }

    if (ch === '\x08') {
      curLine = curLine.slice(0, -1);
      i++;
      continue;
    }

    curLine += ch;
    i++;
  }
  lines.push(curLine);

  const visible = lines.slice(-500).join('\n');

  // Convert ANSI SGR (`\x1b[...m`) codes into styled HTML spans
  let fg = '';
  let bg = '';
  let bold = false;
  let underline = false;
  let out = '';
  let openSpan = false;

  const closeSpan = () => {
    if (openSpan) {
      out += '</span>';
      openSpan = false;
    }
  };

  const applySpan = () => {
    closeSpan();
    const styles: string[] = [];
    if (fg) styles.push(`color:${fg}`);
    if (bg) styles.push(`background:${bg}`);
    if (bold) styles.push('font-weight:700');
    if (underline) styles.push('text-decoration:underline');
    if (styles.length > 0) {
      out += `<span style="${styles.join(';')}">`;
      openSpan = true;
    }
  };

  const sgrRe = /\x1b\[([0-9;]*)m/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  while ((match = sgrRe.exec(visible)) !== null) {
    if (match.index > lastIdx) {
      out += escapeHtml(visible.slice(lastIdx, match.index));
    }
    const codes = (match[1] || '0').split(';').map((s) => Number(s || 0));
    for (let k = 0; k < codes.length; k++) {
      const c = codes[k];
      if (c === 0) {
        fg = '';
        bg = '';
        bold = false;
        underline = false;
      } else if (c === 1) {
        bold = true;
      } else if (c === 4) {
        underline = true;
      } else if (c === 22) {
        bold = false;
      } else if (c === 24) {
        underline = false;
      } else if (c === 39) {
        fg = '';
      } else if (c === 49) {
        bg = '';
      } else if (c >= 30 && c <= 37) {
        fg = ANSI_16[c - 30];
      } else if (c >= 90 && c <= 97) {
        fg = ANSI_16[c - 90 + 8];
      } else if (c >= 40 && c <= 47) {
        bg = ANSI_16[c - 40];
      } else if (c >= 100 && c <= 107) {
        bg = ANSI_16[c - 100 + 8];
      } else if ((c === 38 || c === 48) && codes[k + 1] === 5 && k + 2 < codes.length) {
        const col = color256(codes[k + 2]);
        if (c === 38) fg = col;
        else bg = col;
        k += 2;
      } else if ((c === 38 || c === 48) && codes[k + 1] === 2 && k + 4 < codes.length) {
        const col = `rgb(${codes[k + 2]},${codes[k + 3]},${codes[k + 4]})`;
        if (c === 38) fg = col;
        else bg = col;
        k += 4;
      }
    }
    applySpan();
    lastIdx = match.index + match[0].length;
  }

  if (lastIdx < visible.length) {
    out += escapeHtml(visible.slice(lastIdx));
  }
  closeSpan();
  return out;
}

/**
 * Translates a browser KeyboardEvent into raw VT100/xterm PTY input bytes
 * for interactive tools (vim, htop, ssh, arrow-key history, Ctrl+C/D/Z/L).
 */
export function encodeTerminalKeyEvent(ev: KeyboardEvent): string | null {
  if (ev.metaKey) return null; // allow OS shortcuts like Cmd+V/C on macOS

  if (ev.ctrlKey && !ev.altKey) {
    const lower = ev.key.toLowerCase();
    if (lower.length === 1 && lower >= 'a' && lower <= 'z') {
      // Allow Ctrl+Shift+C / Ctrl+Shift+V for clipboard copy/paste
      if (ev.shiftKey && (lower === 'c' || lower === 'v')) return null;
      return String.fromCharCode(lower.charCodeAt(0) - 96); // Ctrl+C -> \x03, Ctrl+D -> \x04, etc.
    }
    if (ev.key === '[') return '\x1b';
  }

  switch (ev.key) {
    case 'Enter':
      return '\r';
    case 'Backspace':
      return '\x7f';
    case 'Tab':
      return '\t';
    case 'Escape':
      return '\x1b';
    case 'ArrowUp':
      return '\x1b[A';
    case 'ArrowDown':
      return '\x1b[B';
    case 'ArrowRight':
      return '\x1b[C';
    case 'ArrowLeft':
      return '\x1b[D';
    case 'Home':
      return '\x1b[H';
    case 'End':
      return '\x1b[F';
    case 'PageUp':
      return '\x1b[5~';
    case 'PageDown':
      return '\x1b[6~';
    case 'Insert':
      return '\x1b[2~';
    case 'Delete':
      return '\x1b[3~';
    default:
      if (ev.key.length === 1 && !ev.ctrlKey) {
        return ev.altKey ? `\x1b${ev.key}` : ev.key;
      }
      return null;
  }
}
