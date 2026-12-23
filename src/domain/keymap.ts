import { KeyInputEvent, PlatformOS } from './types';

export interface TranslatedWinKey {
  vk?: number;
  scanCode?: number;
  unicodeChar?: string;
  extended?: boolean;
}

export interface TranslatedMacKey {
  macKeyCode?: number;
  unicodeChar?: string;
  flags: {
    command: boolean;
    option: boolean;
    control: boolean;
    shift: boolean;
  };
}

// DOM KeyboardEvent.code -> Windows Virtual Key (VK) + XT Set 1 Scancode
const DOM_CODE_TO_WIN: Record<string, { vk: number; scan: number; extended?: boolean }> = {
  Escape: { vk: 0x1b, scan: 0x01 },
  Digit1: { vk: 0x31, scan: 0x02 },
  Digit2: { vk: 0x32, scan: 0x03 },
  Digit3: { vk: 0x33, scan: 0x04 },
  Digit4: { vk: 0x34, scan: 0x05 },
  Digit5: { vk: 0x35, scan: 0x06 },
  Digit6: { vk: 0x36, scan: 0x07 },
  Digit7: { vk: 0x37, scan: 0x08 },
  Digit8: { vk: 0x38, scan: 0x09 },
  Digit9: { vk: 0x39, scan: 0x0a },
  Digit0: { vk: 0x30, scan: 0x0b },
  Minus: { vk: 0xbd, scan: 0x0c },
  Equal: { vk: 0xbb, scan: 0x0d },
  Backspace: { vk: 0x08, scan: 0x0e },
  Tab: { vk: 0x09, scan: 0x0f },
  KeyQ: { vk: 0x51, scan: 0x10 },
  KeyW: { vk: 0x57, scan: 0x11 },
  KeyE: { vk: 0x45, scan: 0x12 },
  KeyR: { vk: 0x52, scan: 0x13 },
  KeyT: { vk: 0x54, scan: 0x14 },
  KeyY: { vk: 0x59, scan: 0x15 },
  KeyU: { vk: 0x55, scan: 0x16 },
  KeyI: { vk: 0x49, scan: 0x17 },
  KeyO: { vk: 0x4f, scan: 0x18 },
  KeyP: { vk: 0x50, scan: 0x19 },
  BracketLeft: { vk: 0xdb, scan: 0x1a },
  BracketRight: { vk: 0xdd, scan: 0x1b },
  Enter: { vk: 0x0d, scan: 0x1c },
  ControlLeft: { vk: 0xa2, scan: 0x1d },
  KeyA: { vk: 0x41, scan: 0x1e },
  KeyS: { vk: 0x53, scan: 0x1f },
  KeyD: { vk: 0x44, scan: 0x20 },
  KeyF: { vk: 0x46, scan: 0x21 },
  KeyG: { vk: 0x47, scan: 0x22 },
  KeyH: { vk: 0x48, scan: 0x23 },
  KeyJ: { vk: 0x4a, scan: 0x24 },
  KeyK: { vk: 0x4b, scan: 0x25 },
  KeyL: { vk: 0x4c, scan: 0x26 },
  Semicolon: { vk: 0xba, scan: 0x27 },
  Quote: { vk: 0xde, scan: 0x28 },
  Backquote: { vk: 0xc0, scan: 0x29 },
  ShiftLeft: { vk: 0xa0, scan: 0x2a },
  Backslash: { vk: 0xdc, scan: 0x2b },
  KeyZ: { vk: 0x5a, scan: 0x2c },
  KeyX: { vk: 0x58, scan: 0x2d },
  KeyC: { vk: 0x43, scan: 0x2e },
  KeyV: { vk: 0x56, scan: 0x2f },
  KeyB: { vk: 0x42, scan: 0x30 },
  KeyN: { vk: 0x4e, scan: 0x31 },
  KeyM: { vk: 0x4d, scan: 0x32 },
  Comma: { vk: 0xbc, scan: 0x33 },
  Period: { vk: 0xbe, scan: 0x34 },
  Slash: { vk: 0xbf, scan: 0x35 },
  ShiftRight: { vk: 0xa1, scan: 0x36 },
  AltLeft: { vk: 0xa4, scan: 0x38 },
  Space: { vk: 0x20, scan: 0x39 },
  CapsLock: { vk: 0x14, scan: 0x3a },
  F1: { vk: 0x70, scan: 0x3b },
  F2: { vk: 0x71, scan: 0x3c },
  F3: { vk: 0x72, scan: 0x3d },
  F4: { vk: 0x73, scan: 0x3e },
  F5: { vk: 0x74, scan: 0x3f },
  F6: { vk: 0x75, scan: 0x40 },
  F7: { vk: 0x76, scan: 0x41 },
  F8: { vk: 0x77, scan: 0x42 },
  F9: { vk: 0x78, scan: 0x43 },
  F10: { vk: 0x79, scan: 0x44 },
  F11: { vk: 0x7a, scan: 0x57 },
  F12: { vk: 0x7b, scan: 0x58 },
  ControlRight: { vk: 0xa3, scan: 0x1d, extended: true },
  AltRight: { vk: 0xa5, scan: 0x38, extended: true },
  Home: { vk: 0x24, scan: 0x47, extended: true },
  ArrowUp: { vk: 0x26, scan: 0x48, extended: true },
  PageUp: { vk: 0x21, scan: 0x49, extended: true },
  ArrowLeft: { vk: 0x25, scan: 0x4b, extended: true },
  ArrowRight: { vk: 0x27, scan: 0x4d, extended: true },
  End: { vk: 0x23, scan: 0x4f, extended: true },
  ArrowDown: { vk: 0x28, scan: 0x50, extended: true },
  PageDown: { vk: 0x22, scan: 0x51, extended: true },
  Insert: { vk: 0x2d, scan: 0x52, extended: true },
  Delete: { vk: 0x2e, scan: 0x53, extended: true },
  MetaLeft: { vk: 0x5b, scan: 0x5b, extended: true },
  MetaRight: { vk: 0x5c, scan: 0x5c, extended: true },
  ContextMenu: { vk: 0x5d, scan: 0x5d, extended: true },
  PrintScreen: { vk: 0x2c, scan: 0x37, extended: true },
};

// DOM KeyboardEvent.code -> macOS Carbon Virtual KeyCode (kVK_*)
const DOM_CODE_TO_MAC: Record<string, number> = {
  KeyA: 0x00,
  KeyS: 0x01,
  KeyD: 0x02,
  KeyF: 0x03,
  KeyH: 0x04,
  KeyG: 0x05,
  KeyZ: 0x06,
  KeyX: 0x07,
  KeyC: 0x08,
  KeyV: 0x09,
  KeyB: 0x0b,
  KeyQ: 0x0c,
  KeyW: 0x0d,
  KeyE: 0x0e,
  KeyR: 0x0f,
  KeyY: 0x10,
  KeyT: 0x11,
  Digit1: 0x12,
  Digit2: 0x13,
  Digit3: 0x14,
  Digit4: 0x15,
  Digit6: 0x16,
  Digit5: 0x17,
  Equal: 0x18,
  Digit9: 0x19,
  Digit7: 0x1a,
  Minus: 0x1b,
  Digit8: 0x1c,
  Digit0: 0x1d,
  BracketRight: 0x1e,
  KeyO: 0x1f,
  KeyU: 0x20,
  BracketLeft: 0x21,
  KeyI: 0x22,
  KeyP: 0x23,
  Enter: 0x24,
  KeyL: 0x25,
  KeyJ: 0x26,
  Quote: 0x27,
  KeyK: 0x28,
  Semicolon: 0x29,
  Backslash: 0x2a,
  Comma: 0x2b,
  Slash: 0x2c,
  KeyN: 0x2d,
  KeyM: 0x2e,
  Period: 0x2f,
  Tab: 0x30,
  Space: 0x31,
  Backquote: 0x32,
  Backspace: 0x33,
  Escape: 0x35,
  MetaRight: 0x36,
  MetaLeft: 0x37,
  ShiftLeft: 0x38,
  CapsLock: 0x39,
  AltLeft: 0x3a,
  ControlLeft: 0x3b,
  ShiftRight: 0x3c,
  AltRight: 0x3d,
  ControlRight: 0x3e,
  F1: 0x7a,
  F2: 0x78,
  F3: 0x63,
  F4: 0x76,
  F5: 0x60,
  F6: 0x61,
  F7: 0x62,
  F8: 0x64,
  F9: 0x65,
  F10: 0x6d,
  F11: 0x67,
  F12: 0x6f,
  Home: 0x73,
  PageUp: 0x74,
  Delete: 0x75,
  End: 0x77,
  PageDown: 0x79,
  ArrowLeft: 0x7b,
  ArrowRight: 0x7c,
  ArrowDown: 0x7d,
  ArrowUp: 0x7e,
};

/**
 * Swaps Command/Meta ↔ Control when ergonomic cross-OS shortcut mode is enabled
 * (e.g. macOS controller pressing Cmd+C/V/Z sends Ctrl+C/V/Z to a Windows host, or vice versa).
 */
export function applyCmdCtrlSwap(ev: KeyInputEvent): KeyInputEvent {
  if (!ev.swapCmdCtrl) return ev;

  let code = ev.code;
  let key = ev.key;
  if (code === 'MetaLeft') {
    code = 'ControlLeft';
    key = 'Control';
  } else if (code === 'MetaRight') {
    code = 'ControlRight';
    key = 'Control';
  } else if (code === 'ControlLeft') {
    code = 'MetaLeft';
    key = 'Meta';
  } else if (code === 'ControlRight') {
    code = 'MetaRight';
    key = 'Meta';
  }

  return {
    ...ev,
    code,
    key,
    ctrl: ev.meta,
    meta: ev.ctrl,
  };
}

/**
 * Translates a KeyInputEvent for a Windows host, respecting:
 * - Translate mode (Unicode character injection when no Ctrl/Alt/Meta chord) vs 1:1 Scancode mode
 * - Optional Cmd ↔ Ctrl swap for macOS ↔ Windows ergonomic shortcuts
 */
export function translateKeyForWindows(rawEv: KeyInputEvent): TranslatedWinKey {
  const ev = applyCmdCtrlSwap(rawEv);
  const mapped = DOM_CODE_TO_WIN[ev.code];

  if (ev.mode === 'scancode' && mapped) {
    return {
      vk: mapped.vk,
      scanCode: mapped.scan,
      extended: mapped.extended,
    };
  }

  // In Translate mode: printable single-character keys without Ctrl/Alt/Meta send exact Unicode
  // so mismatched keyboard layouts (e.g. QWERTZ -> QWERTY) type the exact intended symbol.
  if (ev.mode === 'translate' && ev.key.length === 1 && !ev.ctrl && !ev.alt && !ev.meta) {
    return { unicodeChar: ev.key };
  }

  if (mapped) {
    return {
      vk: mapped.vk,
      scanCode: mapped.scan,
      extended: mapped.extended,
    };
  }

  if (ev.key.length === 1) {
    return { unicodeChar: ev.key };
  }

  return {};
}

/**
 * Translates a KeyInputEvent for a macOS host, respecting:
 * - Windows -> macOS cross-OS mapping (Win -> Command, Alt -> Option, Ctrl -> Control, Backspace -> Delete)
 * - Optional Cmd ↔ Ctrl swap for Windows ↔ macOS ergonomic shortcuts
 */
export function translateKeyForMac(rawEv: KeyInputEvent): TranslatedMacKey {
  const ev = applyCmdCtrlSwap(rawEv);
  const macKeyCode = DOM_CODE_TO_MAC[ev.code];
  const flags = {
    command: ev.meta,
    option: ev.alt,
    control: ev.ctrl,
    shift: ev.shift,
  };

  if (ev.mode === 'translate' && ev.key.length === 1 && !ev.ctrl && !ev.alt && !ev.meta) {
    return {
      macKeyCode,
      unicodeChar: ev.key,
      flags,
    };
  }

  return {
    macKeyCode,
    flags,
  };
}

export function normalizePlatform(platform: string): PlatformOS {
  if (platform === 'win32') return 'win32';
  if (platform === 'darwin') return 'darwin';
  if (platform === 'linux') return 'linux';
  return 'unknown';
}
