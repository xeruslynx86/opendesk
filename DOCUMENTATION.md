# OpenDesk — Technical Documentation

**OpenDesk** is an open-source, zero-vendor-server, cross-platform remote desktop, remote support, and remote system administration application for **Windows** and **macOS** (current release: **`v1.2.14`**).

All session traffic (screen frames, audio, keyboard/mouse input, clipboard, file transfers, TCP tunnels, chat, whiteboard annotations, and headless shell I/O) is encrypted end-to-end with **TLS 1.2 / 1.3** (plus an optional E2E **AES-256-GCM UDP P2P** side-channel) and mutually authenticated via **Ed25519 asymmetric keypairs**—with zero dependency on any third-party cloud or vendor relay.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Ports, Wire Protocol & Handshake](#2-ports-wire-protocol--handshake)
3. [Installation, Elevation & OTA Updates](#3-installation-elevation--ota-updates)
4. [Networking Modes (LAN, Tailscale, UDP P2P & Relay)](#4-networking-modes-lan-tailscale-udp-p2p--relay)
5. [Security, Cryptography & Access Governance](#5-security-cryptography--access-governance)
6. [Session Capabilities, Media Engine & Tooling](#6-session-capabilities-media-engine--tooling)
7. [Windows ↔ macOS Compatibility Matrix](#7-windows--macos-compatibility-matrix)
8. [Data Storage, Diagnostic Logs, Portable Mode & OTA Bundles](#8-data-storage-diagnostic-logs-portable-mode--ota-bundles)
9. [CLI & URI Reference](#9-cli--uri-reference)
10. [Fleet Deployment & Enterprise Assets](#10-fleet-deployment--enterprise-assets)
11. [Building, Testing & Packaging from Source](#11-building-testing--packaging-from-source)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Architecture Overview

OpenDesk enforces a strict layered architecture with zero circular dependencies:

| Layer | Directory | Responsibility |
| :--- | :--- | :--- |
| **Domain Logic** | `src/domain/` | Pure, Electron/DOM-free modules: Ed25519 identity & pure-Node ASN.1 X.509 v3 cert builder (`crypto.ts`), offline Reed-Solomon QR SVG encoder (`qr.ts`), binary frame multiplexer (`protocol.ts`), 13-flag capability & ACL + File Manager root-jail engine (`security.ts`), cross-OS keymap & self-healing modifier tracker (`keymap.ts`), network-adaptive bitrate/FPS/codec state machine (`network-adapt.ts`), real-time stereo audio jitter buffer & hangover silence gate (`audio-jitter.ts`), semver helper (`version.ts`), Wake-on-LAN (`wol.ts`), URI & CLI parsing (`uri.ts`), shared types (`types.ts`). |
| **Persistence** | `src/persistence/` | Workspace-scoped (`workspaceId`) atomic JSON store (`store.ts`) with OS Keychain / DPAPI `SecretCipher` secret encryption, recent connections & saved unattended auto-login credentials, Permission Profiles, ACLs, TOFU trusted peer keys, Address Book, and Audit Logs with CSV export; rotating structured diagnostic file logger (`diag-logger.ts`). |
| **Network & Transport** | `src/transport/` | Direct TLS 1.3 server/client + HTTP CONNECT / SOCKS5 proxy + relay tunnel client (`tls-transport.ts`), 4-lane `PrioritySocketWriter` with TCP bufferbloat capping (`priority-writer.ts`), E2E AES-256-GCM UDP P2P hole-punching side-channel (`udp-media.ts`), UDP LAN peer discovery (`lan-discovery.ts`), Tailscale/Headscale discovery with macOS `sameuserproof` support (`tailscale-discovery.ts`), encrypted L4 Forward/Reverse TCP port forwarding (`tcp-tunnel.ts`), `.odrec` recording writer/reader (`recording.ts`), and full Host/Controller state machine (`session-manager.ts`). |
| **Platform Integrations** | `src/platform/`, `src/integrations/` | Windows Win32 Per-Monitor DPI v2 `SendInput`/`BlockInput`/`SendSAS`/`SetSystemCursor` blanking & 30 Hz `GetCursorInfo` bridge (`win32-bridge.ts`), macOS CoreGraphics `CGEvent`/TCC bridge (`macos-bridge.ts`), cross-platform hardware/OS diagnostics (`sysinfo.ts`), Portable vs. Installed Service detection (`service-manager.ts`), and GitHub Releases / OTA live-bundle updater (`updater.ts`). |
| **Desktop Shell & UI** | `src/main/`, `src/renderer/` | OTA bootloader (`boot.ts`), Electron Main process (`main.ts`), context-isolated IPC preload (`preload.ts`), hidden capture worker (`capture.ts`) with hardware WebCodecs (`H.264`/`HEVC`/`AV1`/`VP9`), dirty-rectangle WebP fallback & 96 kbps Opus loopback audio, and multi-tab desktop UI (`app.ts`, `session-view.ts`, `settings-view.ts`, `recordings-view.ts`) with real-time `AudioWorklet` playback. |
| **Optional Self-Hosted Relay** | `relay/server.ts` | Zero-dependency, zero-trust TCP/UDP rendezvous & opaque byte-forwarding server (with Ed25519 auth & TLS support) for NATted WAN devices without a VPN. |
| **Deployment Assets** | `deploy/` | Windows `NT AUTHORITY\SYSTEM` service scripts & GPO `.admx`/`.adml` templates; macOS `LaunchDaemon`/`LaunchAgent` plists, Swift input helper, entitlements, and MDM `.mobileconfig`; Linux `systemd` unit for `opendesk-relay`. |

---

## 2. Ports, Wire Protocol & Handshake

### Default Network Ports

| Port | Protocol | Purpose | Configurable |
| :--- | :--- | :--- | :--- |
| `47690` | TCP (TLS 1.2/1.3) | Direct peer-to-peer OpenDesk sessions (LAN, WireGuard, Tailscale, Public IP) | Yes (`Settings → General & Network`) |
| `47692` | UDP Broadcast | Local subnet LAN auto-discovery announcements | Toggleable (`LAN Discovery`) |
| Ephemeral | UDP (`ODU1` AES-256-GCM) | Optional direct P2P media side-channel (video/audio/mouse) punched automatically; falls back to TCP transparently | Automatic |
| `47691` | TCP / UDP | Optional self-hosted `opendesk-relay` rendezvous, blind byte relay & STUN-style UDP candidate exchange | Yes (`OPENDESK_RELAY_PORT`) |
| `7` / `9` | UDP Broadcast | Outbound IEEE 802.3 Wake-on-LAN Magic Packets | — |

### Binary Frame Multiplexer & 4-Lane Priority Scheduler
Every control message, encoded video frame, audio packet, cursor shape update, file chunk, TCP tunnel packet, and terminal stream shares a length-prefixed binary format (`src/domain/protocol.ts`, 32 MB frame guard):

```text
+--------------------+--------------+-------------------+-------------------+------------------------+
| totalBodyLen (4B)  | msgType (1B) | jsonMetaLen (4B)  | UTF-8 JSON meta   | raw binary payload     |
| uint32BE           | MessageType  | uint32BE          | (jsonMetaLen B)   | (0..N bytes, optional) |
+--------------------+--------------+-------------------+-------------------+------------------------+
```

Outbound TCP frames are scheduled through `PrioritySocketWriter` (`src/transport/priority-writer.ts`) across four strict priority lanes so bulk transfers or video keyframes never starve input or audio:

1. **`InputCritical` (P0):** Mouse, Keyboard (`KeyInput`/`SpecialKey` always sent reliably over TCP), Ping/Pong, `CursorShape`, `KeyframeRequest`, Locks, Auth/Disconnect.
2. **`AudioControl` (P1):** `AudioChunk` (capped at 12 queued chunks / ~240 ms), Terminal I/O, Clipboard, Chat, Whiteboard, Display/Quality control.
3. **`Video` (P2):** `ScreenFrame` with tight queue caps (`maxQueuedVideoFrames = 3`, `maxQueuedVideoBytes = 450 KB`, `maxSocketVideoBytes = 320 KB`, redundant keyframe cap `768 KB`) to prevent TCP bufferbloat and Head-of-Line stalls. Dropped frames trigger a throttled recovery keyframe (at most once per 1.2 s per display).
4. **`Bulk` (P3):** File Transfer chunks, TCP Tunnels, Remote Print, System Info, and Diagnostic Telemetry.

### Mutual Cryptographic Handshake Flow
```text
Controller                                          Host
    | -------- TLS 1.3 Connect (Direct / Relay) ------> |
    | -------- Hello (ID, Alias, OS, Ed25519 Pub) ----> |  <-- ACL & Trusted-Key check
    | <------- Challenge (Host Pub + 32B nonce) ------- |  <-- Controller checks pinned FP
    | -------- AuthRequest (Sig, Client Nonce,       -> |  <-- Verifies Client Ed25519 sig
    |           Password?, TOTP?, Profile, Mode)        |  <-- Unattended+TOTP / Trusted Key / Consent UI
    | <------- AuthResponse (Accepted, Host Sig,     -- |  <-- Controller verifies Host sig
    |           Capabilities, Displays, Color)          |
    | <======= Multiplexed Encrypted Session =========> |
    | <------- Optional UDP P2P Hole Punch (GCM) -----> |
```

---

## 3. Installation, Elevation & OTA Updates

### Windows
1. Run **`OpenDesk Setup 1.2.14.exe`** (per-machine NSIS installer into `Program Files`, requires Administrator privileges so synthetic input reaches UAC prompts and elevated applications; registers `opendesk://`, `.opendesk`, and `.odrec` associations) **or** run **`OpenDesk-1.2.14-Portable-x64.exe`** directly without installation.
2. When prompted by Windows Defender Firewall, allow inbound access on Private/Tailscale networks for **TCP `47690`** and **UDP `47692`**.
3. *(Optional — Unattended Pre-Login & `Ctrl+Alt+Del`)* Run `deploy\windows\install-service.ps1` from an elevated PowerShell window to install `OpenDeskService` under `NT AUTHORITY\SYSTEM`, configure `SoftwareSASGeneration = 3`, and add firewall rules.

### macOS (Apple Silicon & Intel)
1. Download **`OpenDesk-1.2.14-mac-arm64.zip`** (M1/M2/M3/M4 Macs) or **`OpenDesk-1.2.14-mac-x64.zip`** (Intel Macs) and unzip it.
2. Double-click **`Install-OpenDesk-Mac.command`** (or right-click → **Open** on first run). The script:
   - Installs `OpenDesk.app` into `/Applications/OpenDesk.app`
   - Clears the macOS download quarantine attribute (`xattr -cr`)
   - Compiles the native Swift CoreGraphics input helper (`deploy/macos/opendesk-helper.swift`) if `swiftc` is present
   - Applies an ad-hoc Apple Silicon code signature (`codesign --force --deep --sign -`)
   - Launches OpenDesk
3. **macOS Privacy Permissions (TCC):** To control your Mac remotely (incoming sessions), grant the following under **System Settings → Privacy & Security**:
   - **Screen Recording** — required to stream the Mac display
   - **Accessibility** — required for synthetic mouse/keyboard injection (`CGEventPost`); without it, incoming operators are restricted to view-only mode
   - **Full Disk Access** *(optional)* — required for unattended File Manager access to protected folders (`Desktop`, `Documents`, `Downloads`, external drives)

### In-App OTA & Binary Updates (`src/integrations/updater.ts`, `src/main/boot.ts`)
- OpenDesk checks GitHub Releases (`xeruslynx86/opendesk`) for newer versions and surfaces an update banner in the UI.
- **Fast OTA Live Bundles (`opendesk-ota-<ver>.zip`):** When the Electron major version matches and base binary capabilities are compatible (v1.2.4+), OpenDesk downloads the ~420 KB SHA-256-verified JS/CSS bundle into `<dataDir>/live-bundle/`, verifies integrity, scrubs `OPENDESK_LIVE_BOOTED`, and relaunches seamlessly in seconds.
- **Automatic Full Binary Upgrade:** Pre-1.2.4 Windows installs (or Electron major upgrades) automatically download and invoke the full platform installer instead of an incompatible live bundle.

---

## 4. Networking Modes (LAN, Tailscale, UDP P2P & Relay)

### 4.1 Same-Network LAN Discovery
Peers on the same subnet broadcast UDP presence packets on port `47692` every 4 seconds (16 s TTL) and appear under **Discovered on LAN**. Traffic stays 100% inside the LAN over direct TLS 1.3 (`TCP 47690`).

### 4.2 Tailscale / Headscale (Recommended for Cross-Network Mac ↔ Windows)
OpenDesk natively polls local Tailscale status every 15 seconds (zero API keys):
- Automatically detects `tailscale` on Windows (`C:\Program Files\Tailscale\tailscale.exe`), macOS standalone & Homebrew binaries, Linux `PATH`, **and** sandboxed macOS App Store Tailscale via local `sameuserproof` Unix socket discovery (`parseSameUserProofFilename`).
- Displays your Tailscale IP (`100.x.y.z`) in the top bar and Identity card with a **Copy Tailscale IP** button.
- Lists all Tailnet peers under **Tailscale / Tailnet Peers** and actively TCP-probes port `47690` so peers currently running OpenDesk sort to the top with a green **`OpenDesk Ready`** badge.
- Click **`Tailscale-Only ACL`** on the Dashboard to enable ACL enforcement with an Allow rule for `100.64.0.0/10` so only Tailnet devices can initiate handshakes.

### 4.3 UDP P2P Side-Channel & Automatic TCP Fallback
Once the TLS 1.3 control channel authenticates, both peers optionally exchange local/STUN UDP candidates and punch an E2E **AES-256-GCM** encrypted UDP side-channel (`src/transport/udp-media.ts`) for video, audio, and mouse movement—while keeping keyboard events, file transfers, and control frames on reliable TCP. If NAT is symmetric or the UDP path stalls, OpenDesk automatically stays on or falls back to TCP with zero session interruption.

### 4.4 Self-Hosted Zero-Trust Relay (`opendesk-relay`)
For connecting across NAT/CGNAT without a mesh VPN using 9-digit OpenDesk IDs or `device@namespace` aliases:
1. Deploy `dist/relay/server.js` on your Linux VPS (or install `deploy/relay/opendesk-relay.service`):
   ```bash
   OPENDESK_RELAY_HOST=0.0.0.0 OPENDESK_RELAY_PORT=47691 OPENDESK_RELAY_SECRET="your-secret" node dist/relay/server.js
   ```
   *(If pointing a Cloudflare DNS hostname to the VPS, set the record to **DNS only / grey cloud** since OpenDesk uses raw TCP + End-to-End TLS rather than HTTP.)*
2. Configure the relay host, port, and secret under **Settings → General & Network → Optional Self-Hosted Zero-Trust Relay** on both endpoints.
3. Once paired, the relay blindly pipes raw bytes while both endpoints perform **End-to-End TLS 1.3 + Ed25519 mutual authentication** through the tunnel—the relay never possesses session keys.

### 4.5 Direct Public IP & Outbound Proxy
Connect directly to any reachable IPv4, bracketed IPv6 (`[fd00::1]:47690`), or DDNS hostname. Outbound **HTTP CONNECT** and **SOCKS5** proxies (with optional username/password authentication) are configurable under **Settings → General & Network**.

---

## 5. Security, Cryptography & Access Governance

- **Identity & Self-Signed TLS:** First launch generates an Ed25519 keypair, deterministically derives a 9-digit numeric ID from the SPKI SHA-256 hash, computes the colon-separated SHA-256 fingerprint, and generates a 10-year RSA-2048 X.509 v3 TLS certificate using Node's native `crypto` module (no external OpenSSL binary).
- **Secrets Encrypted at Rest (`SecretCipher`):** Stored private keys, relay secrets, proxy passwords, TOTP secrets, and saved unattended auto-login credentials are encrypted at rest via Electron `safeStorage` (macOS Keychain / Windows DPAPI) with automatic transparent migration from legacy plaintext stores.
- **TOFU Key Pinning & Trusted Key Auto-Accept (`Settings → Trusted Keys`):** Verified peer fingerprints are pinned locally. Trusted peers can be granted passwordless Ed25519 auto-accept, and enabling **Reject unknown keys automatically** drops unrecognized peers before authentication.
- **Permission Profiles & Unattended Access (`Settings → Permission Profiles`):** Built-in (*Default*, *Full Access*, *Screen Sharing*, *Unattended Access*) and custom profiles each control 13 granular capability flags:
  - `hearAudio`, `controlInput`, `accessClipboard`, `useFileManager`, `lockRemoteInput`, `triggerRestart`, `useWhiteboard`, `createTcpTunnels`, `enablePrivacyMode`, `recordSession`, `showOperatorCursor`, `querySysInfo`, `useRemotePrint`
  - Each profile supports an independent `scrypt`-salted unattended password (`N=16384, r=8, p=1`, timing-safe comparison) and optional TOTP enforcement.
- **Offline Two-Factor Authentication (`Settings → Two-Factor Auth`):** Pure RFC 6238 TOTP (SHA-1, 30 s step, 6 digits, ±1 step skew window) with an offline Reed-Solomon SVG QR code generator.
- **Access Control Lists & File Manager Root Jail:** Allow/Deny rules evaluate exact ID, wildcard alias (`*@it-ops`, `450*`), Ed25519 fingerprint prefix, exact IP, or IPv4 CIDR (`100.64.0.0/10`) with Deny precedence. File Manager operations enforce canonical path validation blocking `..` traversal, sibling-prefix escapes, and symlink escapes.
- **Fail-Safe Post-Session Hardening:** Ending or dropping a session automatically restores Win32 system cursors (`SPI_SETCURSORS`), disables Privacy Curtain windows, releases Remote Input Lock (`BlockInput(false)`), releases any held keys (`RK`), kills spawned remote shells, closes all TCP tunnels, flushes `.odrec` recordings, and optionally locks the host workstation (`Lock Remote Account on Disconnect`).

---

## 6. Session Capabilities, Media Engine & Tooling

- **Hardware Video & Network-Adaptive Streaming (`src/domain/network-adapt.ts`, `src/renderer/capture.ts`):**
  - Configurable codecs: **`Auto`** (network-adaptive), **`H.264 High`**, **`HEVC (H.265)`**, **`AV1`**, **`VP9`**, and **`WebP`**.
  - Configurable target FPS (`Auto`, `15`, `24`, `30`, `60`), quality presets (`Best`, `Balanced`, `Fast`), grayscale toggle, and `Auto Bitrate`. All Display popover settings persist automatically across reconnects and app restarts.
  - Adaptive controller smoothly adjusts bitrate, FPS, and hardware codec across four tiers (`excellent`, `good`, `moderate`, `constrained`) with exponential congestion backoff (`6s → 14s → 24s → 36s → 48s`) and an emergency bitrate floor during high-RTT stalls—staying on hardware HEVC during dips rather than tearing down to CPU VP9.
- **Single-Cursor Mode & Independent Multi-Monitor Pop-Outs:**
  - On Windows hosts, `Win32InputBridge` blanks all 14 standard OS system cursor slots (`CreateCursor` + `SetSystemCursor`) while a remote session is active—eliminating the laggy double/trailing OS cursor in captured video—while polling `GetCursorInfo` at 30 Hz (preserving `HCURSOR` identities) to mirror live CSS cursor shapes (`default`, `text`, `pointer`, `wait`, resize handles, etc.) directly on the controller canvas. System cursors are restored fail-safely via `SPI_SETCURSORS` on disconnect, role switch, EOF, or process exit.
  - Monitor switcher tabs allow instant switching (`0–2 ms` on warm pipelines), and popped-out monitor windows manage their own `popoutDisplayIndex` independently so you can view two remote monitors side-by-side.
- **Smooth Real-Time Audio (`src/domain/audio-jitter.ts`):**
  - Host captures 48 kHz stereo system loopback encoded with **WebCodecs Opus @ 96 kbps** (20 ms frames, periodic `OpusHead` config re-attachment, monotonic timestamps, and a 600 ms hangover `AudioSilenceGate` so quiet syllables/reverb tails aren't clipped).
  - Controller decodes and feeds PCM directly into an **`AudioWorklet` stereo jitter-buffer ring buffer** running on the OS real-time audio thread—featuring an adaptive 85–170 ms cushion, 5 ms click-free fade ramps on startup/underrun, and gentle 1.03× linear interpolation catch-up. Audio routes strictly to the main window so popped-out monitors never duplicate playback.
- **Cross-OS Input & UI Polish:**
  - AnyDesk-style 1:1 key equivalence (`Cmd → Win`, `Ctrl → Ctrl`) with an optional `Swap Cmd ↔ Ctrl` toggle, dual keyboard modes (`Translate` vs. `1:1 Scancode`), self-healing modifier reconciliation (`Win32KeyTracker`), `window.blur` / `visibilitychange` stuck-key release, atomic virtual desktop switching (`Win/Cmd+Ctrl+Arrow`), smooth auto-hide top HUD & collapsible sidebar, host auto-minimize on incoming connect, and an ultra-slim remote session indicator pill.
- **File Transfer, Live Clipboard & Support Tools:**
  - Dual-pane File Manager (in-session or standalone) with recursive folder upload/download, resume support, and drag-and-drop onto canvas.
  - Bidirectional live **text and image clipboard sync** with loop prevention.
  - User-mode **Remote Print (PDF)** redirection, encrypted L4 **Forward & Reverse TCP tunnels**, real-time E2E **Chat**, synchronized vector **Whiteboard**, **Remote System Info**, **Headless PTY Terminal** (PowerShell / Zsh / Bash), `.odrec` **Session Recording** with integrated timeline scrubber player (`0.5x`–`4x`), Wake-on-LAN, and post-session audit comments with CSV export.

---

## 7. Windows ↔ macOS Compatibility Matrix

| Capability | Windows Host | macOS Host | Cross-OS Notes |
| :--- | :--- | :--- | :--- |
| **Screen Capture** | Chromium WGC/DXGI (`desktopCapturer` / `getDisplayMedia`) | ScreenCaptureKit / CoreGraphics | Requires macOS **Screen Recording** TCC permission |
| **Video Codecs** | Hardware WebCodecs (`H.264`, `HEVC`, `AV1`, `VP9`) + WebP | Hardware WebCodecs (`H.264`, `HEVC`, `VP9`) + WebP | Negotiated automatically in `Auto` mode |
| **Single-Cursor & Shapes** | Native `SetSystemCursor` blanking + 30 Hz `GetCursorInfo` shape sync | Local pointer + `cursor: 'never'` capture | Windows fail-safely restores via `SPI_SETCURSORS` |
| **Audio Streaming** | 96 kbps stereo Opus loopback → `AudioWorklet` jitter buffer | 96 kbps stereo Opus loopback → `AudioWorklet` jitter buffer | Routed strictly to main window (no pop-out echo) |
| **Input Injection** | Persistent Win32 Per-Monitor DPI v2 `SendInput` helper (`user32.dll`) | Swift `CGEventPost` helper (`opendesk-helper`) | Windows `v1.2.4+` installs elevated; macOS requires **Accessibility** |
| **Modifier Keys** | `Ctrl`, `Alt`, `Win`, `Backspace`, `Delete` | `⌃ Control`, `⌥ Option`, `⌘ Command`, `⌫ Delete` | 1:1 default (`⌘ ↔ Win`, `⌃ ↔ Ctrl`), plus toggleable `Swap Cmd ↔ Ctrl` |
| **Live Clipboard** | Bidirectional text & PNG image sync | Bidirectional text & PNG image sync | Hash-guarded against OS re-encoding loops |
| **Special Keys / SAS** | `SendSAS` (`Ctrl+Alt+Del`) when running as `SYSTEM`, Win+Ctrl+Arrow desktops | `Cmd+Tab`, `pmset` screen lock, Spaces switch | `Ctrl+Alt+Del` is Windows-specific |
| **Remote Input Lock** | Win32 `BlockInput` (fail-safe auto-release) | Event tap / Privacy curtain | Requires elevated privileges on Windows |
| **Privacy Curtain** | Fullscreen opaque `setContentProtection(true)` overlay | Fullscreen opaque curtain overlay | Auto-restored on disconnect or crash |
| **Reboot / Safe Mode** | Standard restart + `bcdedit` Safe Mode w/ Networking | AppleScript restart | Safe Mode is Windows-specific; FileVault cold boot uses `fdesetup authrestart` |
| **Auto-Updates** | 1-click in-app OTA live bundle + full NSIS auto-upgrade | 1-click in-app OTA live bundle + zip download | Verified via SHA-256 manifest (`opendesk-ota-<ver>.json`) |

---

## 8. Data Storage, Diagnostic Logs, Portable Mode & OTA Bundles

### Data Directory Locations
- **Windows (Installed):** `%APPDATA%\OpenDesk\`
- **macOS (Installed):** `~/Library/Application Support/OpenDesk/`
- **Linux:** `~/.config/opendesk/`
- **Portable Mode (`--portable`):** `./opendesk-data/`
- **Custom Override:** `--data-dir <path>`

### Stored Files
- `opendesk-store.json` (`0600` permissions, atomic write via `.tmp` rename): identity keys, TLS cert/key, settings, profiles, ACLs, TOFU trusted peers, Address Book, recent auto-login entries (Keychain/DPAPI encrypted), audit logs.
- `logs/opendesk-diag.log`: rotating structured diagnostic log capturing local and remote session events, encoder init/backpressure, network adaptation tiers, RTT spikes, Win32/macOS bridge diagnostics, and audio capture startup—also viewable in real time inside the session **Diagnostics** drawer.
- `live-bundle/`: extracted SHA-256-verified OTA override bundle (`dist/` + `package.json`) loaded by `src/main/boot.ts` when newer than the bundled `app.asar`.
- `recordings/*.odrec`: compact session recordings playable directly in the built-in **Recordings** tab.

---

## 9. CLI & URI Reference

### URI Scheme & Shortcut Files
- `opendesk://100.88.10.5:47690`
- `opendesk://192.168.1.50?mode=file-transfer`
- `opendesk://10.0.0.5?mode=terminal&fp=<SHA256_FINGERPRINT>`
- `opendesk:482910345` *(via configured self-hosted relay)*
- `.opendesk` JSON shortcut files exported from any Address Book card

### CLI Flags
```powershell
# Headless identity & status queries (stdout, exits immediately)
OpenDesk.exe --get-id
OpenDesk.exe --get-alias
OpenDesk.exe --get-fingerprint
OpenDesk.exe --get-status

# Inject unattended password via stdin (avoids shell history / process-list exposure)
"my-strong-password" | OpenDesk.exe --set-password --profile unattended

# Execution modes
OpenDesk.exe --portable
OpenDesk.exe --service
OpenDesk.exe --data-dir "C:\Temp\opendesk-test"

# Direct connection & tunnel scripting
OpenDesk.exe --connect 100.88.10.5:47690 --fullscreen
OpenDesk.exe --connect 192.168.1.50 --file-transfer
OpenDesk.exe --connect 10.8.0.5 --terminal
OpenDesk.exe --connect 10.8.0.5 --tunnel L:8080:127.0.0.1:80
```

---

## 10. Fleet Deployment & Enterprise Assets

All deployment assets are bundled inside `deploy/` (and accessible in-app via **Settings → Service & Fleet Deploy → Open Deployment Assets Folder**):

- **Windows Service:** `deploy/windows/install-service.ps1` & `uninstall-service.ps1` (`NT AUTHORITY\SYSTEM`, `SoftwareSASGeneration`, Defender Firewall rules)
- **Windows Group Policy:** `deploy/windows/opendesk.admx` & `opendesk.adml` (`EnforceACL`, `LockOnDisconnect`, `AutoRecordIncoming`)
- **macOS Daemons & Helper:** `deploy/macos/com.opendesk.daemon.plist` (`LaunchDaemon`), `deploy/macos/com.opendesk.agent.plist` (`LaunchAgent` for `Aqua` + `LoginWindow`), `entitlements.mac.plist`, `opendesk-helper.swift`
- **macOS MDM (PPPC):** `deploy/macos/opendesk-mdm.mobileconfig` (pre-approves `org.opendesk.desktop` for Accessibility, Full Disk Access, and Screen Recording)
- **Self-Hosted Relay:** `deploy/relay/opendesk-relay.service` (hardened `systemd` unit reading secrets from `/etc/opendesk-relay.env`)
- **CI Pipeline:** `.github/workflows/build.yml` builds Windows NSIS + Portable and macOS universal (`arm64` + `x86_64`) `.dmg` + `.zip` artifacts on tagged releases (`v*`) or manual dispatch.

---

## 11. Building, Testing & Packaging from Source

### Prerequisites
- **Node.js** 20+ (tested with Node 26 / npm 11)
- **Python 3.10+** (for cross-packaging macOS `.app` ZIPs on Windows via `scripts/pack-mac-from-win.py`)

### Commands
```powershell
# Install dependencies
npm install

# Typecheck all 3 TypeScript configs (main, renderer, relay)
npm run typecheck

# Run full unit + live E2E test suite (33 tests covering crypto, TLS 1.3, TOTP,
# File Manager root jail, clipboard sync, priority writer, network adapt, audio jitter,
# Win32 bridge, OTA bootloader, cursor shapes, popouts & relay)
npm test

# Compile icons, main process, renderer esbuild bundles, and relay server
npm run build

# Launch in dev mode (or portable dev mode)
npm start
npm run start:portable

# Run self-hosted zero-trust relay locally
npm run relay:start

# Package Windows NSIS installer + Portable .exe
npm run pack:win

# Package macOS arm64 (+ x64) .app ZIPs from Windows
node scripts/pack-mac-from-win.mjs --include-x64

# Build SHA-256 verified OTA live update bundle (opendesk-ota-<ver>.zip + .json)
npm run build:ota

# Package Windows + macOS arm64 + OTA bundle together
npm run pack:all

# Package native macOS universal .dmg + .zip (when running on macOS)
npm run pack:mac
```

---

## 12. Troubleshooting

- **macOS says "OpenDesk.app is damaged" or Gatekeeper blocks launch:** Run `Install-OpenDesk-Mac.command` from the unzipped archive (or run `xattr -cr /Applications/OpenDesk.app && codesign --force --deep --sign - /Applications/OpenDesk.app` in Terminal).
- **Can see Mac screen from Windows, but clicks/typing don't register:** Grant **Accessibility** to `OpenDesk` in macOS **System Settings → Privacy & Security → Accessibility**, then quit and reopen OpenDesk.
- **Clicks/typing ignored inside elevated Windows apps (Task Manager, Admin PowerShell, UAC):** Install `OpenDesk Setup 1.2.4+` (which installs per-machine with Administrator privileges) or run `deploy\windows\install-service.ps1`.
- **Cannot connect over LAN / Tailscale (`Connection timed out`):** Ensure OpenDesk is running on the target machine and Windows Firewall allows inbound **TCP `47690`** on Private/Tailscale networks.
- **Tailscale peers show `Online` instead of `OpenDesk Ready`:** The peer is online on Tailscale, but OpenDesk is either not running yet on that device or its firewall is blocking TCP `47690`.
- **`Ctrl+Alt+Del` has no effect on Windows host:** Windows blocks synthetic Secure Attention Sequence from non-SYSTEM user processes; install the Windows Service via `deploy\windows\install-service.ps1`.
- **Diagnosing lag, codecs, input, or audio issues:** Open the in-session **Diagnostics** drawer or inspect `%APPDATA%\OpenDesk\logs\opendesk-diag.log` (Windows) / `~/Library/Application Support/OpenDesk/logs/opendesk-diag.log` (macOS) for live RTT, codec, bitrate adaptation, encoder queue, and audio capture telemetry.
