# OpenDesk — Technical Documentation

**OpenDesk** is an open-source, zero-vendor-server, cross-platform remote desktop, remote support, and remote system administration application for **Windows** and **macOS**.

All session traffic (screen frames, audio, keyboard/mouse input, clipboard, file transfers, TCP tunnels, chat, whiteboard annotations, and headless shell I/O) is encrypted end-to-end with **TLS 1.2 / 1.3** and mutually authenticated via **Ed25519 asymmetric keypairs**—with zero dependency on any third-party cloud or vendor relay.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Ports, Wire Protocol & Handshake](#2-ports-wire-protocol--handshake)
3. [Installation & First-Time Setup](#3-installation--first-time-setup)
4. [Networking Modes (LAN & Cross-Network)](#4-networking-modes-lan--cross-network)
5. [Security, Cryptography & Access Governance](#5-security-cryptography--access-governance)
6. [Session Capabilities & Tooling](#6-session-capabilities--tooling)
7. [Windows ↔ macOS Compatibility Matrix](#7-windows--macos-compatibility-matrix)
8. [Data Storage, Portable Mode & Recording Format](#8-data-storage-portable-mode--recording-format)
9. [CLI & URI Reference](#9-cli--uri-reference)
10. [Fleet Deployment & Enterprise Assets](#10-fleet-deployment--enterprise-assets)
11. [Building, Testing & Packaging from Source](#11-building-testing--packaging-from-source)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Architecture Overview

OpenDesk enforces a strict layered architecture with zero circular dependencies:

| Layer | Directory | Responsibility |
| :--- | :--- | :--- |
| **Domain Logic** | `src/domain/` | Pure, Electron/DOM-free modules: Ed25519 identity & pure-Node ASN.1 X.509 v3 cert builder (`crypto.ts`), offline Reed-Solomon QR SVG encoder (`qr.ts`), binary frame multiplexer (`protocol.ts`), 13-flag capability & ACL engine (`security.ts`), cross-OS keymap translation (`keymap.ts`), Wake-on-LAN (`wol.ts`), URI & CLI parsing (`uri.ts`), shared types (`types.ts`). |
| **Persistence** | `src/persistence/` | Workspace-scoped (`workspaceId`) atomic JSON data store (`store.ts`) for identity, settings, Permission Profiles, ACL rules, TOFU trusted peer keys, Address Book, and Audit Logs with CSV export. |
| **Network & Transport** | `src/transport/` | Direct TLS 1.3 server/client + HTTP CONNECT / SOCKS5 proxy + relay tunnel client (`tls-transport.ts`), UDP LAN peer discovery (`lan-discovery.ts`), Tailscale/Headscale Tailnet discovery (`tailscale-discovery.ts`), encrypted L4 Forward/Reverse TCP port forwarding (`tcp-tunnel.ts`), `.odrec` recording writer/reader (`recording.ts`), and full Host/Controller state machine (`session-manager.ts`). |
| **Platform Integrations** | `src/platform/` | Windows Win32 `SendInput`/`BlockInput`/`SendSAS`/Safe Mode/UAC bridge (`win32-bridge.ts`), macOS CoreGraphics `CGEvent`/TCC bridge (`macos-bridge.ts`), cross-platform hardware/OS diagnostics (`sysinfo.ts`), and Portable vs. Installed Service detection (`service-manager.ts`). |
| **Desktop Shell & UI** | `src/main/`, `src/renderer/` | Electron Main process (`main.ts`), context-isolated IPC preload (`preload.ts`), hidden capture worker (`capture.ts`) with dirty-rectangle delta encoding & loopback audio, and multi-tab desktop UI (`app.ts`, `session-view.ts`, `settings-view.ts`, `recordings-view.ts`). |
| **Optional Self-Hosted Relay** | `relay/server.ts` | Zero-dependency, zero-trust TCP rendezvous & opaque byte-forwarding server for NATted WAN devices without a VPN. |
| **Deployment Assets** | `deploy/` | Windows `NT AUTHORITY\SYSTEM` service scripts & GPO `.admx`/`.adml` templates; macOS `LaunchDaemon`/`LaunchAgent` plists, Swift input helper, entitlements, and MDM `.mobileconfig`; Linux `systemd` unit for `opendesk-relay`. |

---

## 2. Ports, Wire Protocol & Handshake

### Default Network Ports

| Port | Protocol | Purpose | Configurable |
| :--- | :--- | :--- | :--- |
| `47690` | TCP (TLS 1.2/1.3) | Direct peer-to-peer OpenDesk sessions (LAN, WireGuard, Tailscale, Public IP) | Yes (`Settings → General & Network`) |
| `47692` | UDP Broadcast | Local subnet LAN auto-discovery announcements | Toggleable (`LAN Discovery`) |
| `47691` | TCP | Optional self-hosted `opendesk-relay` rendezvous & blind byte relay | Yes (`OPENDESK_RELAY_PORT`) |
| `7` / `9` | UDP Broadcast | Outbound IEEE 802.3 Wake-on-LAN Magic Packets | — |

### Binary Frame Multiplexer (`src/domain/protocol.ts`)
Every control message, dirty-rectangle screen tile, PCM audio chunk, file chunk, TCP tunnel packet, and terminal stream shares a single TLS 1.3 connection using length-prefixed binary framing (32 MB frame guard):

```text
+--------------------+--------------+-------------------+-------------------+------------------------+
| totalBodyLen (4B)  | msgType (1B) | jsonMetaLen (4B)  | UTF-8 JSON meta   | raw binary payload     |
| uint32BE           | MessageType  | uint32BE          | (jsonMetaLen B)   | (0..N bytes, optional) |
+--------------------+--------------+-------------------+-------------------+------------------------+
```

### Mutual Cryptographic Handshake Flow
```text
Controller                                          Host
    | -------- TLS 1.3 Connect (Direct / Relay) ------> |
    | -------- Hello (ID, Alias, OS, Ed25519 Pub) ----> |  <-- ACL & Trusted-Key check
    | <------- Challenge (Host Pub + 32B nonce) ------- |  <-- Controller checks pinned FP
    | -------- AuthRequest (Sig, Client Nonce,       -> |  <-- Verifies Client Ed25519 sig
    |           Password?, TOTP?, Profile, Mode)        |  <-- Unattended+TOTP OR Consent UI
    | <------- AuthResponse (Accepted, Host Sig,     -- |  <-- Controller verifies Host sig
    |           Capabilities, Displays, Color)          |
    | <======= Multiplexed Encrypted Session =========> |
```

---

## 3. Installation & First-Time Setup

### Windows
1. Run **`OpenDesk Setup 1.0.0.exe`** (NSIS installer — registers `opendesk://` URI protocol, `.opendesk` shortcut & `.odrec` recording associations, Start Menu and Desktop shortcuts) **or** run **`OpenDesk-1.0.0-Portable-x64.exe`** directly without installation.
2. When prompted by Windows Defender Firewall, allow inbound access on Private networks for **TCP `47690`** and **UDP `47692`**.
3. *(Optional — Unattended Pre-Login, UAC & `Ctrl+Alt+Del`)* Run `deploy\windows\install-service.ps1` from an elevated PowerShell window to install `OpenDeskService` under `NT AUTHORITY\SYSTEM`, configure `SoftwareSASGeneration = 3`, and add firewall rules.

### macOS (Apple Silicon & Intel)
1. Download **`OpenDesk-1.0.0-mac-arm64.zip`** (M1/M2/M3/M4 Macs) or **`OpenDesk-1.0.0-mac-x64.zip`** (Intel Macs) and unzip it.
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

---

## 4. Networking Modes (LAN & Cross-Network)

### 4.1 Same-Network LAN Discovery
Peers on the same subnet broadcast UDP presence packets on port `47692` every 4 seconds (16s TTL) and appear under **Discovered on LAN**. Traffic stays 100% inside the LAN over direct TLS 1.3 (`TCP 47690`).

### 4.2 Tailscale / Headscale (Recommended for Cross-Network Mac ↔ Windows)
OpenDesk natively polls the local `tailscale` CLI (`tailscale status --json`, zero API keys) every 15 seconds:
- Automatically detects `tailscale` on Windows (`C:\Program Files\Tailscale\tailscale.exe`), macOS (`/Applications/Tailscale.app/Contents/MacOS/Tailscale`, Homebrew, or `PATH`), and Linux.
- Displays your Tailscale IP (`100.x.y.z`) in the top bar and Identity card with a **Copy Tailscale IP** button.
- Lists all Tailnet peers under **Tailscale / Tailnet Peers** and actively TCP-probes port `47690` so peers currently running OpenDesk sort to the top with a green **`OpenDesk Ready`** badge.
- Click **`Tailscale-Only ACL`** on the Dashboard to enable ACL enforcement with an Allow rule for `100.64.0.0/10` so only Tailnet devices can initiate handshakes.

### 4.3 Self-Hosted Zero-Trust Relay (`opendesk-relay`)
For connecting across NAT/CGNAT without a mesh VPN using 9-digit OpenDesk IDs or `device@namespace` aliases:
1. Deploy `dist/relay/server.js` on your Linux VPS (or install `deploy/relay/opendesk-relay.service`):
   ```bash
   OPENDESK_RELAY_HOST=0.0.0.0 OPENDESK_RELAY_PORT=47691 OPENDESK_RELAY_SECRET="your-secret" node dist/relay/server.js
   ```
   *(If pointing a Cloudflare DNS hostname to the VPS, set the record to **DNS only / grey cloud** since OpenDesk uses raw TCP + End-to-End TLS rather than HTTP.)*
2. Configure the relay host, port, and secret under **Settings → General & Network → Optional Self-Hosted Zero-Trust Relay** on both endpoints.
3. Once paired, the relay blindly pipes raw bytes while both endpoints perform **End-to-End TLS 1.3 + Ed25519 mutual authentication** through the tunnel—the relay never possesses session keys.

### 4.4 Direct Public IP & Outbound Proxy
Connect directly to any reachable IPv4, bracketed IPv6 (`[fd00::1]:47690`), or DDNS hostname. Outbound **HTTP CONNECT** and **SOCKS5** proxies (with optional username/password authentication) are configurable under **Settings → General & Network**.

---

## 5. Security, Cryptography & Access Governance

- **Identity & Self-Signed TLS:** First launch generates an Ed25519 keypair, deterministically derives a 9-digit numeric ID from the SPKI SHA-256 hash, computes the colon-separated SHA-256 fingerprint, and generates a 10-year RSA-2048 X.509 v3 TLS certificate using Node's native `crypto` module (no external OpenSSL binary).
- **TOFU Key Pinning (`Settings → Trusted Keys`):** Verified peer fingerprints are pinned locally. Enabling **Reject unknown keys automatically** drops all unrecognized peers before authentication.
- **Permission Profiles & Unattended Access (`Settings → Permission Profiles`):** Built-in (*Default*, *Full Access*, *Screen Sharing*, *Unattended Access*) and custom profiles each control 13 granular capability flags:
  - `hearAudio`, `controlInput`, `accessClipboard`, `useFileManager`, `lockRemoteInput`, `triggerRestart`, `useWhiteboard`, `createTcpTunnels`, `enablePrivacyMode`, `recordSession`, `showOperatorCursor`, `querySysInfo`, `useRemotePrint`
  - Each profile supports an independent `scrypt`-salted unattended password (`N=16384, r=8, p=1`, timing-safe comparison) and optional TOTP enforcement.
- **Offline Two-Factor Authentication (`Settings → Two-Factor Auth`):** Pure RFC 6238 TOTP (SHA-1, 30s step, 6 digits, ±1 step skew window) with an offline Reed-Solomon SVG QR code generator.
- **Access Control Lists (`Settings → Access Control`):** Allow/Deny rules evaluated prior to session negotiation by exact ID, wildcard alias (`*@it-ops`, `450*`), Ed25519 fingerprint prefix, exact IP, or IPv4 CIDR (`100.64.0.0/10`). Explicit Deny takes precedence over Allow.
- **Fail-Safe Post-Session Hardening:** Ending or dropping a session automatically disables Privacy Curtain windows, releases Remote Input Lock (`BlockInput(false)`), kills spawned remote shells, closes all TCP tunnels, flushes `.odrec` recordings, and optionally locks the host workstation (`Lock Remote Account on Disconnect`).

---

## 6. Session Capabilities & Tooling

- **Display & Adaptive Codec:** Multi-monitor switcher tabs, separate local popout monitor windows, scaling modes (`Original 1:1`, `Shrink`, `Stretch`, `Fullscreen`), quality presets (`Best` 30 FPS / `Balanced` 20 FPS / `Fast` 15 FPS), grayscale mode, dirty-rectangle WebP/PNG delta streaming, 1-click PNG screenshots, and active host session border overlay.
- **Input & System Controls:** Dual keyboard modes (**Translate** Unicode layout mapping vs. **1:1 Physical Scancode**), multi-button mouse + vertical/horizontal scroll wheel, special key triggers (`Ctrl+Alt+Del`, `Alt+Tab`, `Win/Cmd`, `PrintScreen`, `Task Manager`, `Lock Screen`, `UAC Elevation`, `Restart`, `Safe Mode with Networking`), **Switch Sides** (mid-session role reversal), **Remote Input Lock**, and **Privacy Mode (Screen Curtain)**.
- **File Transfer & Clipboard:** Dual-pane local ↔ remote browser (available inside a session drawer or standalone zero-video **File Transfer Mode**), directory navigation, create/rename/delete, drag-and-drop uploads directly onto the remote canvas, and bidirectional clipboard sync.
- **Audio, Print & Tunneling:** System loopback PCM16 audio streaming with mute toggle, user-mode **Remote Print (PDF)** redirection (`auto` / `prompt` / `save-pdf` / `dismiss`), and encrypted L4 **Forward** (`127.0.0.1:localPort → remoteHost:remotePort`) and **Reverse** TCP port forwarding.
- **Collaboration & Diagnostics:** Real-time E2E text chat, synchronized vector **Whiteboard** overlay (pen, arrow, line, rectangle, color picker, undo, clear), **Remote System Info** inspector (OS, CPU, RAM, disks, displays, network interfaces/MACs, elevation & macOS TCC status), **Headless Remote Terminal** (PowerShell / Zsh / Bash), `.odrec` **Session Recording** with integrated timeline scrubber player (`0.5x`–`4x`), Wake-on-LAN (local LAN & peer-relayed), and post-session audit comments with CSV export.

---

## 7. Windows ↔ macOS Compatibility Matrix

| Capability | Windows Host | macOS Host | Cross-OS Notes |
| :--- | :--- | :--- | :--- |
| **Screen Capture** | Chromium WGC/DXGI (`desktopCapturer`) | ScreenCaptureKit / CoreGraphics | Requires macOS **Screen Recording** TCC permission |
| **Input Injection** | Persistent Win32 `SendInput` helper (`user32.dll`) | Swift `CGEventPost` helper (`opendesk-helper`) | macOS without **Accessibility** enters view-only mode |
| **Modifier Keys** | `Ctrl`, `Alt`, `Win`, `Backspace`, `Delete` | `⌃ Control`, `⌥ Option`, `⌘ Command`, `⌫ Delete` | `⌘ ↔ Win`, `⌥ ↔ Alt`, `⌃ ↔ Ctrl`, `⌫ ↔ Backspace` |
| **Special Keys / SAS** | `SendSAS` (`Ctrl+Alt+Del`) when running as `SYSTEM` | `Cmd+Tab`, `pmset` screen lock | `Ctrl+Alt+Del` is Windows-specific |
| **Remote Input Lock** | Win32 `BlockInput` (fail-safe auto-release) | Event tap / Privacy curtain | Requires elevated privileges on Windows |
| **Privacy Curtain** | Fullscreen opaque `setContentProtection(true)` overlay | Fullscreen opaque curtain overlay | Auto-restored on disconnect or crash |
| **Reboot / Safe Mode** | Standard restart + `bcdedit` Safe Mode w/ Networking | AppleScript restart | Safe Mode reboot is Windows-specific; FileVault cold boot requires pre-boot unlock or `fdesetup authrestart` |
| **Remote Printing** | User-mode PDF spool redirection | User-mode PDF spool redirection | Avoids unsigned kernel driver requirement |

---

## 8. Data Storage, Portable Mode & Recording Format

### Data Directory Locations
- **Windows (Installed):** `%APPDATA%\OpenDesk\`
- **macOS (Installed):** `~/Library/Application Support/OpenDesk/`
- **Linux:** `~/.config/opendesk/`
- **Portable Mode (`--portable`):** `./opendesk-data/`
- **Custom Override:** `--data-dir <path>`

### Stored Files
- `opendesk-store.json` (`0600` permissions, atomic write via `.tmp` rename): identity keys, TLS cert/key, settings, profiles, ACLs, TOFU trusted peers, Address Book, audit logs.
- `recordings/*.odrec`: compact session recordings storing a JSON header line followed by length-prefixed `(offsetMs, FrameHeader, compressedImageBytes)` records playable directly in the built-in **Recordings** tab.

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
- **macOS Daemons & Helper:** `deploy/macos/com.opendesk.daemon.plist` (`LaunchDaemon`), `com.opendesk.agent.plist` (`LaunchAgent` for `Aqua` + `LoginWindow`), `entitlements.mac.plist`, `opendesk-helper.swift`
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

# Run unit + live end-to-end TLS 1.3 / TOTP / file / tunnel / relay tests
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

# Package macOS arm64 + x64 .app ZIPs from Windows
npm run pack:mac:cross

# Package all Windows + macOS releases
npm run pack:all

# Package native macOS universal .dmg + .zip (when running on macOS)
npm run pack:mac
```

---

## 12. Troubleshooting

- **macOS says "OpenDesk.app is damaged" or Gatekeeper blocks launch:** Run `Install-OpenDesk-Mac.command` from the unzipped archive (or run `xattr -cr /Applications/OpenDesk.app && codesign --force --deep --sign - /Applications/OpenDesk.app` in Terminal).
- **Can see Mac screen from Windows, but clicks/typing don't register:** Grant **Accessibility** to `OpenDesk` in macOS **System Settings → Privacy & Security → Accessibility**, then quit and reopen OpenDesk.
- **Cannot connect over LAN / Tailscale (`Connection timed out`):** Ensure OpenDesk is running on the target machine and Windows Firewall allows inbound **TCP `47690`** on Private/Tailscale networks.
- **Tailscale peers show `Online` instead of `OpenDesk Ready`:** The peer is online on Tailscale, but OpenDesk is either not running yet on that device or its firewall is blocking TCP `47690`.
- **`Ctrl+Alt+Del` has no effect on Windows host:** Windows blocks synthetic Secure Attention Sequence from non-SYSTEM user processes; install the Windows Service via `deploy\windows\install-service.ps1`.
