# OpenDesk — Technical Documentation

**OpenDesk** is an open-source, zero-vendor-server, cross-platform remote desktop, remote support, and remote system administration application for **Windows** and **macOS**.

All session traffic (screen frames, audio, keyboard/mouse input, clipboard, file transfers, TCP tunnels, chat, whiteboard annotations, and headless shell I/O) is encrypted end-to-end with **TLS 1.2 / 1.3** and mutually authenticated via **Ed25519 asymmetric keypairs**—with no dependency on any third-party cloud or vendor relay.

---

## 1. Architecture Overview

OpenDesk enforces a strict layered architecture:

| Layer | Directory | Responsibility |
| :--- | :--- | :--- |
| **Domain Logic** | `src/domain/` | Pure, Electron/DOM-free modules: Ed25519 identity & pure-Node X.509 v3 cert builder (`crypto.ts`), offline QR SVG encoder (`qr.ts`), binary frame multiplexer (`protocol.ts`), 13-flag capability & ACL engine (`security.ts`), cross-OS keymap translation (`keymap.ts`), Wake-on-LAN (`wol.ts`), URI & CLI parsing (`uri.ts`), shared types (`types.ts`). |
| **Persistence** | `src/persistence/` | Workspace-scoped (`workspaceId`) atomic JSON data store (`store.ts`) for identity, settings, Permission Profiles, ACL rules, TOFU trusted peer keys, Address Book, and Audit Logs with CSV export. |
| **Network & Transport** | `src/transport/` | Direct TLS 1.3 server/client + HTTP CONNECT / SOCKS5 proxy + relay tunnel client (`tls-transport.ts`), UDP LAN peer discovery (`lan-discovery.ts`), Tailscale/Headscale Tailnet discovery (`tailscale-discovery.ts`), encrypted L4 Forward/Reverse TCP port forwarding (`tcp-tunnel.ts`), `.odrec` recording writer/reader (`recording.ts`), and full Host/Controller state machine (`session-manager.ts`). |
| **Platform Integrations** | `src/platform/` | Windows Win32 `SendInput`/`BlockInput`/`SendSAS`/Safe Mode/UAC bridge (`win32-bridge.ts`), macOS CoreGraphics `CGEvent`/TCC bridge (`macos-bridge.ts`), cross-platform hardware/OS diagnostics (`sysinfo.ts`), and Portable vs. Installed Service detection (`service-manager.ts`). |
| **Desktop Shell & UI** | `src/main/`, `src/renderer/` | Electron Main process (`main.ts`), context-isolated IPC preload (`preload.ts`), hidden capture worker (`capture.ts`) with dirty-rectangle delta encoding & loopback audio, and multi-tab desktop UI (`app.ts`, `session-view.ts`, `settings-view.ts`, `recordings-view.ts`). |
| **Optional Self-Hosted Relay** | `relay/server.ts` | Zero-dependency, zero-trust TCP rendezvous & opaque byte-forwarding server for NATted WAN devices without a VPN. |
| **Deployment Assets** | `deploy/` | Windows `NT AUTHORITY\SYSTEM` service scripts & GPO `.admx`/`.adml` templates; macOS `LaunchDaemon`/`LaunchAgent` plists, Swift input helper, entitlements, and MDM `.mobileconfig`; Linux `systemd` unit for `opendesk-relay`. |

---

## 2. Installation & First-Time Setup

### Windows
1. Run **`OpenDesk Setup 1.0.0.exe`** (NSIS installer — registers `opendesk://` URI protocol, `.opendesk` shortcut & `.odrec` recording associations, Start Menu and Desktop shortcuts) **or** run **`OpenDesk-1.0.0-Portable-x64.exe`** directly without installation.
2. When prompted by Windows Defender Firewall, allow inbound access on Private networks for:
   - **TCP `47690`** — Direct TLS 1.3 peer connections
   - **UDP `47692`** — LAN auto-discovery broadcasts
3. *(Optional — Unattended Boot/UAC/Ctrl+Alt+Del)* Run `deploy\windows\install-service.ps1` from an elevated PowerShell window to register `OpenDeskService` under `NT AUTHORITY\SYSTEM` and enable `SoftwareSASGeneration`.

### macOS (Apple Silicon & Intel)
1. Download **`OpenDesk-1.0.0-mac-arm64.zip`** (M1/M2/M3/M4 Macs) or **`OpenDesk-1.0.0-mac-x64.zip`** (Intel Macs) and unzip it.
2. Double-click **`Install-OpenDesk-Mac.command`** (or right-click → **Open** on first run). The installer script:
   - Copies `OpenDesk.app` to `/Applications/OpenDesk.app`
   - Clears the download quarantine attribute (`xattr -cr`)
   - Compiles the native Swift CoreGraphics helper (`deploy/macos/opendesk-helper.swift`) if `swiftc` is present
   - Applies an ad-hoc Apple Silicon code signature (`codesign --force --deep --sign -`)
   - Launches OpenDesk
3. **macOS Privacy Permissions (TCC):** To control your Mac remotely (incoming sessions), grant **Screen Recording**, **Accessibility** (required for synthetic mouse/keyboard injection; otherwise incoming sessions are view-only), and optionally **Full Disk Access** (for unattended File Manager access) under **System Settings → Privacy & Security**.

---

## 3. Networking Modes (LAN & Cross-Network)

OpenDesk supports four zero-vendor networking models:

### 3.1 Same-Network LAN Discovery
Devices on the same local subnet broadcast presence over **UDP `47692`** and appear automatically in **Discovered on LAN**. Traffic stays 100% inside the LAN over direct **TCP `47690`**.

### 3.2 Tailscale / Headscale (Recommended for Cross-Network Mac ↔ Windows)
OpenDesk natively reads the local Tailscale daemon (`tailscale status --json`, zero API keys required) every 15 seconds:
- Displays your Tailscale IP (`100.x.y.z`) in the top bar and Identity card.
- Lists all Tailnet peers under **Tailscale / Tailnet Peers** and actively probes port `47690` so machines currently running OpenDesk appear at the top with an **`OpenDesk Ready`** badge.
- Click **`Tailscale-Only ACL`** on the Dashboard to enable ACL enforcement with an Allow rule for `100.64.0.0/10` so only Tailnet devices can initiate handshakes.

### 3.3 Self-Hosted Zero-Trust Relay (`opendesk-relay`)
For connecting across NAT/CGNAT without a mesh VPN using 9-digit OpenDesk IDs or `device@namespace` aliases:
1. Build and run `dist/relay/server.js` on your Linux VPS (or install `deploy/relay/opendesk-relay.service`):
   ```bash
   OPENDESK_RELAY_HOST=0.0.0.0 OPENDESK_RELAY_PORT=47691 OPENDESK_RELAY_SECRET="your-secret" node dist/relay/server.js
   ```
2. Configure the relay host, port, and secret under **Settings → General & Network → Optional Self-Hosted Zero-Trust Relay** on both endpoints.
3. Once paired, the relay blindly forwards raw TCP bytes while both endpoints perform **End-to-End TLS 1.3 + Ed25519 mutual authentication** through the tunnel—the relay never sees plaintext session traffic.

### 3.4 Direct Public IP / Proxy
Direct connections work with any reachable `IP:port`, IPv6 `[addr]:port`, or DDNS hostname, with optional **HTTP CONNECT** or **SOCKS5** (authenticated) outbound proxy configuration in Settings.

---

## 4. Security, Cryptography & Access Governance

- **Identity & Transport:** First launch generates an Ed25519 keypair, deterministically derives a 9-digit numeric ID from the SPKI SHA-256 hash, computes the colon-separated SHA-256 fingerprint, and generates a self-signed RSA-2048 X.509 v3 TLS certificate using Node's native `crypto` module.
- **Mutual Challenge-Response:** Both client and host sign fresh 32-byte random nonces with their Ed25519 private keys during the handshake, preventing MITM or ID spoofing even when using self-signed TLS certs or a relay.
- **TOFU Key Pinning (`Settings → Trusted Keys`):** Verified peer fingerprints are pinned locally; enabling **Reject unknown keys automatically** restricts access strictly to pre-trusted keys.
- **Permission Profiles & Unattended Access (`Settings → Permission Profiles`):** Built-in (*Default*, *Full Access*, *Screen Sharing*, *Unattended Access*) and custom profiles each configure 13 granular capability flags (`hearAudio`, `controlInput`, `accessClipboard`, `useFileManager`, `lockRemoteInput`, `triggerRestart`, `useWhiteboard`, `createTcpTunnels`, `enablePrivacyMode`, `recordSession`, `showOperatorCursor`, `querySysInfo`, `useRemotePrint`) plus independent `scrypt`-salted unattended passwords.
- **Offline Two-Factor Authentication (`Settings → Two-Factor Auth`):** Pure RFC 6238 TOTP with locally rendered QR SVG (compatible with Aegis, Bitwarden, Google Authenticator, Apple Passwords).
- **Access Control Lists (`Settings → Access Control`):** Allow/Deny rules evaluated prior to session negotiation by exact ID, wildcard alias (`*@it-ops`), Ed25519 fingerprint prefix, or IP/CIDR (`100.64.0.0/10`). Explicit Deny takes precedence over Allow.
- **Fail-Safe Post-Session Hardening:** Dropping a session automatically disables Privacy Curtain, releases Remote Input Lock (`BlockInput(false)`), kills remote shell processes, closes TCP tunnels, flushes session recordings, and optionally triggers OS screen lock (`Lock Remote Account on Disconnect`).

---

## 5. Session Capabilities & Tooling

- **Display & Codec:** Multi-monitor tabs, individual monitor popout windows, `Original (1:1)` / `Shrink` / `Stretch` / `Fullscreen` scaling, `Best` / `Balanced` / `Fast` quality presets, grayscale mode, dirty-rectangle WebP/PNG tile streaming, 1-click PNG screenshots, and active session border indicator.
- **Input & Cross-OS Mapping:** Dual keyboard modes (**Translate** Unicode layout mapping vs. **1:1 Physical Scancode**), Windows ↔ macOS modifier mapping, special key actions (`Ctrl+Alt+Del`, `Alt+Tab`, `Win/Cmd`, `PrintScreen`, `Task Manager`, `Lock Screen`, `UAC Elevation`, `Restart`, `Safe Mode with Networking`), **Switch Sides** (live role reversal), **Remote Input Lock**, and **Privacy Mode (Screen Curtain)**.
- **File Manager & Clipboard:** Dual-pane local ↔ remote browser (available inside a session drawer or standalone zero-video **File Transfer Mode**), recursive directory navigation, create/rename/delete, drag-and-drop onto the remote canvas, and bidirectional clipboard sync.
- **Audio, Print & Tunneling:** System loopback audio streaming with mute toggle, user-mode **Remote Print (PDF)** redirection (`auto` / `prompt` / `save-pdf` / `dismiss`), and encrypted L4 **Forward** and **Reverse** TCP port forwarding.
- **Collaboration & Diagnostics:** Real-time E2E text chat, synchronized vector **Whiteboard** overlay (pen, arrow, line, rectangle, color, undo, clear), **Remote System Info** panel, **Headless Remote Terminal** (PowerShell / Zsh / Bash), `.odrec` **Session Recording** with integrated timeline scrubber player, Wake-on-LAN, and post-session audit notes with CSV export.

---

## 6. CLI & URI Reference

### URI Scheme & Shortcut Files
- `opendesk://100.88.10.5:47690`
- `opendesk://192.168.1.50?mode=file-transfer`
- `opendesk:482910345` *(via configured self-hosted relay)*
- `.opendesk` JSON shortcut files exported from any Address Book entry

### CLI Flags
```powershell
# Query local identity without launching GUI
OpenDesk.exe --get-id
OpenDesk.exe --get-alias
OpenDesk.exe --get-fingerprint
OpenDesk.exe --get-status

# Set unattended password securely via stdin (no shell history exposure)
"my-strong-password" | OpenDesk.exe --set-password --profile unattended

# Launch in portable mode or headless service mode
OpenDesk.exe --portable
OpenDesk.exe --service

# Direct connection scripting
OpenDesk.exe --connect 100.88.10.5:47690 --fullscreen
OpenDesk.exe --connect 192.168.1.50 --file-transfer
OpenDesk.exe --connect 10.8.0.5 --tunnel L:8080:127.0.0.1:80
```

---

## 7. Building, Testing & Packaging from Source

### Prerequisites
- **Node.js** 20+ (tested on Node 26.13 / npm 11.20)
- **Python 3.10+** (used by the cross-platform macOS `.app` zip packager on Windows)

### Commands
```powershell
# Install dependencies
npm install

# Typecheck all 3 TypeScript targets (main, renderer, relay)
npm run typecheck

# Run unit + live end-to-end TLS 1.3 / TOTP / file / tunnel / relay tests
npm test

# Build icons, main process, renderer esbuild bundles, and relay server
npm run build

# Run locally in dev mode
npm start

# Package Windows NSIS installer + Portable .exe
npm run pack:win

# Package macOS arm64 + x64 .app ZIPs from Windows
npm run pack:mac:cross

# Package all Windows + macOS releases
npm run pack:all

# Package native macOS universal .dmg + .zip (when running on macOS)
npm run pack:mac
```
