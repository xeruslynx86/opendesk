# OpenDesk

Open-source, zero-vendor-server remote desktop built as a private, self-controlled replacement for AnyDesk on **Windows** and **macOS**.

Connect directly over **LAN**, **Tailscale / Headscale**, **WireGuard**, direct IP, or your own **self-hosted zero-trust relay**—with End-to-End **TLS 1.3**, optional E2E AES-256-GCM **UDP P2P hole punching**, mutual **Ed25519** cryptographic identity, offline **TOTP 2FA**, and granular per-session permissions.

---

## Downloads

Pre-built installers and in-app OTA bundles are available on the [Releases page](https://github.com/xeruslynx86/opendesk/releases/latest):

| Platform | Artifact | Notes |
| :--- | :--- | :--- |
| **Windows (Installer)** | `OpenDesk Setup 1.2.14.exe` | Per-machine NSIS installer (`Program Files`, elevated for UAC/input); registers `opendesk://`, `.opendesk`, `.odrec` |
| **Windows (Portable)** | `OpenDesk-1.2.14-Portable-x64.exe` | Zero-install standalone executable |
| **macOS (Apple Silicon)** | `OpenDesk-1.2.14-mac-arm64.zip` | M1 / M2 / M3 / M4 Macs |
| **macOS (Intel)** | `OpenDesk-1.2.14-mac-x64.zip` | Intel `x86_64` Macs |
| **In-App OTA Update** | `opendesk-ota-1.2.14.zip` + `.json` | Consumed automatically by OpenDesk's built-in 1-click updater |

> **macOS install:** Unzip and double-click `Install-OpenDesk-Mac.command` (or right-click → **Open** on first run). It installs `OpenDesk.app` to `/Applications`, clears download quarantine, compiles the native Swift CoreGraphics input helper if `swiftc` is present, applies an ad-hoc Apple Silicon signature, and launches OpenDesk.

---

## Quick Start: Mac ↔ Windows Across Any Network (Tailscale)

1. Run **Tailscale** (or self-hosted **Headscale**) and **OpenDesk** on both your Windows PC and Mac.
2. *(Optional for unattended access)* On the host machine, open **Settings → Permission Profiles → Unattended Access**, set a password, and save. Click **Tailscale-Only ACL** on the Dashboard to restrict incoming connections to `100.64.0.0/10`.
3. On the controlling machine, your peer automatically appears under **Tailscale / Tailnet Peers** with an **`OpenDesk Ready`** badge—click **Connect**, **Files**, or **Shell**.

---

## Key Capabilities

- **Zero Vendor Servers & Low-Latency Transport:** Direct TLS 1.3 (`TCP 47690`), automatic **E2E AES-256-GCM UDP P2P** side-channel with seamless TCP fallback, 4-lane priority framing (`Input > Audio > Video > Bulk`) with TCP bufferbloat capping, UDP LAN auto-discovery (`UDP 47692`), native **Tailscale / Headscale** discovery (including sandboxed Mac App Store Tailscale), and an optional self-hosted zero-trust relay (`relay/server.ts`).
- **End-to-End Security:** Ed25519 keypairs + deterministic 9-digit IDs, TOFU key pinning & Trusted Key passwordless auto-accept, OS Keychain / Windows DPAPI secret encryption (`SecretCipher`), interactive consent dialog with 13 live permission toggles, `scrypt`-hashed unattended profiles, offline RFC 6238 TOTP 2FA (built-in QR generator), File Manager root jail, and CIDR/wildcard/fingerprint ACLs.
- **Hardware Video, Adaptive Streaming & Single-Cursor UX:** WebCodecs hardware-accelerated **H.264 High**, **HEVC**, **AV1**, and **VP9** (plus dirty-rectangle WebP fallback), **network-adaptive Auto Bitrate / Auto FPS / Auto Codec** with congestion backoff and persistent Display settings, **single-cursor mode** (native Win32 system cursor blanking + 30 Hz live remote cursor shape sync), independent multi-monitor pop-out windows, smooth auto-hide session HUD, host auto-minimize, and scaling modes (`Original`, `Shrink`, `Stretch`, `Fullscreen`).
- **Smooth Remote Audio:** 96 kbps stereo Opus capture with a 600 ms hangover silence gate and a dedicated real-time **`AudioWorklet` adaptive jitter buffer** (click-free 5 ms fade ramps and gentle drift catch-up, isolated from main-thread video/UI work).
- **Cross-OS Input & Support Tools:** AnyDesk-style 1:1 key mapping (`Cmd → Win`, `Ctrl → Ctrl`) plus optional `Swap Cmd ↔ Ctrl`, self-healing modifier tracking, reliable TCP keyboard delivery, atomic virtual desktop switching, bidirectional text & image live clipboard sync, dual-pane File Manager + drag-and-drop (with recursive folders & resume), encrypted Forward/Reverse TCP tunnels, Remote Print (PDF), synchronized Whiteboard, E2E Chat, Headless PTY Terminal, System Info inspector, `.odrec` session recording + timeline player, Wake-on-LAN, autonomous dual-end diagnostic logging, and 1-click **in-app OTA updates**.

---

## Documentation

- **[DOCUMENTATION.md](DOCUMENTATION.md)** — Full technical reference covering architecture, ports & wire protocol, Windows ↔ macOS compatibility matrix, networking modes, security model, adaptive media & audio pipelines, data paths, CLI/URI flags, fleet deployment (GPO / MDM / `systemd`), building from source, and troubleshooting.
- **[SOLVED_ISSUES.md](SOLVED_ISSUES.md)** — Engineering log of root causes and fixes across Windows, macOS, networking, video/audio streaming, and packaging (`v1.0.0`–`v1.2.14`).

---

## Quick Build from Source

```bash
npm install
npm run typecheck
npm test
npm start
```
