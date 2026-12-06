# OpenDesk

Open-source, zero-vendor-server remote desktop built as a private, self-controlled replacement for AnyDesk on **Windows** and **macOS**.

Connect directly over **LAN**, **Tailscale / Headscale**, **WireGuard**, direct IP, or your own **self-hosted zero-trust relay**—with End-to-End **TLS 1.3**, mutual **Ed25519** cryptographic identity, offline **TOTP 2FA**, and granular per-session permissions.

---

## Downloads

Pre-built installers are available on the [Releases page](https://github.com/xeruslynx86/opendesk/releases/latest):

| Platform | Artifact | Notes |
| :--- | :--- | :--- |
| **Windows (Installer)** | `OpenDesk Setup 1.0.0.exe` | NSIS installer; registers `opendesk://`, `.opendesk`, `.odrec` |
| **Windows (Portable)** | `OpenDesk-1.0.0-Portable-x64.exe` | Zero-install standalone executable |
| **macOS (Apple Silicon)** | `OpenDesk-1.0.0-mac-arm64.zip` | M1 / M2 / M3 / M4 Macs |
| **macOS (Intel)** | `OpenDesk-1.0.0-mac-x64.zip` | Intel `x86_64` Macs |

> **macOS install:** Unzip and double-click `Install-OpenDesk-Mac.command` (or right-click → **Open** on first run). It installs `OpenDesk.app` to `/Applications`, clears download quarantine, compiles the native Swift CoreGraphics input helper if `swiftc` is present, applies an ad-hoc Apple Silicon signature, and launches OpenDesk.

---

## Quick Start: Mac ↔ Windows Across Any Network (Tailscale)

1. Run **Tailscale** (or self-hosted **Headscale**) and **OpenDesk** on both your Windows PC and Mac.
2. *(Optional for unattended access)* On the host machine, open **Settings → Permission Profiles → Unattended Access**, set a password, and save. Click **Tailscale-Only ACL** on the Dashboard to restrict incoming connections to `100.64.0.0/10`.
3. On the controlling machine, your peer automatically appears under **Tailscale / Tailnet Peers** with an **`OpenDesk Ready`** badge—click **Connect**, **Files**, or **Shell**.

---

## Key Capabilities

- **Zero Vendor Servers:** Direct IP, UDP LAN auto-discovery (`UDP 47692`), native **Tailscale / Headscale** discovery (`OpenDesk Ready` probing + 1-click Tailscale-Only ACL), and an optional self-hosted zero-trust relay (`relay/server.ts`).
- **End-to-End Security:** TLS 1.2/1.3 transport (`TCP 47690`), Ed25519 keypairs + deterministic 9-digit IDs, TOFU key pinning, interactive consent dialog with 13 live permission toggles, `scrypt`-hashed unattended profiles, offline RFC 6238 TOTP 2FA (built-in QR generator), and CIDR/wildcard/fingerprint ACLs.
- **Remote Desktop & Cross-OS Controls:** Multi-monitor tabs + monitor popout windows, dirty-rectangle adaptive codec, scaling modes (`Original`, `Shrink`, `Stretch`, `Fullscreen`), Windows ↔ macOS keyboard translation (`Translate` & `1:1 Scancode`), `Ctrl+Alt+Del` (`SendSAS`), Switch Sides, Remote Input Lock, Privacy Curtain, and PNG screenshots.
- **Files, Audio, Tunneling & Support Tools:** Standalone or in-session dual-pane File Manager + drag-and-drop, clipboard sync, loopback audio streaming, encrypted Forward/Reverse TCP port forwarding, Remote Print (PDF), synchronized Whiteboard, E2E Chat, Headless Remote Terminal, System Info inspector, `.odrec` session recording + timeline player, and Wake-on-LAN.

---

## Documentation

- **[DOCUMENTATION.md](DOCUMENTATION.md)** — Full technical reference covering architecture, ports & wire protocol, Windows ↔ macOS compatibility matrix, networking modes, security model, data paths, CLI/URI flags, fleet deployment (GPO / MDM / `systemd`), building from source, and troubleshooting.

---

## Quick Build from Source

```bash
npm install
npm test
npm start
```
