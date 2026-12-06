# OpenDesk

Open-source, zero-vendor-server remote desktop built as a private, self-controlled replacement for AnyDesk on **Windows** and **macOS**.

Connect directly over **LAN**, **Tailscale / Headscale**, **WireGuard**, direct IP, or your own **self-hosted zero-trust relay**—with End-to-End **TLS 1.3**, mutual **Ed25519** cryptographic identity, offline **TOTP 2FA**, and granular per-session permissions.

---

## Downloads

Pre-built installers are available on the [Releases page](https://github.com/xeruslynx86/opendesk/releases/latest):

- **Windows:** `OpenDesk Setup 1.0.0.exe` (NSIS installer) or `OpenDesk-1.0.0-Portable-x64.exe` (portable)
- **macOS (Apple Silicon — M1/M2/M3/M4):** `OpenDesk-1.0.0-mac-arm64.zip`
- **macOS (Intel):** `OpenDesk-1.0.0-mac-x64.zip`

> On macOS, unzip and double-click `Install-OpenDesk-Mac.command` to install to `/Applications`, clear quarantine, compile the native CoreGraphics helper, and sign for Apple Silicon.

---

## Key Capabilities

- **Zero Vendor Servers:** Direct IP, UDP LAN auto-discovery, native **Tailscale / Headscale** peer discovery (`OpenDesk Ready` status + 1-click Tailscale-Only ACL), and an optional self-hosted zero-trust relay (`relay/server.ts`).
- **End-to-End Security:** TLS 1.2/1.3 transport, Ed25519 keypairs + deterministic 9-digit IDs, TOFU key pinning, interactive consent dialog with 13 live permission toggles, `scrypt`-hashed unattended profiles, offline RFC 6238 TOTP 2FA (built-in QR generator), and CIDR/wildcard/fingerprint ACLs.
- **Remote Desktop & Cross-OS Controls:** Multi-monitor switcher + monitor popout windows, dirty-rectangle adaptive codec, scaling modes (`Original`, `Shrink`, `Stretch`, `Fullscreen`), Windows ↔ macOS keyboard translation (`Translate` & `1:1 Scancode`), `Ctrl+Alt+Del` (`SendSAS`), Switch Sides, Remote Input Lock, Privacy Curtain, and PNG screenshots.
- **Files, Audio, Tunneling & Support Tools:** Standalone or in-session dual-pane File Manager + drag-and-drop, clipboard sync, loopback audio streaming, encrypted Forward/Reverse TCP port forwarding, Remote Print (PDF), synchronized Whiteboard, E2E Chat, Headless Remote Terminal, System Info inspector, `.odrec` session recording + timeline player, and Wake-on-LAN.

---

## Documentation

- [Technical Documentation](DOCUMENTATION.md) — Architecture, installation, networking modes, security model, CLI/URI reference, and build instructions.

## Quick Build from Source

```bash
npm install
npm test
npm start
```
