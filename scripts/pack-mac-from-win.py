import json
import os
import plistlib
import sys
import time
import zipfile

APP_NAME = "OpenDesk"
BUNDLE_ID = "org.opendesk.desktop"

with open(os.path.join(os.path.dirname(__file__), "..", "package.json"), "r", encoding="utf-8") as _pkg_f:
    VERSION = json.load(_pkg_f).get("version", "1.2.1")

HELPER_MAP = [
    ("Electron Helper (Renderer).app", "OpenDesk Helper (Renderer).app", "Electron Helper (Renderer)", "OpenDesk Helper (Renderer)", f"{BUNDLE_ID}.helper.Renderer"),
    ("Electron Helper (GPU).app", "OpenDesk Helper (GPU).app", "Electron Helper (GPU)", "OpenDesk Helper (GPU)", f"{BUNDLE_ID}.helper.GPU"),
    ("Electron Helper (Plugin).app", "OpenDesk Helper (Plugin).app", "Electron Helper (Plugin)", "OpenDesk Helper (Plugin)", f"{BUNDLE_ID}.helper.Plugin"),
    ("Electron Helper.app", "OpenDesk Helper.app", "Electron Helper", "OpenDesk Helper", f"{BUNDLE_ID}.helper"),
]

INSTALLER_SCRIPT = """#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_APP="$SCRIPT_DIR/OpenDesk.app"
DEST_APP="/Applications/OpenDesk.app"

if [ ! -d "$SRC_APP" ]; then
  echo "Error: OpenDesk.app not found next to this installer script."
  exit 1
fi

echo "==> Closing any running OpenDesk instance ..."
pkill -x "OpenDesk" 2>/dev/null || true
sleep 0.5

echo "==> Installing OpenDesk (native Apple Silicon arm64) to /Applications/OpenDesk.app ..."
rm -rf "$DEST_APP"
ditto "$SRC_APP" "$DEST_APP"

echo "==> Clearing macOS download quarantine attribute ..."
xattr -cr "$DEST_APP" || true

HELPER_SRC="$DEST_APP/Contents/Resources/deploy/macos/opendesk-helper.swift"
HELPER_BIN="$DEST_APP/Contents/Resources/deploy/macos/opendesk-helper"
if command -v swiftc >/dev/null 2>&1 && [ -f "$HELPER_SRC" ]; then
  echo "==> Compiling native macOS CoreGraphics input helper ..."
  if [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then
    /usr/bin/arch -arm64 swiftc -O -target arm64-apple-macos12 "$HELPER_SRC" -o "$HELPER_BIN" && chmod +x "$HELPER_BIN" || true
  else
    swiftc -O -target x86_64-apple-macos12 "$HELPER_SRC" -o "$HELPER_BIN" && chmod +x "$HELPER_BIN" || true
  fi
fi

echo "==> Applying ad-hoc code signature (required on Apple Silicon) ..."
codesign --force --deep --sign - "$DEST_APP"

echo "==> Launching OpenDesk ..."
open "$DEST_APP"
echo ""
echo "Installed! Future OpenDesk updates can be applied directly inside the app without reinstalling."
"""


def make_zip_info(arcname: str, mode: int = 0o100644) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(arcname, date_time=time.localtime(time.time())[:6])
    zi.create_system = 3  # Unix
    zi.external_attr = mode << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    return zi


def patch_main_plist(raw: bytes, arch: str) -> bytes:
    pl = plistlib.loads(raw)
    pl["CFBundleName"] = APP_NAME
    pl["CFBundleDisplayName"] = APP_NAME
    pl["CFBundleExecutable"] = APP_NAME
    pl["CFBundleIdentifier"] = BUNDLE_ID
    pl["CFBundleIconFile"] = "icon.icns"
    pl["CFBundleShortVersionString"] = VERSION
    pl["CFBundleVersion"] = VERSION
    pl["LSMinimumSystemVersion"] = "12.0"
    pl["LSArchitecturePriority"] = ["arm64"] if arch == "arm64" else ["x86_64", "arm64"]
    pl["LSRequiresNativeExecution"] = True if arch == "arm64" else False
    pl["LSApplicationCategoryType"] = "public.app-category.utilities"
    pl["NSHighResolutionCapable"] = True
    pl["NSHumanReadableCopyright"] = "Copyright (c) 2026 OpenDesk Contributors"
    pl["NSLocalNetworkUsageDescription"] = (
        "OpenDesk discovers peers on your local LAN and Tailscale Tailnet and connects directly over TLS 1.3."
    )
    pl["NSAppleEventsUsageDescription"] = (
        "OpenDesk uses Apple Events when authorized for remote system actions."
    )
    pl["CFBundleURLTypes"] = [
        {
            "CFBundleTypeRole": "Viewer",
            "CFBundleURLName": "OpenDesk Remote Protocol",
            "CFBundleURLSchemes": ["opendesk"],
        }
    ]
    pl["CFBundleDocumentTypes"] = [
        {
            "CFBundleTypeName": "OpenDesk Connection Shortcut",
            "CFBundleTypeRole": "Viewer",
            "CFBundleTypeExtensions": ["opendesk"],
        },
        {
            "CFBundleTypeName": "OpenDesk Session Recording",
            "CFBundleTypeRole": "Viewer",
            "CFBundleTypeExtensions": ["odrec"],
        },
    ]
    return plistlib.dumps(pl, fmt=plistlib.FMT_XML)


def patch_helper_plist(raw: bytes, new_exec: str, new_bundle_id: str) -> bytes:
    pl = plistlib.loads(raw)
    pl["CFBundleName"] = new_exec
    pl["CFBundleDisplayName"] = new_exec
    pl["CFBundleExecutable"] = new_exec
    pl["CFBundleIdentifier"] = new_bundle_id
    return plistlib.dumps(pl, fmt=plistlib.FMT_XML)


def rewrite_entry_path(name: str):
    if not name.startswith("Electron.app/"):
        return None, None
    rel = name[len("Electron.app/"):]
    if rel in ("Contents/Resources/default_app.asar", "Contents/Resources/electron.icns"):
        return None, None
    if rel == "Contents/MacOS/Electron":
        return f"{APP_NAME}.app/Contents/MacOS/{APP_NAME}", ("main_bin", None)
    if rel == "Contents/Info.plist":
        return f"{APP_NAME}.app/Contents/Info.plist", ("main_plist", None)

    for old_app, new_app, old_exec, new_exec, new_bid in HELPER_MAP:
        prefix = f"Contents/Frameworks/{old_app}/"
        if rel == f"Contents/Frameworks/{old_app}" or rel == prefix:
            return f"{APP_NAME}.app/Contents/Frameworks/{new_app}/", None
        if rel.startswith(prefix):
            sub = rel[len(prefix):]
            if sub == f"Contents/MacOS/{old_exec}":
                return f"{APP_NAME}.app/Contents/Frameworks/{new_app}/Contents/MacOS/{new_exec}", None
            if sub == "Contents/Info.plist":
                return (
                    f"{APP_NAME}.app/Contents/Frameworks/{new_app}/Contents/Info.plist",
                    ("helper_plist", (new_exec, new_bid)),
                )
            return f"{APP_NAME}.app/Contents/Frameworks/{new_app}/{sub}", None

    return f"{APP_NAME}.app/{rel}", None


def build_mac_zip(electron_zip: str, asar_path: str, icon_icns: str, icon_png: str, deploy_dir: str, out_zip: str, arch: str = "arm64"):
    os.makedirs(os.path.dirname(out_zip), exist_ok=True)
    with zipfile.ZipFile(electron_zip, "r") as zin, zipfile.ZipFile(
        out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as zout:
        for info in zin.infolist():
            new_name, tag = rewrite_entry_path(info.filename)
            if not new_name:
                continue

            data = zin.read(info.filename)
            if tag and tag[0] == "main_plist":
                data = patch_main_plist(data, arch)
            elif tag and tag[0] == "helper_plist":
                new_exec, new_bid = tag[1]
                data = patch_helper_plist(data, new_exec, new_bid)

            new_info = zipfile.ZipInfo(new_name, date_time=info.date_time)
            new_info.create_system = info.create_system
            new_info.external_attr = info.external_attr
            new_info.flag_bits = info.flag_bits
            is_symlink = ((info.external_attr >> 16) & 0o170000) == 0o120000
            new_info.compress_type = zipfile.ZIP_STORED if is_symlink or new_name.endswith("/") else zipfile.ZIP_DEFLATED
            zout.writestr(new_info, data)

        # Inject app.asar, icon.icns, icon.png
        with open(asar_path, "rb") as f:
            zout.writestr(make_zip_info(f"{APP_NAME}.app/Contents/Resources/app.asar", 0o100644), f.read())
        with open(icon_icns, "rb") as f:
            zout.writestr(make_zip_info(f"{APP_NAME}.app/Contents/Resources/icon.icns", 0o100644), f.read())
        with open(icon_png, "rb") as f:
            zout.writestr(make_zip_info(f"{APP_NAME}.app/Contents/Resources/icon.png", 0o100644), f.read())

        # Inject deploy/ resources
        for root, _, files in os.walk(deploy_dir):
            for fname in files:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, deploy_dir).replace("\\", "/")
                mode = 0o100755 if fname.endswith((".sh", ".command", ".swift")) else 0o100644
                with open(full, "rb") as f:
                    zout.writestr(make_zip_info(f"{APP_NAME}.app/Contents/Resources/deploy/{rel}", mode), f.read())

        # Inject double-clickable macOS installer helper alongside OpenDesk.app
        zout.writestr(
            make_zip_info("Install-OpenDesk-Mac.command", 0o100755),
            INSTALLER_SCRIPT.replace("\r\n", "\n").encode("utf-8"),
        )


if __name__ == "__main__":
    if len(sys.argv) not in (7, 8):
        print("Usage: pack-mac-from-win.py <electron_zip> <app_asar> <icon_icns> <icon_png> <deploy_dir> <out_zip> [arch]")
        sys.exit(1)
    target_arch = sys.argv[7] if len(sys.argv) == 8 else "arm64"
    build_mac_zip(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], target_arch)
    print(f"[pack-mac] Built {sys.argv[6]} ({target_arch})")
