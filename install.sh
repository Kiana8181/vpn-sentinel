#!/bin/bash
# Optional. Builds a normal app, "VPN Sentinel", in ~/Applications so you can start it from Spotlight or the Dock.
# No sudo. No login item. No background service. Nothing runs until you open the app.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP="$HOME/Applications/VPN Sentinel.app"
BUNDLE_ID="dev.local.vpn-sentinel"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/sentinel/__init__.py")"

if [ -e "$APP" ]; then
  existing="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist" 2>/dev/null || true)"
  if [ "$existing" != "$BUNDLE_ID" ]; then
    echo "Something else already lives at $APP. Not touching it." >&2
    exit 1
  fi
  rm -rf "$APP"
fi

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"
cp -R "$ROOT/sentinel" "$APP/Contents/Resources/sentinel"
find "$APP/Contents/Resources/sentinel" -name "__pycache__" -type d -prune -exec rm -rf {} +
cp "$ROOT/bin/launch.sh" "$APP/Contents/Resources/bin/launch.sh"
[ -f "$ROOT/assets/AppIcon.icns" ] && cp "$ROOT/assets/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>VPN Sentinel</string>
  <key>CFBundleDisplayName</key><string>VPN Sentinel</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleExecutable</key><string>VPNSentinel</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

cat > "$APP/Contents/MacOS/VPNSentinel" <<'LAUNCHER'
#!/bin/bash
RES="$(cd "$(dirname "$0")/../Resources" && pwd)"
SENTINEL_ROOT="$RES" exec /bin/bash "$RES/bin/launch.sh" background
LAUNCHER
chmod 755 "$APP/Contents/MacOS/VPNSentinel" "$APP/Contents/Resources/bin/launch.sh"
xattr -cr "$APP" 2>/dev/null || true   # no quarantine flag on a bundle you built yourself
touch "$APP"

echo "Installed: $APP"
echo "Open it from Spotlight (type: VPN Sentinel) or Finder > Home > Applications."
echo "It never starts by itself. To remove it later: ./uninstall.sh"
