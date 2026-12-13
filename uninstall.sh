#!/bin/bash
# Removes the app made by install.sh. Add --purge to also delete your saved settings.
set -euo pipefail
APP="$HOME/Applications/VPN Sentinel.app"
BUNDLE_ID="dev.local.vpn-sentinel"

/bin/bash "$(cd "$(dirname "$0")" && pwd)/bin/launch.sh" stop >/dev/null 2>&1 || true

if [ -e "$APP" ]; then
  existing="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist" 2>/dev/null || true)"
  if [ "$existing" = "$BUNDLE_ID" ]; then
    rm -rf "$APP"
    echo "Removed $APP"
  else
    echo "$APP is not VPN Sentinel. Left alone." >&2
  fi
else
  echo "The app was not installed."
fi

if [ "${1:-}" = "--purge" ]; then
  rm -rf "$HOME/Library/Application Support/VPN Sentinel"
  echo "Removed saved settings."
fi
echo "Nothing else was installed, so there is nothing else to undo."
