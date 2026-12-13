#!/bin/bash
# VPN Sentinel launcher. Used by run.sh, Run.command and the installed .app.
# Usage: launch.sh [foreground|background|open|stop|doctor|demo]
# It only starts the app you asked for. It never installs software, never uses sudo, never registers anything to start at login.

ROOT="${SENTINEL_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
MODE="${1:-foreground}"
SUPPORT="$HOME/Library/Application Support/VPN Sentinel"
LOG="$SUPPORT/sentinel.log"
mkdir -p "$SUPPORT"

say_dialog() {
  /usr/bin/osascript -e "display dialog \"$1\" with title \"VPN Sentinel\" buttons {\"OK\"} default button 1 with icon caution" >/dev/null 2>&1 || true
}

find_python() {
  local c
  for c in /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null)"; do
    [ -n "$c" ] && [ -x "$c" ] || continue
    # /usr/bin/python3 is only a stub that offers to install developer tools unless they are already installed.
    if [ "$c" = "/usr/bin/python3" ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
      continue
    fi
    if "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
      echo "$c"
      return 0
    fi
  done
  return 1
}

PY="$(find_python)" || {
  msg="VPN Sentinel needs Python 3, which comes with Apple's Command Line Tools. Nothing was installed for you. To get it, open Terminal and run:  xcode-select --install"
  echo "$msg" >&2
  say_dialog "$msg"
  exit 1
}

export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1

case "$MODE" in
  foreground)
    echo "VPN Sentinel is starting. Keep this window open while you use it."
    echo "Quit with the Quit button in the app, or press Control-C here."
    echo
    exec "$PY" -m sentinel serve
    ;;
  background)
    # Used by the installed app: start detached; the program quits by itself shortly after the window closes
    # unless guarding is on. If it is already running, this just brings its window back.
    nohup "$PY" -m sentinel serve --idle-exit 90 >>"$LOG" 2>&1 &
    disown 2>/dev/null || true
    ;;
  demo)
    echo "Demo mode: a pretend Mac. Nothing real is read, closed or changed."
    exec "$PY" -m sentinel serve --demo
    ;;
  open|stop|doctor)
    exec "$PY" -m sentinel "$MODE"
    ;;
  *)
    echo "Usage: launch.sh [foreground|background|open|stop|doctor|demo]" >&2
    exit 2
    ;;
esac
