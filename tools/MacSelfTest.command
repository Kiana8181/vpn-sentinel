#!/bin/bash
# Double-click: runs the Mac self-test and writes selftest-output.txt next to the project.
cd "$(dirname "$0")/.." || exit 1
PY=""
for c in /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3)"; do
  [ -x "$c" ] || continue
  if [ "$c" = "/usr/bin/python3" ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then continue; fi
  PY="$c"; break
done
if [ -z "$PY" ]; then echo "No usable python3 (install Command Line Tools: xcode-select --install)" | tee selftest-output.txt; exit 1; fi
"$PY" tools/mac_selftest.py 2>&1 | tee selftest-console.txt
echo; echo "Done. You can close this window."
