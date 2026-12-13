#!/bin/bash
# Double-click in Finder. Opens Terminal, starts VPN Sentinel, and shows its window.
cd "$(dirname "$0")" || exit 1
exec /bin/bash bin/launch.sh foreground
