#!/bin/bash
# ./run.sh            start VPN Sentinel and open its window (stays in this Terminal; Control-C quits)
# ./run.sh stop       quit a running copy
# ./run.sh open       bring back the window of a running copy
# ./run.sh doctor     read-only self check, handy for bug reports
# ./run.sh demo       try the interface with a pretend Mac (nothing real is touched)
exec /bin/bash "$(cd "$(dirname "$0")" && pwd)/bin/launch.sh" "${@:-foreground}"
