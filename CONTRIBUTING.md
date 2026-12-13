# Contributing

Thanks for helping. A few ground rules keep the project small and trustworthy:

- **Standard library only.** No pip packages, no build step. The UI is one HTML file.
- **No root, no background services.** No `sudo`, no launch daemons or login items.
- **Never guess "down".** If a signal cannot be read, treat it as unknown.

## Setup and tests

```sh
git clone https://github.com/Kiana8181/vpn-sentinel.git
cd vpn-sentinel
python3 -m unittest discover -s tests -t .
./run.sh demo        # pretend Mac: safe to click everything
```

Architecture: `sentinel/vpn.py` (pure logic), `sentinel/system.py` (the only module that talks to macOS), `sentinel/fake.py` (pretend Mac for tests and demo), `sentinel/engine.py` (state machine), `sentinel/server.py` (local API), `sentinel/ui/index.html` (interface).

## Testing on a real Mac

Double-click `tools/MacSelfTest.command`. It exercises the macOS-only parts and only ever closes a dummy app it creates itself. It writes `selftest-output.txt` (not committed). Check it for your public IP or app names before pasting it anywhere.

## Pull requests

Keep changes focused, add or update a test where logic changes, and describe what you tried on a real Mac. Reports about other VPN clients (what interface they use, what their CLI prints) are especially valuable.
