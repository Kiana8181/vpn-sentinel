<p align="center">
  <img src="assets/icon-1024.png" width="112" alt="VPN Sentinel icon">
</p>

<h1 align="center">VPN Sentinel</h1>

<p align="center">
  <b>Close the apps you choose the moment your VPN drops.</b><br>
  A small Mac app with a real window. You start it, you stop it, and it never runs behind your back.
</p>

<p align="center">
  <a href="https://github.com/Kiana8181/vpn-sentinel/actions/workflows/ci.yml"><img src="https://github.com/Kiana8181/vpn-sentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/macOS-11%2B-black?logo=apple" alt="macOS 11+">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen" alt="No dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <img src="docs/dashboard-dark.png" width="860" alt="VPN Sentinel dashboard">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#use-it">Use it</a> ·
  <a href="#how-it-knows-the-vpn-dropped">How it works</a> ·
  <a href="#safety">Safety</a> ·
  <a href="#faq">FAQ</a>
</p>

## Why

A VPN protects you only while it is connected. When it silently drops (flaky Wi-Fi, a server restart, waking from sleep), the apps you wanted behind the tunnel keep talking over your real connection. VPN Sentinel watches the connection and, when the VPN goes down, quits exactly the apps you picked.

It was built and tested with **Windscribe**, and works with any VPN that creates a tunnel interface (WireGuard, OpenVPN, IKEv2, Mullvad, ProtonVPN, NordVPN, a corporate client...). It is inspired by AgentNet, a Windows tool with the same purpose, but is a new, Mac-only program.

> **Not a firewall.** VPN Sentinel *reacts* to a drop by quitting apps; it does not block traffic. For zero leak, also turn on your VPN's own kill switch (see [Good to know](#good-to-know)). Use both.

**What makes it different from "a script that kills apps":**

- **You are in control.** It only guards while you press **Start guarding**. Quit it and nothing is left running. There is no login item, no launch daemon, no helper tool.
- **No admin rights.** It runs as you. It never uses `sudo`, and never touches your firewall, DNS, IPv6 or any system setting.
- **A proper interface** to choose the apps, tune the rules, see what it sees, and review what it did.
- **Careful by design.** It only closes your own, chosen apps. It will not close system processes, your VPN, or the window it is running in. It never assumes "down" when it cannot tell.

## Install

You need a Mac on **macOS 11 or newer** with **Python 3.9+**. Python ships with Apple's Command Line Tools: if you do not have it, run `xcode-select --install`. There are no packages to install and no build step.

```sh
git clone https://github.com/Kiana8181/vpn-sentinel.git
cd vpn-sentinel
```

Then pick one:

**Run it from the folder (nothing is installed)**

```sh
./run.sh
```

or double-click **`Run.command`** in Finder.

**Install it as a normal app (optional)**

```sh
./install.sh
```

This builds `~/Applications/VPN Sentinel.app` (no sudo). Open it from Spotlight or the Dock like any other app. It does not start at login. Remove it with `./uninstall.sh` (add `--purge` to also delete your settings).

**No git?** Click **Code → Download ZIP** on GitHub, unzip it, and open the folder in Terminal. The ZIP loses the executable bit, so run `chmod +x *.sh *.command bin/launch.sh` once (and the `xattr` line below).

> **If macOS says the file cannot be opened** (typical after downloading a ZIP instead of cloning): run `chmod +x *.sh *.command bin/launch.sh` and `xattr -dr com.apple.quarantine .` once in the folder, or right-click `Run.command` → **Open**.

## Use it

<p align="center">
  <img src="docs/apps.png" width="420" alt="Choosing apps">
  <img src="docs/rules.png" width="420" alt="Rules">
</p>

1. **Apps to close**: switch on every app that must not run without your VPN, for example your browser, Slack or a torrent client. The list shows what is installed and what is open right now. **+ Add** also accepts a path to an app, or the name of a command-line program (`curl`, `python*`...).
2. **Rules**: choose how the VPN is checked and how long it must stay down before apps close (default 3 seconds).
3. **Dashboard → Start guarding.** If your VPN is off at that moment, it waits and closes nothing until it has seen the VPN connected once. This stops it from closing your apps just because you opened it before connecting.
4. When the VPN drops, the chosen apps are closed and you get a notification. The **Activity** tab keeps the record. Reconnect and it arms itself again. If a closed app is reopened while the VPN is still down, it is closed again.

<p align="center">
  <img src="docs/tripped.png" width="420" alt="After a VPN drop">
  <img src="docs/activity.png" width="420" alt="Activity log">
</p>

*Screenshots are from demo mode, with a pretend Mac.*

**Try it safely first.** On **Activity**, **Preview** shows what would be closed without closing anything. To explore the whole interface with a pretend Mac and buttons that simulate a drop:

```sh
./run.sh demo
```

To stop everything from Terminal: `./run.sh stop`. Closing the window while guarding is on keeps the guard running on purpose; reopen the app and press **Stop guarding** or **Quit**.

## How it knows the VPN dropped

| Method | What it does | When to use it |
|---|---|---|
| **Network route** (default) | Asks macOS where traffic to `1.1.1.1` and `9.9.9.9` would leave the Mac (`route -n get`). A tunnel interface (`utunN`, `ipsec`, `ppp`, `wg`, `tun`, `tap`) means VPN up; `en0` or similar means traffic would go out unprotected. Sends no traffic and does not depend on a specific interface name. | Any VPN. Recommended. |
| **Windscribe app** | If Windscribe is installed and open, reads `windscribe-cli status` as well. Can be required in addition to the route ("Route + Windscribe") or decide alone. | You use Windscribe and want its own opinion too. |
| **Real IP check** (off by default) | Compares your public IP with your real one, to catch a VPN that looks connected but is not. Contacts `api.ipify.org` about once a minute. Save your real IP first, with the VPN off. | Extra paranoia. |

An answer it cannot read is ignored, never treated as "down". The Windscribe status is read from `windscribe-cli status` and parsed in English (verified against the current macOS client's `Connection:  Connected to ...` line; the "disconnected" wording is expected but not yet confirmed). If the dashboard shows "Unknown" with Windscribe open, stay on the route method and please open an issue with the output of `./run.sh doctor`.

**Waking from sleep:** after the Mac wakes, the VPN needs a moment to reconnect, so failures are ignored for 20 seconds after a wake (configurable). During that window nothing is closed.

## Safety

- **Runs as you.** No sudo, no firewall, DNS or IPv6 changes, no login item, no daemon. Quitting needs no clean-up.
- **Only what you chose.** It touches only apps on your list, and only your own processes. System processes (Finder, Dock, launchd...) and Windscribe itself cannot be added. The app showing the window and the program it was launched from (for example Terminal) are skipped.
- **Polite first.** Each app's main process gets the normal quit signal, then its helpers, then anything still open after the grace time is force-quit (switchable). **Unsaved work in a force-quit app is lost**; that is the trade-off of "closed for sure". Save your work before relying on any tool that closes apps automatically.
- **Local only.** The window is a web page served on `127.0.0.1` and protected by a random per-launch token plus host and origin checks, so websites cannot talk to it. It loads nothing from the internet and sends no telemetry.
- **Your settings** live in `~/Library/Application Support/VPN Sentinel/config.json`.

## Good to know

- **It reacts, it does not prevent.** There is a short gap (the wait time plus a second or two) between the drop and the apps closing. For zero leak, also enable your VPN's own kill switch. In Windscribe that is **Preferences → Connection → Firewall**. The two are complementary: the firewall blocks traffic, VPN Sentinel closes the apps.
- **Split tunnelling** that keeps the default route on Wi-Fi makes "Any VPN" see "direct". Use the Windscribe method in Rules.
- The window opens as a clean app-style window in a Chromium browser (Chrome, Edge, Brave, Vivaldi) if you have one, otherwise Safari or your default browser. If your browser is on the close list, another one is used so the window survives a trip.

## FAQ

**Does it run in the background or start when I log in?** No. It runs only while its window/server is open, and it only guards after you press **Start guarding**. There is no login item, launch agent or daemon. `./run.sh stop` or **Quit** ends everything.

**Does it need my password or admin rights?** No. It never calls `sudo`.

**Does it send anything over the internet?** No telemetry. The only optional network call is the *Real IP check* (off by default), which asks `api.ipify.org` for your public IP.

**Which VPNs work?** Any that adds a tunnel interface (`utun`, `ipsec`, `ppp`, `wg`, `tun`, `tap`). Windscribe has extra, optional support.

**Will it reopen my apps when the VPN comes back?** No, by design: you decide when to reopen them.

**Why a web page instead of a native app?** It keeps the project small, dependency-free and buildable without Xcode. The window is a local page opened in an app-style browser window.

**Is it safe to run with unsaved work open?** Apps are asked to quit politely first, but after the grace time they can be force-quit (switchable in Rules). Save your work first.

## Disclaimer

VPN Sentinel is an independent project. It is not affiliated with, endorsed by or sponsored by Windscribe or any other VPN provider; product names are trademarks of their owners. It is provided **as is, without warranty** (see [LICENSE](LICENSE)) and is a convenience tool, not a security product. Closing apps after a drop reduces exposure but cannot undo traffic sent before the app was closed.

## Troubleshooting

**The window did not open.** Run `./run.sh doctor`. It prints what it can detect (routes, Windscribe, apps, Python) without changing anything. The same details are in the **Diagnostics** box under Rules.

**It says the VPN is down but it is connected.** Open **Rules → Diagnostics** and look at the interface used for `1.1.1.1`. If your VPN keeps the default route on `en0`, use the Windscribe method.

**Apps do not close.** Use **Activity → Preview**. Processes owned by other users and protected system processes are skipped. Command-line targets match the program name, not its arguments.

**"Python not found".** Install Apple's Command Line Tools (`xcode-select --install`). The launcher never installs anything by itself.

## Development

```sh
python3 -m unittest discover -s tests -t .   # 56 tests, standard library only
./run.sh demo                                # pretend Mac, nothing real is touched
python3 tools/make_icon.py                   # regenerate the icon (needs Pillow)
```

- `sentinel/vpn.py` is pure logic (route and Windscribe parsing, the up/down decision). `sentinel/system.py` is the only module that talks to macOS. `sentinel/fake.py` is a pretend Mac used by tests and demo mode.
- `sentinel/engine.py` is the guard's state machine, `sentinel/server.py` the local API, `sentinel/ui/index.html` the whole interface (one file, no build step, no dependencies).
- **On a real Mac**, `tools/MacSelfTest.command` (double-click) checks the macOS-only parts: real `route`/`ps` output, the Windscribe CLI, icons, notifications, closing a harmless dummy app, `install.sh` in a temporary home, and more. It writes `selftest-output.txt`. That file can contain your public IP and installed app names, so **look at it before sharing it** in an issue.

Standard library only; tested on Python 3.9 (the one Apple ships) and 3.12.

### Tested on

macOS 27 on Apple Silicon, with Apple's Python 3.9, Windscribe (Stealth protocol, `utun` tunnel), and Chrome and Safari installed. The close path was exercised on real processes using dummy apps. Intel Macs, older macOS versions and other VPN clients should work, since nothing here is specific to them, but have not been tried: reports are welcome.

## Contributing

Issues and pull requests are welcome, especially: how other VPN clients behave, `windscribe-cli` output in other states or languages, and Intel/older macOS reports. Please keep the project dependency-free and root-free; those are features. See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). History: [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
