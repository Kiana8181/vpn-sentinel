import argparse
import json
import os
import signal
import sys
import urllib.request

from . import __version__, apps, config, openui, server, system, vpn


def _session_url():
    s = server.read_session()
    if not s:
        return None
    base = "http://127.0.0.1:%d" % s["port"]
    try:
        req = urllib.request.Request(base + "/api/ping", headers={"X-Sentinel-Token": s["token"], "Host": "127.0.0.1:%d" % s["port"]})
        with urllib.request.urlopen(req, timeout=2):
            return base, s
    except Exception:
        return None


def cmd_serve(args):
    existing = _session_url()
    if existing:
        base, s = existing
        print("VPN Sentinel is already running; opening its window.")
        store = config.Store()
        selected = [t["path"] for t in store.targets if t["kind"] == "app"]
        openui.open_ui("%s/?t=%s" % (base, s["token"]), selected, store.settings["uiBrowser"])
        return 0
    if args.demo or os.environ.get("SENTINEL_DEMO") == "1":
        from .fake import FakeSystem
        import tempfile
        store = config.Store(tempfile.mkdtemp(prefix="sentinel-demo-"))
        fake_apps = [
            {"name": n, "path": "/Applications/%s.app" % n, "bundleId": "", "icon": "", "system": False}
            for n in ("Google Chrome", "Claude", "Slack", "Safari", "Notes", "Visual Studio Code", "Spotify", "Telegram", "Discord", "Figma")
        ]
        ctx = server.AppContext(FakeSystem(), store=store, scanner=lambda: list(fake_apps), idle_exit=0)
        store.add_target({"kind": "app", "path": "/Applications/Google Chrome.app", "name": "Google Chrome"})
        store.add_target({"kind": "app", "path": "/Applications/Claude.app", "name": "Claude"})
    else:
        ctx = server.AppContext(system.System(), idle_exit=args.idle_exit)
    return server.serve(ctx, port=args.port, open_window=not args.no_open)


def cmd_open(args):
    existing = _session_url()
    if not existing:
        print("VPN Sentinel is not running.")
        return 1
    base, s = existing
    store = config.Store()
    openui.open_ui("%s/?t=%s" % (base, s["token"]), [t["path"] for t in store.targets if t["kind"] == "app"], store.settings["uiBrowser"])
    return 0


def cmd_stop(args):
    existing = _session_url()
    if not existing:
        print("VPN Sentinel is not running.")
        return 0
    base, s = existing
    req = urllib.request.Request(base + "/api/quit", data=b"{}", method="POST",
                                 headers={"X-Sentinel-Token": s["token"], "Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=3).read()
    print("Stopped.")
    return 0


def cmd_doctor(args):
    sysm = system.System()
    print("VPN Sentinel %s - read-only self check (nothing is changed)\n" % __version__)
    print("Python:        %s" % sys.version.split()[0])
    ifaces = [sysm.route_iface(ip) for ip in vpn.ROUTE_PROBES]
    for ip, iface in zip(vpn.ROUTE_PROBES, ifaces):
        print("Route to %-8s %s%s" % (ip, iface or "none", "  (tunnel)" if vpn.is_tunnel_iface(iface) else ""))
    print("Route verdict: %s" % vpn.classify_route(ifaces))
    cli = sysm.windscribe_cli()
    print("Windscribe CLI: %s" % (cli or "not found (that is fine; the route check works without it)"))
    if cli:
        ws = sysm.windscribe_status()
        print("  raw output:  %r" % ws["raw"])
        print("  understood:  %s %s" % (ws["state"], ws["detail"]))
    installed = apps.scan_installed()
    print("Apps found:    %d" % len(installed))
    store = config.Store()
    print("Config file:   %s" % store.path)
    print("Chosen apps:   %s" % (", ".join(t["name"] for t in store.targets) or "none yet"))
    print("Ancestors that will never be closed: %s" % sysm.ancestors())
    return 0


def _on_term(signum, frame):
    raise KeyboardInterrupt()


def main(argv=None):
    p = argparse.ArgumentParser(prog="vpn-sentinel", description="Close chosen apps when your VPN drops.")
    p.add_argument("--version", action="version", version="vpn-sentinel " + __version__)
    sub = p.add_subparsers(dest="command")
    s = sub.add_parser("serve", help="start the app (default)")
    s.add_argument("--no-open", action="store_true", help="do not open the control window")
    s.add_argument("--port", type=int, default=None)
    s.add_argument("--idle-exit", type=int, default=0, help="quit this many seconds after the window closes if nothing is guarded")
    s.add_argument("--demo", action="store_true", help="pretend Mac: nothing real is touched")
    sub.add_parser("open", help="open the window of a running instance")
    sub.add_parser("stop", help="quit a running instance")
    sub.add_parser("doctor", help="read-only self check")
    args = p.parse_args(argv)
    cmd = args.command or "serve"
    if cmd == "serve" and not hasattr(args, "no_open"):
        args = p.parse_args(["serve"])
    signal.signal(signal.SIGTERM, _on_term)
    return {"serve": cmd_serve, "open": cmd_open, "stop": cmd_stop, "doctor": cmd_doctor}[cmd](args)
