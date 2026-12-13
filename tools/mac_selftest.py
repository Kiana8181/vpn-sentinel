"""Runs VPN Sentinel's macOS-only parts for real on this Mac and writes a report.
Safe: it only closes a harmless stand-in process that it starts itself. Never touches your real apps or VPN.
Run through tools/MacSelfTest.command (double-click) or: python3 tools/mac_selftest.py
"""

import json
import os
import platform
import plistlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

from sentinel import apps, config, engine, openui, server, system, vpn  # noqa: E402

LINES = []
RESULTS = {"PASS": 0, "FAIL": 0, "WARN": 0}


def out(level, name, detail=""):
    if level in RESULTS:
        RESULTS[level] += 1
    line = "[%-4s] %s%s" % (level, name, (" :: " + str(detail)) if detail != "" else "")
    LINES.append(line)
    print(line, flush=True)


def check(name, fn):
    try:
        fn()
    except AssertionError as exc:
        out("FAIL", name, exc)
    except Exception as exc:
        out("FAIL", name, "%s: %s" % (type(exc).__name__, exc))


def sh(cmd, timeout=20):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=timeout)
    return p.returncode, p.stdout.strip()


S = system.System()
tmp = tempfile.mkdtemp(prefix="sentinel-selftest-")


def t_env():
    out("INFO", "macOS", platform.mac_ver()[0])
    out("INFO", "machine", platform.machine())
    out("INFO", "python", "%s at %s" % (sys.version.split()[0], sys.executable))
    rc, o = sh(["/usr/bin/xcode-select", "-p"])
    out("INFO", "xcode-select -p", "rc=%s %s" % (rc, o))
    assert platform.system() == "Darwin", "not macOS"
    out("PASS", "running on macOS")


def t_route():
    for ip in vpn.ROUTE_PROBES:
        rc, raw = sh(["/sbin/route", "-n", "get", ip])
        iface = vpn.parse_route_iface(raw)
        out("INFO", "route -n get %s" % ip, "rc=%s iface=%s" % (rc, iface))
        if rc == 0:
            assert iface, "route worked but no 'interface:' line was parsed; raw=%r" % raw[:300]
    ifaces = [S.route_iface(ip) for ip in vpn.ROUTE_PROBES]
    verdict = vpn.classify_route(ifaces)
    out("PASS", "route parsing on real macOS", "ifaces=%s verdict=%s" % (ifaces, verdict))
    rc, raw = sh(["/sbin/route", "-n", "get", "default"])
    out("INFO", "default route", " | ".join(l.strip() for l in raw.splitlines() if "interface" in l or "gateway" in l))


def t_ps():
    procs = S.processes()
    assert len(procs) > 20, "ps returned only %d rows" % len(procs)
    mine = [p for p in procs if p[1] == S.uid()]
    assert mine, "no processes owned by uid %s" % S.uid()
    with_app = [p for p in mine if ".app/Contents/" in p[2]]
    out("PASS", "ps parsing", "%d processes, %d yours, %d inside .app bundles" % (len(procs), len(mine), len(with_app)))
    chain = S.ancestors()
    names = {p[0]: p[2] for p in procs}
    out("INFO", "never-closed ancestors", [(pid, os.path.basename(names.get(pid, "?"))) for pid in chain])
    assert os.getpid() in chain


def t_windscribe():
    cli = S.windscribe_cli()
    out("INFO", "windscribe-cli", cli or "not installed")
    st = S.windscribe_status()
    out("INFO", "windscribe installed/running", "%s/%s" % (st.get("installed"), st.get("running")))
    if cli and st.get("running"):
        out("INFO", "windscribe raw status", repr(st["raw"]))
        out("INFO", "windscribe parsed", "%s %s" % (st["state"], st["detail"]))
        if st["state"] == "unknown":
            out("WARN", "windscribe status not understood", "send me the raw line above so I can fix the parser")
        else:
            out("PASS", "windscribe status understood", st["state"])
    elif cli:
        out("WARN", "windscribe installed but app not open", "open it to test status parsing")
    else:
        out("WARN", "windscribe not installed", "route check still works")


def t_apps_and_icons():
    found = apps.scan_installed()
    assert len(found) > 5, "only %d apps found" % len(found)
    names = sorted(a["name"] for a in found)
    out("PASS", "app scan", "%d apps, e.g. %s" % (len(found), ", ".join(names[:8])))
    assert not any(config.hidden_bundle(a["bundleId"]) for a in found), "a hidden app (Windscribe/Finder/...) leaked into the picker"
    svc = apps.IconService(os.path.join(tmp, "icons"))
    ok, tried = 0, []
    for a in found:
        if a["name"] in ("Safari", "Notes", "Google Chrome", "Calculator", "Claude", "Slack"):
            png = svc.png(a["path"])
            tried.append((a["name"], bool(png and png[:8] == b"\x89PNG\r\n\x1a\n")))
            ok += 1 if tried[-1][1] else 0
    out("PASS" if ok else "FAIL", "icon extraction (sips/osascript)", tried)
    run = apps.running_bundle_paths(S.processes(), S.uid())
    out("INFO", "running app bundles", sorted(os.path.basename(p) for p in run)[:12])


def t_notify():
    S.notify("VPN Sentinel self-test", "If you see this, notifications work.")
    out("PASS", "notification command ran", "(check that a banner appeared)")


def t_browser():
    sel = [a["path"] for a in apps.scan_installed() if a["name"] == "Google Chrome"]
    out("INFO", "UI browser if Chrome is NOT on the close list", openui.pick_browser([], "auto"))
    out("INFO", "UI browser if Chrome IS on the close list", openui.pick_browser(sel, "auto"))


def spawn(cmd):
    """Start a child and reap it in the background, so a closed child disappears instead of lingering as a zombie."""
    p = subprocess.Popen(cmd)
    threading.Thread(target=p.wait, daemon=True).start()
    return p


def make_dummy_app(name):
    app = os.path.join(tmp, name + ".app")
    macos = os.path.join(app, "Contents", "MacOS")
    os.makedirs(macos)
    with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleIdentifier": "test.sentinel." + name, "CFBundleName": name, "CFBundleExecutable": name}, f)
    exe = os.path.join(macos, name)
    shutil.copy("/bin/sleep", exe)
    rc, o = sh(["/usr/bin/codesign", "--force", "-s", "-", exe])
    if rc != 0:
        out("INFO", "codesign dummy", "rc=%s %s" % (rc, o))
    return app, exe


def t_real_close():
    app, exe = make_dummy_app("SentinelDummy")
    helper_dir = os.path.join(app, "Contents", "Frameworks", "H.app", "Contents", "MacOS")
    os.makedirs(helper_dir)
    helper = os.path.join(helper_dir, "DummyHelper")
    shutil.copy(exe, helper)
    sh(["/usr/bin/codesign", "--force", "-s", "-", helper])
    p_main = spawn([exe, "300"])
    p_help = spawn([helper, "300"])
    other = spawn(["/bin/sleep", "300"])  # must survive
    time.sleep(0.8)
    try:
        store = config.Store(os.path.join(tmp, "store"))
        eng = engine.Engine(store, S)
        eng.spawn = lambda fn, args, name: fn(*args)
        info = apps.validate_app_path(app)
        store.add_target({"kind": "app", "path": info["path"], "name": info["name"], "bundleId": info["bundleId"]})
        plan = eng.plan()
        found = sorted(plan[0]["pids"])
        assert found == sorted([p_main.pid, p_help.pid]), "plan found %s, expected %s" % (found, [p_main.pid, p_help.pid])
        assert plan[0]["mains"] == [p_main.pid], "main executable not identified: %s" % plan[0]["mains"]
        out("PASS", "real ps + bundle matching finds main and helper", "pids %s" % found)
        store.update_settings({"graceSec": 3})
        rep = eng.close_now("self-test")
        time.sleep(0.5)
        assert p_main.poll() is not None and p_help.poll() is not None, "dummy processes still running after close"
        assert other.poll() is None, "an unrelated process was closed!"
        out("PASS", "real SIGTERM close works; unrelated process untouched", "main rc=%s helper rc=%s" % (p_main.returncode, p_help.returncode))
        # command-line target, with its own uniquely named program so nothing else can match
        probe = os.path.join(tmp, "sentinelprobe")
        shutil.copy("/bin/sleep", probe)
        sh(["/usr/bin/codesign", "--force", "-s", "-", probe])
        p_probe = spawn([probe, "300"])
        time.sleep(0.5)
        store.add_target({"kind": "process", "pattern": "sentinelprobe"})
        eng.close_now("self-test 2")
        time.sleep(0.5)
        assert p_probe.poll() is not None, "command-line target 'sentinelprobe' was not closed"
        assert other.poll() is None, "an unrelated process was closed!"
        out("PASS", "command-line target closes by program name", "rc=%s" % p_probe.returncode)
    finally:
        for p in (p_main, p_help, other):
            try:
                p.kill()
            except OSError:
                pass


def t_engine_trip_real():
    """Full guard flow on the real Mac: a fake VPN verdict, real processes."""
    app, exe = make_dummy_app("SentinelDummy2")
    p = spawn([exe, "300"])
    time.sleep(0.6)
    try:
        store = config.Store(os.path.join(tmp, "store2"))
        store.update_settings({"delaySec": 0, "graceSec": 2, "notify": False, "wakeGraceSec": 0})
        eng = engine.Engine(store, S)
        eng.spawn = lambda fn, args, name: fn(*args)
        info = apps.validate_app_path(app)
        store.add_target({"kind": "app", "path": info["path"], "name": info["name"], "bundleId": ""})
        state = {"up": True}

        def fake_sample():
            ifaces = ["utun9", "utun9"] if state["up"] else ["en0", "en0"]
            v = vpn.decide("route", ifaces, {"state": "unknown"})
            v.update({"windscribe": {"state": "unknown"}, "publicIp": None, "at": time.time()})
            return v

        eng.take_sample = fake_sample
        eng.start()
        assert eng.state == "armed", eng.state
        state["up"] = False
        eng.tick()
        eng.tick()
        time.sleep(1.5)
        assert eng.state == "tripped", eng.state
        assert p.poll() is not None, "dummy app survived the VPN drop"
        out("PASS", "guard flow on real processes: armed -> VPN drop -> app closed", [e["msg"] for e in eng.events][-3:])
    finally:
        try:
            p.kill()
        except OSError:
            pass


def t_server_real():
    store = config.Store(os.path.join(tmp, "store3"))
    ctx = server.AppContext(S, store=store)
    port = server.free_port()
    ctx.port = port
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer(("127.0.0.1", port), server.make_handler(ctx))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    ctx.engine.run_background()
    try:
        time.sleep(2.5)

        def get(path):
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), headers={"X-Sentinel-Token": ctx.token})
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode())

        st = get("/api/state")
        out("INFO", "live VPN verdict from the real engine", json.dumps({k: st["vpn"][k] for k in ("known", "up", "route", "ifaces", "reasons")}))
        assert st["vpn"]["known"], "engine never produced a sample"
        rows = get("/api/apps")["apps"]
        assert len(rows) > 5
        out("PASS", "server + engine + app list on real macOS", "%d apps listed" % len(rows))
        sample = [r for r in rows if r["name"] in ("Safari", "Notes", "Calculator")][:1]
        if sample:
            req = urllib.request.Request("http://127.0.0.1:%d/api/icon?path=%s&t=%s" % (port, urllib.parse.quote(sample[0]["path"]), ctx.token))
            with urllib.request.urlopen(req, timeout=10) as r:
                assert r.read(8) == b"\x89PNG\r\n\x1a\n"
            out("PASS", "icon endpoint returns a PNG", sample[0]["name"])
    finally:
        ctx.engine.shutdown()
        httpd.shutdown()


def t_install():
    home = os.path.join(tmp, "home")
    os.makedirs(home)
    env = dict(os.environ, HOME=home)
    p = subprocess.run(["/bin/bash", os.path.join(ROOT, "install.sh")], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    assert p.returncode == 0, p.stdout
    app = os.path.join(home, "Applications", "VPN Sentinel.app")
    rc, o = sh(["/usr/bin/plutil", "-lint", os.path.join(app, "Contents", "Info.plist")])
    assert rc == 0, o
    exe = os.path.join(app, "Contents", "MacOS", "VPNSentinel")
    assert os.access(exe, os.X_OK), "launcher not executable"
    assert os.path.isfile(os.path.join(app, "Contents", "Resources", "AppIcon.icns"))
    rc, o = sh(["/usr/bin/sips", "-g", "pixelWidth", os.path.join(app, "Contents", "Resources", "AppIcon.icns")])
    out("PASS", "install.sh builds a valid app bundle (temp HOME, your real Applications untouched)", "plist ok, launcher executable, icon: %s" % o.replace("\n", " "))
    p = subprocess.run(["/bin/bash", os.path.join(ROOT, "uninstall.sh")], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    assert p.returncode == 0 and not os.path.exists(app), p.stdout
    out("PASS", "uninstall.sh removes it again")


def t_launcher_doctor():
    p = subprocess.run(["/bin/bash", os.path.join(ROOT, "bin", "launch.sh"), "doctor"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=60)
    assert p.returncode == 0, p.stdout
    out("PASS", "bin/launch.sh found Python and ran doctor")


def t_unittests():
    p = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."], cwd=ROOT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    assert p.returncode == 0, p.stdout[-800:]
    out("PASS", "unit tests under this Mac's Python", last)


if __name__ == "__main__":
    for name, fn in (("env", t_env), ("route", t_route), ("ps", t_ps), ("windscribe", t_windscribe), ("apps/icons", t_apps_and_icons),
                     ("notify", t_notify), ("browser", t_browser), ("real close", t_real_close), ("engine trip", t_engine_trip_real),
                     ("server", t_server_real), ("install", t_install), ("launcher", t_launcher_doctor), ("unittests", t_unittests)):
        check(name, fn)
    out("INFO", "summary", "%(PASS)d pass, %(FAIL)d fail, %(WARN)d warn" % RESULTS)
    shutil.rmtree(tmp, ignore_errors=True)
    with open(os.path.join(ROOT, "selftest-output.txt"), "w") as f:
        f.write("\n".join(LINES) + "\n")
    sys.exit(1 if RESULTS["FAIL"] else 0)
