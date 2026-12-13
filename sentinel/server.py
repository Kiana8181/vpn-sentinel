"""Local web server for the control window. Listens on 127.0.0.1 only and needs a secret token on every request."""

import json
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__, apps, config, openui
from .engine import Engine, match_target

UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
PORT_START = 47615


class AppContext(object):
    """Everything the request handlers share."""

    def __init__(self, system, store=None, scanner=apps.scan_installed, idle_exit=0):
        self.system = system
        self.store = store or config.Store()
        self.engine = Engine(self.store, system)
        self.catalog = apps.Catalog(scanner)
        self.icons = apps.IconService(os.path.join(self.store.dir, "icons"))
        self.token = secrets.token_urlsafe(24)
        self.port = None
        self.ui_host = None
        self.started = time.time()
        self.last_client = time.time()
        self.idle_exit = idle_exit
        self.quit_event = threading.Event()
        self.engine.ui_recent = lambda: time.time() - self.last_client < 20

    # ---- helpers for the UI ----
    def app_rows(self, refresh=False):
        installed = self.catalog.installed(refresh)
        procs = self.system.processes()
        running = apps.running_bundle_paths(procs, self.system.uid())
        selected = {t["id"] for t in self.store.targets}
        rows, seen = [], set()
        for info in installed:
            rows.append({"name": info["name"], "path": info["path"], "bundleId": info["bundleId"], "system": info["system"],
                         "running": len(running.get(info["path"], [])), "selected": config.app_target_id(info["path"]) in selected})
            seen.add(info["path"])
        for path, pids in running.items():
            if path not in seen:
                info = apps.read_bundle(path) if not self.system.demo else {"name": os.path.basename(path)[:-4], "bundleId": ""}
                if not info or config.hidden_bundle(info.get("bundleId", "")):
                    continue
                rows.append({"name": info["name"], "path": path, "bundleId": info.get("bundleId", ""), "system": False,
                             "running": len(pids), "selected": config.app_target_id(path) in selected})
        rows.sort(key=lambda r: r["name"].lower())
        return rows

    def snapshot(self):
        eng = self.engine
        sample = eng.sample or {}
        settings = self.store.settings
        procs = self.system.processes()
        uid = self.system.uid()
        running_paths = apps.running_bundle_paths(procs, uid)
        targets = []
        for t in self.store.targets:
            row = dict(t)
            if t["kind"] == "app":
                row["running"] = len(running_paths.get(t["path"], []))
                row["missing"] = (not self.system.demo) and not os.path.isdir(t["path"])
                row["hostsUi"] = bool(self.ui_host) and os.path.realpath(self.ui_host) == os.path.realpath(t["path"])
            else:
                row["running"] = sum(1 for pid, owner, comm in procs if owner == uid and match_target(t, comm))
                row["missing"] = False
                row["hostsUi"] = False
            targets.append(row)
        ws = sample.get("windscribe") or {}
        now = time.time()
        return {
            "version": __version__,
            "demo": bool(self.system.demo),
            "now": now,
            "engine": {
                "state": eng.state,
                "pauseUntil": eng.pause_until,
                "seenUp": eng.seen_up,
                "downFor": (now - eng.down_since) if eng.down_since else None,
                "trippedAt": eng.tripped_at,
                "closing": eng.closing,
                "lastReport": eng.last_report,
            },
            "vpn": {
                "known": bool(sample),
                "up": sample.get("up"),
                "offline": sample.get("offline"),
                "route": sample.get("route"),
                "ifaces": sample.get("ifaces", []),
                "reasons": sample.get("reasons", []),
                "basis": sample.get("basis"),
                "windscribe": {k: ws.get(k) for k in ("state", "detail", "installed", "running", "raw")},
                "publicIp": sample.get("publicIp"),
            },
            "settings": settings,
            "targets": targets,
            "events": list(eng.events)[-80:],
        }


def make_handler(ctx):
    class Handler(BaseHTTPRequestHandler):
        server_version = "VPNSentinel"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        # ---- plumbing ----
        def _send(self, code, body, ctype="application/json", extra=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode("utf-8")
            elif isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self):
            host = (self.headers.get("Host") or "").lower()
            return host in ("127.0.0.1:%d" % ctx.port, "localhost:%d" % ctx.port)

        def _token_ok(self, query):
            supplied = self.headers.get("X-Sentinel-Token") or (query.get("t") or [""])[0]
            return secrets.compare_digest(supplied, ctx.token)

        def _origin_ok(self):
            origin = self.headers.get("Origin")
            return origin is None or origin in ("http://127.0.0.1:%d" % ctx.port, "http://localhost:%d" % ctx.port)

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1000000:
                raise ValueError("Request too large")
            if not length:
                return {}
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object")
            return data

        def _guard(self, query, mutating):
            if not self._host_ok():
                self._send(403, {"error": "bad host"})
                return False
            if not self._token_ok(query):
                self._send(403, {"error": "missing or wrong token"})
                return False
            if mutating and not self._origin_ok():
                self._send(403, {"error": "bad origin"})
                return False
            return True

        # ---- routes ----
        def do_GET(self):
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if url.path == "/":
                if not self._host_ok() or not self._token_ok(query):
                    self._send(403, "Open VPN Sentinel from its launcher (run.sh or the app) to get a valid link.", "text/plain; charset=utf-8")
                    return
                with open(os.path.join(UI_DIR, "index.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
                return
            if not self._guard(query, False):
                return
            ctx.last_client = time.time()
            if url.path == "/api/state":
                self._send(200, ctx.snapshot())
            elif url.path == "/api/apps":
                self._send(200, {"apps": ctx.app_rows(refresh=(query.get("refresh") or ["0"])[0] == "1")})
            elif url.path == "/api/icon":
                path = (query.get("path") or [""])[0]
                png = None if ctx.system.demo else ctx.icons.png(path)
                if png:
                    self._send(200, png, "image/png", {"Cache-Control": "private, max-age=86400"})
                else:
                    self._send(404, {"error": "no icon"})
            elif url.path == "/api/ping":
                self._send(200, {"ok": True, "version": __version__})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if not self._guard(query, True):
                return
            ctx.last_client = time.time()
            try:
                data = self._body()
                result = self._route_post(url.path, data)
            except ValueError as exc:
                self._send(400, {"error": str(exc)})
                return
            except Exception as exc:  # pragma: no cover
                self._send(500, {"error": "internal error: %s" % exc})
                return
            self._send(200, result)

        def _route_post(self, path, data):
            eng, store = ctx.engine, ctx.store
            if path == "/api/engine/start":
                eng.start()
            elif path == "/api/engine/stop":
                eng.stop()
            elif path == "/api/engine/pause":
                eng.pause(int(data.get("minutes") or 30))
            elif path == "/api/engine/resume":
                eng.resume()
            elif path == "/api/settings":
                store.update_settings(data)
                if "ipCheck" in data:
                    eng.ip.poke()
            elif path == "/api/targets/add-app":
                info = apps.validate_app_path(data.get("path"))
                store.add_target({"kind": "app", "path": info["path"], "name": info["name"], "bundleId": info["bundleId"]})
            elif path == "/api/targets/add-process":
                err = config.validate_pattern(data.get("pattern"))
                if err:
                    raise ValueError(err)
                store.add_target({"kind": "process", "pattern": data["pattern"].strip()})
            elif path == "/api/targets/remove":
                store.remove_target(str(data.get("id") or ""))
            elif path == "/api/targets/set-app":
                if data.get("selected"):
                    info = apps.validate_app_path(data.get("path"))
                    store.add_target({"kind": "app", "path": info["path"], "name": info["name"], "bundleId": info["bundleId"]})
                else:
                    store.remove_target(config.app_target_id(str(data.get("path") or "")))
            elif path == "/api/close/preview":
                plan = eng.plan()
                return {"plan": [{"id": p["target"]["id"], "name": p["target"]["name"], "count": len(p["pids"]), "skipped": len(p["skipped"])} for p in plan]}
            elif path == "/api/close/now":
                report = eng.close_now("you pressed Close now")
                return {"report": report}
            elif path == "/api/ip/learn":
                return {"ip": eng.learn_real_ip()}
            elif path == "/api/quit":
                threading.Thread(target=lambda: (time.sleep(0.3), ctx.quit_event.set()), daemon=True).start()
            elif path == "/api/_demo" and ctx.system.demo:
                if "vpn" in data:
                    ctx.system.set_vpn(bool(data["vpn"]))
                if "online" in data:
                    ctx.system.set_online(bool(data["online"]))
                if "spawn" in data:
                    ctx.system.spawn(str(data["spawn"]))
            else:
                raise ValueError("Unknown action")
            eng.tick()
            return {"ok": True}

    return Handler


def free_port():
    for port in range(PORT_START, PORT_START + 20):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def session_path(directory=None):
    return os.path.join(directory or config.support_dir(), "session.json")


def read_session(directory=None):
    try:
        with open(session_path(directory), "r") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def write_session(ctx):
    path = session_path(ctx.store.dir)
    os.makedirs(ctx.store.dir, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"pid": os.getpid(), "port": ctx.port, "token": ctx.token, "started": ctx.started}, f)
    os.replace(tmp, path)


def clear_session(ctx):
    data = read_session(ctx.store.dir)
    if data and data.get("pid") == os.getpid():
        try:
            os.remove(session_path(ctx.store.dir))
        except OSError:
            pass


def serve(ctx, port=None, open_window=True, foreground=False, log=print):
    port = port or free_port()
    ctx.port = port
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
    httpd.daemon_threads = True
    write_session(ctx)
    ctx.engine.run_background()
    url = "http://127.0.0.1:%d/?t=%s" % (port, ctx.token)
    if ctx.store.settings["startOnLaunch"]:
        ctx.engine.start()
    thread = threading.Thread(target=httpd.serve_forever, name="http", daemon=True)
    thread.start()
    if open_window:
        selected = [t["path"] for t in ctx.store.targets if t["kind"] == "app"]
        ctx.ui_host = openui.open_ui(url, selected, ctx.store.settings["uiBrowser"])
    log("VPN Sentinel is running. Control window: %s" % url.split("?")[0])
    try:
        while not ctx.quit_event.is_set():
            ctx.quit_event.wait(2)
            if ctx.idle_exit and ctx.engine.state == "stopped" and time.time() - ctx.last_client > ctx.idle_exit:
                log("Control window closed and nothing is being guarded. Quitting.")
                break
    except KeyboardInterrupt:
        pass
    ctx.engine.shutdown()
    httpd.shutdown()
    clear_session(ctx)
    log("VPN Sentinel stopped. Nothing is left running and no system setting was changed.")
    return 0
