"""The guard itself: watches the VPN and closes the chosen apps when it drops.

States: stopped (does nothing), waiting (started, VPN not seen yet), armed (VPN seen up, watching),
tripped (VPN went down, apps closed), paused (temporarily off).
Nothing here changes any system setting. Stopping the guard needs no clean-up.
"""

import collections
import fnmatch
import os
import threading
import time

from . import vpn


class BackgroundValue(object):
    """Runs a slow function (a CLI call, a web lookup) on its own thread so checks never wait for it."""

    def __init__(self, fn, interval, gate=None):
        self.fn = fn
        self.interval = interval
        self.gate = gate
        self.value = None
        self.at = 0.0
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread:
            return
        self._thread = threading.Thread(target=self._loop, name="bg-" + getattr(self.fn, "__name__", "fn"), daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def poke(self):
        self._wake.set()

    def refresh_now(self):
        try:
            self.value = self.fn()
        except Exception:
            self.value = None
        self.at = time.time()
        return self.value

    def fresh(self, max_age):
        return self.value if self.value is not None and time.time() - self.at <= max_age else None

    def _loop(self):
        while not self._stop.is_set():
            if self.gate is None or self.gate():
                self.refresh_now()
            self._wake.wait(self.interval)
            self._wake.clear()


def match_target(target, comm, real_path=None):
    if target["kind"] == "app":
        for base in {target["path"].rstrip("/"), (real_path or "").rstrip("/")}:
            if base and comm.startswith(base + "/"):
                return True
        return False
    return fnmatch.fnmatchcase(os.path.basename(comm).lower(), target["pattern"].lower())


def is_main_executable(target, comm, real_path=None):
    """True for <App>.app/Contents/MacOS/<name> (the app itself) and for every command-line target."""
    if target["kind"] != "app":
        return True
    for base in {target["path"].rstrip("/"), (real_path or "").rstrip("/")}:
        prefix = base + "/Contents/MacOS/"
        if base and comm.startswith(prefix) and "/" not in comm[len(prefix):]:
            return True
    return False


class Engine(object):
    def __init__(self, store, system, clock=time.time, sleep=time.sleep):
        self.store = store
        self.system = system
        self.clock = clock
        self.sleep = sleep
        self.lock = threading.RLock()
        self.state = "stopped"
        self.seen_up = False
        self.down_since = None
        self.fail_ticks = 0
        self.pause_until = None
        self.tripped_at = None
        self.last_report = None
        self.sample = None
        self.events = collections.deque(maxlen=300)
        self.closing = False
        self.ui_recent = lambda: False   # the server says whether a window is open
        self.last_tick = None
        self.wake_until = 0.0
        self.ws = BackgroundValue(self.system.windscribe_status, 5, gate=self._ws_gate)
        self.ip = BackgroundValue(self.system.public_ip, 60, gate=self._ip_gate)
        self._stop = threading.Event()
        self._thread = None
        self.listeners = []
        self.spawn = self._spawn_thread  # tests replace this to run work inline

    @staticmethod
    def _spawn_thread(fn, args, name):
        threading.Thread(target=fn, args=args, name=name, daemon=True).start()

    # ----- events -----
    def log(self, level, message):
        entry = {"t": self.clock(), "level": level, "msg": message}
        self.events.append(entry)
        for fn in list(self.listeners):
            try:
                fn(entry)
            except Exception:
                pass

    # ----- lifecycle of the monitoring thread -----
    def run_background(self):
        if self._thread:
            return
        self.ws.start()
        self.ip.start()
        self._thread = threading.Thread(target=self._loop, name="engine", daemon=True)
        self._thread.start()

    def shutdown(self):
        self._stop.set()
        self.ws.stop()
        self.ip.stop()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # never let the guard die silently
                self.log("warn", "Internal error: %s" % exc)
            self._stop.wait(self.store.settings["intervalSec"])

    # ----- user actions -----
    def start(self):
        with self.lock:
            if self.state not in ("stopped",):
                return
            self.seen_up = False
            self.down_since = None
            self.fail_ticks = 0
            self.pause_until = None
            self.state = "waiting"
            self.log("info", "Guarding started")
        self.tick()

    def stop(self):
        with self.lock:
            if self.state == "stopped":
                return
            self.state = "stopped"
            self.down_since = None
            self.fail_ticks = 0
            self.pause_until = None
            self.log("info", "Guarding stopped. Nothing was changed on your Mac.")

    def pause(self, minutes):
        with self.lock:
            if self.state == "stopped":
                return
            self.pause_until = self.clock() + max(1, int(minutes)) * 60
            self.state = "paused"
            self.down_since = None
            self.fail_ticks = 0
            self.log("info", "Paused for %d min" % minutes)

    def resume(self):
        with self.lock:
            if self.state != "paused":
                return
            self._after_pause()
            self.log("info", "Resumed")

    def _after_pause(self):
        self.pause_until = None
        self.state = "armed" if self.seen_up else "waiting"
        self.down_since = None
        self.fail_ticks = 0

    # ----- sampling -----
    def _ws_gate(self):
        """Ask the Windscribe CLI only when it adds something: a window is open, or the rules use it."""
        return self.ui_recent() or self.store.settings["detection"] != "route"

    def _ip_gate(self):
        s = self.store.settings
        return bool(s["ipCheck"]) and bool(self.sample) and self.sample["route"] == "tunnel"

    def take_sample(self):
        cfg = self.store.settings
        ifaces = [self.system.route_iface(ip) for ip in vpn.ROUTE_PROBES]
        ws = self.ws.fresh(30) or {"state": "unknown", "detail": "", "installed": None, "raw": ""}
        leak = False
        ip = None
        if cfg["ipCheck"]:
            ip = self.ip.fresh(180)
            leak = bool(ip and cfg["realIp"] and ip == cfg["realIp"])
        verdict = vpn.decide(cfg["detection"], ifaces, ws, leak)
        verdict["windscribe"] = ws
        verdict["publicIp"] = ip
        verdict["at"] = self.clock()
        return verdict

    # ----- state machine -----
    def tick(self):
        cfg = self.store.settings
        sample = self.take_sample()
        with self.lock:
            self.sample = sample
            now = self.clock()
            gap = (now - self.last_tick) if self.last_tick else 0
            self.last_tick = now
            if self.state == "stopped":
                return
            if gap > max(10, 4 * cfg["intervalSec"]) and cfg["wakeGraceSec"] > 0:
                self.wake_until = now + cfg["wakeGraceSec"]
                self.down_since = None
                self.fail_ticks = 0
                self.log("info", "The Mac was asleep. Giving the VPN %d s to reconnect before judging it." % cfg["wakeGraceSec"])
            if self.state == "paused":
                if self.pause_until and now >= self.pause_until:
                    self._after_pause()
                    self.log("info", "Pause ended, guarding again")
                else:
                    return
            neutral = sample["offline"] and not cfg["closeWhenOffline"]
            if sample["up"]:
                self.down_since = None
                self.fail_ticks = 0
                if self.state == "tripped":
                    self.log("ok", "VPN is back. Guarding again.")
                elif self.state == "waiting":
                    self.log("ok", "VPN detected. Now guarding.")
                self.state = "armed"
                self.seen_up = True
                return
            if neutral:
                return
            if self.state == "waiting" and cfg["requireVpnFirst"]:
                return
            if now < self.wake_until and self.state != "tripped":
                return
            self.fail_ticks += 1
            if self.down_since is None:
                self.down_since = now
            if self.state == "tripped":
                if cfg["keepClosing"]:
                    self._sweep_async()
                return
            needed = 1 if cfg["delaySec"] == 0 else 2
            if now - self.down_since >= cfg["delaySec"] and self.fail_ticks >= needed:
                self._trip(sample)

    def _trip(self, sample):
        self.state = "tripped"
        self.tripped_at = self.clock()
        reason = "; ".join(sample["reasons"]) or "VPN is down"
        self.log("alert", "VPN dropped: %s" % reason)
        self.spawn(self._close_and_report, (reason,), "closer")

    def _sweep_async(self):
        if self.closing:
            return
        plan = self.plan()
        if not any(item["pids"] for item in plan):
            return
        self.spawn(self._close_and_report, ("an app was reopened while the VPN is down",), "sweeper")

    # ----- closing apps -----
    def plan(self):
        """What would be closed right now: [{target, pids, mains, skipped}]. `mains` are the app's own executables."""
        targets = self.store.targets
        procs = self.system.processes()
        uid = self.system.uid()
        protected = set(self.system.ancestors()) | {os.getpid()}
        plan = []
        for target in targets:
            real = os.path.realpath(target["path"]) if target["kind"] == "app" else None
            pids, mains, skipped = [], [], []
            for pid, owner, comm in procs:
                if owner != uid or pid <= 1:
                    continue
                if match_target(target, comm, real):
                    if pid in protected:
                        skipped.append(pid)
                        continue
                    pids.append(pid)
                    if is_main_executable(target, comm, real):
                        mains.append(pid)
            plan.append({"target": target, "pids": pids, "mains": mains, "skipped": skipped})
        return plan

    def close_now(self, reason="manual"):
        return self._close(reason)

    def _close_and_report(self, reason):
        report = self._close(reason)
        total = sum(len(r["asked"]) for r in report["items"])
        if total:
            names = ", ".join(r["name"] for r in report["items"] if r["asked"])
            cfg = self.store.settings
            if cfg["notify"]:
                self.system.notify("VPN Sentinel", "Closed %s (%s)" % (names, reason))

    def _wait_gone(self, pids, seconds):
        deadline = self.clock() + seconds
        while self.clock() < deadline and any(self.system.alive(p) for p in pids):
            self.sleep(0.25)

    def _close(self, reason):
        """Quit the app's own process first so it can shut down cleanly, then its helpers, then force what is left."""
        cfg = self.store.settings
        with self.lock:
            if self.closing:
                return {"items": [], "busy": True}
            self.closing = True
        try:
            plan = self.plan()
            items = [{"name": e["target"]["name"], "id": e["target"]["id"], "asked": list(e["pids"]), "mains": list(e["mains"]),
                      "forced": [], "left": [], "skipped": list(e["skipped"])} for e in plan]
            sig = self.system
            # 1. ask each app's main process to quit
            mains = [p for it in items for p in it["mains"]]
            for pid in mains:
                sig.signal(pid, sig.SIGTERM)
            self._wait_gone(mains, cfg["graceSec"])
            if cfg["forceQuit"]:
                for it in items:
                    stuck = [p for p in it["mains"] if sig.alive(p)]
                    for pid in stuck:
                        sig.signal(pid, sig.SIGKILL)
                    it["forced"].extend(stuck)
            # 2. whatever is left (helpers, renderers) gets the same treatment
            rest = [p for it in items for p in it["asked"] if p not in it["mains"] and sig.alive(p)]
            for pid in rest:
                sig.signal(pid, sig.SIGTERM)
            self._wait_gone(rest, min(cfg["graceSec"], 3))
            if cfg["forceQuit"]:
                for it in items:
                    stuck = [p for p in it["asked"] if p not in it["mains"] and sig.alive(p)]
                    for pid in stuck:
                        sig.signal(pid, sig.SIGKILL)
                    it["forced"].extend(stuck)
            if any(it["forced"] for it in items):
                self.sleep(0.5)
            for it in items:
                it["left"] = [p for p in it["asked"] if sig.alive(p)]
                if it["asked"]:
                    text = "Closed %s (%d process%s)" % (it["name"], len(it["asked"]), "" if len(it["asked"]) == 1 else "es")
                    if it["forced"]:
                        text += ", %d needed a force quit" % len(it["forced"])
                    if it["left"]:
                        text += ", %d still running" % len(it["left"])
                    self.log("warn" if it["left"] else "ok", text)
                if it["skipped"]:
                    self.log("info", "Skipped %s: it is running this window" % it["name"])
            report = {"items": items, "reason": reason, "at": self.clock()}
            self.last_report = report
            return report
        finally:
            with self.lock:
                self.closing = False

    # ----- IP helper -----
    def learn_real_ip(self):
        """Remember the public IP while the VPN is OFF so a later leak can be recognised."""
        sample = self.sample or self.take_sample()
        if sample["route"] == "tunnel":
            raise ValueError("The VPN looks connected. Disconnect it first, then press the button again.")
        ip = self.system.public_ip()
        if not ip:
            raise ValueError("Could not read the public IP. Check your internet connection.")
        self.store.update_settings({"realIp": ip})
        self.log("info", "Real IP saved")
        return ip
