"""A pretend Mac for tests and for `run.sh demo`. Nothing real is read, closed or changed."""

import threading


class FakeSystem(object):
    demo = True
    SIGTERM = 15
    SIGKILL = 9

    def __init__(self):
        self.lock = threading.Lock()
        self.vpn_up = True
        self.online = True
        self.windscribe_installed = True
        self.windscribe_connected = True
        self.ip_real = "203.0.113.9"
        self.ip_vpn = "198.51.100.77"
        self.procs = []
        self.sent = []
        self.notifications = []
        self.stubborn = set()
        self.next_pid = 5000
        for exe in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
                    "/Applications/Claude.app/Contents/MacOS/Claude",
                    "/Applications/Slack.app/Contents/MacOS/Slack",
                    "/usr/sbin/cfprefsd"):
            self.spawn(exe)

    def spawn(self, exe, uid=None):
        with self.lock:
            self.next_pid += 1
            self.procs.append((self.next_pid, 501 if uid is None else uid, exe))
            return self.next_pid

    def uid(self):
        return 501

    def route_iface(self, ip):
        if not self.online:
            return None
        return "utun4" if self.vpn_up else "en0"

    def processes(self):
        with self.lock:
            return list(self.procs)

    def ancestors(self):
        return [1234]

    def windscribe_status(self):
        if not self.windscribe_installed:
            return {"state": "unknown", "detail": "", "installed": False, "running": False, "raw": ""}
        if self.windscribe_connected and self.vpn_up:
            return {"state": "connected", "detail": "Toronto", "installed": True, "running": True, "raw": "Connect state: Connected: Toronto"}
        return {"state": "disconnected", "detail": "Disconnected", "installed": True, "running": True, "raw": "Connect state: Disconnected"}

    def signal(self, pid, sig):
        with self.lock:
            self.sent.append((pid, sig))
            if pid in self.stubborn and sig == self.SIGTERM:
                return True
            self.procs = [p for p in self.procs if p[0] != pid]
        return True

    def alive(self, pid):
        with self.lock:
            return any(p[0] == pid for p in self.procs)

    def public_ip(self):
        return self.ip_vpn if self.vpn_up else self.ip_real

    def notify(self, title, text):
        self.notifications.append((title, text))

    # demo controls
    def set_vpn(self, up):
        self.vpn_up = bool(up)
        self.windscribe_connected = bool(up)

    def set_online(self, online):
        self.online = bool(online)
