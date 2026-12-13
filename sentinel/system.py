"""The only module that talks to macOS. Everything runs as the normal user: no sudo, no firewall, no network settings."""

import os
import re
import signal as _signal
import subprocess

from . import vpn

WINDSCRIBE_CLI_CANDIDATES = (
    "/Applications/Windscribe.app/Contents/MacOS/windscribe-cli",
    os.path.expanduser("~/Applications/Windscribe.app/Contents/MacOS/windscribe-cli"),
)
IP_ENDPOINTS = ("https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip")
IP_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,45})$")


def run(cmd, timeout=6):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as exc:
        return 127, "", str(exc)


def parse_ps(text):
    """`ps -axo pid=,uid=,comm=` -> [(pid, uid, executable path)]. The path may contain spaces."""
    rows = []
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.*\S)\s*$", line)
        if m:
            rows.append((int(m.group(1)), int(m.group(2)), m.group(3)))
    return rows


def parse_ppid(text):
    rows = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(\d+)\s*$", line)
        if m:
            rows[int(m.group(1))] = int(m.group(2))
    return rows


def applescript_quote(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


class System(object):
    demo = False

    def uid(self):
        return os.getuid()

    def route_iface(self, ip):
        rc, out, _ = run(["/sbin/route", "-n", "get", ip], timeout=3)
        return vpn.parse_route_iface(out) if rc == 0 else None

    def processes(self):
        rc, out, _ = run(["/bin/ps", "-axo", "pid=,uid=,comm="], timeout=5)
        return parse_ps(out) if rc == 0 else []

    def ancestors(self):
        """pid of this program and all of its parents (Terminal, a browser...). These are never closed."""
        rc, out, _ = run(["/bin/ps", "-axo", "pid=,ppid="], timeout=5)
        table = parse_ppid(out) if rc == 0 else {}
        chain, pid = [], os.getpid()
        while pid and pid not in chain and pid > 1:
            chain.append(pid)
            pid = table.get(pid, 0)
        return chain

    def windscribe_cli(self):
        for path in WINDSCRIBE_CLI_CANDIDATES:
            if os.access(path, os.X_OK):
                return path
        return None

    def windscribe_running(self):
        prefixes = tuple(os.path.dirname(os.path.dirname(os.path.dirname(c))) + "/" for c in WINDSCRIBE_CLI_CANDIDATES)
        return any(comm.startswith(prefixes) for _, _, comm in self.processes())

    def windscribe_status(self):
        """Asks the Windscribe CLI, but only while the Windscribe app is open, so this never wakes or launches it."""
        cli = self.windscribe_cli()
        if not cli:
            return {"state": "unknown", "detail": "", "installed": False, "running": False, "raw": ""}
        if not self.windscribe_running():
            return {"state": "unknown", "detail": "", "installed": True, "running": False, "raw": ""}
        rc, out, err = run([cli, "status"], timeout=5)
        raw = (out or err or "").strip()
        if rc != 0 or not raw:
            return {"state": "unknown", "detail": "", "installed": True, "running": True, "raw": raw[:400]}
        parsed = vpn.parse_windscribe_status(out)
        parsed.update({"installed": True, "running": True, "raw": raw[:400]})
        return parsed

    def signal(self, pid, sig):
        try:
            os.kill(pid, sig)
            return True
        except OSError:
            return False

    def alive(self, pid):
        try:
            os.kill(pid, 0)
            return True
        except PermissionError:
            return True
        except OSError:
            return False

    def public_ip(self):
        for url in IP_ENDPOINTS:
            rc, out, _ = run(["/usr/bin/curl", "-fsS", "-m", "6", url], timeout=8)
            value = (out or "").strip()
            if rc == 0 and IP_RE.match(value):
                return value
        return None

    def notify(self, title, text):
        script = 'display notification "%s" with title "%s"' % (applescript_quote(text), applescript_quote(title))
        run(["/usr/bin/osascript", "-e", script], timeout=5)

    SIGTERM = _signal.SIGTERM
    SIGKILL = _signal.SIGKILL
