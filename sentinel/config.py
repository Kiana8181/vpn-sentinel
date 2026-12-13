"""Settings and the list of apps to close, stored as one small JSON file in your Library folder."""

import copy
import fnmatch
import json
import os
import re
import threading
import time

APP_DIR_NAME = "VPN Sentinel"

DEFAULT_SETTINGS = {
    "detection": "route",        # route | both | windscribe
    "intervalSec": 2,            # how often the VPN is checked
    "delaySec": 3,               # how long the VPN must stay down before apps are closed
    "graceSec": 6,               # time apps get to quit by themselves
    "wakeGraceSec": 20,          # after the Mac wakes from sleep, give the VPN this long to reconnect
    "forceQuit": True,           # force-quit apps that are still open after the grace time
    "requireVpnFirst": True,     # do not close anything until the VPN has been seen connected
    "keepClosing": True,         # while the VPN is down, close these apps again if they are reopened
    "notify": True,              # macOS notification when apps are closed
    "closeWhenOffline": False,   # also treat "no network at all" as a failure
    "ipCheck": False,            # compare the public IP with your real IP (contacts an IP lookup site)
    "realIp": "",
    "startOnLaunch": False,      # start guarding as soon as the app opens
    "uiBrowser": "auto",         # auto | default
}
LIMITS = {"intervalSec": (1, 10), "delaySec": (0, 60), "graceSec": (0, 60), "wakeGraceSec": (0, 120)}
DETECTION_MODES = ("route", "both", "windscribe")
UI_BROWSERS = ("auto", "default")

# Never allowed as a command-line target: closing these would break the Mac or log you out.
PROTECTED_PROCESS_NAMES = (
    "launchd", "kernel_task", "windowserver", "loginwindow", "finder", "dock", "systemuiserver", "login",
    "sshd", "bash", "zsh", "sh", "fish", "tmux", "controlcenter", "notificationcenter", "coreservicesd",
    "distnoted", "cfprefsd", "mds", "securityd", "opendirectoryd", "windscribe", "windscribeengine",
)
# Apps never offered in the picker.
HIDDEN_BUNDLE_IDS = (
    "com.apple.finder", "com.apple.dock", "com.apple.systemuiserver", "com.apple.loginwindow",
    "com.apple.securityagent", "com.apple.controlcenter", "com.apple.notificationcenterui",
    "com.apple.systempreferences", "com.apple.systemsettings", "dev.local.vpn-sentinel",
)
HIDDEN_BUNDLE_PREFIXES = ("com.windscribe.",)


def support_dir():
    override = os.environ.get("SENTINEL_HOME")
    if override:
        return override
    return os.path.join(os.path.expanduser("~"), "Library", "Application Support", APP_DIR_NAME)


def app_target_id(path):
    return "app:" + path


def proc_target_id(pattern):
    return "proc:" + pattern.lower()


def validate_pattern(pattern):
    """Returns an error string, or None when the command-line pattern is acceptable."""
    pattern = (pattern or "").strip()
    if not re.match(r"^[A-Za-z0-9._+\- *]{3,64}$", pattern):
        return "Use 3-64 letters, digits or . _ - + * (the star is a wildcard)."
    if len(pattern.replace("*", "").strip()) < 3:
        return "The name needs at least 3 characters that are not wildcards."
    for name in PROTECTED_PROCESS_NAMES:
        if fnmatch.fnmatchcase(name, pattern.lower()):
            return "'%s' would match a system process (%s) that must not be closed." % (pattern, name)
    return None


def hidden_bundle(bundle_id):
    low = (bundle_id or "").lower()
    return low in HIDDEN_BUNDLE_IDS or low.startswith(HIDDEN_BUNDLE_PREFIXES)


class Store(object):
    def __init__(self, directory=None):
        self.dir = directory or support_dir()
        self.path = os.path.join(self.dir, "config.json")
        self.lock = threading.RLock()
        self._settings = copy.deepcopy(DEFAULT_SETTINGS)
        self._targets = []
        self.load()

    # loading and saving
    def load(self):
        with self.lock:
            try:
                with open(self.path, "r") as f:
                    data = json.load(f)
            except (OSError, ValueError):
                return
            if isinstance(data.get("settings"), dict):
                self._apply_settings(data["settings"])
            if isinstance(data.get("targets"), list):
                self._targets = [t for t in (self._clean_target(t) for t in data["targets"]) if t]

    def save(self):
        with self.lock:
            os.makedirs(self.dir, exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"version": 1, "settings": self._settings, "targets": self._targets}, f, indent=2)
            os.replace(tmp, self.path)

    # settings
    @property
    def settings(self):
        with self.lock:
            return copy.deepcopy(self._settings)

    def _apply_settings(self, patch):
        applied = {}
        for key, default in DEFAULT_SETTINGS.items():
            if key not in patch:
                continue
            value = patch[key]
            if isinstance(default, bool):
                if not isinstance(value, bool):
                    continue
            elif isinstance(default, int):
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    continue
                lo, hi = LIMITS[key]
                value = max(lo, min(hi, int(value)))
            elif key == "detection":
                if value not in DETECTION_MODES:
                    continue
            elif key == "uiBrowser":
                if value not in UI_BROWSERS:
                    continue
            elif key == "realIp":
                if not isinstance(value, str) or len(value) > 60:
                    continue
            applied[key] = value
        self._settings.update(applied)
        return applied

    def update_settings(self, patch):
        with self.lock:
            applied = self._apply_settings(patch or {})
            if applied:
                self.save()
            return copy.deepcopy(self._settings)

    # targets
    @property
    def targets(self):
        with self.lock:
            return copy.deepcopy(self._targets)

    @staticmethod
    def _clean_target(t):
        if not isinstance(t, dict):
            return None
        kind = t.get("kind")
        if kind == "app":
            path = t.get("path")
            if not isinstance(path, str) or not path.endswith(".app"):
                return None
            return {"id": app_target_id(path), "kind": "app", "name": str(t.get("name") or os.path.basename(path)[:-4]),
                    "path": path, "bundleId": str(t.get("bundleId") or "")}
        if kind == "process":
            pattern = t.get("pattern")
            if not isinstance(pattern, str) or validate_pattern(pattern):
                return None
            return {"id": proc_target_id(pattern), "kind": "process", "name": pattern.strip(), "pattern": pattern.strip()}
        return None

    def add_target(self, target):
        clean = self._clean_target(target)
        if not clean:
            raise ValueError("Not a valid app or command-line target.")
        with self.lock:
            if not any(t["id"] == clean["id"] for t in self._targets):
                self._targets.append(clean)
                self.save()
        return clean

    def remove_target(self, target_id):
        with self.lock:
            before = len(self._targets)
            self._targets = [t for t in self._targets if t["id"] != target_id]
            if len(self._targets) != before:
                self.save()
            return len(self._targets) != before


def now():
    return time.time()
