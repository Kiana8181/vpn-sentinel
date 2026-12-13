"""Finding apps: installed ones (for the picker), running ones, and their icons."""

import hashlib
import os
import plistlib
import re
import subprocess
import threading
import time

from . import config

SCAN_ROOTS = (
    "/Applications",
    "~/Applications",
    "/Applications/Utilities",
    "/System/Applications",
    "/System/Applications/Utilities",
)
BUNDLE_RE = re.compile(r"^(.*?\.app)/Contents/")


def read_bundle(path):
    """Info.plist of an .app folder -> dict, or None if it is not an app."""
    plist = os.path.join(path, "Contents", "Info.plist")
    try:
        with open(plist, "rb") as f:
            data = plistlib.load(f)
    except (OSError, ValueError, plistlib.InvalidFileException):
        data = {}
    except Exception:
        data = {}
    if not os.path.isdir(os.path.join(path, "Contents")):
        return None
    name = os.path.basename(path)[:-4]
    return {
        "name": name,
        "path": path,
        "bundleId": str(data.get("CFBundleIdentifier") or ""),
        "icon": str(data.get("CFBundleIconFile") or ""),
        "system": path.startswith("/System/"),
    }


def scan_installed(roots=SCAN_ROOTS):
    found, seen = [], set()

    def consider(path):
        real = os.path.realpath(path)
        if real in seen:
            return
        seen.add(real)
        info = read_bundle(path)
        if info and not config.hidden_bundle(info["bundleId"]):
            found.append(info)

    for root in roots:
        root = os.path.expanduser(root)
        try:
            entries = sorted(os.scandir(root), key=lambda e: e.name.lower())
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_dir(follow_symlinks=True):
                    continue
            except OSError:
                continue
            if entry.name.endswith(".app"):
                consider(entry.path)
            elif not entry.name.startswith("."):
                try:
                    inner = sorted(os.scandir(entry.path), key=lambda e: e.name.lower())
                except OSError:
                    continue
                for sub in inner:
                    if sub.name.endswith(".app") and sub.is_dir(follow_symlinks=True):
                        consider(sub.path)
    return found


def running_bundle_paths(processes, uid):
    """[(pid, uid, comm)] -> {bundle path: [pids]} for apps owned by this user."""
    result = {}
    for pid, owner, comm in processes:
        if owner != uid:
            continue
        m = BUNDLE_RE.match(comm)
        if m:
            result.setdefault(m.group(1), []).append(pid)
    return result


def validate_app_path(path):
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("Give the full path of the app, for example /Applications/Notes.app")
    path = path.rstrip("/")
    if not path.endswith(".app"):
        raise ValueError("That is not an .app folder.")
    info = read_bundle(path)
    if not info:
        raise ValueError("No app found at that path.")
    if config.hidden_bundle(info["bundleId"]):
        raise ValueError("%s cannot be added: it is a system component or part of your VPN." % info["name"])
    return info


class Catalog(object):
    """Installed apps, cached for a short while because scanning /Applications touches many files."""

    def __init__(self, scanner=scan_installed, ttl=30):
        self.scanner = scanner
        self.ttl = ttl
        self.lock = threading.Lock()
        self._at = 0
        self._apps = []

    def installed(self, refresh=False):
        with self.lock:
            if refresh or time.time() - self._at > self.ttl:
                self._apps = self.scanner()
                self._at = time.time()
            return list(self._apps)


# ---------- icons ----------

JXA = """
ObjC.import('AppKit');
function run(argv) {
  var img = $.NSWorkspace.sharedWorkspace.iconForFile(argv[0]);
  var rep = $.NSBitmapImageRep.imageRepWithData(img.TIFFRepresentation);
  var png = rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
  png.writeToFileAtomically(argv[1], true);
}
"""


class IconService(object):
    """Converts an app's icon to a small PNG with the tools that ship with macOS (sips, osascript) and caches it."""

    def __init__(self, cache_dir):
        self.dir = cache_dir
        self.locks = {}
        self.guard = threading.Lock()

    def _key(self, path):
        try:
            stamp = str(int(os.path.getmtime(os.path.join(path, "Contents", "Info.plist"))))
        except OSError:
            stamp = "0"
        return hashlib.sha1((path + "|" + stamp).encode("utf-8")).hexdigest()[:20]

    def _icns(self, path):
        info = read_bundle(path) or {}
        res = os.path.join(path, "Contents", "Resources")
        name = info.get("icon", "")
        if name:
            if not os.path.splitext(name)[1]:
                name += ".icns"
            candidate = os.path.join(res, name)
            if os.path.isfile(candidate):
                return candidate
        try:
            for entry in sorted(os.listdir(res)):
                if entry.lower().endswith(".icns"):
                    return os.path.join(res, entry)
        except OSError:
            pass
        return None

    def png(self, path):
        if not path.endswith(".app") or not os.path.isdir(path):
            return None
        key = self._key(path)
        out = os.path.join(self.dir, key + ".png")
        miss = os.path.join(self.dir, key + ".none")
        with self.guard:
            lock = self.locks.setdefault(key, threading.Lock())
        with lock:
            if os.path.isfile(out):
                return self._read(out)
            if os.path.isfile(miss):
                return None
            os.makedirs(self.dir, exist_ok=True)
            icns = self._icns(path)
            ok = False
            if icns:
                ok = self._run(["/usr/bin/sips", "-s", "format", "png", "-Z", "96", icns, "--out", out], out)
            if not ok:
                tmp = os.path.join(self.dir, key + ".jxa.png")
                script = os.path.join(self.dir, "icon.js")
                try:
                    with open(script, "w") as f:
                        f.write(JXA)
                except OSError:
                    pass
                if self._run(["/usr/bin/osascript", "-l", "JavaScript", script, path, tmp], tmp):
                    ok = self._run(["/usr/bin/sips", "-s", "format", "png", "-Z", "96", tmp, "--out", out], out)
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
            if ok:
                return self._read(out)
            try:
                open(miss, "w").close()
            except OSError:
                pass
            return None

    @staticmethod
    def _run(cmd, expect):
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return os.path.isfile(expect) and os.path.getsize(expect) > 0

    @staticmethod
    def _read(path):
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            return None
