"""Opens the control window. Prefers a clean app-style window of a Chromium browser, falls back to Safari or the default browser."""

import os
import subprocess

CHROMIUM_APPS = (
    "/Applications/Google Chrome.app",
    "/Applications/Microsoft Edge.app",
    "/Applications/Brave Browser.app",
    "/Applications/Vivaldi.app",
    "/Applications/Chromium.app",
)


def _binary(app_path):
    name = os.path.basename(app_path)[:-4]
    return os.path.join(app_path, "Contents", "MacOS", name)


def pick_browser(excluded_paths, mode="auto"):
    """Returns (kind, app path). Browsers that are on the close list are skipped so the window survives a trip."""
    excluded = set(os.path.realpath(p) for p in excluded_paths)
    if mode == "auto":
        for app in CHROMIUM_APPS:
            if os.path.isdir(app) and os.path.realpath(app) not in excluded and os.access(_binary(app), os.X_OK):
                return "chromium", app
    safari = "/Applications/Safari.app"
    if os.path.isdir(safari) and os.path.realpath(safari) not in excluded:
        return "safari", safari
    return "default", None


def open_ui(url, excluded_paths=(), mode="auto"):
    """Open the window; returns the app path that hosts it (or None for the default browser)."""
    kind, app = pick_browser(excluded_paths, mode)
    try:
        if kind == "chromium":
            subprocess.Popen([_binary(app), "--app=" + url, "--window-size=1180,800"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return app
        if kind == "safari":
            subprocess.Popen(["/usr/bin/open", "-a", app, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return app
        subprocess.Popen(["/usr/bin/open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass
    return None
