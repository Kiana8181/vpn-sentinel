import os
import plistlib
import shutil
import tempfile
import unittest

from sentinel import apps, config


def make_app(root, name, bundle_id, binary=True):
    path = os.path.join(root, name + ".app")
    os.makedirs(os.path.join(path, "Contents", "MacOS"))
    with open(os.path.join(path, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleIdentifier": bundle_id, "CFBundleName": name}, f, fmt=plistlib.FMT_BINARY)
    return path


class AppTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_scan_reads_binary_plists_and_hides_system_and_vpn_apps(self):
        make_app(self.root, "Notes", "com.apple.Notes")
        make_app(self.root, "Windscribe", "com.windscribe.gui.macos")
        make_app(self.root, "Finder", "com.apple.finder")
        os.makedirs(os.path.join(self.root, "Utilities"))
        make_app(os.path.join(self.root, "Utilities"), "Terminal", "com.apple.Terminal")
        os.makedirs(os.path.join(self.root, "Not an app"))
        found = apps.scan_installed([self.root])
        names = sorted(a["name"] for a in found)
        self.assertEqual(names, ["Notes", "Terminal"])
        self.assertEqual([a for a in found if a["name"] == "Notes"][0]["bundleId"], "com.apple.Notes")

    def test_running_bundles_use_the_outermost_app(self):
        procs = [
            (10, 501, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            (11, 501, "/Applications/Google Chrome.app/Contents/Frameworks/F.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"),
            (12, 0, "/Applications/Other.app/Contents/MacOS/Other"),
            (13, 501, "/usr/sbin/cfprefsd"),
        ]
        running = apps.running_bundle_paths(procs, 501)
        self.assertEqual(running, {"/Applications/Google Chrome.app": [10, 11]})

    def test_validate_app_path(self):
        path = make_app(self.root, "Slack", "com.tinyspeck.slackmacgap")
        self.assertEqual(apps.validate_app_path(path)["name"], "Slack")
        wind = make_app(self.root, "Windscribe", "com.windscribe.gui.macos")
        for bad in ("relative.app", "/nope/Missing.app", self.root, 5, wind):
            with self.assertRaises(ValueError):
                apps.validate_app_path(bad)

    def test_catalog_caches(self):
        calls = []
        cat = apps.Catalog(lambda: calls.append(1) or [], ttl=60)
        cat.installed()
        cat.installed()
        self.assertEqual(len(calls), 1)
        cat.installed(refresh=True)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
