import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from sentinel import config, server
from sentinel.fake import FakeSystem


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.fake = FakeSystem()
        store = config.Store(cls.dir)
        cls.ctx = server.AppContext(cls.fake, store=store, scanner=lambda: [
            {"name": "Slack", "path": "/Applications/Slack.app", "bundleId": "x", "icon": "", "system": False}])
        cls.port = server.free_port()
        cls.ctx.port = cls.port
        from http.server import ThreadingHTTPServer
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", cls.port), server.make_handler(cls.ctx))
        cls.httpd.daemon_threads = True
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        shutil.rmtree(cls.dir, True)

    def call(self, path, body=None, token=True, host=None, origin=None):
        headers = {}
        if token:
            headers["X-Sentinel-Token"] = self.ctx.token
        if host:
            headers["Host"] = host
        if origin:
            headers["Origin"] = origin
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")


class SecurityTests(ServerCase):
    def test_no_token_is_refused_everywhere(self):
        self.assertEqual(self.call("/api/state", token=False)[0], 403)
        self.assertEqual(self.call("/api/engine/start", {}, token=False)[0], 403)
        self.assertEqual(self.call("/api/close/now", {}, token=False)[0], 403)

    def test_wrong_host_header_is_refused(self):
        self.assertEqual(self.call("/api/state", host="evil.example:80")[0], 403)

    def test_foreign_origin_is_refused_on_post(self):
        self.assertEqual(self.call("/api/engine/start", {}, origin="https://evil.example")[0], 403)

    def test_page_needs_token(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen("http://127.0.0.1:%d/" % self.port, timeout=5)
        self.assertEqual(cm.exception.code, 403)
        with urllib.request.urlopen("http://127.0.0.1:%d/?t=%s" % (self.port, self.ctx.token), timeout=5) as r:
            self.assertIn(b"VPN Sentinel", r.read())


class ApiTests(ServerCase):
    def test_state_and_engine_controls(self):
        code, state = self.call("/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(state["engine"]["state"], "stopped")
        self.assertTrue(state["demo"])
        self.assertEqual(self.call("/api/engine/start", {})[0], 200)
        self.assertIn(self.call("/api/state")[1]["engine"]["state"], ("armed", "waiting"))
        self.call("/api/engine/stop", {})
        self.assertEqual(self.call("/api/state")[1]["engine"]["state"], "stopped")

    def test_add_remove_and_validation(self):
        code, body = self.call("/api/targets/add-process", {"pattern": "codex*"})
        self.assertEqual(code, 200)
        self.assertEqual(self.call("/api/targets/add-process", {"pattern": "*"})[0], 400)
        self.assertEqual(self.call("/api/targets/add-app", {"path": "/nope/X.app"})[0], 400)
        ids = [t["id"] for t in self.call("/api/state")[1]["targets"]]
        self.assertIn("proc:codex*", ids)
        self.call("/api/targets/remove", {"id": "proc:codex*"})
        ids = [t["id"] for t in self.call("/api/state")[1]["targets"]]
        self.assertNotIn("proc:codex*", ids)

    def test_settings_are_validated(self):
        code, _ = self.call("/api/settings", {"delaySec": 500, "detection": "bad"})
        s = self.call("/api/state")[1]["settings"]
        self.assertEqual(s["delaySec"], 60)
        self.assertEqual(s["detection"], "route")

    def test_apps_listing_and_preview(self):
        rows = self.call("/api/apps")[1]["apps"]
        self.assertIn("Slack", [r["name"] for r in rows])
        slack = [r for r in rows if r["name"] == "Slack"][0]
        self.assertEqual(slack["running"], 1)
        self.assertEqual(self.call("/api/close/preview", {})[0], 200)

    def test_unknown_action(self):
        self.assertEqual(self.call("/api/bogus", {})[0], 400)


if __name__ == "__main__":
    unittest.main()
