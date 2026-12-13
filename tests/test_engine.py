import os
import shutil
import tempfile
import unittest

from sentinel import config
from sentinel.engine import Engine, match_target
from sentinel.fake import FakeSystem

CHROME = "/Applications/Google Chrome.app"
SLACK = "/Applications/Slack.app"


class Clock(object):
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class EngineCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.store = config.Store(self.dir)
        self.fake = FakeSystem()
        self.clock = Clock()
        self.eng = Engine(self.store, self.fake, clock=self.clock, sleep=self.clock.sleep)
        self.eng.spawn = lambda fn, args, name: fn(*args)
        self.store.add_target({"kind": "app", "path": CHROME, "name": "Google Chrome"})

    def step(self, seconds=2, n=1):
        for _ in range(n):
            self.clock.t += seconds
            self.eng.tick()

    def chrome_pids(self):
        return [p for p, _, c in self.fake.processes() if c.startswith(CHROME + "/")]


class GuardFlowTests(EngineCase):
    def test_stopped_does_nothing(self):
        self.fake.set_vpn(False)
        self.step(2, 5)
        self.assertEqual(self.eng.state, "stopped")
        self.assertEqual(len(self.chrome_pids()), 2)

    def test_waits_for_vpn_before_arming(self):
        self.fake.set_vpn(False)
        self.eng.start()
        self.step(2, 10)
        self.assertEqual(self.eng.state, "waiting")
        self.assertEqual(len(self.chrome_pids()), 2, "must not close anything before the VPN was ever up")
        self.fake.set_vpn(True)
        self.step()
        self.assertEqual(self.eng.state, "armed")

    def test_drop_closes_only_chosen_apps_after_delay(self):
        self.eng.start()
        self.step()
        self.assertEqual(self.eng.state, "armed")
        self.fake.set_vpn(False)
        self.step(2)            # first failed check
        self.step(2)            # 2 s since the first failed check, delay is 3
        self.assertEqual(self.eng.state, "armed")
        self.step(2)            # 4 s since the first failed check
        self.assertEqual(self.eng.state, "tripped")
        self.assertEqual(self.chrome_pids(), [])
        names = [os.path.basename(c) for _, _, c in self.fake.processes()]
        self.assertIn("Slack", names)
        self.assertIn("Claude", names)
        self.assertIn("cfprefsd", names)

    def test_short_blip_is_ignored(self):
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2)
        self.fake.set_vpn(True)
        self.step(2)
        self.fake.set_vpn(False)
        self.step(2)
        self.assertEqual(self.eng.state, "armed")
        self.assertEqual(len(self.chrome_pids()), 2)

    def test_zero_delay_is_immediate(self):
        self.store.update_settings({"delaySec": 0})
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(1)
        self.assertEqual(self.eng.state, "tripped")

    def test_keep_closing_and_rearm(self):
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        self.assertEqual(self.eng.state, "tripped")
        self.fake.spawn(CHROME + "/Contents/MacOS/Google Chrome")
        self.step(2)
        self.assertEqual(self.chrome_pids(), [], "a reopened app is closed again while the VPN is down")
        self.fake.set_vpn(True)
        self.step()
        self.assertEqual(self.eng.state, "armed")
        self.fake.spawn(CHROME + "/Contents/MacOS/Google Chrome")
        self.step()
        self.assertEqual(len(self.chrome_pids()), 1, "after the VPN is back, apps may run")

    def test_keep_closing_can_be_off(self):
        self.store.update_settings({"keepClosing": False})
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        self.fake.spawn(CHROME + "/Contents/MacOS/Google Chrome")
        self.step(2, 3)
        self.assertEqual(len(self.chrome_pids()), 1)

    def test_force_quit(self):
        pid = self.chrome_pids()[0]
        self.fake.stubborn.add(pid)
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        self.assertEqual(self.chrome_pids(), [])
        self.assertIn((pid, 9), self.fake.sent)

    def test_force_quit_off_leaves_stubborn_app(self):
        self.store.update_settings({"forceQuit": False})
        pid = self.chrome_pids()[0]
        self.fake.stubborn.add(pid)
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        self.assertEqual(self.chrome_pids(), [pid])
        self.assertNotIn((pid, 9), self.fake.sent)

    def test_offline_is_ignored_by_default_but_can_count(self):
        self.eng.start()
        self.step()
        self.fake.set_online(False)
        self.step(2, 5)
        self.assertEqual(self.eng.state, "armed")
        self.store.update_settings({"closeWhenOffline": True})
        self.step(2, 3)
        self.assertEqual(self.eng.state, "tripped")

    def test_pause_and_resume(self):
        self.eng.start()
        self.step()
        self.eng.pause(1)
        self.fake.set_vpn(False)
        self.step(2, 5)
        self.assertEqual(self.eng.state, "paused")
        self.assertEqual(len(self.chrome_pids()), 2)
        self.step(60)
        self.assertNotEqual(self.eng.state, "paused")

    def test_stop_means_stop(self):
        self.eng.start()
        self.step()
        self.eng.stop()
        self.fake.set_vpn(False)
        self.step(2, 5)
        self.assertEqual(len(self.chrome_pids()), 2)

    def test_require_vpn_first_off_closes_immediately_when_down(self):
        self.store.update_settings({"requireVpnFirst": False})
        self.fake.set_vpn(False)
        self.eng.start()
        self.step(2, 3)
        self.assertEqual(self.eng.state, "tripped")

    def test_other_users_processes_are_never_touched(self):
        self.fake.spawn(CHROME + "/Contents/MacOS/Google Chrome", uid=0)
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        left = [(p, u) for p, u, c in self.fake.processes() if c.startswith(CHROME)]
        self.assertEqual([u for _, u in left], [0])

    def test_own_ancestors_are_never_closed(self):
        host = self.fake.spawn(CHROME + "/Contents/MacOS/Google Chrome")
        self.fake.ancestors = lambda: [host]
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        self.assertEqual(self.chrome_pids(), [host])


class WakeAndOrderTests(EngineCase):
    def test_wake_from_sleep_gives_the_vpn_time_to_reconnect(self):
        self.eng.start()
        self.step()
        self.assertEqual(self.eng.state, "armed")
        self.fake.set_vpn(False)          # the Mac sleeps; on wake the VPN is still down
        self.step(600)                     # clock jumps ten minutes
        self.step(2, 4)                    # 8 s later: still inside the 20 s wake grace
        self.assertEqual(self.eng.state, "armed")
        self.assertEqual(len(self.chrome_pids()), 2)
        self.fake.set_vpn(True)
        self.step()
        self.assertEqual(self.eng.state, "armed")

    def test_vpn_that_never_returns_after_wake_still_trips(self):
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(600)
        self.step(2, 14)                   # 28 s: grace (20 s) and delay (3 s) are over
        self.assertEqual(self.eng.state, "tripped")

    def test_wake_grace_can_be_turned_off(self):
        self.store.update_settings({"wakeGraceSec": 0})
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(600)
        self.step(2, 3)
        self.assertEqual(self.eng.state, "tripped")

    def test_main_process_is_asked_first_then_helpers(self):
        main = self.chrome_pids()[0]
        helper = self.chrome_pids()[1]
        self.eng.start()
        self.step()
        self.fake.set_vpn(False)
        self.step(2, 3)
        order = [pid for pid, sig in self.fake.sent if sig == 15]
        self.assertLess(order.index(main), order.index(helper))


class TargetTests(EngineCase):
    def test_command_line_target(self):
        self.fake.spawn("/opt/homebrew/bin/codex")
        self.fake.spawn("/usr/local/bin/codex-helper")
        self.store.add_target({"kind": "process", "pattern": "codex*"})
        plan = {p["target"]["id"]: p["pids"] for p in self.eng.plan()}
        self.assertEqual(len(plan["proc:codex*"]), 2)

    def test_protected_patterns_are_rejected(self):
        for bad in ("*", "**", "fi*", "launchd", "Finder", "?", "a", "bash", "*d", "win*"):
            self.assertIsNotNone(config.validate_pattern(bad), bad)
        for good in ("codex", "language_server*", "node-agent", "Antigravity*"):
            self.assertIsNone(config.validate_pattern(good), good)

    def test_helper_processes_inside_bundle_match(self):
        t = {"kind": "app", "path": CHROME}
        helper = CHROME + "/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
        self.assertTrue(match_target(t, helper))
        self.assertFalse(match_target(t, "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta"))


class SettingsTests(EngineCase):
    def test_values_are_clamped_and_typed(self):
        s = self.store.update_settings({"delaySec": 9999, "graceSec": -5, "forceQuit": "yes", "detection": "nonsense", "bogus": 1})
        self.assertEqual(s["delaySec"], 60)
        self.assertEqual(s["graceSec"], 0)
        self.assertIs(s["forceQuit"], True)
        self.assertEqual(s["detection"], "route")
        self.assertNotIn("bogus", s)

    def test_roundtrip_on_disk(self):
        self.store.update_settings({"delaySec": 9})
        again = config.Store(self.dir)
        self.assertEqual(again.settings["delaySec"], 9)
        self.assertEqual(again.targets[0]["path"], CHROME)

    def test_learn_real_ip_needs_vpn_off(self):
        self.eng.tick()
        with self.assertRaises(ValueError):
            self.eng.learn_real_ip()
        self.fake.set_vpn(False)
        self.eng.tick()
        self.assertEqual(self.eng.learn_real_ip(), self.fake.ip_real)


if __name__ == "__main__":
    unittest.main()
