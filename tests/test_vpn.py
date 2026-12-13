import unittest

from sentinel import vpn
from sentinel.system import parse_ppid, parse_ps

ROUTE_TUNNEL = """   route to: 1.1.1.1
destination: default
       mask: default
    gateway: 10.255.255.1
  interface: utun4
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""
ROUTE_DIRECT = "   route to: 1.1.1.1\n  interface: en0\n"


class RouteTests(unittest.TestCase):
    def test_parse_route(self):
        self.assertEqual(vpn.parse_route_iface(ROUTE_TUNNEL), "utun4")
        self.assertEqual(vpn.parse_route_iface(ROUTE_DIRECT), "en0")
        self.assertIsNone(vpn.parse_route_iface("route: writing to routing socket: not in table"))

    def test_tunnel_names(self):
        for name in ("utun0", "utun7", "ipsec0", "ppp0", "tun1", "wg0"):
            self.assertTrue(vpn.is_tunnel_iface(name), name)
        for name in ("en0", "en5", "lo0", "bridge0", "awdl0", None, ""):
            self.assertFalse(vpn.is_tunnel_iface(name), name)

    def test_classify(self):
        self.assertEqual(vpn.classify_route(["utun4", "utun4"]), "tunnel")
        self.assertEqual(vpn.classify_route(["en0", "en0"]), "direct")
        self.assertEqual(vpn.classify_route(["utun4", "en0"]), "direct")
        self.assertEqual(vpn.classify_route(["utun4", None]), "direct")
        self.assertEqual(vpn.classify_route([None, None]), "offline")


class WindscribeTests(unittest.TestCase):
    def test_connected(self):
        r = vpn.parse_windscribe_status("Internet: Connected\nLogin state: Logged in\nConnect state: Connected: Toronto\nFirewall state: On\n")
        self.assertEqual(r["state"], "connected")
        self.assertEqual(r["detail"], "Toronto")

    def test_pending_tunnel_test_marker(self):
        r = vpn.parse_windscribe_status("Connect state: *Connected: Toronto [Network interference]")
        self.assertEqual(r["state"], "connected")

    def test_disconnected_and_connecting(self):
        self.assertEqual(vpn.parse_windscribe_status("Connect state: Disconnected")["state"], "disconnected")
        self.assertEqual(vpn.parse_windscribe_status("Connect state: Connecting")["state"], "connecting")
        self.assertEqual(vpn.parse_windscribe_status("Connect state: Disconnecting")["state"], "connecting")

    def test_city_name_cannot_fool_it(self):
        r = vpn.parse_windscribe_status("Internet: Connected\nConnect state: Disconnected\nLast location: Connected Springs")
        self.assertEqual(r["state"], "disconnected")

    def test_real_output_from_current_windscribe(self):
        raw = ("Login:       Logged in\nConnection:  Connected to Frankfurt - Wurstchen\nProtocol:    Stealth:443\n"
               "IP:          87.249.132.116 (VPN)\nFirewall:    On\nData usage:  6.63 GB / Unlimited\nInternet:    Available")
        r = vpn.parse_windscribe_status(raw)
        self.assertEqual(r["state"], "connected")
        self.assertEqual(r["detail"], "Frankfurt - Wurstchen")
        self.assertEqual(vpn.parse_windscribe_status("Login: Logged in\nConnection:  Disconnected\nInternet: Available")["state"], "disconnected")
        self.assertEqual(vpn.parse_windscribe_status("Connection:  Connecting...")["state"], "connecting")

    def test_unreadable_is_unknown_never_down(self):
        self.assertEqual(vpn.parse_windscribe_status("")["state"], "unknown")
        self.assertEqual(vpn.parse_windscribe_status("Error: service not running")["state"], "unknown")
        self.assertEqual(vpn.parse_windscribe_status("Connect state: Verbunden")["state"], "unknown")

    def test_bare_state_line_fallback(self):
        self.assertEqual(vpn.parse_windscribe_status("Disconnected")["state"], "disconnected")


class DecideTests(unittest.TestCase):
    CONN = {"state": "connected"}
    DISC = {"state": "disconnected"}
    UNK = {"state": "unknown"}

    def test_route_mode(self):
        self.assertTrue(vpn.decide("route", ["utun4", "utun4"], self.UNK)["up"])
        v = vpn.decide("route", ["en0", "en0"], self.CONN)
        self.assertFalse(v["up"])
        self.assertIn("en0", v["reasons"][0])

    def test_offline_is_flagged_not_up(self):
        v = vpn.decide("route", [None, None], self.UNK)
        self.assertFalse(v["up"])
        self.assertTrue(v["offline"])

    def test_both_mode_either_down_counts(self):
        self.assertTrue(vpn.decide("both", ["utun4", "utun4"], self.CONN)["up"])
        self.assertTrue(vpn.decide("both", ["utun4", "utun4"], self.UNK)["up"])
        self.assertFalse(vpn.decide("both", ["utun4", "utun4"], self.DISC)["up"])
        self.assertFalse(vpn.decide("both", ["en0", "en0"], self.CONN)["up"])

    def test_windscribe_mode_and_fallback(self):
        self.assertTrue(vpn.decide("windscribe", ["en0", "en0"], self.CONN)["up"])
        self.assertFalse(vpn.decide("windscribe", ["utun4", "utun4"], self.DISC)["up"])
        fallback = vpn.decide("windscribe", ["utun4", "utun4"], self.UNK)
        self.assertTrue(fallback["up"])
        self.assertTrue(any("unreadable" in r for r in fallback["reasons"]))

    def test_ip_leak_overrides(self):
        v = vpn.decide("route", ["utun4", "utun4"], self.CONN, ip_leak=True)
        self.assertFalse(v["up"])


class SystemParserTests(unittest.TestCase):
    def test_ps_keeps_paths_with_spaces(self):
        rows = parse_ps("  101   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n    1     0 /sbin/launchd\n")
        self.assertEqual(rows[0], (101, 501, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
        self.assertEqual(rows[1], (1, 0, "/sbin/launchd"))

    def test_ppid(self):
        self.assertEqual(parse_ppid("  10     1\n  20    10\n"), {10: 1, 20: 10})


class WindscribeGateTests(unittest.TestCase):
    def test_cli_is_never_called_when_windscribe_is_not_running(self):
        from sentinel import system
        calls = []
        real_run = system.run
        system.run = lambda cmd, timeout=6: calls.append(cmd) or (0, "Connect state: Connected: X", "")
        try:
            s = system.System()
            s.windscribe_cli = lambda: "/Applications/Windscribe.app/Contents/MacOS/windscribe-cli"
            s.processes = lambda: [(1, 501, "/usr/sbin/cfprefsd")]
            r = s.windscribe_status()
            self.assertEqual(calls, [])
            self.assertFalse(r["running"])
            self.assertTrue(r["installed"])
            s.processes = lambda: [(7, 501, "/Applications/Windscribe.app/Contents/MacOS/Windscribe")]
            r = s.windscribe_status()
            self.assertEqual(len(calls), 1)
            self.assertEqual(r["state"], "connected")
        finally:
            system.run = real_run


if __name__ == "__main__":
    unittest.main()
