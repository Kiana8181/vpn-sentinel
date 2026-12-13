"""VPN detection: pure functions that turn command output into a verdict. No side effects, fully unit tested."""

import re

# Interface name prefixes that mean "this traffic goes through a tunnel".
# Windscribe (WireGuard, OpenVPN, IKEv2, Stealth) all show up as utunN on macOS.
TUNNEL_PREFIXES = ("utun", "ipsec", "ppp", "tun", "tap", "wg")

# Two well known public addresses. `route -n get` only asks the routing table, it sends no traffic.
ROUTE_PROBES = ("1.1.1.1", "9.9.9.9")


def is_tunnel_iface(name):
    return bool(name) and name.startswith(TUNNEL_PREFIXES)


def parse_route_iface(text):
    """`route -n get <addr>` -> interface name or None."""
    m = re.search(r"^\s*interface:\s*(\S+)", text or "", re.MULTILINE)
    return m.group(1) if m else None


def classify_route(ifaces):
    """[iface or None, ...] -> 'tunnel' (all probes use a tunnel), 'direct' (at least one does not), 'offline' (no route)."""
    known = [i for i in ifaces if i]
    if not known:
        return "offline"
    if all(is_tunnel_iface(i) for i in known) and len(known) == len(ifaces):
        return "tunnel"
    return "direct"


def parse_windscribe_status(text):
    """`windscribe-cli status` -> {"state": connected|disconnected|connecting|unknown, "detail": str}.

    The CLI prints a line such as `Connection:  Connected to Frankfurt` (older builds: `Connect state: Connected: Toronto`). A leading `*` before Connected means a
    tunnel test is pending, and a `[Network interference]` suffix means the test found problems. Only that one
    line decides the state, so a city called "Disconnected Springs" can never fool it. Anything we do not
    recognise is reported as 'unknown' and ignored by the engine (never treated as "down").
    """
    text = text or ""
    value = None
    # Current Windscribe prints `Connection:  Connected to Frankfurt - ...`; older builds print `Connect state: ...`.
    m = re.search(r"(?im)^\s*(?:connect(?:ion)?\s*state|connection)\s*:\s*(.+?)\s*$", text)
    if m:
        value = m.group(1)
    else:
        m = re.search(r"(?im)^\s*\*?\s*(disconnected|disconnecting|connecting|connected)\b(.*)$", text)
        if m:
            value = m.group(1) + m.group(2)
    if value is None:
        return {"state": "unknown", "detail": ""}
    cleaned = value.lstrip("* ").strip()
    low = cleaned.lower()
    if low.startswith("disconnecting") or low.startswith("connecting"):
        return {"state": "connecting", "detail": cleaned}
    if low.startswith("disconnected"):
        return {"state": "disconnected", "detail": cleaned}
    if low.startswith("connected"):
        detail = cleaned[len("connected"):].lstrip(": ").strip()
        if detail.lower().startswith("to "):
            detail = detail[3:].strip()
        return {"state": "connected", "detail": detail}
    return {"state": "unknown", "detail": cleaned}


def decide(mode, ifaces, ws, ip_leak=False):
    """Combine the signals into one verdict.

    mode: 'route'      any VPN, judged by where traffic leaves the Mac (default)
          'both'       the route AND the Windscribe app must both say connected
          'windscribe' the Windscribe app decides; falls back to the route if the app cannot be read
    Returns dict(up, offline, route, ifaces, reasons, basis).
    """
    route = classify_route(ifaces)
    ws_state = (ws or {}).get("state", "unknown")
    ws_known = ws_state in ("connected", "disconnected", "connecting")
    reasons = []
    offline = False
    basis = "route"

    if mode == "windscribe" and ws_known:
        basis = "windscribe"
        up = ws_state == "connected"
        if not up:
            reasons.append("Windscribe reports %s" % ws_state)
    else:
        up = route == "tunnel"
        offline = route == "offline"
        if route == "direct":
            shown = ", ".join(sorted(set(i for i in ifaces if i)))
            reasons.append("Traffic leaves via %s, not through a VPN tunnel" % shown)
        elif offline:
            reasons.append("No network route")
        if mode == "both" and ws_known and ws_state != "connected" and not offline:
            up = False
            basis = "route+windscribe"
            reasons.append("Windscribe reports %s" % ws_state)
        if mode == "windscribe" and not ws_known:
            reasons.append("Windscribe status unreadable, using the network route")

    if up and ip_leak:
        up = False
        reasons.append("Public IP is your real IP")
    return {"up": up, "offline": offline, "route": route, "ifaces": list(ifaces), "reasons": reasons, "basis": basis}
