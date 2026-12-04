"""Read `ip route` output, so the interface a packet leaves by does not have to be given by hand.

Takes the text of `ip route show` or `ip -6 route show` (add `table local` to include the host's own addresses),
or the JSON from `ip -j route`. The longest matching prefix wins and, among equals, the lowest metric. Policy
routing (`ip rule`), other tables, source-based routes and marks are not read. A route with several next hops on
different interfaces gives no single answer.
"""
from __future__ import annotations

import ipaddress
import json

BLOCKING = {"unreachable", "blackhole", "prohibit", "throw"}
TYPES = BLOCKING | {"local", "broadcast", "multicast", "anycast", "unicast"}


class RouteError(Exception):
    pass


class Routes:
    def __init__(self):
        self.entries = []              # (network, metric, kind, devs)
        self.local = []                # the host's own addresses

    def add(self, net, metric, kind, devs):
        if kind == "local":
            self.local.append(str(net.network_address))
            return
        if kind in ("broadcast", "multicast", "anycast"):
            return
        self.entries.append([net, metric, kind, [d for d in devs if d]])
        return self.entries[-1][3]

    def lookup(self, dst):
        """("dev", name) | ("none", None) for no route | ("blocked", kind) | ("unknown", None) for several interfaces."""
        addr = ipaddress.ip_address(dst)
        best = None
        for net, metric, kind, devs in self.entries:
            if net.version != addr.version or addr not in net:
                continue
            key = (-net.prefixlen, metric)
            if best is None or key < best[0]:
                best = (key, kind, devs)
        if best is None:
            return ("none", None)
        _, kind, devs = best
        if kind in BLOCKING:
            return ("blocked", kind)
        if len(set(devs)) == 1:
            return ("dev", devs[0])
        return ("unknown", None)


def _network(text):
    if text in ("default", "0.0.0.0/0"):
        return None
    return ipaddress.ip_network(text, strict=False)


def _default(version):
    return ipaddress.ip_network("0.0.0.0/0" if version == 4 else "::/0")


def _family_of(items):
    """Family of a table, taken from its non-default routes (None when mixed or empty)."""
    seen = {n.version for n in items if n is not None}
    return seen.pop() if len(seen) == 1 else None


def parse_routes(text, family=None):
    """Read `ip route` text or `ip -j route` JSON.

    A `default` route with no gateway does not say which family it belongs to, so it
    takes `family` when given, else the family of the rest of the table, else IPv4.
    """
    text = text.lstrip("﻿ \t\r\n")
    routes = Routes()
    if text.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise RouteError(f"the route file is not valid JSON: {e.msg}") from e
        nets = [None if r.get("dst", "default") == "default" else _network(r["dst"]) for r in data]
        fam = family or _family_of(nets) or 4
        for r, net in zip(data, nets):
            kind = r.get("type", "unicast")
            devs = [n.get("dev") for n in r.get("nexthops", [])] or [r.get("dev")]
            if net is None:
                net = _default(6 if ":" in str(r.get("gateway", "")) else fam)
            routes.add(net, r.get("metric", 0), kind, devs)
        routes.entries = [(n, m, k, tuple(d)) for n, m, k, d in routes.entries]
        return routes
    if family is None:
        found = []
        for raw in text.splitlines():
            w = raw.split()
            if w and w[0] in TYPES:
                w = w[1:]
            if w and w[0] not in ("default", "nexthop"):
                try:
                    found.append(ipaddress.ip_network(w[0], strict=False))
                except ValueError:
                    pass
        family = _family_of(found)
    pending = None                                   # a multipath route spread over several lines
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        words = line.split()
        try:
            if words[0] == "nexthop":
                if pending is not None and "dev" in words:
                    pending.append(words[words.index("dev") + 1])
                continue
            pending = None
            kind = words.pop(0) if words[0] in TYPES else "unicast"
            dest = words.pop(0)
            if dest == "default":
                net = None
            else:
                net = ipaddress.ip_network(dest, strict=False)
            fields = {words[i]: words[i + 1] for i in range(0, len(words) - 1) if words[i] in ("dev", "metric", "via")}
            if net is None:
                net = _default(6 if ":" in fields.get("via", "") else (family or 4))
            devs = [fields["dev"]] if "dev" in fields else []
            added = routes.add(net, int(fields.get("metric", 0)), kind, devs)
            if "dev" not in fields and kind not in BLOCKING and added is not None:
                pending = added                       # `nexthop ... dev X` lines follow
        except (ValueError, IndexError) as e:
            raise RouteError(f"line {number}: cannot read this route: {line[:60]}") from e
    routes.entries = [(n, m, k, tuple(d)) for n, m, k, d in routes.entries]
    return routes
