"""Compare two rulesets by what they do to representative packets.

The question answered is "what would this change newly allow or block?". Both
rulesets are traced with the existing three-valued tracer over a set of probe
packets built from the values the rulesets themselves mention.

Why a finite probe set is enough for the fields it varies: a rule matches a
port by range and an address by network, so the verdict only changes at range
and network boundaries. Probes are placed at the start of every cell those
boundaries create (the bottom of each space, each range's low end, the port after
each range's high end, each network's first and one-past-last address), at each
interface name and wildcard, and at one protocol no rule names. This covers ports,
addresses, interface names and protocols as the rules express them, and says
nothing about fields the rules do not mention or matches ruleglass cannot evaluate
(those yield UNCERTAIN, reported separately).
"""
from __future__ import annotations

import ipaddress
import itertools

from .trace import Packet, trace

PORT_PROTOS = ("tcp", "udp", "sctp")
MAX_PROBES = 20000
OUTSIDER_V4, OUTSIDER_V6 = "203.0.113.77", "2001:db8::77"
OTHER_IF = "other0"      # stands for any interface the rulesets do not name
OTHER_PROTO = "253"      # reserved for experiments; stands for any protocol no rule names
STATES = ("NEW", "ESTABLISHED", "RELATED", "INVALID")


def _rules(parsed, full=False):
    tables = parsed["tables"].values() if full else [parsed["tables"].get("filter", {"chains": {}})]
    return [r for table in tables for c in table["chains"].values() for r in c["rules"]]


def _collect(parsed_list, full=False):
    kinds = {"proto": set(), "sport": [], "dport": [], "src": [], "dst": [], "iif": set(), "oif": set(), "state": False,
             "states": set(), "flags": False, "icmp": set()}
    for parsed in parsed_list:
        for r in _rules(parsed, full):
            for kind, val, *_ in r["conds"]:
                if kind == "tcpflags":
                    kinds["flags"] = True
                elif kind == "proto":
                    if val != "all":
                        kinds["proto"].add(val)
                elif kind == "l4":
                    kinds["proto"] |= val
                elif kind in ("sport", "dport", "th_sport", "th_dport"):
                    kinds[kind[-5:]] += val
                elif kind in ("src", "dst"):
                    kinds[kind] += val
                elif kind in ("iif", "oif"):
                    kinds[kind] |= {val} if isinstance(val, str) else set(val)
                elif kind == "icmptype":
                    for wanted in val[1]:
                        if wanted is not None:
                            kinds["icmp"].add(wanted)
                elif kind == "state":
                    kinds["state"] = True
                    kinds["states"] |= val
    return kinds


def _families(parsed_list, full=False):
    """The IP versions worth probing.

    An iptables dump describes one IP version (the one its addresses show, IPv4 if it names none), so a
    comparison that includes one is limited to that. nft output covers whatever its tables and rules say.
    """
    def named(parsed):
        out = set()
        for r in _rules(parsed, full):
            for kind, val, *_ in r["conds"]:
                if kind in ("src", "dst"):
                    out |= {n.version for n in val}
        return out

    dumps = [p for p in parsed_list if p.get("hooks") is None]
    if dumps:
        return sorted(set().union(*(named(p) for p in dumps))) or [4]
    out = set()
    for parsed in parsed_list:
        out |= named(parsed)
        for chain in parsed["tables"].get("filter", {"chains": {}})["chains"].values():
            if "hook" in chain:
                out |= {"ip": {4}, "ip6": {6}}.get(chain["family"], {4, 6})
    return sorted(out) or [4]


def _icmp_points(wanted):
    """ICMP (type, code) pairs worth probing: each one a rule names, a neighbouring code, and a type none names."""
    pts = {(253, 0)}                      # a type reserved for experiments, which no rule names
    for kind, code in wanted:
        pts.add((kind, 0 if code is None else code))
        if code is not None:
            pts.add((kind, code + 1 if code < 255 else code - 1))
    return sorted(pts)


def _port_points(ranges):
    pts = {1}                       # real traffic uses ports 1-65535
    for lo, hi in ranges:
        pts.add(max(lo, 1))
        if hi + 1 <= 65535:
            pts.add(hi + 1)
    return sorted(p for p in pts if 0 <= p <= 65535)


def _addr_points(nets, families=(4,)):
    """Sample addresses for one side. *families* are the IP versions the two rulesets use."""
    if not nets:
        return [None]
    pts = {OUTSIDER_V6 if v == 6 else OUTSIDER_V4 for v in families}
    for n in nets:
        pts.add(str(n.network_address))
        nxt = int(n.broadcast_address) + 1
        if nxt < 2 ** n.max_prefixlen:
            pts.add(str(ipaddress.ip_address(nxt) if n.version == 4 else ipaddress.IPv6Address(nxt)))
    for version in {n.version for n in nets}:
        lowest = min(int(n.network_address) for n in nets if n.version == version)
        addrs = (ipaddress.ip_address(a) for a in pts)
        if not any(a.version == version and int(a) < lowest for a in addrs) and lowest > 0:
            pts.add("0.0.0.0" if version == 4 else "::")      # the block below every network
    return sorted(pts, key=lambda a: (ipaddress.ip_address(a).version, int(ipaddress.ip_address(a))))


def _iface_points(patterns):
    if not patterns:
        return [None]
    exact = {p for p in patterns if not p.endswith("+")}
    wild = {p[:-1] for p in patterns if p.endswith("+")}

    def fresh(prefix):
        """A name under *prefix* that no exact name or narrower wildcard claims."""
        for n in range(1000):
            name = f"{prefix}{n}"
            if name not in exact and not any(w != prefix and name.startswith(w) for w in wild if len(w) > len(prefix)):
                return name
        return None

    pts = set(exact) | {fresh(w) for w in wild}
    for base in (OTHER_IF[:-1], "zz", "q_"):
        name = next((f"{base}{n}" for n in range(1000)
                     if f"{base}{n}" not in exact and not any(f"{base}{n}".startswith(w) for w in wild)), None)
        if name:
            pts.add(name)
            break
    return sorted(p for p in pts if p)


# The TCP flags a packet in each state normally carries.
STATE_FLAGS = {"NEW": ("syn",), "ESTABLISHED": ("ack",)}


def build_probes(parsed_list, states=("NEW",), full=False, local=()):
    """Return (probes, capped). Each probe is a dict of Packet keyword arguments."""
    k = _collect(parsed_list, full)
    protos = sorted(k["proto"] | {"tcp", "udp", OTHER_PROTO})
    families = _families(parsed_list, full)
    # the host's own addresses decide where a translated packet goes, so packets to them are worth probing
    k["dst"] += [ipaddress.ip_network(a) for a in local]
    nft = any(p.get("hooks") is not None for p in parsed_list)
    srcs, dsts = (_addr_points([n for n in k[side] if n.version in families], families) for side in ("src", "dst"))
    iifs, oifs = _iface_points(k["iif"]), _iface_points(k["oif"])
    st = list(states) if k["state"] else ["NEW"]
    if len(st) > 1 and "UNTRACKED" in k["states"]:
        st.append("UNTRACKED")
    probes, capped = [], False
    for proto in protos:
        if proto in PORT_PROTOS:
            sports = _port_points(k["sport"]) if k["sport"] else [None]
            dports = _port_points(k["dport"]) if k["dport"] else [None]
        else:
            sports = dports = [None]
        types = _icmp_points(k["icmp"]) if proto in ("icmp", "icmpv6") and k["icmp"] else [None]
        for combo in itertools.product(srcs, dsts, sports, dports, iifs, oifs, st, types):
            s, d, sp, dp, i, o, state, icmp_type = combo
            if s and d and (":" in s) != (":" in d):
                continue                    # no packet mixes IPv4 and IPv6
            if proto in ("icmp", "icmpv6") and any(a and (":" in a) != (proto == "icmpv6") for a in (s, d)):
                continue                    # ICMP is IPv4 only, ICMPv6 IPv6 only
            # with no address to show the IP version, nft chains need to be told
            for family in (families if nft and not s and not d else (None,)):
                if family and proto in ("icmp", "icmpv6") and (family == 6) != (proto == "icmpv6"):
                    continue
                if len(probes) >= MAX_PROBES:
                    return probes, True
                probe = dict(proto=proto, src=s, dst=d, sport=sp, dport=dp, iif=i, oif=o, state=state)
                if icmp_type is not None:
                    probe["icmp_type"] = icmp_type
                if proto == "tcp" and k["flags"] and state in STATE_FLAGS:
                    probe["tcp_flags"] = STATE_FLAGS[state]
                if family:
                    probe["family"] = family
                probes.append(probe)
    return probes, capped


def _describe(rewrites):
    """How an accepted packet was changed, in words; "" if it was not."""
    r = dict(rewrites)
    parts = []
    if "dst" in r or "dport" in r:
        port = f" port {r['dport']}" if r.get("dport") is not None else ""
        parts.append(f"to {r.get('dst', 'the same host')}{port}")
    if "source" in r:
        parts.append(f"from {r['source']}")
    if "mark" in r:
        parts.append(f"mark {r['mark']:#x}")
    if r.get("untracked"):
        parts.append("untracked")
    return ", ".join(parts)


def _verdict(parsed, chain, probe, full, local):
    """(verdict, what an UNCERTAIN verdict rests on, how it may be rewritten if accepted)."""
    try:
        res = trace(parsed, chain, Packet(**probe), depends=True, full=full, local=local)
    except ValueError:
        return "NO-CHAIN", None, ""
    changed = " or ".join(sorted({_describe(w) or "unchanged" for w in res.get("accepted_as", ())}))
    return res["verdict"], res.get("depends"), "" if changed == "unchanged" else changed


def _kind(old, new, same_grounds=True):
    if old == new:
        # two UNCERTAIN answers are the same answer only if they hang on the same rules
        return None if same_grounds else "undetermined"
    if "UNCERTAIN" in (old, new):
        return "undetermined"
    if new == "ACCEPT":
        return "opened"
    if old == "ACCEPT":
        return "closed"
    return "changed"


def diff_rulesets(old, new, chain="INPUT", states=("NEW",), full=False, local=()):
    probes, capped = build_probes([old, new], states, full, local)
    changes, tallies = [], {"opened": 0, "closed": 0, "changed": 0, "undetermined": 0, "same": 0}
    for p in probes:
        (a, grounds_a, to_a), (b, grounds_b, to_b) = (_verdict(side, chain, p, full, local) for side in (old, new))
        kind = _kind(a, b, grounds_a == grounds_b)
        if to_a != to_b and a == b and a in ("ACCEPT", "UNCERTAIN"):
            # accepted both times, but sent somewhere else or sent on differently
            kind = kind or "changed"
            a, b = f"{a} {to_a or 'unchanged'}", f"{b} {to_b or 'unchanged'}"
        if kind is None:
            tallies["same"] += 1
            continue
        tallies[kind] += 1
        changes.append({"kind": kind, "old": a, "new": b, **p})
    scope = ("this follows the raw, mangle, nat and filter chains, and counts a different translation as a change." if full else
             "this compares filter-table behaviour only. NAT, mangle and raw rules are not followed without --all-tables,")
    notes = ["Probes are representative packets built from the values the two rulesets mention; " + scope
             + (" Matches ruleglass cannot evaluate make a verdict UNCERTAIN." if full else
                " and matches ruleglass cannot evaluate make a verdict UNCERTAIN.")]
    if any("tcp_flags" in p for p in probes):
        notes.append("TCP probes carry SYN when NEW and ACK when ESTABLISHED.")
    if changes:
        notes.append("Addresses and interfaces listed are sample packets from the affected blocks; a grouped line lists the values seen, not every combination.")
    if any(c.get("iif") == OTHER_IF or c.get("oif") == OTHER_IF for c in changes):
        notes.append(f"{OTHER_IF} stands for any interface the rulesets do not name.")
    if (old.get("hooks") is None) != (new.get("hooks") is None):
        notes.append(f"One side is an iptables dump, which describes one IP version, so only IPv{' and IPv'.join(map(str, _families([old, new], full)))} was compared.")
    for label, parsed in (("old", old), ("new", new)):
        if parsed["errors"]:
            notes.append(f"{label} ruleset: {len(parsed['errors'])} part(s) of the input were not understood.")
        notes += [f"{label} ruleset: {n}" for n in parsed.get("notes", [])]
    if capped:
        notes.append(f"Stopped at {MAX_PROBES} probes; the comparison is incomplete.")
    if not _rules(old, full) and not _rules(new, full):
        notes.append("Neither ruleset has a filter table.")
    groups = group(changes)
    points = _collect([old, new], full)
    for g in groups:
        g["dport_ranges"] = _ranges(g["dports"], _port_points(points["dport"]))
        g["sport_ranges"] = _ranges([g["sport"]], _port_points(points["sport"]))
    return {"chain": chain, "probes": len(probes), "families": _families([old, new], full), "summary": tallies,
            "changes": changes, "groups": groups, "notes": notes}


def _ranges(ports, points):
    """Turn probe ports into the port ranges they stand for, merging neighbours."""
    if ports == [None]:
        return []
    out = []
    for p in sorted(ports):
        after = [q for q in points if q > p]
        hi = after[0] - 1 if after else 65535
        if out and out[-1][1] + 1 == p:
            out[-1][1] = hi
        else:
            out.append([p, hi])
    return out


def group(changes):
    """Merge changes that differ only by destination port into port ranges."""
    buckets = {}
    for c in changes:
        key = (c["kind"], c["old"], c["new"], c["proto"], c["src"], c["dst"], c["sport"], c["iif"], c["oif"], c["state"],
               c.get("family"), c.get("icmp_type"))
        buckets.setdefault(key, []).append(c["dport"])
    rows = {}
    for (kind, old, new, proto, src, dst, sport, iif, oif, state, family, icmp_type), ports in buckets.items():
        rk = (kind, old, new, proto, tuple(sorted(ports, key=lambda x: -1 if x is None else x)), sport, state, icmp_type)
        row = rows.setdefault(rk, {"kind": kind, "old": old, "new": new, "proto": proto, "dports": [p for p in rk[4]], "icmp_type": icmp_type,
                                   "sport": sport, "state": state, "src": set(), "dst": set(), "iif": set(), "oif": set(),
                                   "families": set()})
        if family:
            row["families"].add(family)
        for fld, val in (("src", src), ("dst", dst), ("iif", iif), ("oif", oif)):
            if val is not None:
                row[fld].add(val)
    out = []
    for r in rows.values():
        for fld in ("src", "dst", "iif", "oif", "families"):
            r[fld] = sorted(r[fld])
        out.append(r)
    order = {"opened": 0, "undetermined": 1, "changed": 2, "closed": 3}
    out.sort(key=lambda r: (order[r["kind"]], r["proto"], r["dports"][0] if r["dports"] and r["dports"][0] is not None else -1))
    return out


def _ports(ranges):
    if not ranges:
        return ""
    return "/" + ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)


def to_text(res):
    s = res["summary"]
    out = [f"ruleglass diff ({res['chain']}): {res['probes']} probes; {s['opened']} newly allowed, {s['closed']} newly blocked, "
           f"{s['changed']} other change, {s['undetermined']} undetermined, {s['same']} unchanged"]
    for n in res["notes"]:
        out.append("note: " + n)
    word = {"opened": "NEWLY ALLOWED", "closed": "NEWLY BLOCKED", "changed": "CHANGED", "undetermined": "UNDETERMINED"}
    for g in res["groups"]:
        where = []
        for fld, label in (("src", "from"), ("dst", "to"), ("iif", "in"), ("oif", "out")):
            if g[fld]:
                where.append(f"{label} {', '.join(g[fld][:6])}" + (f" (+{len(g[fld]) - 6} more)" if len(g[fld]) > 6 else ""))
        if g["sport_ranges"]:
            where.append("source port " + _ports(g["sport_ranges"])[1:])
        if g["state"] != "NEW":
            where.append(f"state {g['state']}")
        if len(g["families"]) == 1 and not g["src"] and not g["dst"] and res["families"] != g["families"]:
            where.append(f"IPv{g['families'][0]} only")
        proto = "other-protocols" if g["proto"] == OTHER_PROTO else g["proto"]
        if g.get("icmp_type"):
            proto += f" type {g['icmp_type'][0]}/{g['icmp_type'][1]}"
        out.append(f"{word[g['kind']]:<13} {proto}{_ports(g['dport_ranges'])}  {g['old']} -> {g['new']}  " + "; ".join(where))
    if not res["groups"]:
        out.append("No difference for any probe.")
    return "\n".join(out) + "\n"
