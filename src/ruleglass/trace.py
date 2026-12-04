"""Trace a packet through a ruleset with three-valued matching.

By default only the filter chains are followed. With *full*, the packet goes through raw, mangle, nat and
filter chains in the order the kernel runs them, and is rewritten on the way as NAT, mark and notrack
rules say.
"""
from __future__ import annotations

import copy
import ipaddress
import itertools
import re

from .icmp import accepts
from .parse import ALL_MARK, NAT_TARGETS, NONTERMINAL, TERMINAL, USERSPACE, norm_proto, where

MAX_STEPS = 2_000_000     # rules visited in one trace
MAX_BRANCHES = 5000       # uncertain matches followed in one trace
STATUS_FLAGS = {"DNAT", "SNAT"}       # conntrack status, not something --state describes
# Targets that never decide anything. The last three belong to the raw table.
PASSING = NONTERMINAL | {"NOTRACK", "CT", "TRACE"}
CONNTRACK_PRIORITY = -200             # a notrack rule only works in chains that run before this
MAX_STATES = 32                       # differently rewritten versions of one packet that are followed
STAGES = {"INPUT": ("prerouting", "input"), "FORWARD": ("prerouting", "forward", "postrouting"),
          "OUTPUT": ("output", "postrouting")}
# Where each iptables table runs, as nftables priorities.
PRIORITY = {"raw": -300, "mangle": -150, "nat": -100, "filter": 0, "security": 50}
COMMENT = re.compile(r'(?: -m comment)? (?:--)?comment (?:"(?:[^"\\]|\\.)*"|\S+)')
PORT_PROTOS = ("tcp", "udp", "sctp", "udplite", "dccp")


class Packet:
    """*dst_type* is how the kernel classes the destination (LOCAL, UNICAST, BROADCAST, MULTICAST). Left out, it
    follows from the address and the chain; "UNKNOWN" switches that assumption off. *family* (4 or 6) follows
    from the addresses when they are given. *tcp_flags* is the set of flags on a TCP packet, *mark* its
    firewall mark and *nat* the connection's translation status ("DNAT", "SNAT"), each None if not known."""

    def __init__(self, proto=None, src=None, dst=None, sport=None, dport=None, iif=None, oif=None, state="NEW", dst_type=None,
                 family=None, tcp_flags=None, mark=None, nat=None, icmp_type=None, helper=None):
        self.proto = norm_proto(proto) if proto else None
        self.src = ipaddress.ip_address(src) if src else None
        self.dst = ipaddress.ip_address(dst) if dst else None
        self.sport, self.dport = sport, dport
        self.iif, self.oif, self.state = iif, oif, (state or "NEW").upper()
        self.dst_type = dst_type.upper() if dst_type else None
        versions = {a.version for a in (self.src, self.dst) if a is not None}
        if family:
            versions.add(int(family))
        if self.proto in ("icmp", "icmpv6"):
            versions.add(4 if self.proto == "icmp" else 6)      # each of the two exists in one IP version only
        if len(versions) > 1:
            raise ValueError("the source, destination and family do not agree on the IP version")
        self.family = versions.pop() if versions else None
        self.tcp_flags = None if tcp_flags is None else \
            frozenset({"ece": "ecn"}.get(f.lower(), f.lower()) for f in tcp_flags)
        self.mark = mark
        self.helper = helper            # the connection-tracking helper a rule assigned ("ftp"); "?" if one may have been
        self.icmp_type = icmp_type      # (type, code) of an ICMP packet; the code may be None; None if not known
        self.nat = None if nat is None else frozenset(n.upper() for n in nat)
        # Filled in while a packet is followed through all tables.
        self.local = ()                 # the host's own addresses, if told
        self.mapping = {}               # stage -> rewrite that connection tracking applies to a later packet
        self.natted = frozenset()       # stages at which a nat rule has already decided
        self.translations = 0           # nat rules applied to it
        self.moved = False              # sent to another address than it came with
        self.redirected = False
        self.leaves_as = None           # the source it is sent on with, after source NAT
        self.leaves_port = None         # and its source port, if a rule names one


BROADCAST = ipaddress.ip_address("255.255.255.255")


def _assumed_type(chain, dst):
    """What a packet seen by *chain* normally is. A subnet's broadcast address cannot be told apart from a host's."""
    if dst is not None and dst.is_multicast:
        return "MULTICAST"
    if dst == BROADCAST:
        return "BROADCAST"
    return {"INPUT": "LOCAL", "FORWARD": "UNICAST"}.get(chain)


def _only_group_addresses(nets):
    return all(n.network_address.is_multicast and n.broadcast_address.is_multicast or n.network_address == BROADCAST for n in nets)


def _iface(pattern, actual):
    if actual is None:
        return None
    return actual.startswith(pattern[:-1]) if pattern.endswith("+") else actual == pattern


def eval_cond(cond, pkt):
    """True / False / None (cannot tell)."""
    kind, val, *rest = cond
    neg = bool(rest and rest[0])
    r = None
    if kind in ("unknown", "source"):
        return None
    if kind == "proto":
        r = True if val == "all" else (None if pkt.proto is None else pkt.proto == val)
    elif kind == "l4":
        r = None if pkt.proto is None else pkt.proto in val
    elif kind == "family":
        r = None if pkt.family is None else pkt.family == val
    elif kind == "icmptype":
        family, wanted = val
        if pkt.proto is not None and pkt.proto != ("icmp" if family == 4 else "icmpv6"):
            r = False
        elif pkt.family is not None and pkt.family != family:
            r = False
        else:
            r = accepts(wanted, pkt.icmp_type)
            if r is not None and pkt.proto is None:
                r = None if r else False
    elif kind == "mark":
        if pkt.mark is not None:
            r = pkt.mark & val[1] == val[0]
    elif kind == "ctstatus":
        if pkt.nat is not None:
            r = bool(val & {n.lower() for n in pkt.nat})
    elif kind == "tcpflags":
        mode, mask, want = val
        if pkt.tcp_flags is not None:
            r = bool(pkt.tcp_flags & want) if mode == "any" else pkt.tcp_flags & mask == want
    elif kind in ("src", "dst"):
        ip = pkt.src if kind == "src" else pkt.dst
        r = None if ip is None else any(ip.version == n.version and ip in n for n in val)
        if r is None and kind == "dst" and pkt.dst_type in ("LOCAL", "UNICAST") and _only_group_addresses(val):
            r = False                   # not addressed to a group, so no multicast or broadcast rule applies
    elif kind == "dsttype":
        r = None if pkt.dst_type in (None, "UNKNOWN") else pkt.dst_type in val
    elif kind == "addrtype":
        # iptables' `-m addrtype`. For IPv4 the types come from the route, so an address is either local or unicast.
        # For IPv6 UNICAST and MULTICAST come from the address itself and only LOCAL from the route, so the host's own
        # address is both UNICAST and LOCAL (read from the kernel's source, and seen on a kernel with IPv6).
        if pkt.family == 6:
            r = _addrtype6(pkt, val)
        else:
            r = None if pkt.dst_type in (None, "UNKNOWN") else pkt.dst_type in val
    elif kind in ("sport", "dport"):
        port = pkt.sport if kind == "sport" else pkt.dport
        if pkt.proto is not None and pkt.proto not in PORT_PROTOS:
            r = False
        else:
            r = None if port is None else any(lo <= port <= hi for lo, hi in val)
    elif kind in ("th_sport", "th_dport"):
        # `th dport` reads those two bytes whatever the protocol; only for port protocols is that a port.
        port = pkt.sport if kind == "th_sport" else pkt.dport
        if port is not None and (pkt.proto is None or pkt.proto in PORT_PROTOS):
            r = any(lo <= port <= hi for lo, hi in val)
    elif kind in ("iif", "oif"):
        actual = pkt.iif if kind == "iif" else pkt.oif
        if actual is not None:
            r = any(_iface(p, actual) for p in ((val,) if isinstance(val, str) else val))
    elif kind == "state":
        if pkt.state is not None:
            r = pkt.state in val
            if not r and val & STATUS_FLAGS:
                r = None if pkt.nat is None else bool(val & pkt.nat)
    return r if r is None else (not r if neg else r)


def _addrtype6(pkt, wanted):
    """True / False / None for `-m addrtype --dst-type` on an IPv6 packet."""
    kind = pkt.dst_type
    if pkt.dst is not None and pkt.dst.is_multicast:
        kind = "MULTICAST"
    if kind in (None, "UNKNOWN"):
        return None
    local = kind == "LOCAL" or (pkt.dst is not None and str(pkt.dst) in pkt.local)
    classes = {"MULTICAST"} if kind == "MULTICAST" else {"UNICAST"} | ({"LOCAL"} if local else set())
    if classes & wanted:
        return True
    # types that depend on the routing table (ANYCAST, UNREACHABLE, BLACKHOLE and the like) or on the address
    return None if wanted - {"UNICAST", "MULTICAST", "LOCAL"} else False


FLAG = {"proto": "--proto", "src": "--src", "dst": "--dst", "sport": "--sport", "dport": "--dport", "iif": "--in", "oif": "--out",
        "l4": "--proto", "family": "--family", "th_sport": "--sport", "th_dport": "--dport", "tcpflags": "--tcp-flags",
        "mark": "--mark", "icmptype": "--icmp-type"}


def why_unknown(rule, pkt):
    out = []
    for c in rule["conds"]:
        if eval_cond(c, pkt) is None:
            if c[0] in ("unknown", "source"):
                out.append(f"cannot evaluate {c[1]}")
            elif c[0] in ("dsttype", "addrtype"):
                out.append("destination type not known: --dst-type")
            elif c[0] == "state":
                out.append("cannot tell the connection's state" if pkt.state is None
                           else "cannot tell whether the connection was address-translated")
            elif c[0] == "ctstatus":
                out.append("cannot tell whether the connection was address-translated")
            else:
                out.append(f"packet field not given: {FLAG.get(c[0], c[0])}")
    return sorted(set(out))


def match_rule(rule, pkt):
    results = [eval_cond(c, pkt) for c in rule["conds"]]
    if any(r is False for r in results):
        return "no"
    return "maybe" if any(r is None for r in results) else "yes"


def _changed(pkt, **values):
    new = copy.copy(pkt)
    for name, value in values.items():
        setattr(new, name, value)
    return new


def _apply(pkt, effects, sure, priority):
    """The packet after a rule's side effects. When the rule only may match, what it would change is unknown."""
    for effect in effects:
        if effect[0] == "notrack":
            if priority is None or priority < CONNTRACK_PRIORITY:
                pkt = _changed(pkt, state="UNTRACKED" if sure or pkt.state == "UNTRACKED" else None,
                               nat=frozenset() if sure else pkt.nat, mapping={} if sure else pkt.mapping)
            continue
        if effect[0] == "helper":
            pkt = _changed(pkt, helper=effect[1] if sure else (pkt.helper if pkt.helper == effect[1] else "?"))
            continue
        mark = None
        if effect[0] == "mark":
            _, clear, flip = effect
            if pkt.mark is not None or clear == ALL_MARK:
                mark = (((pkt.mark or 0) & ~clear) ^ flip) & ALL_MARK
        if not sure and mark != pkt.mark:
            mark = None
        pkt = _changed(pkt, mark=mark)
    return pkt


def _translate(pkt, nat):
    """The packet after a nat rule. A part chosen at run time (a range, a map) becomes unknown."""
    kind = nat["kind"]
    new = _changed(pkt, translations=pkt.translations + 1)
    if kind in ("SNAT", "MASQUERADE"):
        new = _changed(new, leaves_port=nat["port"], leaves_as=nat["address"] or
                       ("the outgoing interface's address" if kind == "MASQUERADE" else "an address chosen at run time"))
        if nat["port"] is not None and pkt.sport is not None and nat["port"] != pkt.sport:
            changed = True
        elif nat["address"] and pkt.src is not None:
            changed = nat["address"] != str(pkt.src)
        else:                # the host's own packets may already carry the address masquerading picks
            changed = None if pkt.src is None or str(pkt.src) in pkt.local else True
        return _noted(new, "SNAT", changed)
    if kind == "REDIRECT":
        # to the incoming interface's own address: only certain when the host has just one
        mine = [a for a in pkt.local if ipaddress.ip_address(a).version == (pkt.family or 4)]
        new = _changed(new, dst=ipaddress.ip_address(mine[0]) if len(mine) == 1 else None, dst_type="LOCAL",
                       redirected=True, moved=True)
    elif nat["rewrites_address"]:
        address = ipaddress.ip_address(nat["address"]) if nat["address"] else None
        new = _changed(new, dst=address, dst_type="LOCAL" if address and str(address) in pkt.local else None,
                       moved=pkt.moved or address is None or address != pkt.dst)
    if nat["rewrites_port"]:
        new = _changed(new, dport=nat["port"])
    # The kernel counts a connection as translated only if something actually differs.
    if nat["rewrites_port"] and None not in (pkt.dport, new.dport) and pkt.dport != new.dport:
        changed = True
    elif kind != "REDIRECT" and not nat["rewrites_address"]:
        changed = None if nat["rewrites_port"] and None in (pkt.dport, new.dport) else False
    elif pkt.dst is not None and new.dst is not None:
        changed = pkt.dst != new.dst or (nat["rewrites_port"] and None in (pkt.dport, new.dport) and None)
    elif pkt.dst is None and new.dst is not None and str(new.dst) not in pkt.local:
        changed = True
    elif kind == "REDIRECT" and pkt.dst_type not in (None, "LOCAL"):
        changed = True
    else:
        changed = None
    return _noted(new, "DNAT", changed)


def _noted(pkt, status, changed):
    """Record the connection's translation status; None when it cannot be told."""
    if changed is False or pkt.nat is None:
        return pkt
    if changed is None:
        return pkt if status in pkt.nat else _changed(pkt, nat=None)
    return _changed(pkt, nat=pkt.nat | {status})


def moved(before, after):
    """Whether a packet was sent to another destination than it came with."""
    return after.redirected or after.dst != before.dst or after.dport != before.dport


def _walk(chains, start, pkt, spent, priority=None):
    """Depth-first over an explicit stack, so large rulesets cannot overflow Python's.

    Yields (status, path, uncertain, packet). *spent* counts the work of one trace and records whether it was
    cut short. A frame is (chain, rule index, path, uncertain, return frames, chains entered, forced, packet);
    "forced" means: apply this rule's target, treating its uncertain match as true.
    """
    todo = [(start, 0, (), (), (), (), False, pkt)]
    while todo:
        name, i, path, unc, returns, entered, forced, pkt = todo.pop()
        while True:
            rules = chains[name]["rules"]
            if i >= len(rules):
                if not returns:
                    yield ("END", list(path), list(unc), pkt)
                    break
                (name, i, entered), returns = returns[-1], returns[:-1]
                continue
            spent["steps"] += 1
            if spent["steps"] > MAX_STEPS:
                spent["truncated"] = True
                return
            r = rules[i]
            m = "maybe" if forced else match_rule(r, pkt)
            tgt = r["target"]
            effects = r.get("effects")
            if m == "no" or (m == "maybe" and (tgt in PASSING or tgt == "")):
                if m == "maybe" and effects:
                    pkt = _apply(pkt, effects, False, priority)
                i += 1                    # a logging rule cannot change the verdict
                continue
            step = {"chain": name, "line": r["line"], "where": where(r), "rule": r["raw"], "match": m}
            if m == "maybe":
                reason = f"{r['raw']}  [{'; '.join(why_unknown(r, pkt))}]"
                if not forced:
                    spent["branches"] += 1
                    if spent["branches"] > MAX_BRANCHES:
                        spent["truncated"] = True
                        return
                    todo.append((name, i, path, unc, returns, entered, True, pkt))
                    path += (dict(step, match="treated as not matching"),)
                    unc += (reason,)
                    i += 1
                    continue
                unc += (reason,)
                forced = False
            path += (step,)
            if effects:
                pkt = _apply(pkt, effects, True, priority)
            if tgt in TERMINAL:
                yield (tgt, list(path), list(unc), pkt)
                break
            if tgt in NAT_TARGETS and "nat" in r:
                yield ("ACCEPT", list(path), list(unc), _translate(pkt, r["nat"]))
                break
            if tgt == "RETURN":
                i = len(rules)
                continue
            if tgt in USERSPACE:
                asked = unc + (f"{r['raw']}  [a program in userspace decides]",)
                for verdict in ("ACCEPT", "DROP"):
                    yield (verdict, list(path), list(asked), pkt)
                break
            if tgt in PASSING or tgt == "":
                i += 1
                continue
            if tgt in chains:
                if tgt in entered or tgt == name:
                    yield ("LOOP", list(path), list(unc), pkt)
                    break
                if not r["goto"]:         # -g never comes back to this chain
                    returns += ((name, i + 1, entered),)
                entered += (name,)
                name, i = tgt, 0
                continue
            yield ("UNKNOWN:" + tgt, list(path), list(unc), pkt)
            break


def _chain_outcomes(chains, start, pkt, spent):
    for status, path, unc, after in _walk(chains, start, pkt, spent, chains[start].get("prio")):
        if status == "END":
            pol = chains[start]["policy"] or "ACCEPT"
            yield {"verdict": pol, "by": f"policy of {start}", "path": path, "uncertain": unc, "packet": after}
        else:
            yield {"verdict": status, "by": "rule", "path": path, "uncertain": unc, "packet": after}


def applies(chain, family):
    """Whether a chain sees packets of this IP version."""
    return chain.get("family") in (None, "inet", "ip" if family == 4 else "ip6")


def pipeline(parsed, full):
    """(chains, {stage: base chains in the order they run}) for nft output or, with *full*, an iptables dump."""
    if parsed.get("hooks") is not None:
        chains = {k: c for t, table in parsed["tables"].items() if full or t == "filter" for k, c in table["chains"].items()}
    else:
        chains = {}
        for tname, table in parsed["tables"].items():
            for name, chain in table["chains"].items():
                rules = [dict(r, target=f"{tname} {r['target']}") if r["target"] in table["chains"] else r
                         for r in chain["rules"]]
                merged = dict(chain, rules=rules)
                if name in ("PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING") and tname in PRIORITY:
                    priority = PRIORITY[tname]
                    if tname == "nat" and name in ("INPUT", "POSTROUTING"):
                        priority = 100
                    merged.update(hook=name.lower(), prio=priority, type="nat" if tname == "nat" else "filter")
                chains[f"{tname} {name}"] = merged
    stages = {}
    for position, (key, chain) in enumerate(chains.items()):
        if "hook" in chain:
            stages.setdefault(chain["hook"], []).append((chain.get("prio", 0), position, key))
    return chains, {stage: [key for *_, key in sorted(entries)] for stage, entries in stages.items()}


def _at_stage(pkt, stage, route):
    """The packet as a chain at this stage sees it: before routing there is no output interface yet, and a
    packet the host sends has no input interface. Both compare as an empty name."""
    missing = {"prerouting": "oif", "input": "oif", "output": "iif"}.get(stage)
    values = {missing: ""} if missing else {}
    if pkt.dst_type is None:
        values["dst_type"] = _assumed_type(route, pkt.dst)
    return _changed(pkt, **values) if values else pkt


def _after(result, before):
    """What a chain did to the packet, without what the stage view hid from it."""
    return _changed(result, iif=before.iif, oif=before.oif)


def _state_key(p):
    return (p.dst, p.dport, p.dst_type, p.mark, p.state, p.nat, p.redirected, p.moved, p.leaves_as, p.natted)


def _keep(states, pkt, trail):
    key = _state_key(pkt)
    if key not in states or len(trail["uncertain"]) < len(states[key][1]["uncertain"]):
        states[key] = (pkt, trail)


def _join(before, o):
    return dict(o, path=before["path"] + o["path"], uncertain=before["uncertain"] + o["uncertain"])


def _run_stage(chains, bases, stage, route, states, spent):
    """(outcomes that stop the packet, packets that got past) for one stage.

    A packet has to get past every base chain: a drop is final, an accept goes on to the next chain. Chains
    with the same priority run in an order nftables does not define, so each may be the one that stops it.
    The way through earlier chains is shown by an accepting path that rests on the fewest guesses.
    """
    stopped_all = []
    for priority, group in itertools.groupby(bases, key=lambda base: chains[base].get("prio", 0)):
        # A later packet of a translated connection is rewritten where the first one was: before any chain
        # that runs after the address translation priority.
        if priority >= -100:
            states = _remap(states, stage)
        names, survivors = list(group), {}
        for pkt, before in states.values():
            stopped, passing = [], []
            for base in names:
                seen = _at_stage(pkt, stage, route)
                if chains[base].get("type") == "nat":
                    if stage in pkt.natted or pkt.state in ("ESTABLISHED", "RELATED", "UNTRACKED", "INVALID"):
                        passing.append(None)     # nat rules only judge the first packet of a connection
                        continue
                accepted = []
                for o in _chain_outcomes(chains, base, seen, spent):
                    if o["verdict"] != "ACCEPT":
                        stopped.append((base, _join(before, o)))
                    else:
                        accepted.append(o)
                if accepted:
                    passing.append((base, accepted))
            tie = []
            if len({base for base, _ in stopped}) > 1 and len({o["verdict"] for _, o in stopped}) > 1:
                tie = [f"{' and '.join(names)} share a priority, so which runs first is not defined"]
            stopped_all += [dict(o, uncertain=o["uncertain"] + tie) for _, o in stopped]
            if len(passing) < len(names):              # one of them never lets the packet through
                continue
            frontier = {_state_key(pkt): (pkt, before)}
            for base in names:
                following = {}
                for now, trail in frontier.values():
                    nat = chains[base].get("type") == "nat"
                    if nat and (stage in now.natted or now.state in ("ESTABLISHED", "RELATED", "UNTRACKED", "INVALID")):
                        _keep(following, now, trail)
                        continue
                    accepted = [o for o in _chain_outcomes(chains, base, _at_stage(now, stage, route), spent)
                                if o["verdict"] == "ACCEPT"]
                    for o in sorted(accepted, key=lambda o: len(o["uncertain"])):
                        after = _after(o["packet"], now)
                        if nat and after.translations != now.translations:
                            after = _changed(after, natted=after.natted | {stage})
                        decided = trail["by"] if nat and o["by"] != "rule" else o["by"]
                        _keep(following, after, dict(_join(trail, o), by=trail["by"] if nat and trail["by"] else decided))
                frontier = following
            for now, trail in frontier.values():
                _keep(survivors, now, trail)
        states = survivors
        if len(states) > MAX_STATES:
            spent["truncated"] = True
            states = dict(list(states.items())[:MAX_STATES])
        if not states:
            break
    return stopped_all, _remap(states, stage)


def _remap(states, stage):
    """Apply, once, the rewrite connection tracking makes at this stage."""
    out = {}
    for pkt, trail in states.values():
        if stage in pkt.mapping:
            rewrite = pkt.mapping[stage]
            pkt = _changed(pkt, mapping={k: v for k, v in pkt.mapping.items() if k != stage}, **rewrite)
        _keep(out, pkt, trail)
    return out


def _why_no_route(pkt, where, kind):
    return f"routing table: no route to {pkt.dst}" if where == "none" else f"routing table: {kind} route to {pkt.dst}"


def _no_route(pkt, where, kind, notes):
    """The kernel finds no way to send the packet on, so it never reaches the chain asked about."""
    why = _why_no_route(pkt, where, kind)
    outcome = {"verdict": "DROP", "by": why, "path": [], "uncertain": [], "rewrites": {}}
    return {"verdict": "DROP", "possible": ["DROP"], "outcomes": [outcome],
            "notes": notes + ["The routing table has no usable route, so the kernel drops or rejects the packet before the "
                              "firewall's chains for this path are reached."]}


def _routes(chain, original, pkt):
    """Where a packet goes after its destination may have been rewritten: ["INPUT"], ["FORWARD"] or both.

    Asking about FORWARD already says the packet is routed on, unless --local or a redirect says otherwise.
    """
    if pkt.redirected:
        return ["INPUT"]
    if not pkt.moved:
        return [chain]
    if pkt.local and pkt.dst is not None:
        return ["INPUT" if str(pkt.dst) in pkt.local else "FORWARD"]
    return ["FORWARD"] if chain == "FORWARD" else ["INPUT", "FORWARD"]


def _follow(chains, stages, chain, pkt, spent, notes, routed=False, routes=None):
    """Outcomes of a packet travelling the stages that lead to *chain*.

    With *routed*, the packet takes that path whatever address translation does to it.
    """
    def usable(stage):
        return [k for k in stages.get(stage, ()) if applies(chains[k], pkt.family)]

    start = {_state_key(pkt): (pkt, {"by": None, "path": [], "uncertain": []})}
    names = STAGES[chain]
    outcomes, states = [], start
    finished = []
    if names[0] == "prerouting":
        stopped, states = _run_stage(chains, usable("prerouting"), "prerouting", chain, states, spent)
        outcomes += stopped
        by_route = {}
        for now, trail in states.values():
            choices = [chain] if routed else _routes(chain, pkt, now)
            for route in choices:
                if route == "FORWARD" and routes is not None and now.dst is not None and (now.moved or now.oif is None):
                    where, dev = routes.lookup(now.dst)
                    if where == "dev":
                        if dev != now.oif:
                            notes.append(f"Took the outgoing interface from the routing table: {dev} for {now.dst}.")
                        now = _changed(now, oif=dev)
                    elif where in ("none", "blocked"):
                        outcomes.append({"verdict": "DROP", "by": _why_no_route(now, where, dev), "path": trail["path"],
                                         "uncertain": trail["uncertain"], "packet": now})
                        continue
                if len(choices) > 1:
                    trail_now = dict(trail, uncertain=trail["uncertain"] +
                                     [f"the destination was rewritten to {now.dst or 'an address chosen at run time'}; "
                                      "give --local to say whether that is this host"])
                else:
                    trail_now = trail
                    if route != chain:
                        notes.append(f"After address translation the packet takes the {route} path.")
                _keep(by_route.setdefault(route, {}), now, trail_now)
        for route, states in by_route.items():
            for stage in STAGES[route][1:]:
                stopped, states = _run_stage(chains, usable(stage), stage, route, states, spent)
                outcomes += stopped
            finished += [(route, state) for state in states.values()]
    else:
        for stage in names:
            stopped, states = _run_stage(chains, usable(stage), stage, chain, states, spent)
            outcomes += stopped
        finished += [(chain, state) for state in states.values()]
    outcomes += [{"verdict": "ACCEPT", "by": trail["by"] or "no filter chain at this hook", "path": trail["path"],
                  "uncertain": trail["uncertain"], "packet": now, "route": route} for route, (now, trail) in finished]
    return outcomes


def _rewrites(before, after):
    """What happened to the packet on its way, for the report."""
    out = {}
    if moved(before, after):
        out["dst"] = str(after.dst) if after.dst else ("this host" if after.redirected else
                                                      None if before.dst is None and after.dport != before.dport else "chosen at run time")
        out["dport"] = after.dport
    if after.leaves_as:
        out["source"] = after.leaves_as
    if after.mark and after.mark != before.mark:
        out["mark"] = after.mark
    if after.state == "UNTRACKED" and before.state != "UNTRACKED":
        out["untracked"] = True
    return {k: v for k, v in out.items() if v is not None}


def trace(parsed, chain, pkt, depends=False, full=False, local=(), packets=False, routed=False, routes=None):
    """Returns {"verdict": ..., "outcomes": [...], "notes": [...]}

    *chain* is a filter chain of an iptables dump, or INPUT, FORWARD or OUTPUT for nft output and for *full*
    traces. *full* follows all tables, applying NAT; *local* names the host's own addresses, which decides
    where a translated packet goes. With *depends*, an UNCERTAIN result also lists every
    (verdict, uncertain rules) pair it rests on, and with *packets* each outcome carries the packet as it
    was when the outcome was reached. *routed* keeps the packet on *chain*'s path even if its destination
    is rewritten, for packets of a connection whose route is already known.
    """
    table = parsed["tables"].get("filter")
    nft = parsed.get("hooks") is not None
    staged = full or nft
    if not staged:
        if table is None or chain not in table["chains"]:
            raise ValueError(f"no chain {chain!r} in the filter table")
    elif chain not in STAGES:
        raise ValueError(f"{'nft output' if nft else 'a trace through all tables'} is traced by hook: "
                         f"INPUT, FORWARD or OUTPUT, not {chain!r}")
    notes = []
    if routes is not None:
        local = tuple(local) + tuple(routes.local)
        if chain in ("FORWARD", "OUTPUT") and pkt.dst is not None and pkt.oif is None \
                and str(pkt.dst) not in {str(ipaddress.ip_address(a)) for a in local}:
            where, dev = routes.lookup(pkt.dst)
            if where == "dev":
                pkt = _changed(pkt, oif=dev)
                notes.append(f"Took the outgoing interface from the routing table: {dev} for {pkt.dst}.")
            elif where in ("none", "blocked"):
                return _no_route(pkt, where, dev, notes)
    if staged and pkt.family is None:
        pkt = _changed(pkt, family=4)
        if nft:
            notes.append("Took the packet to be IPv4 (give --src, --dst or --family 6 to change).")
    if full:
        values = {"local": tuple(str(ipaddress.ip_address(a)) for a in local)}
        if pkt.mark is None:
            values["mark"] = 0
        if pkt.nat is None and pkt.state == "NEW":
            values["nat"] = frozenset()
        pkt = _changed(pkt, **values)
    if pkt.dst_type is None and pkt.dst is not None and str(pkt.dst) in {str(ipaddress.ip_address(a)) for a in local}:
        pkt = _changed(pkt, dst_type="LOCAL")
    assumed = pkt.dst_type is None and _assumed_type(chain, pkt.dst)
    spent = {"steps": 0, "branches": 0, "truncated": False}
    if not staged:
        chains = table["chains"]
        if assumed:
            pkt = _changed(pkt, dst_type=assumed)
        outcomes = list(_chain_outcomes(chains, chain, pkt, spent))
    else:
        chains, stages = pipeline(parsed, full)
        if not any(applies(chains[k], pkt.family) for stage in STAGES[chain] for k in stages.get(stage, ())):
            notes.append(f"No {'' if full else 'filter '}chain applies to IPv{pkt.family} packets on the way to {chain}.")
        outcomes = _follow(chains, stages, chain, pkt, spent, notes, routed, routes)
    if assumed and any(c[0] in ("dsttype", "addrtype") or (c[0] == "dst" and pkt.dst is None and _only_group_addresses(c[1]))
                       for ch in chains.values() for r in ch["rules"] for c in r["conds"]):
        notes.append({"LOCAL": "Took the destination to be one of this host's own addresses",
                      "UNICAST": "Took the destination to be a single host elsewhere",
                      "MULTICAST": "Took the destination to be a multicast group",
                      "BROADCAST": "Took the destination to be broadcast"}[assumed] + " (change with --dst-type).")
    if full and not routed and pkt.state not in ("NEW", None):
        notes.append("NAT rules judge only the first packet of a connection; use `connect` to follow later ones with the same translation.")
    notes += parsed.get("notes", [])
    if parsed["errors"]:
        notes.append(f"{len(parsed['errors'])} part(s) of the input were not understood; run `analyze` to list them.")
    for o in outcomes:
        after = o.pop("packet")
        o["rewrites"] = _rewrites(pkt, after)
        if packets:
            o["packet"] = after
    if spent["truncated"]:
        notes.append("Stopped after too many uncertain branches; the verdict is not reliable.")
        result = {"verdict": "UNCERTAIN", "possible": [], "outcomes": outcomes[:5], "notes": notes}
    else:
        verdicts = sorted({o["verdict"] for o in outcomes})
        asked = any("[a program in userspace decides]" in u for o in outcomes for u in o["uncertain"])
        if len(verdicts) == 1 and not asked and not verdicts[0].startswith(("UNKNOWN", "LOOP")):
            result = {"verdict": verdicts[0], "possible": verdicts, "outcomes": _dedupe(outcomes)[:3], "notes": notes}
        else:
            result = {"verdict": "UNCERTAIN", "possible": verdicts, "outcomes": _dedupe(outcomes)[:6], "notes": notes}
            if depends:
                result["depends"] = frozenset((o["verdict"], frozenset(COMMENT.sub("", u) for u in o["uncertain"]))
                                              for o in outcomes)
    if full:
        # how the packet may be rewritten if it gets through
        result["accepted_as"] = sorted({tuple(sorted(o["rewrites"].items())) for o in outcomes if o["verdict"] == "ACCEPT"},
                                       key=repr)
    notes[:] = list(dict.fromkeys(notes))
    return result


def _dedupe(outcomes):
    seen, out = set(), []
    for o in outcomes:
        k = (o["verdict"], tuple((s["chain"], s["line"]) for s in o["path"]), tuple(sorted(o["rewrites"].items())))
        if k not in seen:
            seen.add(k)
            out.append(o)
    return out
