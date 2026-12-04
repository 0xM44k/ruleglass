"""Static checks on a parsed ruleset."""
from __future__ import annotations

from .parse import BUILTIN, NAT_TARGETS, NONTERMINAL, TERMINAL, USERSPACE, where
from .trace import Packet, applies, match_rule, pipeline, trace

SENSITIVE = {22: "SSH", 23: "Telnet", 445: "SMB", 139: "NetBIOS", 3389: "RDP", 5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL",
             6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API (unencrypted)"}
# The services above that are also reached over UDP. The rest are TCP services.
SENSITIVE_UDP = {3389, 11211}
SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}
# Everything a rule may jump to besides a chain: verdicts and the built-in targets of iptables.
KNOWN_TARGETS = TERMINAL | NONTERMINAL | USERSPACE | {"RETURN", "TRACE", "CT", "NOTRACK", "REDIRECT", "DNAT", "SNAT",
    "MASQUERADE", "NETMAP", "SYNPROXY", "CLUSTERIP", "TPROXY", "DNPT", "SNPT", ""}


def _cond(rule, kind):
    return [c for c in rule["conds"] if c[0] == kind]


def _simple(rule):
    """True when every condition is understood and un-negated, so set comparison is sound."""
    return all(c[0] not in ("unknown", "source") and not _negated(c) for c in rule["conds"]) \
        and (rule["target"] in TERMINAL | {"RETURN"} or rule["target"] in NAT_TARGETS and "nat" in rule)


def _negated(cond):
    return len(cond) > 2 and cond[2]


def _limits_source(rule):
    """False for no -s at all, and for an -s that names every address (0.0.0.0/0, ::/0)."""
    return bool(_cond(rule, "source")) or \
        any(neg or not any(n.prefixlen == 0 for n in nets) for _, nets, neg in _cond(rule, "src"))


# Stand-ins for "some address on the internet", from the documentation ranges. Two of them, so that one
# rule about a single range cannot hide an open port.
PROBE_SOURCES = {4: ("198.51.100.199", "203.0.113.213"), 6: ("2001:db8:ffff::199", "2001:db8:eeee::213")}
PROBE_INTERFACE = "rg-probe0"            # a name no real rule refers to


def _reachable_accepts(chains, start, pkt):
    """ACCEPT rules that a packet can reach from *start*, with what restricted the way there.

    Returns {(chain, index, restricted, names_port)}. A rule that may or may not match is followed
    both ways; a rule that certainly ends the packet's journey hides what comes after it.
    Each chain is worked out once, children first, so large and deeply nested rulesets stay fast.
    """
    done, open_chains, stack = {}, set(), [start]
    while stack:
        name = stack[-1]
        if name in done:
            stack.pop()
            continue
        open_chains.add(name)
        waiting = [r["target"] for r in chains[name]["rules"]
                   if r["target"] in chains and r["target"] not in done and r["target"] not in open_chains]
        if waiting:
            stack.extend(waiting)
            continue
        found, returns, ended = set(), False, False
        for i, rule in enumerate(chains[name]["rules"]):
            match = match_rule(rule, pkt)
            if match == "no":
                continue
            target = rule["target"]
            ports = _cond(rule, "dport") + _cond(rule, "th_dport")
            restricted = _limits_source(rule) or bool(_cond(rule, "iif")) or any(neg for _, _, neg in ports)
            names_port = any(not neg for _, _, neg in ports)
            sure = match == "yes"
            if target == "ACCEPT":
                found.add((name, i, restricted, names_port))
            if target in TERMINAL:
                ended = sure
            elif target == "RETURN":
                returns, ended = True, sure
            elif target in chains:
                inner, comes_back = done.get(target, (frozenset(), True))        # a loop cannot be loaded
                found |= {(c, n, r or restricted, p or names_port) for c, n, r, p in inner}
                if rule["goto"]:                 # never comes back here: the inner end returns to our caller
                    returns, ended = returns or comes_back, sure
                else:
                    ended = sure and not comes_back
            if ended:
                break
        done[name] = (frozenset(found), returns or not ended)
        open_chains.discard(name)
        stack.pop()
    return done[start][0]


def open_services(chains, sources, interface=PROBE_INTERFACE, parsed=None):
    """{(chain, rule index, port): hook} for sensitive ports open to any source.

    For nft output pass *parsed*: every base chain of a hook is searched, and a port counts only if the
    chains of that hook taken together do not certainly drop it.
    """
    hooks = (parsed or {}).get("hooks")
    out = {}
    for hook in ("INPUT", "FORWARD"):
        starts = hooks[hook] if hooks is not None else [hook] if hook in chains else []
        for start in starts:
            for port in SENSITIVE:
                for proto in ("tcp", "udp") if port in SENSITIVE_UDP else ("tcp",):
                    for src in sources:
                        pkt = Packet(proto=proto, src=src, dport=port, iif=interface, state="NEW",
                                     tcp_flags=("syn",) if proto == "tcp" else None)
                        if not applies(chains[start], pkt.family):
                            continue
                        found = [(chain, index) for chain, index, restricted, names_port
                                 in _reachable_accepts(chains, start, pkt) if names_port and not restricted]
                        if found and hooks is not None and trace(parsed, hook, pkt)["verdict"] in ("DROP", "REJECT"):
                            continue
                        for chain, index in found:
                            out.setdefault((chain, index, port), hook)
    return out


def _family(chains):
    for chain in chains.values():
        for rule in chain["rules"]:
            for kind, val, *_ in rule["conds"]:
                if kind in ("src", "dst") and val:
                    return val[0].version
    return 4


def _net_subset(b, a):
    return all(any(x.version == y.version and x.subnet_of(y) for y in a) for x in b)


def _range_subset(b, a):
    return all(any(alo <= blo and bhi <= ahi for alo, ahi in a) for blo, bhi in b)


def _iface_subset(b, a):
    """Every interface pattern in *b* matches something in *a* (a pattern or a tuple of them)."""
    def within(one, outer):
        return one.startswith(outer[:-1]) if outer.endswith("+") else one == outer

    outer = (a,) if isinstance(a, str) else a
    return all(any(within(one, o) for o in outer) for one in ((b,) if isinstance(b, str) else b))


def covers(a, b):
    """True if every packet matching rule b also matches rule a (a is simple)."""
    if not _simple(a):
        return False
    for kind, aval, *_ in a["conds"]:
        # b has to be narrowed at least as much: one of its own conditions of this kind lies within a's
        if not any(not _negated(c) and _within(kind, c[1], aval) for c in _cond(b, kind)):
            return False
    return True


def _within(kind, b, a):
    if kind in ("src", "dst"):
        return _net_subset(b, a)
    if kind in ("sport", "dport", "th_sport", "th_dport"):
        return _range_subset(b, a)
    if kind in ("iif", "oif"):
        return _iface_subset(b, a)
    if kind in ("state", "l4"):
        return b <= a
    if kind == "proto":
        return a == "all" or b == a
    return b == a      # family, dsttype, addrtype, tcpflags, mark, ctstatus: only the same test is known to be as narrow


def _default_accept(chain):
    """An accept policy that no catch-all drop rule at the end makes harmless."""
    if (chain["policy"] or "ACCEPT") != "ACCEPT":
        return False
    return not any(r["target"] in ("DROP", "REJECT") and not r["conds"] for r in chain["rules"])


def _default_findings(parsed, chains):
    hooks = parsed.get("hooks")
    if hooks is None:
        for name in ("INPUT", "FORWARD"):
            if name in chains and _default_accept(chains[name]):
                yield name, f"{name} policy is ACCEPT", \
                    "Anything not matched by a rule is allowed. Prefer a DROP policy with explicit allows, or a final explicit DROP rule."
        return
    if not any(hooks.values()):
        return                                   # nothing filters at all; RG008 says so
    for hook in ("INPUT", "FORWARD"):
        open_to = [v for v in (4, 6) if all(_default_accept(chains[k]) for k in hooks[hook] if applies(chains[k], v))]
        if not open_to:
            continue
        which = "" if len(open_to) == 2 else f" for IPv{open_to[0]}"
        missing = [v for v in open_to if not any(applies(chains[k], v) for k in hooks[hook])]
        why = f"No filter chain at this hook sees IPv{' or IPv'.join(map(str, missing))} packets. " if missing else ""
        yield hook, f"{hook} accepts by default{which}", \
            why + "Anything not matched by a rule is allowed. Prefer a chain with a drop policy and explicit allows, or a final explicit drop rule."


def _f(rule_id, sev, chain, rule, title, detail):
    finding = {"id": rule_id, "severity": sev, "chain": chain, "line": rule["line"], "rule": rule["raw"], "title": title, "detail": detail}
    if "where" in rule:                      # nft output: a handle, not a line of the input
        finding.update(line=None, handle=rule["line"])
    return finding


SEVERE_PORTS = (22, 23, 3389, 5900, 2375, 445, 139)


def _output_interfaces(chains):
    names = {c[1] for chain in chains.values() for r in chain["rules"] for c in r["conds"]
             if c[0] == "oif" and not _negated(c) and isinstance(c[1], str) and c[1]}
    return sorted(n.rstrip("+") for n in names)


def forwarded_services(parsed):
    """[(chain key, rule, service port, outside port, destination, verdict, interface)] for port forwards that
    anyone can use. *interface* is set when the packet gets through only on that output interface.

    A forward counts when the rule names the port, does not restrict the source, and a packet from an
    outside address that reaches the rule is not certainly dropped further on.
    """
    if not any("nat" in r for t in parsed["tables"].values() for c in t["chains"].values() for r in c["rules"]):
        return []
    chains, _ = pipeline(parsed, True)
    out, seen = [], set()
    for key, chain in chains.items():
        if chain.get("hook") == "output":
            continue
        for rule in chain["rules"]:
            nat = rule.get("nat")
            if not nat or nat["kind"] not in ("DNAT", "REDIRECT") or _limits_source(rule):
                continue
            named = [c for c in rule["conds"] if c[0] in ("dport", "th_dport") and not _negated(c)]
            if not named:
                continue
            ranges = named[0][1]
            protos = {c[1] for c in rule["conds"] if c[0] == "proto" and not _negated(c)}
            for c in rule["conds"]:
                if c[0] == "l4" and not _negated(c):
                    protos |= c[1]
            addresses = [str(c[1][0].network_address) for c in rule["conds"] if c[0] == "dst" and not _negated(c)]
            interfaces = [c[1] for c in rule["conds"] if c[0] == "iif" and not _negated(c) and isinstance(c[1], str)]
            interface = interfaces[0].rstrip("+") if interfaces else PROBE_INTERFACE
            for port in SENSITIVE:
                if nat["rewrites_port"]:
                    if nat["port"] != port:
                        continue
                    outside = ranges[0][0]
                elif any(lo <= port <= hi for lo, hi in ranges):
                    outside = port
                else:
                    continue
                for proto in sorted(protos & {"tcp", "udp"} or {"tcp"}):
                    if proto == "udp" and port not in SENSITIVE_UDP:
                        continue
                    version = 6 if addresses and ":" in addresses[0] else 4
                    versions = (version,) if addresses or parsed.get("hooks") is None else (4, 6)
                    for version in versions:
                        if not applies(chain, version):
                            continue
                        if parsed.get("hooks") is None:
                            version = _family(parsed["tables"].get("nat", {}).get("chains", {}))
                        pkt = Packet(proto, PROBE_SOURCES[version][0], addresses[0] if addresses else None, None, outside,
                                     interface, None, "NEW", "LOCAL", tcp_flags=("syn",) if proto == "tcp" else None)
                        local = nat["kind"] == "REDIRECT"
                        hop = "INPUT" if local else "FORWARD"
                        res = trace(parsed, hop, pkt, full=True)
                        reached = [o for o in res["outcomes"]
                                   if any(s["chain"] == key and s["line"] == rule["line"] for s in o["path"])]
                        if not reached or res["verdict"] in ("DROP", "REJECT") or (key, rule["line"], port) in seen:
                            continue
                        verdict, leaving = res["verdict"], None
                        if verdict == "UNCERTAIN" and not local:
                            # which interface it leaves on is up to routing: see whether a named one settles it
                            for name in _output_interfaces(chains):
                                pkt.oif = name
                                if trace(parsed, hop, pkt, full=True)["verdict"] == "ACCEPT":
                                    verdict, leaving = "ACCEPT", name
                                    break
                        seen.add((key, rule["line"], port))
                        target = "this host" if local else nat["address"] or "a host chosen at run time"
                        out.append((key, rule, port, outside, target, verdict, leaving))
    return out


def analyze(parsed):
    out = []
    for e in parsed["errors"]:
        out.append({"id": "RG000", "severity": "info", "chain": None, "line": None, "rule": None, "title": "Line not understood", "detail": e})
    tables = parsed["tables"]
    for tname in tables:
        if tname != "filter" and any(c["rules"] for c in tables[tname]["chains"].values()):
            out.append({"id": "RG010", "severity": "info", "chain": None, "line": None, "rule": None,
                        "title": f"{tname} rules are only followed with --all-tables",
                        "detail": "They can change a packet's address, port or mark before the filter chains see it. "
                                  "`trace`, `connect` and `diff` look at the filter chains alone unless given --all-tables."})
    flt = tables.get("filter", {"chains": {}})
    chains = flt["chains"]
    nft = parsed.get("hooks") is not None
    every = {name: c for table in tables.values() for name, c in table["chains"].items()}
    if nft and "filter" in tables and not any(parsed["hooks"].values()):
        out.append({"id": "RG008", "severity": "high", "chain": None, "line": None, "rule": None, "title": "No filter chain is hooked",
                    "detail": "No chain of type filter is attached to the input, forward, output, prerouting or postrouting hook, "
                              "so nftables drops nothing."})
    for name, title, detail in _default_findings(parsed, chains):
        out.append({"id": "RG001", "severity": "medium", "chain": name, "line": None, "rule": None, "title": title, "detail": detail})
    # every chain with the name findings give it and the chains its rules can jump to
    listed = [(name if nft or tname == "filter" else f"{tname} {name}", name, c, every if nft else table["chains"])
              for tname, table in tables.items() for name, c in table["chains"].items()]
    for label, _, c, targets in listed:
        hidden = {}
        for i, r in enumerate(c["rules"]):
            if not r.get("unparsed") and r["target"] not in KNOWN_TARGETS and r["target"] not in targets:
                out.append(_f("RG004", "high", label, r, f"Jump to undefined chain {r['target']}",
                              "The kernel would refuse to load this ruleset."))
            earlier = next((p for p in c["rules"][:i] if p["line"] != r["line"] and covers(p, r)), None)
            hidden.setdefault(r["line"], []).append((r, earlier))
        # a verdict map is held as several rules; it is shadowed only if all of them are
        for parts in hidden.values():
            if all(earlier for _, earlier in parts):
                by = sorted({earlier["line"]: earlier for _, earlier in parts}.items())
                names = " and ".join(f"{where(p)} ({p['target'].split()[-1] if p['target'] else 'no verdict'})" for _, p in by)
                out.append(_f("RG002", "medium", label, parts[0][0], "Rule can never match (shadowed)",
                              f"{names[0].upper()}{names[1:]} already {'handles' if len(by) == 1 else 'handle'} every packet "
                              "this rule would match."))
    for key, r, port, outside, target, verdict, leaving in forwarded_services(parsed):
        sure = verdict == "ACCEPT"
        # the finding names the chain as the rest of the report does
        name = key[len("filter "):] if key.startswith("filter ") else key
        out.append(_f("RG006", ("high" if port in SEVERE_PORTS else "medium") if sure else "medium", name, r,
                      f"{SENSITIVE[port]} (port {port}) is forwarded from any source",
                      f"Port {outside} is sent on to {target}, and this rule does not restrict the source. "
                      + (f"The filter chains let it through{f' when it leaves on {leaving}' if leaving else ''}. " if sure else
                         "Whether the filter chains let it through depends on matches ruleglass cannot settle; check it with "
                         "`connect --all-tables`. ")
                      + "Restrict the source on this rule, or remove the forward."))
    seen = set()
    families = (4, 6) if nft else (_family(chains),)
    for family in families:
        for (name, index, port), start in open_services(chains, PROBE_SOURCES[family], parsed=parsed).items():
            r = chains[name]["rules"][index]
            if (name, r["line"], port) in seen:
                continue
            seen.add((name, r["line"], port))
            via = "" if name == start or nft and name in parsed["hooks"][start] else f" Reached from {start} through chain {name}."
            out.append(_f("RG003", "high" if port in (22, 23, 3389, 5900, 2375, 445, 139) else "medium", name, r,
                          f"{SENSITIVE[port]} (port {port}) is open to any source",
                          "No source address or interface restriction on this rule or on the jumps that lead to it. "
                          f"Restrict {'by source address' if nft else 'with -s'}, or place it behind a VPN or jump host." + via))
    for name, _, c, _ in listed:
        for r in c["rules"]:
            if "odd_state" not in r:
                continue
            op, names = r["odd_state"]
            spelled = ", ".join(n.lower() for n in names)
            always = op == "!="
            out.append(_f("RG007", "high" if always and r["target"] in ("ACCEPT", "DROP", "REJECT") else "medium", name, r,
                          f"State test {'matches every packet' if always else 'never matches'}",
                          f"`ct state {op} {spelled.replace(', ', ',')}` compares the packet's one state with all the listed bits at "
                          f"once, which {'always differs' if always else 'is never equal'}. "
                          f"Write `ct state {'!= ' if always else ''}{{ {spelled} }}`."))
    for label, name, c, targets in listed:
        jumped = {r["target"] for other in targets.values() for r in other["rules"]}
        if "hook" not in c and (nft or name not in BUILTIN) and name not in jumped:
            out.append({"id": "RG005", "severity": "low", "chain": label, "line": None, "rule": None, "title": f"Chain {label} is never jumped to",
                        "detail": "Its rules never run." if c["rules"] else "It is empty (ufw and Shorewall declare such chains on purpose)."})
    out.sort(key=lambda f: (SEV[f["severity"]], f["id"], f["line"] or 0, f["chain"] or "", f.get("handle") or 0))
    return out
