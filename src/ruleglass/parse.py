"""Parse `iptables-save` / `ip6tables-save` or `iptables -S` text into tables, chains and rules.

`nft -j list ruleset` output is recognised and handed to ruleglass.nft.
Only reads text you give it. Never runs iptables or nft.
Conditions are tuples (kind, value, negated). Anything not understood becomes
("unknown", description, False), which later evaluates to "cannot tell".
"""
from __future__ import annotations

import ipaddress
import re
import shlex

from .icmp import parse_type

PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "ipv6-icmp": 58, "gre": 47, "esp": 50, "ah": 51, "sctp": 132,
             "udplite": 136, "dccp": 33}
BUILTIN = {"INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING"}
TERMINAL = {"ACCEPT", "DROP", "REJECT"}
# Targets after which the filter table carries on with the next rule. A mark or set changed by one of them
# can only be read back by `-m mark`, `-m set` and the like, which are never guessed.
NONTERMINAL = {"LOG", "ULOG", "NFLOG", "MARK", "CONNMARK", "SECMARK", "CONNSECMARK", "AUDIT", "HMARK", "IDLETIMER",
               "RATEEST", "TEE", "TCPMSS", "CLASSIFY", "SET", "LED", "CHECKSUM", "DSCP", "TOS", "TTL", "HL", "ECN", "TCPOPTSTRIP"}
USERSPACE = {"NFQUEUE", "QUEUE"}               # a program on the host gives the verdict
COUNTERS = re.compile(r"^\[\d+:\d+\]\s*")     # prefix written by `iptables-save -c`
UNPARSED = "UNPARSED"                          # stands in for a rule that could not be read
# Modules whose every option becomes a condition of its own, so naming the module adds nothing.
COMMENT_ONLY_MODULES = {"comment", "tcp", "udp", "icmp", "icmp6", "multiport", "state", "conntrack", "addrtype", "mark"}
NAT_TARGETS = {"DNAT", "SNAT", "REDIRECT", "MASQUERADE"}
TCP_FLAGS = frozenset(("fin", "syn", "rst", "psh", "ack", "urg"))
ALL_MARK = 0xFFFFFFFF


class ParseError(Exception):
    pass


def norm_proto(p):
    p = p.lower()
    if p in ("all", "0"):
        return "all"
    if p.isdigit():
        n = int(p)
        for k, v in PROTO_NUM.items():
            if v == n:
                return k
        return str(n)
    return {"ipv6-icmp": "icmpv6"}.get(p, p)


def parse_ports(spec):
    out = []
    for part in spec.split(","):
        a, _, b = part.partition(":")
        lo = int(a) if a else 0
        hi = int(b) if b else (65535 if ":" in part else lo)
        if not (0 <= lo <= hi <= 65535):
            raise ValueError(f"bad port range {part!r}")
        out.append((lo, hi))
    return out


def parse_nets(spec):
    return [ipaddress.ip_network(s, strict=False) for s in spec.split(",")]


def where(rule):
    """How to point at a rule: its line in a text dump, its handle in nft output."""
    return rule.get("where") or f"line {rule['line']}"


# Matches that are not evaluated but still limit which sources a rule applies to.
SOURCE_OPTIONS = {"--src-range", "--mac-source", "--src-type"}


def parse_flags(spec):
    if spec == "ALL":
        return TCP_FLAGS
    if spec == "NONE":
        return frozenset()
    flags = frozenset(f.lower() for f in spec.split(","))
    if not flags <= TCP_FLAGS:
        raise ValueError(f"unknown TCP flags {spec!r}")
    return flags


def parse_mark(spec):
    """(value, mask) of "value[/mask]"."""
    value, _, mask = spec.partition("/")
    value, mask = int(value, 0), int(mask, 0) if mask else ALL_MARK
    if not (0 <= value <= ALL_MARK and 0 <= mask <= ALL_MARK):
        raise ValueError(f"mark out of range {spec!r}")
    return value, mask


def parse_translation(spec):
    """(address, port) of "addr[:port]"; None for a part that is missing or is a range to pick from."""
    address, port = spec, None
    if spec.startswith("["):
        address, _, rest = spec[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else None
    elif spec.count(":") == 1:
        address, port = spec.split(":")
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        address = None
    return address, int(port) if port and port.isdigit() else None


def _target_details(rule, options):
    """What the target does to the packet, as far as it is modelled."""
    target = rule["target"]
    given = {options[i]: options[i + 1] if i + 1 < len(options) else "" for i, t in enumerate(options) if t.startswith("--")}
    if target in NAT_TARGETS:
        address = port = None
        spec = given.get("--to-destination") if target == "DNAT" else given.get("--to-source")
        if spec is not None:
            address, port = parse_translation(spec)
        if target == "REDIRECT" and given.get("--to-ports", "").isdigit():
            port = int(given["--to-ports"])
        rewrites_address = target == "DNAT" and spec is not None and not spec.startswith(":")
        rewrites_port = (target == "DNAT" and spec is not None and (spec.startswith(":") or "]:" in spec or spec.count(":") == 1)) \
            or (target == "REDIRECT" and "--to-ports" in given)
        rule["nat"] = {"kind": target, "address": address, "port": port,
                       "rewrites_address": rewrites_address, "rewrites_port": rewrites_port}
    elif target == "MARK":
        for option, spec in given.items():
            if option in ("--set-xmark", "--set-mark", "--and-mark", "--or-mark", "--xor-mark"):
                value, mask = parse_mark(spec)
                # new mark = (old & ~clear) ^ flip
                clear, flip = {"--set-xmark": (mask, value), "--set-mark": (mask | value, value),
                               "--and-mark": (ALL_MARK ^ value, 0), "--or-mark": (value, value), "--xor-mark": (0, value)}[option]
                rule["effects"] = [("mark", clear, flip)]
        rule.setdefault("effects", [("mark?",)])
    elif "--restore-mark" in options:
        rule["effects"] = [("mark?",)]
    elif target == "NOTRACK" or (target == "CT" and "--notrack" in options):
        rule["effects"] = [("notrack",)]
    elif target == "CT" and "--helper" in given:
        rule["effects"] = [("helper", given["--helper"])]


def parse_rule(line, lineno):
    try:
        toks = shlex.split(line)
    except ValueError as e:
        raise ParseError(f"line {lineno}: {e}") from e
    if len(toks) < 2 or toks[0] not in ("-A", "-I"):
        raise ParseError(f"line {lineno}: unsupported rule syntax: {line[:60]}")
    rule = {"chain": toks[1], "line": lineno, "raw": line.strip(), "conds": [], "target": None, "goto": False}
    i, neg, module = 2, False, None
    if toks[0] == "-I":
        rule["insert"] = 0
        if len(toks) > 2 and toks[2].isdigit():
            rule["insert"], i = max(int(toks[2]) - 1, 0), 3

    def val():
        nonlocal i, neg
        i += 1
        if i < len(toks) and toks[i] == "!":
            neg, i = True, i + 1
        if i >= len(toks):
            raise ParseError(f"line {lineno}: option {toks[i - 1]!r} needs a value")
        return toks[i]

    while i < len(toks):
        t = toks[i]
        try:
            if t == "!":
                neg = True
            elif t in ("-s", "--source", "--src"):
                rule["conds"].append(("src", parse_nets(val()), neg)); neg = False
            elif t in ("-d", "--destination", "--dst"):
                rule["conds"].append(("dst", parse_nets(val()), neg)); neg = False
            elif t in ("-p", "--protocol"):
                rule["conds"].append(("proto", norm_proto(val()), neg)); neg = False
            elif t in ("-i", "--in-interface"):
                rule["conds"].append(("iif", val(), neg)); neg = False
            elif t in ("-o", "--out-interface"):
                rule["conds"].append(("oif", val(), neg)); neg = False
            elif t in ("-m", "--match"):
                module = val(); neg = False
                if module not in COMMENT_ONLY_MODULES:
                    rule["conds"].append(("unknown", f"-m {module}", False))
            elif t in ("--dport", "--destination-port", "--dports", "--destination-ports"):
                rule["conds"].append(("dport", parse_ports(val()), neg)); neg = False
            elif t in ("--sport", "--source-port", "--sports", "--source-ports"):
                rule["conds"].append(("sport", parse_ports(val()), neg)); neg = False
            elif t in ("--state", "--ctstate"):
                rule["conds"].append(("state", set(val().upper().split(",")), neg)); neg = False
            elif t in ("-c", "--set-counters"):
                i += 2                                      # packet and byte counters (`iptables -S -v`)
            elif t == "--syn":
                rule["conds"].append(("tcpflags", ("exact", frozenset(("fin", "syn", "rst", "ack")), frozenset(("syn",))), neg)); neg = False
            elif t == "--tcp-flags":
                mask = parse_flags(val())
                want = parse_flags(val())
                rule["conds"].append(("tcpflags", ("exact", mask, want), neg)); neg = False
            elif t == "--mark" and module == "mark":
                value, mask = parse_mark(val())
                rule["conds"].append(("mark", (value, mask), neg)); neg = False
            elif t in ("--icmp-type", "--icmpv6-type"):
                family = 6 if t == "--icmpv6-type" else 4
                rule["conds"].append(("icmptype", (family, [parse_type(val(), family)]), neg)); neg = False
            elif t == "--dst-type":
                rule["conds"].append(("addrtype", set(val().upper().split(",")), neg)); neg = False
            elif t == "--comment":
                val(); neg = False
            elif t in ("-j", "--jump", "-g", "--goto"):
                rule["target"] = val()
                rule["goto"] = t in ("-g", "--goto")
                _target_details(rule, toks[i + 1:])
                break                                       # everything after is target options
            elif t in ("-f", "--fragment", "--tcp-option", "--limit", "--limit-burst", "--mac-source", "--uid-owner", "--gid-owner", "--match-set", "--src-type", "--set", "--update", "--rcheck", "--seconds", "--hitcount", "--string", "--algo", "--length", "--mark", "--connlimit-above", "--connmark", "--ttl-eq", "--dscp", "--ctproto", "--ctorigsrc", "--ctorigdst", "--ctstatus", "--physdev-in", "--physdev-out", "--physdev-is-bridged"):
                source = t in SOURCE_OPTIONS or (t == "--match-set" and toks[i + 2:i + 3] and toks[i + 2].startswith("src"))
                rule["conds"].append(("source" if source else "unknown", t, False)); neg = False
                if not t.startswith("-f") and t not in ("-f", "--fragment") and i + 1 < len(toks) and not toks[i + 1].startswith("-"):
                    i += 1
            elif t.startswith("-"):
                rule["conds"].append(("source" if t in SOURCE_OPTIONS else "unknown", t, False)); neg = False
                if i + 1 < len(toks) and not toks[i + 1].startswith("-"):
                    i += 1
        except ValueError as e:
            raise ParseError(f"line {lineno}: {e}") from e
        i += 1
    if rule["target"] is None:
        rule["target"] = ""               # counting-only rule: no -j
    return rule


def parse(text):
    """Returns {"tables": {name: {"chains": {chain: {"policy": str|None, "rules": [...]}}}}, "errors": [...]}

    For nft JSON the result also holds "format", "hooks" and "notes" (see ruleglass.nft).
    """
    if text.lstrip("\ufeff \t\r\n").startswith("{"):
        from .nft import parse_json
        return parse_json(text.lstrip("\ufeff"))
    tables, cur, errors = {}, None, []
    stripped = [COUNTERS.sub("", line.strip()) for line in text.splitlines()]
    # `iptables -S` prints one table with no *table line: -P and -N declare chains. It is filter by default.
    listing = not any(s.startswith("*") for s in stripped) and any(s.startswith(("-P ", "-N ")) for s in stripped)
    if listing:
        cur = tables.setdefault("filter", {"chains": {}})
    for n, s in enumerate(stripped, 1):
        if not s or s.startswith("#"):
            continue
        if listing and s.startswith(("-P ", "-N ")):
            parts = s.split()
            if parts[1:2] in (["PREROUTING"], ["POSTROUTING"]):
                raise ParseError(f"line {n}: this lists a nat or mangle table; pass the filter table (`iptables -S` or `iptables-save`)")
            if len(parts) < (3 if s.startswith("-P ") else 2):
                errors.append(f"line {n}: not recognised: {s[:50]}")
                continue
            chain = cur["chains"].setdefault(parts[1], {"policy": None, "rules": []})
            if s.startswith("-P "):
                chain["policy"] = parts[2]
        elif s.startswith("*"):
            cur = tables.setdefault(s[1:], {"chains": {}})
        elif s == "COMMIT":
            cur = None
        elif s.startswith(":"):
            if cur is None:
                errors.append(f"line {n}: chain declaration outside a table")
                continue
            parts = s[1:].split()
            cur["chains"][parts[0]] = {"policy": parts[1] if len(parts) > 1 and parts[1] != "-" else None, "rules": []}
        elif s.startswith(("-A", "-I")):
            if cur is None:
                errors.append(f"line {n}: rule outside a table")
                continue
            try:
                r = parse_rule(s, n)
            except ParseError as e:
                errors.append(str(e))
                words = s.split()
                if len(words) < 2:
                    continue
                # keep its place: dropping it would let a trace give a confident wrong answer
                r = {"chain": words[1], "line": n, "raw": s, "target": UNPARSED, "goto": False, "unparsed": True,
                     "conds": [("unknown", "a rule that could not be parsed", False)]}
            ch = cur["chains"].setdefault(r["chain"], {"policy": None, "rules": []})
            if "insert" in r:
                ch["rules"].insert(r["insert"], r)
            else:
                ch["rules"].append(r)
        else:
            errors.append(f"line {n}: not recognised: {s[:50]}")
    if not tables:
        if all(not x.strip() or x.lstrip().startswith("#") for x in text.splitlines()):
            raise ParseError("the input holds no rules. `iptables-save` prints nothing when it fails (it needs root) or when "
                             "no table is loaded; `iptables -S` also prints the chain policies of an empty firewall")
        if re.search(r"^\s*table\s+\w+\s+\S+\s*\{", text, re.M):
            raise ParseError("this looks like `nft list ruleset` text; ruleglass reads the JSON form: `nft -j list ruleset`")
        raise ParseError("no tables found: is this iptables-save output (lines like *filter, :INPUT DROP [0:0], -A INPUT ...) or `iptables -S` output?")
    return {"tables": tables, "errors": errors}
