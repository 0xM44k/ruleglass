"""Read `nft -j list ruleset` output into the same shape the iptables parser produces.

Only reads text you give it. Never runs nft.

Each chain is keyed "family table chain". Filter chains (and the chains they jump to) go under
tables["filter"], nat and route chains under tables["nat"]. parsed["hooks"] lists, for each of
INPUT, FORWARD and OUTPUT, the filter base chains a packet passes in the order the kernel runs
them. Conditions are the same (kind, value, negated) tuples as for iptables; anything not
understood evaluates to "cannot tell", and a statement that could change the verdict or the
packet in a way that is not modelled makes the rule UNPARSED.
"""
from __future__ import annotations

import ipaddress
import json

from .icmp import parse_type
from .parse import ALL_MARK, NONTERMINAL, TERMINAL, UNPARSED, ParseError, norm_proto

HOOKS = {"INPUT": ("prerouting", "input"), "FORWARD": ("prerouting", "forward", "postrouting"),
         "OUTPUT": ("output", "postrouting")}
FAMILIES = {"ip": (4,), "ip6": (6,), "inet": (4, 6)}
ALL_FLAGS = frozenset(("fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"))
PORT_HEADERS = ("tcp", "udp", "udplite", "sctp", "dccp")
# Statements that never decide anything and change nothing a later rule here can read.
PASSIVE = {"counter", "log", "ct helper", "ct timeout", "ct expectation", "secmark", "dup", "flow"}
# Statements that let the rule go on only some of the time.
SOMETIMES = {"limit": "limit rate", "quota": "quota", "ct count": "ct count", "set": "adding to a set",
             "map": "adding to a map", "meter": "meter", "connlimit": "ct count"}
NAT_STATEMENTS = {"dnat", "snat", "masquerade", "redirect"}
OBJECTS = {"metainfo", "counter", "quota", "ct helper", "limit", "flowtable", "secmark", "ct timeout",
           "ct expectation", "synproxy", "element"}


def clean(value):
    """Names and comments come from the input; keep control characters out of the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


def _flags(obj):
    flags = obj.get("flags", [])
    return [flags] if isinstance(flags, str) else list(flags)


# ---------------------------------------------------------------- rendering

def _show(value):
    if isinstance(value, dict):
        if len(value) != 1:
            return clean(value)
        key, inner = next(iter(value.items()))
        if key == "prefix":
            return clean(f"{inner['addr']}/{inner['len']}")
        if key == "range":
            return f"{_show(inner[0])}-{_show(inner[1])}"
        if key == "set":
            return "{ " + ", ".join(_show(v) for v in inner) + " }"
        if key == "elem":
            return _show(inner.get("val"))
        if key == "|":
            return ",".join(_show(v) for v in inner)
        if key == "&":
            mask = ",".join(_show(v) for v in inner[1:]).replace(",", "|")
            return f"{_show(inner[0])} & ({mask})"
        if key == "payload":
            return clean(f"{inner.get('protocol', 'payload')} {inner.get('field', 'raw')}")
        if key == "meta":
            name = inner.get("key", "?")
            return clean(name if name in ("iifname", "oifname", "iif", "oif") else f"meta {name}")
        if key == "ct":
            return clean(" ".join(["ct"] + [str(inner[k]) for k in ("dir", "key") if k in inner]))
        if key == "fib":
            return clean(f"fib {' . '.join(inner.get('flags', []))} {inner.get('result', '')}")
        if key == "concat":
            return " . ".join(_show(v) for v in inner)
        return clean(key)
    if isinstance(value, list):
        return ",".join(_show(v) for v in value)
    return clean(value)


def _show_verdict(key, value):
    if key in ("jump", "goto"):
        return f"{key} {clean(value.get('target'))}"
    return clean(key)


def _show_statement(statement):
    if not isinstance(statement, dict) or len(statement) != 1:
        return clean(statement)
    key, value = next(iter(statement.items()))
    if key == "match":
        left = value.get("left")
        masked = isinstance(left, dict) and "&" in left
        op = "" if value.get("op") in ("==", "in") and not masked else f" {value.get('op')}"
        right = value.get("right")
        shown = _show(right)
        if isinstance(left, dict) and left.get("meta", {}).get("key") in ("iifname", "oifname") and isinstance(right, str) \
                and not right.startswith("@"):
            shown = f'"{shown}"'
        return clean(f"{_show(left)}{op} {shown}")
    if key == "vmap":
        data = value.get("data")
        if isinstance(data, dict) and isinstance(data.get("set"), list):
            body = ", ".join(f"{_show(k)} : {_show_verdict(*next(iter(v.items())))}" for k, v in data["set"])
            data = "{ " + body + " }"
        return clean(f"{_show(value.get('key'))} vmap {data}")
    if key == "limit" and isinstance(value, dict):
        over = "over " if value.get("inv") else ""
        return clean(f"limit rate {over}{value.get('rate')}/{value.get('per')}")
    if key == "log" and isinstance(value, dict) and value.get("prefix"):
        return clean(f'log prefix "{value["prefix"]}"')
    if key == "xt" and isinstance(value, dict):
        return clean(f"xt {value.get('type')} {value.get('name')}")
    if key == "mangle" and isinstance(value, dict):
        return clean(f"{_show(value.get('key'))} set {_show(value.get('value'))}")
    if key == "set" and isinstance(value, dict):
        return clean(f"{value.get('op')} {value.get('set')} {{ {_show(value.get('elem'))} }}")
    if key in ("jump", "goto"):
        return _show_verdict(key, value)
    if key in ("dnat", "snat", "masquerade", "redirect") and isinstance(value, dict):
        address = _show(value["addr"]) if "addr" in value else ""
        port = f":{_show(value['port'])}" if "port" in value else ""
        if ":" in address and port:
            address = f"[{address}]"
        return clean(f"{key} to {address}{port}" if address or port else key)
    if key == "reject" and isinstance(value, dict):
        how = " ".join(str(value[k]) for k in ("type", "expr") if k in value)
        return clean(f"reject with {how}" if how else key)
    return clean(key)


# ---------------------------------------------------------------- matches

class _Sets:
    """Named sets and maps, and which of them change while the firewall runs."""

    def __init__(self):
        self.items, self.changing = {}, set()
        self.helpers = {}             # (family, table, name) -> the protocol the helper object is for

    def lookup(self, table, reference, field="elem"):
        """Elements of "@name", or None when its contents cannot be relied on."""
        key = table + (reference[1:],)
        obj = self.items.get(key)
        if obj is None or key in self.changing or isinstance(obj.get("type"), list):
            return None
        if {"dynamic", "timeout"} & set(_flags(obj)):
            return None
        return obj.get(field, [])


def _items(right, table, sets):
    """The alternatives a right-hand side stands for, or None if unknown."""
    if isinstance(right, str) and right.startswith("@"):
        found = sets.lookup(table, right)
    elif isinstance(right, dict) and "set" in right:
        found = right["set"] if isinstance(right["set"], list) else [right["set"]]
    else:
        found = [right]
    if found is None:
        return None
    return [v["elem"].get("val") if isinstance(v, dict) and "elem" in v else v for v in found]


def _networks(items, family):
    out = []
    for v in items:
        if isinstance(v, str):
            out.append(ipaddress.ip_network(v, strict=False))
        elif "prefix" in v:
            out.append(ipaddress.ip_network(f"{v['prefix']['addr']}/{v['prefix']['len']}", strict=False))
        elif "range" in v:
            first, last = (ipaddress.ip_address(x) for x in v["range"])
            out.extend(ipaddress.summarize_address_range(first, last))
        else:
            raise ValueError("not an address")
    if any(n.version != family for n in out):
        raise ValueError("address of the other IP version")
    return out


def _number(value):
    if isinstance(value, bool):
        raise ValueError("not a port")
    n = int(value)
    if not 0 <= n <= 65535:
        raise ValueError("port out of range")
    return n


def _ranges(items):
    out = []
    for v in items:
        if isinstance(v, dict) and "range" in v:
            out.append((_number(v["range"][0]), _number(v["range"][1])))
        else:
            n = _number(v)
            out.append((n, n))
    return out


def _words(value):
    """A flag or state expression as a list of names: "a", ["a", "b"] or {"|": [...]}."""
    if isinstance(value, dict) and "|" in value:
        return [w for v in value["|"] for w in _words(v)]
    if isinstance(value, list):
        return [w for v in value for w in _words(v)]
    if isinstance(value, str) and not value.startswith("@"):
        return [value]
    raise ValueError("not a list of names")


class _Rule:
    def __init__(self, table, sets):
        self.table, self.sets = table, sets
        self.conds = []
        self.odd_state = None          # a state compared with several names as one value

    def add(self, kind, value, negated=False):
        cond = (kind, value, negated)
        if cond not in self.conds:
            self.conds.append(cond)

    def cannot(self, left, why=None):
        text = clean(why or _show(left))
        # An unread match on the source address still narrows who the rule applies to.
        self.add("source" if "saddr" in json.dumps(left) else "unknown", text)

    def depend(self, left):
        """Conditions nft adds by itself: naming a header field requires that header."""
        if not isinstance(left, dict):
            return
        if "&" in left:
            self.depend(left["&"][0])
        for part in left.get("concat", []):
            self.depend(part)
        header = left.get("payload", {}).get("protocol")
        if header in ("ip", "icmp"):
            self.add("family", 4)
        elif header in ("ip6", "icmpv6"):
            self.add("family", 6)
        if header in PORT_HEADERS or header in ("icmp", "icmpv6", "ah", "esp", "comp"):
            self.add("l4", frozenset({norm_proto(header)}))

    def match(self, op, left, right):
        self.depend(left)
        mark = len(self.conds)
        try:
            if not self._known(op, left, right):
                self.cannot(left, f"{_show(left)} {'' if op in ('==', 'in') else op + ' '}{_show(right)}")
        except (ValueError, TypeError, KeyError, IndexError, AttributeError):
            del self.conds[mark:]
            self.cannot(left, f"{_show(left)} {'' if op in ('==', 'in') else op + ' '}{_show(right)}")

    def _known(self, op, left, right):
        """Add the condition and return True, or return False if it is not modelled."""
        if not isinstance(left, dict) or len(left) != 1:
            return False
        kind, inner = next(iter(left.items()))
        if op == "!":                  # "none of these bits", for the fields that are sets of flags
            return self._none_of(kind, inner, right)
        if op not in ("==", "!=", "in", "<", ">", "<=", ">="):
            return False
        negated = op == "!="
        ordered = op in ("<", ">", "<=", ">=")
        if kind == "&":
            if inner[0] == {"meta": {"key": "mark"}} and op in ("==", "!=") and len(inner) == 2 \
                    and isinstance(inner[1], int) and isinstance(right, int):
                self.add("mark", (right, inner[1]), negated)
                return True
            if inner[0] != {"payload": {"protocol": "tcp", "field": "flags"}} or op not in ("==", "!="):
                return False
            mask = frozenset(w for part in inner[1:] for w in _words(part))
            want = frozenset() if right == 0 else frozenset(_words(right))
            if not mask <= ALL_FLAGS or not want <= ALL_FLAGS:
                return False
            self.add("tcpflags", ("exact", mask, want), negated)
            return True
        if kind == "payload":
            header, field = inner.get("protocol"), inner.get("field")
            if header in ("ip", "ip6") and field in ("saddr", "daddr") and not ordered:
                items = _items(right, self.table, self.sets)
                if items is None:
                    return False
                nets = _networks(items, 4 if header == "ip" else 6)
                self.add("src" if field == "saddr" else "dst", nets, negated)
                return True
            if (header, field) in (("ip", "protocol"), ("ip6", "nexthdr")) and not ordered:
                return self._protocols(right, negated)
            if header in PORT_HEADERS + ("th",) and field in ("sport", "dport"):
                if ordered:
                    n = _number(right)
                    ranges = {"<": [(0, n - 1)], "<=": [(0, n)], ">": [(n + 1, 65535)], ">=": [(n, 65535)]}[op]
                    ranges = [(lo, hi) for lo, hi in ranges if 0 <= lo <= hi <= 65535]
                else:
                    items = _items(right, self.table, self.sets)
                    if items is None:
                        return False
                    ranges = _ranges(items)
                self.add(("th_" if header == "th" else "") + field, ranges, negated)
                return True
            if header in ("icmp", "icmpv6") and field == "type" and not ordered:
                items = _items(right, self.table, self.sets)
                if items is None:
                    return False
                version = 4 if header == "icmp" else 6
                wanted = [(v, None) if isinstance(v, int) and not isinstance(v, bool) else parse_type(v, version) for v in items]
                self.add("icmptype", (version, wanted), negated)
                return True
            if (header, field) == ("tcp", "flags") and op in ("==", "!=", "in"):
                want = frozenset(_words(right))
                if not want <= ALL_FLAGS:
                    return False
                if op == "in":
                    self.add("tcpflags", ("any", ALL_FLAGS, want))
                else:
                    self.add("tcpflags", ("exact", ALL_FLAGS, want), negated)
                return True
            return False
        if ordered:
            return False
        if kind == "meta":
            key = inner.get("key")
            if key == "mark":
                if not isinstance(right, int) or isinstance(right, bool) or op not in ("==", "!="):
                    return False
                self.add("mark", (right, ALL_MARK), negated)
                return True
            if key in ("iifname", "oifname", "iif", "oif"):
                items = _items(right, self.table, self.sets)
                if items is None or not all(isinstance(v, str) for v in items):
                    return False
                names = tuple(v[:-1] + "+" if v.endswith("*") and not v.endswith("\\*") else v for v in items)
                self.add(key[0] + "if", names[0] if len(names) == 1 else names, negated)
                return True
            if key == "l4proto":
                return self._protocols(right, negated)
            if key in ("nfproto", "protocol"):
                version = {"ipv4": 4, "ip": 4, "ipv6": 6, "ip6": 6}.get(right if isinstance(right, str) else None)
                if version is None:
                    return False
                self.add("family", version, negated)
                return True
            return False
        if kind == "ct":
            if inner.get("key") == "status" and "dir" not in inner:
                items = right["set"] if isinstance(right, dict) and "set" in right else right
                names = frozenset(_words(items))
                if op != "in" or not names <= {"dnat", "snat"}:
                    return False
                self.add("ctstatus", names)
                return True
            if inner.get("key") != "state" or "dir" in inner:
                return False
            return self._state(op, right)
        if kind == "fib":
            if inner.get("result") != "type" or inner.get("flags") != ["daddr"]:
                return False
            items = _items(right, self.table, self.sets)
            if items is None:
                return False
            self.add("dsttype", frozenset(w.upper() for w in _words(items)), negated)
            return True
        return False

    def _none_of(self, kind, inner, right):
        """`ct state ! established,related` and the like: true when none of the named bits is set."""
        items = right["set"] if isinstance(right, dict) and "set" in right else right
        names = frozenset(_words(items))
        if kind == "payload" and (inner.get("protocol"), inner.get("field")) == ("tcp", "flags") and names <= ALL_FLAGS:
            self.add("tcpflags", ("any", ALL_FLAGS, names), True)
        elif kind == "ct" and "dir" not in inner and inner.get("key") == "status" and names <= {"dnat", "snat"}:
            self.add("ctstatus", names, True)
        elif kind == "ct" and "dir" not in inner and inner.get("key") == "state" \
                and names <= {"new", "established", "related", "invalid", "untracked"}:
            self.add("state", frozenset(n.upper() for n in names), True)
        else:
            return False
        return True

    def _protocols(self, right, negated):
        items = _items(right, self.table, self.sets)
        if items is None:
            return False
        if not all(isinstance(v, (str, int)) for v in items):
            return False
        self.add("l4", frozenset(norm_proto(str(v)) for v in items), negated)
        return True

    def _state(self, op, right):
        if op != "in" and isinstance(right, dict) and "|" in right:
            names = [w.upper() for w in _words(right)]
            if len(set(names)) > 1:
                # nft compares the packet's one state with all the bits at once, which never holds.
                self.odd_state = (op, names)
                self.add("state", frozenset(), op == "!=")
                return True
        if isinstance(right, str) and right.startswith("@"):
            return False
        items = right["set"] if isinstance(right, dict) and "set" in right else right
        names = frozenset(w.upper() for w in _words(items))
        if not names <= {"NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"}:
            return False
        self.add("state", names, op == "!=")
        return True


# ---------------------------------------------------------------- rules

def _verdict(key, value, chain_key):
    """(target, goto) for a verdict statement, or None if *key* is not one."""
    if key in ("accept", "drop", "reject"):
        return key.upper(), False
    if key == "return":
        return "RETURN", False
    if key == "continue":
        return "", False
    if key in ("jump", "goto"):
        return chain_key(value["target"]), key == "goto"
    return None


def _translation(kind, value):
    """What a nat statement does; an address or port chosen from a map or a range is left unknown."""
    address, port = value.get("addr"), value.get("port")
    try:
        address = str(ipaddress.ip_address(address)) if isinstance(address, str) else None
    except ValueError:
        address = None
    return {"kind": kind, "address": address, "port": port if isinstance(port, int) else None,
            "rewrites_address": kind == "DNAT" and "addr" in value, "rewrites_port": "port" in value}


def _convert(obj, sets, compat):
    """One nft rule as one or more internal rules (a verdict map becomes one per verdict)."""
    family, table, chain, handle = obj["family"], obj["table"], obj["chain"], obj.get("handle")

    def chain_key(name):
        return clean(f"{family} {table} {name}")

    expressions = obj["expr"]
    raw = " ".join(_show_statement(s) for s in expressions)
    if obj.get("comment"):
        quoted = clean(obj["comment"]).replace('"', "'")
        raw += f' comment "{quoted}"'
    base = {"chain": chain_key(chain), "line": handle, "where": f"handle {handle}", "raw": raw, "goto": False,
            "target": ""}
    rule = _Rule((family, table), sets)
    verdict_map = None
    for statement in expressions:
        if not isinstance(statement, dict) or len(statement) != 1:
            raise ValueError("unexpected statement")
        key, value = next(iter(statement.items()))
        verdict = _verdict(key, value, chain_key)
        if key == "match":
            rule.match(value["op"], value["left"], value["right"])
        elif verdict is not None:
            base["target"], base["goto"] = verdict
            # The kind of answer limits what a reject applies to, and nft's listing relies on that: it
            # leaves out the `meta nfproto` or `meta l4proto` test that goes with it.
            kind = value.get("type") if key == "reject" and isinstance(value, dict) else None
            if kind in ("icmp", "icmpv6"):
                rule.add("family", 6 if kind == "icmpv6" else 4)
            elif kind == "tcp reset":
                rule.add("l4", frozenset({"tcp"}))
        elif key == "ct helper" and isinstance(value, str):
            base.setdefault("effects", []).append(("helper", sets.helpers.get((family, table, value), value)))
        elif key in PASSIVE:
            pass
        elif key == "notrack":
            base.setdefault("effects", []).append(("notrack",))
        elif key in SOMETIMES:
            rule.add("unknown", SOMETIMES[key])
        elif key == "mangle":
            payload = value.get("key", {}).get("payload", {})
            if value.get("key") == {"meta": {"key": "mark"}}:
                mark = value.get("value")
                known = isinstance(mark, int) and not isinstance(mark, bool) and 0 <= mark <= ALL_MARK
                base.setdefault("effects", []).append(("mark", ALL_MARK, mark) if known else ("mark?",))
            elif payload.get("field") in ("saddr", "daddr", "sport", "dport") or (payload and "field" not in payload):
                base["target"], base["unparsed"] = UNPARSED, True
                rule.add("unknown", "a rewrite of the packet's addresses or ports")
        elif key == "vmap":
            verdict_map = value
        elif key == "queue":
            base["target"] = "NFQUEUE"
        elif key in NAT_STATEMENTS:
            base["target"], base["nat"] = key.upper(), _translation(key.upper(), value or {})
        elif key == "xt":
            compat.add(key)
            name = str((value or {}).get("name", ""))
            if (value or {}).get("type") == "match":
                rule.add("source" if name in ("set", "iprange", "mac") else "unknown",
                         clean(f"iptables match {name} (its options are not in this output)"))
            elif name in TERMINAL or name in NONTERMINAL:
                base["target"] = name
            else:
                base["target"], base["unparsed"] = UNPARSED, True
                rule.add("unknown", clean(f"iptables target {name or '?'}"))
        else:
            base["target"], base["unparsed"] = UNPARSED, True
            rule.add("unknown", clean(f"statement {key}"))
    if rule.odd_state:
        base["odd_state"] = rule.odd_state
    if verdict_map is None:
        return [dict(base, conds=rule.conds)]
    return _expand(verdict_map, base, rule, chain_key)


def _expand(verdict_map, base, rule, chain_key):
    """A verdict map as ordinary rules. Its keys do not overlap, so their order does not matter."""
    data, key = verdict_map["data"], verdict_map["key"]
    if isinstance(data, str):
        data = rule.sets.lookup(rule.table, data) if data.startswith("@") else None
    else:
        data = data.get("set")
    if data is None:
        rule.add("unknown", clean(f"{_show(key)} vmap: the map's contents cannot be relied on"))
        return [dict(base, conds=rule.conds, target=UNPARSED, unparsed=True)]
    groups = {}
    for entry, verdict in data:
        if isinstance(entry, dict) and "elem" in entry:
            entry = entry["elem"].get("val")
        groups.setdefault(json.dumps(verdict, sort_keys=True), []).append(entry)
    out = []
    for encoded, entries in groups.items():
        (name, value), = json.loads(encoded).items()
        verdict = _verdict(name, value, chain_key)
        if verdict is None:
            raise ValueError(f"unknown verdict {name!r}")
        one = _Rule(rule.table, rule.sets)
        one.conds = list(rule.conds)
        one.match("==", key, entries[0] if len(entries) == 1 else {"set": entries})
        out.append(dict(base, conds=one.conds, target=verdict[0], goto=verdict[1]))
    return out or [dict(base, conds=rule.conds, target="")]      # an empty map never matches


# ---------------------------------------------------------------- ruleset

def parse_json(text):
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ParseError(f"line {e.lineno}: not valid JSON: {e.msg}") from e
    except RecursionError as e:
        raise ParseError("the JSON is nested too deeply to be `nft -j list ruleset` output") from e
    objects = data.get("nftables") if isinstance(data, dict) else None
    if not isinstance(objects, list):
        raise ParseError('this JSON is not `nft -j list ruleset` output: there is no "nftables" list')

    errors, notes = [], []
    tables, chains, rules, sets = {}, [], [], _Sets()
    for n, entry in enumerate(objects, 1):
        if not isinstance(entry, dict) or len(entry) != 1:
            errors.append(f"object {n}: not recognised")
            continue
        kind, obj = next(iter(entry.items()))
        try:
            if kind == "table":
                tables[(obj["family"], obj["name"])] = obj
            elif kind == "chain":
                chains.append((obj["family"], obj["table"], obj["name"], obj))
            elif kind == "rule":
                rules.append((n, obj["family"], obj["table"], obj["chain"], obj))
            elif kind in ("set", "map"):
                sets.items[(obj["family"], obj["table"], obj["name"])] = obj
            elif kind == "ct helper":
                sets.helpers[(obj["family"], obj["table"], obj["name"])] = obj.get("type")
            elif kind not in OBJECTS:
                errors.append(f"object {n}: {clean(kind)} is not recognised")
        except (KeyError, TypeError) as e:
            errors.append(f"object {n}: incomplete {clean(kind)} ({clean(e)} missing)")
    if not chains and not rules:
        raise ParseError("the input holds no chains or rules. An empty list can mean no firewall is loaded, "
                         "or that `nft` was not run as root and could not read it")

    # Sets that rules add to hold whatever traffic put there.
    for _, family, table, _, obj in rules:
        for statement in obj.get("expr", []) if isinstance(obj.get("expr"), list) else []:
            if isinstance(statement, dict):
                for key in ("set", "map"):
                    value = statement.get(key)
                    if isinstance(value, dict):
                        name = value.get("set") or value.get("map")
                        if isinstance(name, str):
                            sets.changing.add((family, table, name.lstrip("@")))

    dormant = {key for key, obj in tables.items() if any(f.startswith("dorm") for f in _flags(obj))}
    for family, table in sorted(dormant):
        notes.append(f"table {clean(family)} {clean(table)} is dormant, so the kernel does not run it; left out.")
    skipped, compat = set(), set()
    out = {"filter": {"chains": {}}, "nat": {"chains": {}}}
    where, order = {}, {name: [] for name in HOOKS}
    for position, (family, table, name, obj) in enumerate(chains):
        if (family, table) in dormant:
            continue
        if family not in FAMILIES:
            skipped.add(clean(f"{family} {table}"))
            continue
        key = clean(f"{family} {table} {name}")
        hook, kind = obj.get("hook"), obj.get("type")
        chain = {"policy": None, "rules": [], "family": family}
        if hook is not None:
            chain.update(hook=hook, type=kind, prio=obj.get("prio", 0),
                         policy=str(obj.get("policy", "accept")).upper())
        group = "nat" if hook is not None and kind == "nat" else "filter"
        out[group]["chains"][key] = chain
        where[key] = chain
        if group == "filter" and hook is not None:
            if not isinstance(chain["prio"], int):
                errors.append(f"chain {key}: priority {clean(chain['prio'])} is not a number")
                chain["prio"] = 0
            for point, stages in HOOKS.items():
                if hook in stages:
                    order[point].append((stages.index(hook), chain["prio"], position, key))
            if not any(hook in stages for stages in HOOKS.values()):
                notes.append(f"chain {key} hooks {clean(hook)}, which is not simulated.")

    for n, family, table, name, obj in rules:
        if (family, table) in dormant or family not in FAMILIES:
            continue
        key = clean(f"{family} {table} {name}")
        if key not in where:
            errors.append(f"object {n}: rule in unknown chain {key}")
            continue
        try:
            where[key]["rules"].extend(_convert(obj, sets, compat))
        except (KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError) as e:
            errors.append(f"rule in {key}, handle {clean(obj.get('handle'))}: could not be read ({clean(type(e).__name__)})")
            # keep its place: dropping it would let a trace give a confident wrong answer
            where[key]["rules"].append({"chain": key, "line": obj.get("handle"), "where": f"handle {clean(obj.get('handle'))}",
                                        "raw": "(a rule that could not be read)", "goto": False, "target": UNPARSED,
                                        "unparsed": True, "conds": [("unknown", "a rule that could not be read", False)]})
    if compat:
        notes.append("Some rules were written with iptables-nft, whose match options `nft -j` does not print. "
                     "Pass `iptables-save` output for those tables to have them evaluated.")
    if skipped:
        notes.append(f"Tables for ARP, bridge or netdev traffic are not read: {', '.join(sorted(skipped))}.")
    hooks = {point: [key for *_, key in sorted(entries)] for point, entries in order.items()}
    return {"format": "nft", "tables": {k: v for k, v in out.items() if v["chains"] or k == "filter"},
            "hooks": hooks, "errors": errors, "notes": notes}
