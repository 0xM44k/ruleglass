from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .analyze import SEV, analyze
from . import diffrules
from .conn import connect
from .icmp import parse_type
from .parse import TCP_FLAGS, ParseError, parse
from .routes import RouteError, parse_routes
from .trace import Packet, trace


def read_input(path):
    if path == "-":
        return sys.stdin.read()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as e:
        raise ParseError(f"{path}: {e.strerror}") from e


SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings, path):
    rules, seen, results = [], set(), []
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            rules.append({"id": f["id"], "name": f["title"], "shortDescription": {"text": f["title"]},
                          "fullDescription": {"text": f["detail"]},
                          "defaultConfiguration": {"level": SARIF_LEVEL.get(f["severity"], "note")}})
        handle = f", handle {f['handle']}" if f.get("handle") is not None else ""
        loc = {"physicalLocation": {"artifactLocation": {"uri": path}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({"ruleId": f["id"], "level": SARIF_LEVEL.get(f["severity"], "note"),
                        "message": {"text": f"{f['title']} ({f['chain'] or 'no chain'}{handle}). {f['detail']}"},
                        "locations": [loc]})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "ruleglass", "version": __version__, "rules": rules}},
                                "results": results}]}, indent=2)


def cmd_analyze(a):
    parsed = parse(read_input(a.file))
    findings = analyze(parsed)
    if a.format == "json":
        print(json.dumps({"findings": findings}, indent=2))
    elif a.format == "sarif":
        print(to_sarif(findings, a.file))
    else:
        if not findings:
            print("No findings. This is not a guarantee: only the checks in the README were run.")
        for f in findings:
            where = f" line {f['line']}" if f["line"] else ""
            if f.get("handle") is not None:
                where = f" handle {f['handle']}"
            print(f"{f['severity'].upper():<6} {f['id']} [{f['chain'] or '-'}{where}] {f['title']}\n       {f['detail']}")
    worst = min((SEV[f["severity"]] for f in findings if f["id"] != "RG000"), default=9)
    return 1 if a.fail_on != "never" and worst <= SEV[a.fail_on] else 0


def _routes(a):
    if not getattr(a, "routes", None):
        return None
    try:
        with open(a.routes, encoding="utf-8") as f:
            return parse_routes(f.read())
    except OSError as e:
        raise ParseError(f"{a.routes}: {e.strerror}") from e
    except RouteError as e:
        raise ParseError(f"{a.routes}: {e}") from e


def _packet(a, state="NEW"):
    flags = None
    if getattr(a, "tcp_flags", None) is not None:
        flags = [f for f in a.tcp_flags.lower().split(",") if f and f != "none"]
        unknown = set(flags) - TCP_FLAGS - {"ece", "ecn", "cwr"}
        if unknown:
            raise ValueError(f"unknown TCP flags: {', '.join(sorted(unknown))}")
    mark = None if getattr(a, "mark", None) is None else int(a.mark, 0)
    icmp_type = None
    if getattr(a, "icmp_type", None):
        if a.proto not in ("icmp", "icmpv6", "ipv6-icmp"):
            raise ValueError("--icmp-type needs --proto icmp or icmpv6")
        icmp_type = parse_type(a.icmp_type, 4 if a.proto == "icmp" else 6)
        if icmp_type is None:
            raise ValueError("--icmp-type any means no type was given; leave it out")
    return Packet(a.proto, a.src, a.dst, a.sport, a.dport, a.iif, a.oif, state, a.dst_type, family=a.family,
                  tcp_flags=flags, mark=mark, icmp_type=icmp_type)


def _changes(rewrites):
    words = {"dst": "destination becomes {}", "dport": "destination port becomes {}", "source": "leaves with source {}",
             "mark": "marked {:#x}", "untracked": "not connection-tracked"}
    return [words[k].format(rewrites[k]) for k in words if k in rewrites]


def _print_path(o, indent=""):
    for s in o["path"]:
        print(f"{indent}  [{s['chain']}] {s['where']}: {s['rule']}   <- {s['match']}")
    if not o["path"]:
        print(f"{indent}  (no rule matched; {o['by']})")
    if o.get("rewrites"):
        print(f"{indent}  changed on the way: {'; '.join(_changes(o['rewrites']))}")
    if o["uncertain"]:
        print(f"{indent}  depends on:")
        for u in sorted(set(o["uncertain"])):
            print(f"{indent}    - {u}")


def _unfollowed(parsed):
    return any(c["rules"] for t, tb in parsed["tables"].items() if t != "filter" for c in tb["chains"].values())


def cmd_trace(a):
    parsed = parse(read_input(a.file))
    res = trace(parsed, a.chain, _packet(a, a.state), full=a.all_tables, local=a.local, routes=_routes(a))
    if a.format == "json":
        print(json.dumps(res, indent=2))
        return 0
    v = res["verdict"]
    if v == "UNCERTAIN":
        print(f"UNCERTAIN: could be {' or '.join(res['possible']) or 'anything'}. It depends on the rules listed below as uncertain: either a packet field you did not give, or a match ruleglass cannot evaluate.")
    else:
        print(f"{v}")
    for n in res["notes"]:
        print("note:", n)
    for o in res["outcomes"]:
        print(f"\nPath to {o['verdict']} ({o['by']}):")
        _print_path(o)
    if not a.all_tables and _unfollowed(parsed):
        print("\nnote: nat/mangle/raw rules exist and were not followed; they may change this packet first. Add --all-tables.")
    return 0


def cmd_connect(a):
    parsed = parse(read_input(a.file))
    res = connect(parsed, a.chain, _packet(a), full=a.all_tables, local=a.local, errors=a.errors, helper=a.helper, data_port=a.data_port,
                  routes=_routes(a))
    if a.format == "json":
        print(json.dumps(res, indent=2))
    else:
        headline = {"works": "WORKS: every packet of the connection gets through.",
                    "blocked": f"BLOCKED at the {res['blocked_at']} packet.",
                    "uncertain": "UNCERTAIN: " + (f"cannot tell whether the {res['blocked_at']} packet gets through."
                                                  if res["blocked_at"] else "the later packets are shown as if the uncertain ones get through.")}
        if res["result"] == "blocked" and res["steps"][-1].get("astray"):
            headline["blocked"] = (f"BROKEN at the {res['blocked_at']} packet: it gets through, but not to where the "
                                   "other end expects it.")
        print(headline[res["result"]])
        for n in res["notes"]:
            print("note:", n)
        for number, step in enumerate(res["steps"], 1):
            arrow = "->" if step["direction"] == "out" else "<-"
            print(f"\n{number}. {arrow} {step['step']}  [{step['chain']}, {step['state']}]  {step['verdict']}"
                  + (f" ({' or '.join(step['possible'])})" if step["verdict"] == "UNCERTAIN" else ""))
            stopped = step["verdict"] != "ACCEPT"
            shown = sorted(step["outcomes"], key=lambda o: ((o["verdict"] == "ACCEPT") == stopped, len(o["uncertain"])))
            for o in shown[:2 if step["verdict"] == "UNCERTAIN" else 1]:
                print(f"   {o['verdict']} by {o['by']}:")
                _print_path(o, "   ")
    return 1 if a.fail_on == "blocked" and res["result"] != "works" else 0


def cmd_diff(a):
    old, new = parse(read_input(a.old)), parse(read_input(a.new))
    states = diffrules.STATES if a.states == "all" else ("NEW",)
    res = diffrules.diff_rulesets(old, new, a.chain, states, full=a.all_tables, local=a.local)
    if a.format == "json":
        print(json.dumps(res, indent=2))
    else:
        sys.stdout.write(diffrules.to_text(res))
    s = res["summary"]
    if a.fail_on == "opened" and s["opened"]:
        return 1
    if a.fail_on == "any" and (s["opened"] or s["closed"] or s["changed"] or s["undetermined"]):
        return 1
    return 0


def main(argv=None):
    try:
        try:
            return _run(argv)
        finally:
            sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away, as in `ruleglass ... | head`: stop quietly, and keep
        # the interpreter's last flush from raising again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


def _run(argv):
    p = argparse.ArgumentParser(prog="ruleglass", description="Analyse, trace and compare iptables and nftables rulesets offline. "
                                "Reads `iptables-save` text or `nft -j list ruleset` JSON; never runs iptables or nft.")
    p.add_argument("--version", action="version", version=f"ruleglass {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze", help="static checks"); an.add_argument("file", help="iptables-save text or `nft -j list ruleset` JSON, or - for stdin")
    an.add_argument("--format", choices=["text", "json", "sarif"], default="text"); an.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never")
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--all-tables", action="store_true",
                        help="follow raw, mangle, nat and filter chains in kernel order, applying NAT, marks and notrack")
    shared.add_argument("--local", action="append", default=[], metavar="ADDR",
                        help="an address of the host itself (repeatable); with --all-tables it decides where a translated packet goes")
    shared.add_argument("--routes", metavar="FILE",
                        help="`ip route` (or `ip -j route`, add `table local` for the host's addresses) output; the outgoing interface "
                             "and the host's own addresses are then taken from it instead of --out and --local")
    packet = argparse.ArgumentParser(add_help=False)
    packet.add_argument("file")
    packet.add_argument("--chain", default="INPUT", choices=["INPUT", "FORWARD", "OUTPUT"])
    packet.add_argument("--proto"); packet.add_argument("--src"); packet.add_argument("--dst")
    packet.add_argument("--sport", type=int); packet.add_argument("--dport", type=int)
    packet.add_argument("--in", dest="iif"); packet.add_argument("--out", dest="oif")
    packet.add_argument("--family", type=int, choices=[4, 6], help="IP version, when --src and --dst are not given (nft output; default 4)")
    packet.add_argument("--dst-type", choices=["local", "unicast", "broadcast", "multicast", "unknown"],
                        help="how the destination is classed, for -m addrtype (default: local for INPUT, unicast for FORWARD, or what --dst shows)")
    packet.add_argument("--icmp-type", help="type of an ICMP packet: a name such as echo-request, a number, or type/code such as 3/3 (default: unknown)")
    packet.add_argument("--mark", help="firewall mark the packet already carries (default: unknown, or 0 with --all-tables)")
    packet.add_argument("--format", choices=["text", "json"], default="text")
    tr = sub.add_parser("trace", parents=[packet, shared], help="what happens to one packet?")
    tr.add_argument("--state", default="NEW", choices=["NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"])
    tr.add_argument("--tcp-flags", help="flags set on the TCP packet, for example syn or syn,ack, or none (default: unknown)")
    co = sub.add_parser("connect", parents=[packet, shared], help="would a whole connection work, replies included?")
    co.add_argument("--fail-on", choices=["blocked", "never"], default="never",
                    help="exit 1 unless every packet certainly gets through")
    co.add_argument("--errors", action="store_true",
                    help="UDP only: follow the datagram and the ICMP port-unreachable error a closed port sends back (RELATED)")
    co.add_argument("--helper", choices=["ftp"], help="TCP only: also follow the passive data connection of an FTP control connection (needs --all-tables)")
    co.add_argument("--data-port", type=int, help="with --helper: the port the server offers for the data connection")
    df = sub.add_parser("diff", parents=[shared], help="what does the new ruleset newly allow or block compared with the old one?")
    df.add_argument("old"); df.add_argument("new")
    df.add_argument("--chain", default="INPUT", choices=["INPUT", "FORWARD", "OUTPUT"])
    df.add_argument("--states", choices=["new", "all"], default="new", help="connection states to probe (default NEW only; used only when a rule matches on state)")
    df.add_argument("--format", choices=["text", "json"], default="text")
    df.add_argument("--fail-on", choices=["opened", "any", "never"], default="never", help="exit 1 when the new ruleset newly allows something (opened) or changes anything (any)")
    a = p.parse_args(argv)
    try:
        return {"analyze": cmd_analyze, "trace": cmd_trace, "connect": cmd_connect, "diff": cmd_diff}[a.cmd](a)
    except (ParseError, ValueError) as e:
        print(f"ruleglass: {e}", file=sys.stderr)
        return 2
