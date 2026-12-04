"""Random nftables rulesets, loaded into the kernel and probed with real packets.

    sudo python3 tools/nft_fuzz.py --seconds 300 --seed 1 [--forward]

Each ruleset is written in nft's own syntax, loaded into a throw-away network namespace, read back with
`nft -j list ruleset`, and traced by ruleglass; the same packets are then sent for real. IPv4 packets only.
Exit status 1 if any verdict disagrees. Needs Linux, root, nft, ip, ping and conntrack.
"""
import argparse, collections, json, os, random, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace
import kernel_lab as lab_

NETS = ["198.51.100.2", "198.51.100.0/28", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3", "192.0.2.0/24", "192.0.2.128/25",
        "0.0.0.0/0", "203.0.113.7", "198.51.100.1", "198.18.0.2", "198.18.5.5"]
RANGES = ["10.1.2.0-10.1.2.9", "192.0.2.10-192.0.2.200", "198.51.100.2-198.51.100.9"]
SOURCES = ["198.51.100.2", "198.51.100.3", "10.1.2.3", "10.1.2.200", "10.2.0.1", "192.0.2.9", "192.0.2.200", "203.0.113.7",
           "198.51.100.200", "198.51.100.15", "198.51.100.16"]
PORTS = [22, 23, 53, 80, 443, 3306, 8080]
PROBE_PORTS = PORTS + [21, 24, 25, 79, 81, 442, 444, 1023, 1024, 4000]


def pick(rng, values, low=1, high=3):
    return "{ " + ", ".join(str(v) for v in rng.sample(values, rng.randint(low, high))) + " }"


def addr(rng):
    r = rng.random()
    if r < 0.6:
        return rng.choice(NETS)
    if r < 0.7:
        return rng.choice(RANGES)
    if r < 0.85:
        return pick(rng, ["10.1.2.3", "198.51.100.2", "192.0.2.0/24", "203.0.113.7", "10.9.0.0/16"])
    return rng.choice(["@nets", "@hosts", "@moving"])


def port_match(rng, proto):
    op = "!= " if rng.random() < 0.15 else ""
    field = "sport" if rng.random() < 0.1 else "dport"
    r = rng.random()
    if r < 0.4:
        return f"{proto} {field} {op}{rng.choice(PORTS)}"
    if r < 0.55:
        return f"{proto} {field} {op}{rng.choice(['20-25', '80-443', '1-1023', '1024-65535'])}"
    if r < 0.75:
        return f"{proto} {field} {op}{pick(rng, PORTS + ['20-21', '8000-8100'])}"
    if r < 0.85:
        return f"{proto} {field} {rng.choice(['<', '<=', '>', '>='])} {rng.choice(PORTS)}"
    return f"{proto} {field} {op}@ports"


def match(rng, family, forward):
    parts = []
    if rng.random() < 0.35:
        op = "!= " if rng.random() < 0.2 else ""
        value = addr(rng)
        parts.append(f"ip saddr {op}{value}")
    if rng.random() < 0.15:
        op = "!= " if rng.random() < 0.2 else ""
        parts.append(f"ip daddr {op}{addr(rng)}")
    r, protocol = rng.random(), None
    if r < 0.4:
        protocol = rng.choice(["tcp", "tcp", "udp"])
        parts.append(port_match(rng, protocol))
    elif r < 0.5:
        options = ["meta l4proto tcp", "meta l4proto != udp", "meta l4proto { tcp, udp }", "ip protocol icmp",
                   "ip protocol != tcp", "icmp type echo-request"]
        if not parts and family == "inet":
            options += ["icmpv6 type echo-request", "ip6 saddr ::/0"]
        parts.append(rng.choice(options))
        protocol = "other"
    elif r < 0.56:
        parts.append(f"meta l4proto {{ tcp, udp }} th dport {rng.choice(PORTS)}")
    elif r < 0.6:
        parts.append(f"th dport {rng.choice(PORTS)}")
    if rng.random() < 0.12:
        names = ['iifname "eth0"', 'iifname != "lo"', 'iifname "eth*"', 'iifname != "eth*"', 'iifname { "eth0", "lo" }',
                 'iif "eth0"', 'iifname "eth1"']
        if forward:
            names += ['oifname "eth1"', 'oifname != "eth1"', 'oifname "eth*"']
        parts.append(rng.choice(names))
    if rng.random() < 0.15:
        parts.append(rng.choice(["ct state new", "ct state != new", "ct state established,related", "ct state != established,related",
                                 "ct state != { established, related }", "ct state { new, invalid }", "ct state == new",
                                 "ct state invalid,new", "ct state ! new", "ct state ! established,related",
                                 "ct state ! invalid", "ct status ! dnat"]))
    # nft's listing leaves out an nfproto test that contradicts an address match, so none is written after one
    if rng.random() < 0.08 and family == "inet" and not any(p.startswith(("ip", "icmp")) for p in parts):
        parts.append(rng.choice(["meta nfproto ipv4", "meta nfproto ipv6", "meta nfproto != ipv4"]))
    if rng.random() < 0.08:
        parts.append(rng.choice(["fib daddr type local", "fib daddr type != local", "fib daddr type unicast"]))
    if rng.random() < 0.08:
        options = ["limit rate 1000/second", "meta mark 0"]
        if protocol in (None, "tcp") and not any("th dport" in p for p in parts):
            options += ["tcp flags syn", "tcp flags & (fin | syn | rst | ack) == syn", "tcp flags != syn", "tcp flags syn,ack", "tcp flags ! syn", "tcp flags ! fin,rst", "meta mark != 0x1"]
        parts.append(rng.choice(options))
    return " ".join(parts)


def verdict(rng, later, matched):
    choices = ["accept"] * 4 + ["drop"] * 3 + ["reject", "return", "continue", "counter", 'log prefix "x"', ""]
    if "tcp" in matched and "udp" not in matched:
        choices.append("reject with tcp reset")
    for chain in later:
        choices += [f"jump {chain}"] * 2 + [f"goto {chain}"]
    return rng.choice(choices)


def rule(rng, later, family, forward):
    r = rng.random()
    if r < 0.07:
        verdicts = ["accept", "drop"] + [f"jump {c}" for c in later]
        entries = ", ".join(f"{p} : {rng.choice(verdicts)}" for p in rng.sample(PORTS, rng.randint(1, 4)))
        return f"{rng.choice(['tcp', 'udp'])} dport vmap {{ {entries} }}"
    if r < 0.1:
        return "ct state vmap { invalid : drop, new : " + rng.choice(["accept", "drop", "continue"]) + " }"
    if r < 0.13 and not later:
        return "udp dport vmap @answers"
    matched = match(rng, family, forward)
    chosen = verdict(rng, later, matched)
    if chosen.startswith("reject"):
        # and it leaves one out in front of `reject` as well, so the two are not combined
        matched = " ".join(matched.split()) if "meta nfproto" not in matched else ""
    return f"{matched} {chosen}".strip()


def ruleset(rng, forward):
    family = rng.choice(["inet", "inet", "ip"])
    regular = ["a", "b", "c"]
    lines = ["flush ruleset", f"table {family} t {{",
             "  set nets { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.0.2.128/25 } }",
             "  set hosts { type ipv4_addr; elements = { 198.51.100.2, 203.0.113.7 } }",
             "  set moving { type ipv4_addr; flags timeout; elements = { 198.51.100.3 timeout 1h } }",
             "  set ports { type inet_service; flags interval; elements = { 22, 80-90, 443 } }",
             "  map answers { type inet_service : verdict; flags interval; elements = { 53 : accept, 1000-2000 : drop } }"]
    # regular chains first, in an order that lets each jump only forward
    for i, name in reversed(list(enumerate(regular))):
        body = [rule(rng, regular[i + 1:], family, forward) for _ in range(rng.randint(0, 3))]
        lines += [f"  chain {name} {{"] + [f"    {r}" for r in body] + ["  }"]
    hook = "forward" if forward else "input"
    stages = [hook] * rng.randint(1, 2) + (["prerouting"] if rng.random() < 0.3 else []) \
        + (["postrouting"] if forward and rng.random() < 0.3 else [])
    for n, stage in enumerate(stages):      # priorities collide now and then, which must not mislead the tracer
        policy = rng.choice(["accept", "drop"]) if stage == hook else "accept"
        # a probe is judged by its first packet; let the rest of a TCP handshake through
        body = ["ct state established,related accept"]
        # the kernel refuses `reject` after routing, so postrouting chains make no jumps and reject nothing
        later = [] if stage == "postrouting" else regular
        extra = [rule(rng, later, family, forward) for _ in range(rng.randint(1, 5) if stage == hook else rng.randint(1, 2))]
        body += [r for r in extra if stage != "postrouting" or "reject" not in r]
        lines += [f"  chain base{n} {{", f"    type filter hook {stage} priority {rng.choice([rng.randint(-50, 50), 0])}; policy {policy};"]
        lines += [f"    {r}" for r in body] + ["  }"]
    return "\n".join(lines + ["}", ""])


def load(lab, text):
    p = lab_.sh("ip", "netns", "exec", lab_.H, "nft", "-f", "-", input=text, check=False)
    if p.returncode:
        return None, p.stderr
    lab_.sh("ip", "netns", "exec", lab_.H, "conntrack", "-F", check=False)
    return lab_.sh("ip", "netns", "exec", lab_.H, "nft", "-j", "list", "ruleset").stdout, ""


def probes_for(lab, rng, sources, targets, count):
    out, seen, sport = [], set(), rng.randint(20000, 30000)
    while len(out) < count:
        proto = rng.choice(["tcp"] * 5 + ["udp"] * 4 + ["icmp"])
        s, d = rng.choice(sources), rng.choice(targets)
        if proto == "icmp":
            p = (proto, s, None, d, None)
        else:
            sport += 1
            source_port = rng.choice([53, 80]) if rng.random() < 0.05 else sport
            p = (proto, s, source_port, d, rng.choice(PORTS) if rng.random() < 0.7 else rng.choice(PROBE_PORTS))
        if (p[0], p[1], p[3], p[4]) not in seen:
            seen.add((p[0], p[1], p[3], p[4])); out.append(p)
        elif len(seen) > count * 3:
            break
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--seconds", type=float, default=60); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--forward", action="store_true", help="send the packets through the host and compare the FORWARD verdict")
    ap.add_argument("--report")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    lab = lab_.Lab(forward=args.forward)
    chain = "FORWARD" if args.forward else "INPUT"
    stats, bad, refused = collections.Counter(), [], collections.Counter()
    sources = [s for s in SOURCES if lab.add_source(s)]
    others = ["198.18.5.5", "198.18.7.7"] if args.forward else [lab_.HOST[4], "198.18.5.5"]
    targets = [d for d in others if lab.add_host(d)]
    end = time.time() + args.seconds
    try:
        while time.time() < end:
            text = ruleset(rng, args.forward)
            dumped, why = load(lab, text)
            if dumped is None:
                stats["ruleset refused by nft"] += 1
                refused[why.strip().split("\n")[0].split("Error:")[-1]] += 1
                continue
            stats["rulesets"] += 1
            parsed = parse(dumped)
            stats["rules"] += sum(len(c["rules"]) for c in parsed["tables"]["filter"]["chains"].values())
            stats["input not understood"] += len(parsed["errors"])
            probes = probes_for(lab, rng, sources, targets, 30)
            for (proto, s, sp, d, dp), real in zip(probes, lab.send(probes)):
                if real.startswith("ERROR"):
                    stats["probe error"] += 1; continue
                res = trace(parsed, chain, Packet(proto=proto, src=s, dst=d, sport=sp, dport=dp, iif=lab.hdev,
                                                  oif=lab_.FDEV if args.forward else None, state="NEW",
                                                  tcp_flags=("syn",) if proto == "tcp" else None))
                definite = res["verdict"] != "UNCERTAIN"
                ok = real == res["verdict"] if definite else real in res["possible"]
                stats[("definite" if definite else "uncertain") + (" agree" if ok else " WRONG")] += 1
                if not ok and len(bad) < 100:
                    bad.append({"ruleset": text, "dump": dumped, "probe": (proto, s, sp, d, dp), "kernel": real,
                                "ruleglass": res["verdict"], "possible": res["possible"]})
    finally:
        lab.close()
        if args.report:
            with open(args.report, "w") as fh:
                json.dump({"stats": stats, "refused": refused, "bad": bad}, fh, indent=1)
    print(dict(stats))
    for why, n in refused.most_common(5):
        print(f"refused {n}x: {why}")
    for b in bad[:3]:
        print(b["probe"], "kernel", b["kernel"], "ruleglass", b["ruleglass"], b["possible"]); print(b["ruleset"])
    return 1 if bad or not stats["definite agree"] else 0


if __name__ == "__main__":
    sys.exit(main())
