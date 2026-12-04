"""Random multi-chain rulesets, loaded into the kernel and probed with real packets.

    sudo python3 tools/kernel_fuzz.py --seconds 300 --seed 1 [--ipv6] [--extensions iptables-1.8.10/extensions]

With --ipv6 the whole lab, the rulesets and the probes are IPv6 and go through ip6tables. With --extensions (the
`extensions` folder of the iptables source) a quarter of the rules also use match syntax taken from that project's
own tests (IPv4 only). Exit status 1 if any verdict disagrees.
"""
import argparse, collections, glob, json, os, random, re, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace
import kernel_lab as fwlab


def corpus(folder):
    if not folder:
        return []
    out = []
    for path in sorted(glob.glob(os.path.join(folder, "lib*.t"))):
        if os.path.basename(path).startswith(("libebt", "libarpt", "libip6t")):
            continue
        chains, table = "", "filter"
        for line in open(path, encoding="utf-8"):
            line = line.rstrip("\n")
            if line.startswith(":"):
                chains = line
            elif line.startswith("*"):
                table = line[1:]
            elif line and not line.startswith(("#", "=", "@", "%")):
                parts = line.split(";")
                if len(parts) >= 3 and parts[2].strip() == "OK" and table == "filter" and (not chains or "INPUT" in chains):
                    if not re.search(r"(^|\s)-[jg]\s", parts[0]):
                        out.append(parts[0].strip())
    return out


V = 4
NETS6 = ["2001:db8:1::2", "2001:db8:1::/64", "2001:db8:1::/124", "fd00::/8", "fd00:1::/32", "2001:db8:ffff::/48", "2001:db8:ffff:8000::/49", "::/0", "2001:db8:99::7"]
NETS = ["198.51.100.2", "198.51.100.0/28", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3", "192.0.2.0/24", "192.0.2.128/25", "0.0.0.0/0", "203.0.113.7"]
PORTS = [22, 23, 53, 80, 443, 3306, 8080]


def simple(rng):
    parts = []
    if rng.random() < 0.4:
        parts.append(("! " if rng.random() < 0.2 else "") + "-s " + rng.choice(NETS6 if V == 6 else NETS))
    if rng.random() < 0.15:
        parts.append(("! " if rng.random() < 0.2 else "") + "-d " + rng.choice(
            ["2001:db8:1::1", "2001:db8:9::/48", "2001:db8:1::/64", "ff02::fb"] if V == 6 else ["198.51.100.1", "10.9.0.0/16", "198.51.100.0/24", "224.0.0.251"]))
    r = rng.random()
    if r < 0.5:
        proto = rng.choice(["tcp", "tcp", "udp"])
        neg = "! " if rng.random() < 0.1 else ""
        s = rng.random()
        spec = (f"-m {proto} {neg}--dport {rng.choice(PORTS)}" if s < 0.4 else f"-m {proto} {neg}--dport {rng.choice(['20:25', '80:443', ':1023', '1024:'])}" if s < 0.55
                else f"-m multiport {neg}--dports {rng.choice(['22,80', '53,443,8080', '20:23,3306'])}" if s < 0.75
                else f"-m {proto} {neg}--sport {rng.choice(['1024:', '53', '20000:25000'])}" if s < 0.85 else "")
        parts.append(f"-p {proto} {spec}".strip())
    elif r < 0.6:
        parts.append(("! " if rng.random() < 0.25 else "") + "-p " + rng.choice(["tcp", "udp", "icmpv6", "gre"] if V == 6 else ["tcp", "udp", "icmp", "gre"]))
    elif r < 0.72:
        neg = "! " if rng.random() < 0.2 else ""
        parts.append("-p icmpv6 -m icmp6 " + neg + "--icmpv6-type " + rng.choice(
            ["echo-request", "128", "139", "neighbour-solicitation", "133", "destination-unreachable", "1/4", "ping", "any"]) if V == 6 else
            "-p icmp -m icmp " + neg + "--icmp-type " + rng.choice(
                ["echo-request", "8", "13", "timestamp-request", "echo-reply", "destination-unreachable", "3/3", "ping", "any", "15", "address-mask-request"]))
    if rng.random() < 0.12:
        parts.append(rng.choice(["-i eth0", "! -i eth0", "-i eth+", "! -i lo", "-i eth1", "-i +"]))
    if rng.random() < 0.15:
        parts.append(rng.choice(["-m conntrack --ctstate NEW", "-m conntrack ! --ctstate NEW", "-m state --state RELATED,ESTABLISHED",
                                 "-m conntrack --ctstate INVALID,NEW", "-m conntrack --ctstate DNAT", "-m conntrack ! --ctstate SNAT"]))
    if rng.random() < 0.15:
        parts.append(rng.choice(["-m addrtype --dst-type LOCAL", "-m addrtype ! --dst-type LOCAL", "-m addrtype --dst-type UNICAST",
                                 "-m addrtype --dst-type MULTICAST,BROADCAST", "-m addrtype ! --dst-type MULTICAST", "-m addrtype --dst-type LOCAL,ANYCAST"]))
    return " ".join(parts)


def ruleset(rng, frags):
    chains = ["A", "B", "C"]
    lines = ["*filter", f":INPUT {rng.choice(['ACCEPT', 'DROP'])} [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
    lines += [f":{c} - [0:0]" for c in chains]
    # a probe is judged by its first packet; let the rest of a TCP handshake through
    lines.append("-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
    for ci, chain in enumerate(["INPUT"] + chains):
        later = chains[ci:]
        for _ in range(rng.randint(1, 6) if chain == "INPUT" else rng.randint(0, 3)):
            match = simple(rng)
            if frags and rng.random() < 0.25:
                frag = rng.choice(frags)
                match = f"{simple(rng)} {frag}" if rng.random() < 0.4 else frag
            t = rng.choice(["ACCEPT"] * 4 + ["DROP"] * 3 + ["REJECT", "REJECT --reject-with tcp-reset", "RETURN", "LOG", "MARK --set-mark 1", "NFLOG",
                            "TCPMSS --set-mss 500", "NFQUEUE --queue-num 3", "NFQUEUE --queue-num 3 --queue-bypass", ""] + later * 3)
            jump = "" if not t else (f"-g {t}" if t in chains and rng.random() < 0.2 else f"-j {t}")
            lines.append(f"-A {chain} {match} {jump}".replace("  ", " "))
    return "\n".join(lines + ["COMMIT", ""])


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--seconds", type=float, default=60); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--extensions"); ap.add_argument("--report"); ap.add_argument("--ipv6", action="store_true")
    args = ap.parse_args()
    global V
    V = 6 if args.ipv6 else 4
    rng = random.Random(args.seed)
    frags = [] if args.ipv6 else corpus(args.extensions)
    lab = fwlab.Lab(v=V)
    stats, bad = collections.Counter(), []
    end = time.time() + args.seconds
    try:
        while time.time() < end:
            text = ruleset(rng, frags)
            saved = lab.load(text, V)
            if saved is None:
                # drop the lines iptables refuses, one at a time
                lines = text.split("\n")
                for _ in range(8):
                    err = fwlab.sh("ip", "netns", "exec", fwlab.H, "ip6tables-restore" if V == 6 else "iptables-restore", "--test", input="\n".join(lines), check=False).stderr
                    m = re.search(r"line:? (\d+)", err)
                    if not m:
                        break
                    i = int(m.group(1)) - 1
                    if not lines[i].startswith("-A"):
                        break
                    del lines[i]
                    saved = lab.load("\n".join(lines), V)
                    if saved is not None:
                        break
                if saved is None:
                    stats["ruleset refused"] += 1
                    continue
            stats["rulesets"] += 1
            stats["rules"] += sum(l.startswith("-A") for l in saved.splitlines())
            stats["rules with an ICMP type"] += saved.count("icmp-type") + saved.count("icmpv6-type")
            parsed = parse(saved)
            for probe, kernel, res in fwlab.compare(lab, parsed, trace, Packet, saved, V, rng, 30):
                if kernel.startswith("ERROR"):
                    stats["probe error"] += 1; continue
                definite = res["verdict"] != "UNCERTAIN"
                if probe[0] == "icmpt":
                    stats["ICMP type probes"] += 1
                ok = kernel == res["verdict"] if definite else kernel in res["possible"]
                stats[("definite" if definite else "uncertain") + (" agree" if ok else " WRONG")] += 1
                if not ok and len(bad) < 200:
                    bad.append({"saved": saved, "probe": probe, "kernel": kernel, "ruleglass": res["verdict"], "possible": res["possible"]})
    finally:
        lab.close()
        if args.report:
            with open(args.report, "w") as fh:
                json.dump({"stats": stats, "bad": bad}, fh, indent=1)
    print(dict(stats))
    for b in bad[:4]:
        print(b["probe"], b["kernel"], b["ruleglass"], b["possible"]); print("\n".join(l for l in b["saved"].splitlines() if l[:1] in ":-"))
    return 1 if bad or not stats["definite agree"] else 0


if __name__ == "__main__":
    sys.exit(main())
