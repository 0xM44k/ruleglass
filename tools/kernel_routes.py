"""Compare ruleglass's reading of `ip route` output with `ip route get`, on random routing tables.

    sudo python3 tools/kernel_routes.py [--ipv6] [--tables 40]

Each round builds a routing table in a throw-away namespace (veth interfaces, prefixes of different lengths,
metrics, blackhole, unreachable and prohibit routes, multipath routes), reads it back both as `ip route` text and
as `ip -j route` JSON, and asks the kernel where a set of addresses would be sent. Exit status 1 on a difference.
"""
import argparse, ipaddress, json, os, random, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from ruleglass.routes import parse_routes

NS = "rg_routes"


def sh(*cmd, check=True):
    p = subprocess.run(["ip", "netns", "exec", NS, *cmd] if cmd[0] != "ip-raw" else cmd[1:], capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p


def build(rng, v):
    subprocess.run(["ip", "netns", "del", NS], capture_output=True)
    subprocess.run(["ip", "netns", "add", NS], check=True)
    pre = "ip -6" if v == 6 else "ip"
    for i in range(4):
        sh("ip", "link", "add", f"d{i}", "type", "veth", "peer", "name", f"p{i}"); sh("ip", "link", "set", f"d{i}", "up"); sh("ip", "link", "set", f"p{i}", "up")
        sh("ip", "addr", "add", f"2001:db8:{i + 1}::1/64" if v == 6 else f"10.{i + 1}.0.1/24", "dev", f"d{i}", "nodad") if v == 6 else \
            sh("ip", "addr", "add", f"10.{i + 1}.0.1/24", "dev", f"d{i}")
    base = ipaddress.ip_network("2001:db8::/32" if v == 6 else "10.0.0.0/8")
    for _ in range(rng.randint(3, 14)):
        plen = rng.randint(base.prefixlen + 4, 64 if v == 6 else 30)
        span = base.max_prefixlen - base.prefixlen
        start = int(base.network_address) + rng.getrandbits(span)
        start &= ~((1 << (base.max_prefixlen - plen)) - 1)
        make = ipaddress.IPv6Network if v == 6 else ipaddress.IPv4Network
        net = make((ipaddress.ip_address(start), plen), strict=False)
        kind = rng.choice(["dev"] * 5 + ["blackhole", "unreachable", "prohibit", "multi", "multi-same"])
        metric = rng.choice([None, 10, 100, 500])
        args = []
        if kind == "dev": args = ["dev", f"d{rng.randint(0, 3)}"]
        elif kind in ("blackhole", "unreachable", "prohibit"): args = [kind]
        else:
            a, b = (rng.randint(0, 3), rng.randint(0, 3)) if kind == "multi" else (1, 1)
            args = ["nexthop", "dev", f"d{a}", "weight", "1", "nexthop", "dev", f"d{b}", "weight", "1"] if a != b or kind == "multi-same" else ["dev", f"d{a}"]
        if v == 4 and kind == "dev":
            args += ["scope", "link"]
        cmd = ["ip", "-6" if v == 6 else "-4", "route", "add", str(net), *args] + (["metric", str(metric)] if metric else [])
        sh(*cmd, check=False)
    if rng.random() < 0.6:
        sh("ip", "-6" if v == 6 else "-4", "route", "add", "default", "dev", f"d{rng.randint(0, 3)}", *(["scope", "link"] if v == 4 else []), check=False)
    return base


def kernel_dev(addr):
    p = sh("ip", "-j", "route", "get", addr, check=False)
    if p.returncode:
        # ENETUNREACH is "no route"; a blackhole, unreachable or prohibit route answers with another error
        return ("none", None) if "Network is unreachable" in p.stderr else ("blocked", None)
    return ("dev", json.loads(p.stdout)[0]["dev"])


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ipv6", action="store_true"); ap.add_argument("--tables", type=int, default=40)
    ap.add_argument("--seed", type=int, default=3); a = ap.parse_args()
    v = 6 if a.ipv6 else 4
    rng = random.Random(a.seed)
    checked = bad = unknown = 0
    for _ in range(a.tables):
        base = build(rng, v)
        text = sh("ip", "-6" if v == 6 else "-4", "route", "show").stdout
        js = sh("ip", "-j", "-6" if v == 6 else "-4", "route", "show").stdout
        mine = [parse_routes(text), parse_routes(js)]
        for _ in range(40):
            off = rng.getrandbits(base.max_prefixlen - base.prefixlen)
            addr = str(ipaddress.ip_address(int(base.network_address) + off))
            real = kernel_dev(addr)
            for label, r in zip(("text", "json"), mine):
                got = r.lookup(addr)
                if got[0] == "unknown":
                    unknown += 1; continue
                want = real if real[0] == "dev" else (("blocked", got[1]) if real[0] == "blocked" and got[0] == "blocked" else real)
                checked += 1
                if got[0] != want[0] or (got[0] == "dev" and got[1] != want[1]):
                    bad += 1
                    print(f"DIFFERENT ({label}) {addr}: ruleglass {got}, kernel {real}\n{text}")
                    break
    subprocess.run(["ip", "netns", "del", NS], capture_output=True)
    print(f"{checked} lookups compared, {bad} different, {unknown} multipath left undecided")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
