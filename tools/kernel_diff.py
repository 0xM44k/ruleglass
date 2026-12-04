"""Differential test of ruleglass against the real Linux kernel (netfilter).

Needs: Linux, root (CAP_NET_ADMIN), iptables, iptables-restore, unshare.
It creates a throw-away network namespace, loads random rulesets into it, makes real
TCP connections over the loopback interface and compares the outcome (connect
succeeds / times out / refused) with ruleglass's trace. Nothing outside the
namespace is touched.

    python3 tools/kernel_diff.py [--rulesets 60] [--seed 1]
    python3 tools/kernel_diff.py --open-services      # RG003 against the rules the kernel used
"""
import argparse, fcntl, os, random, socket, struct, subprocess, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

SRCS = ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
DSTS = ["127.0.0.5", "127.0.0.6"]
PORTS = [8001, 8002, 8003, 8004]
NETS = ["127.0.0.1", "127.0.0.2/32", "127.0.0.0/30", "127.0.0.0/8", "127.0.0.2", "127.0.0.4/30"]


def lo_up():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifr = struct.pack("16sH", b"lo", 0)
    flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, ifr))[1]          # SIOCGIFFLAGS
    fcntl.ioctl(s, 0x8914, struct.pack("16sH", b"lo", flags | 1))           # SIOCSIFFLAGS IFF_UP


def gen_rule(rng, chain, in_user):
    parts = [f"-A {chain}"]
    if rng.random() < 0.5:
        parts.append(("! " if rng.random() < 0.2 else "") + "-s " + rng.choice(NETS))
    if rng.random() < 0.3:
        parts.append(("! " if rng.random() < 0.2 else "") + "-d " + rng.choice(["127.0.0.5", "127.0.0.4/30", "127.0.0.0/24"]))
    if rng.random() < 0.7:
        parts.append("-p tcp")
        r = rng.random()
        if r < 0.3:
            parts.append(f"-m tcp --dport {rng.choice(PORTS)}")
        elif r < 0.45:
            parts.append("-m tcp --dport 8001:8002")
        elif r < 0.6:
            parts.append("-m multiport --dports 8001,8003")
        elif r < 0.65:
            parts.append(f"-m tcp ! --dport {rng.choice(PORTS)}")
    if rng.random() < 0.15:
        parts.append(rng.choice(["-i lo", "! -i lo", "-i l+"]))
    if rng.random() < 0.05:
        parts.append("-m limit --limit 100000/sec --limit-burst 100000")
    targets = ["ACCEPT", "DROP", "REJECT", "LOG --log-prefix x", "-j U"] if not in_user else ["ACCEPT", "DROP", "REJECT", "RETURN", "LOG --log-prefix x"]
    t = rng.choice(targets)
    parts.append(t if t.startswith("-j") else f"-j {t}")
    if not in_user and rng.random() < 0.08:
        parts[-1] = "-g U"
    return " ".join(parts)


def gen_ruleset(rng):
    pol = rng.choice(["ACCEPT", "DROP"])
    lines = ["*filter", f":INPUT {pol} [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", ":U - [0:0]",
             "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
    lines += [gen_rule(rng, "INPUT", False) for _ in range(rng.randint(1, 6))]
    lines += [gen_rule(rng, "U", True) for _ in range(rng.randint(0, 3))]
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def probe(src, dst, dport):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.15)
    try:
        s.bind((src, 0))
        s.connect((dst, dport))
        return "ACCEPT"
    except socket.timeout:
        return "DROP"
    except ConnectionRefusedError:
        return "REJECT"
    finally:
        s.close()


def drain(listener):
    """Accept and close, so a long run never fills the backlog (a full one looks like DROP)."""
    while True:
        conn, _ = listener.accept()
        conn.close()


SERVICE_PORTS = [22, 23, 445, 3306]
SERVICE_NETS = ["127.0.0.2", "127.0.0.0/30", "127.0.0.3/32", "127.0.0.0/8", "0.0.0.0/0", "127.0.0.4/30"]


def gen_service_rule(rng, chain, later):
    parts = [f"-A {chain}"]
    if rng.random() < 0.3:
        parts.append(("! " if rng.random() < 0.25 else "") + "-s " + rng.choice(SERVICE_NETS))
    if rng.random() < 0.65:
        r = rng.random()
        spec = f"-m tcp --dport {rng.choice(SERVICE_PORTS)}" if r < 0.6 else "-m tcp --dport 22:23" if r < 0.72 \
            else "-m multiport --dports 22,3306" if r < 0.85 else f"-m tcp ! --dport {rng.choice(SERVICE_PORTS)}"
        parts.append("-p tcp " + spec)
    if rng.random() < 0.1:
        parts.append(rng.choice(["-i lo", "! -i lo"]))
    targets = ["ACCEPT"] * 4 + ["DROP", "LOG --log-prefix x"] + later * 3 + ([] if chain == "INPUT" else ["RETURN"])
    target = rng.choice(targets)
    jump = "-g" if target in later and rng.random() < 0.2 else "-j"
    return " ".join(parts + [jump, target])


def run_open(n, seed):
    """Compare the open-service check (RG003) with the rules the kernel really used to accept connections."""
    from ruleglass.analyze import open_services
    from ruleglass.parse import parse
    lo_up()
    for p in SERVICE_PORTS:
        l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("0.0.0.0", p)); l.listen(64)
        threading.Thread(target=drain, args=(l,), daemon=True).start()
    rng = random.Random(seed)
    sources = ("127.0.0.2", "127.0.0.3")
    stats = dict(rulesets=0, connections=0, open_found=0, mismatches=0)
    for _ in range(n):
        names = ["A", "B", "C"]
        lines = ["*filter", f":INPUT {rng.choice(['ACCEPT', 'DROP'])} [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
        lines += [f":{c} - [0:0]" for c in names]
        lines.append("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
        lines += [gen_service_rule(rng, "INPUT", names) for _ in range(rng.randint(1, 5))]
        for k, c in enumerate(names):
            lines += [gen_service_rule(rng, c, names[k + 1:]) for _ in range(rng.randint(0, 3))]
        lines.append("COMMIT")
        text = "\n".join(lines) + "\n"
        if subprocess.run(["iptables-restore"], input=text, text=True, capture_output=True).returncode:
            continue
        stats["rulesets"] += 1
        parsed = parse(subprocess.run(["iptables-save", "-t", "filter"], capture_output=True, text=True).stdout)
        chains = parsed["tables"]["filter"]["chains"]
        found = {k for k in open_services(chains, sources, interface="lo") if k[2] in SERVICE_PORTS}
        used = set()
        for src in sources:
            for port in SERVICE_PORTS:
                subprocess.run(["iptables-restore"], input=text, text=True, check=True)      # zeroes the counters
                stats["connections"] += 1
                if probe(src, "127.0.0.5", port) != "ACCEPT":
                    continue
                counts = {}
                for line in subprocess.run(["iptables-save", "-c", "-t", "filter"], capture_output=True, text=True).stdout.splitlines():
                    if line.startswith("["):
                        head, rule = line.split("] ", 1)
                        counts.setdefault(rule.split()[1], []).append(int(head[1:].split(":")[0]))
                used |= {(c, i, port) for c, i in kernel_open(chains, counts)}
        stats["open_found"] += len(found)
        if found != used:
            stats["mismatches"] += 1
            if stats["mismatches"] <= 3:
                print("MISMATCH only analyser:", sorted(found - used), "only kernel:", sorted(used - found))
                print("\n".join(lines))
        subprocess.run(["iptables", "-F"], capture_output=True); subprocess.run(["iptables", "-X"], capture_output=True)
        subprocess.run(["iptables", "-P", "INPUT", "ACCEPT"], capture_output=True)
    print(stats)
    return 1 if stats["mismatches"] else 0


def kernel_open(chains, counts):
    """ACCEPT rules the kernel used, reached through rules with no source or interface limit that name a port."""
    out = set()

    def walk(name, restricted, names_port, seen):
        for i, rule in enumerate(chains[name]["rules"]):
            if not counts.get(name, [])[i:i + 1] or not counts[name][i]:
                continue
            kinds = {(k, neg) for k, _, neg in rule["conds"]}
            limit = restricted or any(k == "iif" for k, _ in kinds) or ("dport", True) in kinds or any(
                k == "src" and (neg or all(net.prefixlen for net in nets)) for k, nets, neg in rule["conds"])
            port = names_port or ("dport", False) in kinds
            if rule["target"] == "ACCEPT" and port and not limit:
                out.add((name, i))
            elif rule["target"] in chains and rule["target"] not in seen:
                walk(rule["target"], limit, port, seen | {name})

    walk("INPUT", False, False, set())
    return out


def run_inner(n, seed):
    from ruleglass.parse import parse
    from ruleglass.trace import Packet, trace
    lo_up()
    listeners = []
    for p in PORTS:
        l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("0.0.0.0", p)); l.listen(64); listeners.append(l)
        threading.Thread(target=drain, args=(l,), daemon=True).start()
    rng = random.Random(seed)
    stats = dict(definite_agree=0, definite_disagree=0, uncertain_contains=0, uncertain_misses=0)
    bad = []
    for k in range(n):
        text = gen_ruleset(rng)
        r = subprocess.run(["iptables-restore"], input=text, text=True, capture_output=True)
        if r.returncode != 0:
            continue
        saved = subprocess.run(["iptables-save", "-t", "filter"], capture_output=True, text=True).stdout   # parse the kernel's own formatting
        parsed = parse(saved)
        for _ in range(8):
            src, dst, dport = rng.choice(SRCS), rng.choice(DSTS), rng.choice(PORTS)
            real = probe(src, dst, dport)
            res = trace(parsed, "INPUT", Packet(proto="tcp", src=src, dst=dst, dport=dport, iif="lo", state="NEW"))
            if res["verdict"] == "UNCERTAIN":
                ok = real in res["possible"]
                stats["uncertain_contains" if ok else "uncertain_misses"] += 1
            else:
                ok = real == res["verdict"]
                stats["definite_agree" if ok else "definite_disagree"] += 1
            if not ok:
                bad.append((saved, src, dst, dport, real, res["verdict"], res["possible"]))
        subprocess.run(["iptables", "-F"], capture_output=True); subprocess.run(["iptables", "-X"], capture_output=True)
        subprocess.run(["iptables", "-P", "INPUT", "ACCEPT"], capture_output=True)
    print(stats)
    for b in bad[:3]:
        print("MISMATCH", b[1:], "\n" + b[0])
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--rulesets", type=int, default=60); ap.add_argument("--seed", type=int, default=1); ap.add_argument("--inner", action="store_true")
    ap.add_argument("--open-services", action="store_true", help="check the open-service finding (RG003) instead of traces")
    a = ap.parse_args()
    if a.inner:
        sys.exit((run_open if a.open_services else run_inner)(a.rulesets, a.seed))
    sys.exit(subprocess.call(["unshare", "-n", sys.executable, os.path.abspath(__file__), "--inner", "--rulesets", str(a.rulesets), "--seed", str(a.seed)]
                             + (["--open-services"] if a.open_services else [])))
