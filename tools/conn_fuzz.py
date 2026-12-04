"""Random rulesets with raw, mangle, nat and filter tables, checked against real connections.

    sudo python3 tools/conn_fuzz.py --seconds 300 --seed 1 [--nft]

Three throw-away namespaces: a client, a router (the host under test) and a server behind it. Each probe opens
a real connection, exchanges data twice and notes which address and port answered and which source the server
saw. The same connection is put to `ruleglass connect --all-tables`. With --nft the rules are translated with
iptables-restore-translate, loaded with nft and read back as `nft -j list ruleset` first. Exit status 1 on any
disagreement. IPv4 only; needs Linux, root, iptables, nft, ip, ping and conntrack.
"""
import argparse, collections, concurrent.futures, json, os, random, re, socket, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)
from ruleglass.conn import connect
from ruleglass.parse import parse
from ruleglass.trace import Packet
import kernel_lab as lab_
from kernel_lab import C, CDEV, FDEV, H, S, SDEV, sh

HDEV = "eth0"
HOST, HOST2, UPLINK = "198.51.100.1", "198.51.100.10", "198.18.0.1"    # the router's own addresses
CLIENTS = ["198.51.100.2", "198.51.100.20"]
SERVERS = ["198.18.5.5", "198.18.7.7"]
MINE = [HOST, HOST2, UPLINK]
PORTS = [22, 80, 443, 53, 2222, 8080]
TIMEOUT = 0.35


# ---------------------------------------------------------------- run inside a namespace

def server():
    def talk(conn, peer, local):
        with conn:
            try:
                while conn.recv(100):
                    conn.sendall(json.dumps([local[0], local[1], peer[0]]).encode())
            except OSError:
                pass

    def tcp(s):
        while True:
            conn, peer = s.accept()
            threading.Thread(target=talk, args=(conn, peer, conn.getsockname()), daemon=True).start()

    def udp(s):
        local = s.getsockname()
        while True:
            try:
                _, peer = s.recvfrom(100)
                s.sendto(json.dumps([local[0], local[1], peer[0]]).encode(), peer)
            except OSError:
                pass

    for ip in json.loads(sys.stdin.readline()):
        for port in PORTS:
            for kind, work in ((socket.SOCK_STREAM, tcp), (socket.SOCK_DGRAM, udp)):
                s = socket.socket(socket.AF_INET, kind)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((ip, port))
                if kind == socket.SOCK_STREAM:
                    s.listen(128)
                threading.Thread(target=work, args=(s,), daemon=True).start()
    print("ok", flush=True)
    sys.stdin.read()


def one(p):
    """["works", answering address, port, source seen] or ["fails"]."""
    proto, src, sport, dst, dport = p
    if proto == "icmp":
        r = subprocess.run(["ping", "-n", "-c2", "-i", "0.2", "-W", str(TIMEOUT), "-I", src, dst], capture_output=True, text=True)
        # ping counts a reply from any address; the connection only works if it comes from the one asked
        return ["works"] if r.stdout.count(f"bytes from {dst}:") == 2 else ["fails"]
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(TIMEOUT)
        s.bind((src, sport))
        try:
            s.connect((dst, dport))
            for word in (b"a", b"b"):
                s.send(word)
                seen = json.loads(s.recv(200))
        except (OSError, ValueError):
            return ["fails"]
        return ["works", *seen]
    finally:
        if proto == "tcp":
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
        s.close()


def client():
    with concurrent.futures.ThreadPoolExecutor(24) as pool:
        for line in sys.stdin:
            print(json.dumps(list(pool.map(one, json.loads(line)))), flush=True)


# ---------------------------------------------------------------- the lab

class Net:
    def __init__(self):
        base = lab_.Lab.__new__(lab_.Lab)           # reuse the wiring helpers without its own server and client
        base.hdev, base.forward = HDEV, True
        for n in (H, C, S):
            sh("ip", "netns", "del", n, check=False); sh("ip", "netns", "add", n)
        lab_.veth(HDEV, H, CDEV, C)
        lab_.veth(FDEV, H, SDEV, S)
        sh("ip", "netns", "exec", H, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        links = [(H, HDEV), (C, CDEV), (H, FDEV), (S, SDEV)]
        for n, dev in links:
            sh("ip", "netns", "exec", n, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0",
               "net.ipv4.icmp_ratelimit=0", "net.ipv4.icmp_msgs_per_sec=1000000", "net.ipv4.icmp_msgs_burst=100000", check=False)
            sh("ip", "-n", n, "link", "set", "lo", "up"); sh("ip", "-n", n, "link", "set", dev, "up")
        base.mac = {(n, d): json.loads(sh("ip", "-j", "-n", n, "link", "show", d).stdout)[0]["address"] for n, d in links}
        base.hosts, base.sources = set(), set()
        for ip in (HOST, HOST2):
            base._add(H, HDEV, C, CDEV, ip)
        for ip in CLIENTS:
            base.add_source(ip)
        base._add(H, FDEV, S, SDEV, UPLINK); base._add(S, SDEV, H, FDEV, "198.18.0.2")
        sh("ip", "-n", C, "route", "replace", f"{UPLINK}/32", "dev", CDEV)     # the client may be answered from it
        sh("ip", "-n", C, "neigh", "replace", UPLINK, "lladdr", base.mac[(H, HDEV)], "dev", CDEV, "nud", "permanent")
        sh("ip", "-n", S, "route", "replace", "default", "via", UPLINK, "dev", SDEV, "onlink")
        for ip in SERVERS:
            base.add_host(ip)
        me = os.path.abspath(__file__)
        pipe = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        run = lambda ns, what: subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, me, what], **pipe)
        self.procs = []
        for ns, addresses in ((H, [HOST, HOST2, UPLINK]), (S, SERVERS), (C, CLIENTS)):
            p = run(ns, "--server"); self.procs.append(p)
            p.stdin.write(json.dumps(addresses) + "\n"); p.stdin.flush()
            if p.stdout.readline().strip() != "ok":
                raise RuntimeError("server did not start")
        self.clients = {ns: run(ns, "--client") for ns in (C, H)}
        self.procs += self.clients.values()

    def load(self, text, nft):
        sh("ip", "netns", "exec", H, "nft", "flush", "ruleset", check=False)
        if nft:
            translated = sh("iptables-restore-translate", "-f", "/dev/stdin", input=text, check=False)
            script = translated.stdout
            if translated.returncode or any(line.startswith("#") and " -A " in line for line in script.splitlines()):
                return None                 # a rule it could not translate
            if sh("ip", "netns", "exec", H, "nft", "-f", "-", input=script, check=False).returncode:
                return None
            saved = sh("ip", "netns", "exec", H, "nft", "-j", "list", "ruleset").stdout
        else:
            if sh("ip", "netns", "exec", H, "iptables-restore", input=text, check=False).returncode:
                return None
            saved = sh("ip", "netns", "exec", H, "iptables-save").stdout
        sh("ip", "netns", "exec", H, "conntrack", "-F", check=False)
        return saved

    def send(self, ns, probes):
        p = self.clients[ns]
        p.stdin.write(json.dumps(probes) + "\n"); p.stdin.flush()
        return json.loads(p.stdout.readline())

    def close(self):
        for p in self.procs:
            p.kill()
        for n in (H, C, S):
            sh("ip", "netns", "del", n, check=False)


# ---------------------------------------------------------------- random rulesets

def pick(rng, *choices):
    return rng.choice(choices)


def match(rng, hook, table):
    parts = []
    if rng.random() < 0.65:
        proto = pick(rng, "tcp", "tcp", "udp")
        spec = [f"-p {proto}"]
        if rng.random() < 0.8:
            spec.append(f"-m {proto} --{'dport' if rng.random() < 0.75 else 'sport'} {rng.choice(PORTS)}")
        if proto == "tcp" and rng.random() < 0.15:
            spec.append(pick(rng, "-m tcp --syn", "-m tcp ! --syn", "-m tcp --tcp-flags SYN,ACK SYN,ACK"))
        parts.append(" ".join(spec))
    elif rng.random() < 0.15:
        parts.append("-p icmp")
    if rng.random() < 0.2:
        parts.append(("! " if rng.random() < 0.2 else "") + "-s " + rng.choice(CLIENTS + SERVERS + [HOST, "198.18.0.0/16", "198.51.100.0/28"]))
    if rng.random() < 0.2:
        parts.append(("! " if rng.random() < 0.2 else "") + "-d " + rng.choice(CLIENTS + SERVERS + [HOST, HOST2, "198.18.0.0/16"]))
    if rng.random() < 0.12 and hook in ("PREROUTING", "INPUT", "FORWARD"):
        parts.append(pick(rng, "-i eth0", "-i eth1", "! -i eth0"))
    if rng.random() < 0.12 and hook in ("OUTPUT", "FORWARD", "POSTROUTING"):
        parts.append(pick(rng, "-o eth0", "-o eth1", "! -o eth1"))
    if table in ("filter", "mangle") and rng.random() < 0.3:
        parts.append("-m conntrack " + pick(rng, "--ctstate NEW", "--ctstate ESTABLISHED", "--ctstate RELATED,ESTABLISHED",
                                            "! --ctstate NEW", "--ctstate UNTRACKED", "--ctstate DNAT", "! --ctstate DNAT",
                                            "--ctstate SNAT"))
    if table == "filter" and rng.random() < 0.15:
        parts.append(pick(rng, "-m mark --mark 0x1", "-m mark ! --mark 0x1", "-m mark --mark 0x2/0x2", "-m mark --mark 0x0"))
    return " ".join(parts)


def rules(rng, table, hook, targets, low, high):
    out = []
    for _ in range(rng.randint(low, high)):
        t = rng.choice(targets)
        m = match(rng, hook, table)
        if callable(t):
            m, t = t(rng, m)
        out.append(f"-A {hook} {m} -j {t}".replace("  ", " "))
    return out


def dnat(hook):
    def make(rng, m):
        if " -p " not in f" {m} ":
            if rng.random() < 0.7:
                m = f"-p {pick(rng, 'tcp', 'udp')} {m}".strip()
        has_proto = "-p tcp" in m or "-p udp" in m
        # a host's own packets are only redirected to the same side, so that they keep their route
        to = rng.choice(SERVERS + [HOST] if hook == "PREROUTING" else CLIENTS)
        port = f":{rng.choice(PORTS)}" if has_proto and rng.random() < 0.6 else ""
        return m, f"DNAT --to-destination {to}{port}"
    return make


def redirect(rng, m):
    if "-p tcp" not in m and "-p udp" not in m:
        m = f"-p {pick(rng, 'tcp', 'udp')} {m.replace('-p icmp', '')}".strip()
    return m, f"REDIRECT --to-ports {rng.choice(PORTS)}"


def ruleset(rng):
    marks = ["MARK --set-xmark 0x1/0xffffffff", "MARK --set-xmark 0x2/0x2", "MARK --set-xmark 0x0/0xffffffff"]
    verdicts = ["ACCEPT"] * 3 + ["DROP"] * 2 + ["REJECT"]
    out = ["*raw", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
    if rng.random() < 0.45:
        for hook in ("PREROUTING", "OUTPUT"):
            out += rules(rng, "raw", hook, ["CT --notrack"] * 4 + ["DROP"], 0, 2)
    out += ["COMMIT", "*mangle", ":PREROUTING ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
    if rng.random() < 0.5:
        for hook in ("PREROUTING", "FORWARD", "OUTPUT"):
            out += rules(rng, "mangle", hook, marks * 3 + ["DROP", "ACCEPT"], 0, 2)
    out += ["COMMIT", "*nat", ":PREROUTING ACCEPT [0:0]", ":INPUT ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]"]
    out += rules(rng, "nat", "PREROUTING", [dnat("PREROUTING")] * 5 + [redirect] * 2 + ["ACCEPT"], 0, 4)
    out += rules(rng, "nat", "OUTPUT", [dnat("OUTPUT")] * 3 + ["ACCEPT"], 0, 1)
    out += rules(rng, "nat", "POSTROUTING", ["MASQUERADE"] * 3 + [f"SNAT --to-source {HOST2}", f"SNAT --to-source {UPLINK}", "ACCEPT"], 0, 2)
    out += ["COMMIT", "*filter"]
    for hook in ("INPUT", "FORWARD", "OUTPUT"):
        out.append(f":{hook} {pick(rng, 'ACCEPT', 'DROP')} [0:0]")
    for hook in ("INPUT", "FORWARD", "OUTPUT"):
        if rng.random() < 0.5:
            out.append(f"-A {hook} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
        out += rules(rng, "filter", hook, verdicts, 0, 6)
    return "\n".join(out + ["COMMIT", ""])


_port = [20000]


def probes(rng, count):
    out = []
    for _ in range(count):
        proto = pick(rng, "tcp", "tcp", "tcp", "udp", "udp", "icmp")
        if rng.random() < 0.75:
            ns, src, dst = C, rng.choice(CLIENTS), rng.choice([HOST, HOST2] + SERVERS * 2)
        else:
            ns, src, dst = H, HOST, rng.choice(CLIENTS)
        _port[0] = 20000 + (_port[0] - 19999) % 12000
        out.append((ns, [proto, src, None if proto == "icmp" else _port[0], dst, None if proto == "icmp" else rng.choice(PORTS)]))
    return out


def judge(parsed, ns, probe):
    proto, src, sport, dst, dport = probe
    chain = "OUTPUT" if ns == H else "INPUT" if dst in MINE else "FORWARD"
    pkt = Packet(proto, src, dst, sport, dport, None if ns == H else HDEV, HDEV if ns == H else FDEV)
    return connect(parsed, chain, pkt, full=True, local=MINE)


def disagreement(res, real, probe):
    """None if the kernel's answer fits ruleglass's, else a description."""
    if res["result"] == "uncertain":
        return None
    if (res["result"] == "works") != (real[0] == "works"):
        return f"ruleglass says {res['result']}, the connection {real[0]}"
    if real[0] != "works" or probe[0] == "icmp":
        return None
    changed = res["steps"][0]["outcomes"][0]["rewrites"]
    at, port, source = real[1:]
    want_at, want_port = changed.get("dst", probe[3]), changed.get("dport") or probe[4]
    if port != want_port or (at not in MINE if want_at == "this host" else at != want_at):
        return f"answered by {at}:{port}, expected {want_at}:{want_port}"
    leaves = changed.get("source")
    if leaves is None and source != probe[1] or leaves is not None and (source not in MINE if " " in leaves else source != leaves):
        return f"server saw source {source}, expected {leaves or probe[1]}"
    return None


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--seconds", type=float, default=60); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--nft", action="store_true"); ap.add_argument("--report")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    net = Net()
    stats, bad = collections.Counter(), []
    end = time.time() + args.seconds
    try:
        while time.time() < end:
            saved = net.load(ruleset(rng), args.nft)
            if saved is None:
                stats["ruleset refused"] += 1
                continue
            stats["rulesets"] += 1
            parsed = parse(saved)
            if parsed["errors"]:
                stats["parse errors"] += 1
            batch = probes(rng, 40)
            real = {}
            for ns in (C, H):
                mine = [(i, p) for i, (n, p) in enumerate(batch) if n == ns]
                if mine:
                    real.update(zip((i for i, _ in mine), net.send(ns, [p for _, p in mine])))
            for i, (ns, probe) in enumerate(batch):
                res = judge(parsed, ns, probe)
                why = disagreement(res, real[i], probe)
                kind = "uncertain" if res["result"] == "uncertain" else res["result"]
                stats[kind + (" WRONG" if why else " agree" if kind != "uncertain" else "")] += 1
                if why and len(bad) < 100:
                    bad.append({"saved": saved, "from": ns, "probe": probe, "real": real[i], "why": why,
                                "steps": res["steps"], "notes": res["notes"]})
    finally:
        net.close()
        if args.report:
            with open(args.report, "w") as fh:
                json.dump({"stats": stats, "bad": bad}, fh, indent=1)
    print(dict(stats))
    for b in bad[:3]:
        print("\n", b["from"], b["probe"], b["real"], b["why"])
        for s in b["steps"]:
            print("   ", s["step"], s["chain"], s["state"], s["verdict"], [x["where"] for x in s["outcomes"][0]["path"]], s["outcomes"][0]["rewrites"])
        if not b["saved"].startswith("{"):
            print("\n".join(l for l in b["saved"].splitlines() if l[:1] in ":-*"))
    return 1 if bad or not stats["works agree"] else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--server"]:
        server()
    elif sys.argv[1:] == ["--client"]:
        client()
    else:
        sys.exit(main())
