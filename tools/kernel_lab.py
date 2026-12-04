"""Shared by kernel_rules.py and kernel_fuzz.py: throw-away network namespaces joined by veth pairs.

Rules are loaded into one namespace, real TCP, UDP and ICMP packets are sent from another (or through it, to a
third), and what the Linux kernel did is compared with `ruleglass trace`. Nothing outside the namespaces
changes. IPv4 or IPv6 (`Lab(v=6)`). Needs Linux, root, iptables, ip6tables, ip, ping and conntrack.

Each probe judges the first packet of a connection, so rulesets under test must let established traffic through.
Also runs inside a namespace as `kernel_lab.py --server` / `--client`.
"""
import concurrent.futures, ipaddress, itertools, json, os, random, re, socket, subprocess, sys, threading, time

H, C, S, HDEV, CDEV, FDEV, SDEV = "fwl_h", "fwl_c", "fwl_s", "eth0", "c0", "eth1", "s0"
HOST = {4: "198.51.100.1", 6: "2001:db8:1::1"}
CLIENT = {4: "198.51.100.2", 6: "2001:db8:1::2"}
UPLINK = {4: ("198.18.0.1", "198.18.0.2"), 6: ("2001:db8:18::1", "2001:db8:18::2")}
BEHIND = {4: "198.18.5.5", 6: "2001:db8:18:5::5"}
TIMEOUT = 0.35
ICMP_LOG = f"/tmp/rg_icmp_{os.getppid()}.log"     # shared by the two helper processes, which have one parent
_icmp_id = itertools.count(1)


def sh(*cmd, check=True, input=None):
    p = subprocess.run(cmd, input=input, capture_output=True, text=True, errors="replace")
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p


def fam(ip):
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


# ---------------------------------------------------------------- helpers run inside a namespace

def server():
    open_ = set()

    def tcp(s):
        while True:
            conn, _ = s.accept()
            conn.close()

    def udp(s):
        while True:
            try:
                data, peer = s.recvfrom(100)
                s.sendto(data, peer)
            except OSError:
                pass

    def raw(sock, ip):
        """Log every ICMP packet that reached this address. A raw socket sees what got past the INPUT chain."""
        while True:
            try:
                data, peer = sock.recvfrom(2048)
            except OSError:
                return
            if ":" not in ip:
                data = data[(data[0] & 15) * 4:]
            if len(data) >= 8:
                with open(ICMP_LOG, "a") as f:
                    f.write(json.dumps([peer[0], ip, data[0], data[1], int.from_bytes(data[4:6], "big")]) + "\n")

    for line in sys.stdin:
        for proto, ip, port in json.loads(line):
            if (proto, ip, port) in open_:
                continue
            if proto == "icmpt":
                s = socket.socket(fam(ip), socket.SOCK_RAW, socket.IPPROTO_ICMPV6 if ":" in ip else socket.IPPROTO_ICMP)
                s.bind((ip, 0))
                threading.Thread(target=raw, args=(s, ip), daemon=True).start()
                open_.add((proto, ip, port))
                continue
            s = socket.socket(fam(ip), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((ip, port))
            if proto == "tcp":
                s.listen(128)
            threading.Thread(target=tcp if proto == "tcp" else udp, args=(s,), daemon=True).start()
            open_.add((proto, ip, port))
        print("ok", flush=True)


def _checksum(data):
    total = sum(int.from_bytes(data[i:i + 2].ljust(2, b"\0"), "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def icmp_probe(src, kind, code, dst):
    """Send one ICMP message of a given type and code; ACCEPT if the target's stack received it."""
    v6 = ":" in src
    ident = next(_icmp_id) & 0xFFFF
    body = bytes([kind, code, 0, 0]) + ident.to_bytes(2, "big") + b"\0\1" + b"rg"
    if not v6:
        body = body[:2] + _checksum(body).to_bytes(2, "big") + body[4:]      # IPv6: the kernel fills it in
    s = socket.socket(fam(src), socket.SOCK_RAW, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
    try:
        s.bind((src, 0))
        s.settimeout(TIMEOUT)
        s.sendto(body, (dst, 0))
        end = time.time() + TIMEOUT
        reject = False
        while time.time() < end:
            s.settimeout(max(end - time.time(), 0.01))
            try:
                data, _ = s.recvfrom(2048)
            except OSError:
                break
            if not v6:
                data = data[(data[0] & 15) * 4:]
            if len(data) >= 8 and data[0] == (1 if v6 else 3):
                # destination unreachable, as REJECT answers; it quotes the packet it is about, so check it is ours
                quoted = data[8:]
                quoted = quoted[40:] if v6 else quoted[(quoted[0] & 15) * 4:]
                if len(quoted) >= 6 and quoted[0] == kind and quoted[4:6] == ident.to_bytes(2, "big"):
                    reject = True
                    break
        try:
            seen = [json.loads(l) for l in open(ICMP_LOG)]
        except OSError:
            seen = []
        if any(r[1] == dst and r[2] == kind and r[3] == code and r[4] == ident for r in seen):
            return "ACCEPT"
        return "REJECT" if reject else "DROP"
    except OSError as e:
        return f"ERROR {e}"
    finally:
        s.close()


def one_probe(p):
    proto, src, sport, dst, dport = p
    if proto == "icmpt":                    # sport is the type and dport the code
        return icmp_probe(src, sport, dport, dst)
    if proto == "icmp":
        r = subprocess.run(["ping", "-n", "-c1", "-W", str(TIMEOUT), "-I", src, dst], capture_output=True, text=True)
        out = r.stdout + r.stderr
        if " 1 received" in out:
            return "ACCEPT"
        if re.search(r"Unreachable|unreachable|prohibited|Prohibited|refused|filtered", out):
            return "REJECT"
        return "DROP" if " 0 received" in out else "ERROR " + out[-150:]
    s = socket.socket(fam(src), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(TIMEOUT)
        if proto == "udp" or ":" in src:      # report every ICMP error, including the "soft" unreachable ones
            if ":" in src:
                s.setsockopt(socket.IPPROTO_IPV6, 25, 1)    # IPV6_RECVERR
            else:
                s.setsockopt(socket.IPPROTO_IP, 11, 1)      # IP_RECVERR
        try:
            s.bind((src, sport))
        except OSError as e:
            return f"ERROR bind {e}"
        try:
            s.connect((dst, dport))
            if proto == "udp":
                s.send(b"x")
                s.recv(10)
        except socket.timeout:
            if proto == "tcp" and ":" in src:
                # An IPv6 TCP socket still inside connect() only keeps an ICMP error as a soft one, and the SYN is
                # not repeated for a second. With IPV6_RECVERR the error is also queued, so look there.
                try:
                    s.setblocking(False)
                    s.recvmsg(1024, 1024, socket.MSG_ERRQUEUE)
                    return "REJECT"
                except OSError:
                    pass
            return "DROP"
        except OSError as e:
            if e.errno in (98, 99, 22):
                return f"ERROR {e}"
            return "REJECT"
        return "ACCEPT"
    finally:
        if proto == "tcp":          # reset instead of leaving the tuple in TIME_WAIT
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
        s.close()


def client():
    with concurrent.futures.ThreadPoolExecutor(48) as pool:
        for line in sys.stdin:
            print(json.dumps(list(pool.map(one_probe, json.loads(line)))), flush=True)


# ---------------------------------------------------------------- the lab

def veth(dev_a, ns_a, dev_b, ns_b):
    """A veth pair with one end in each namespace. Older iproute2 (5.15) creates the ends in the current
    namespace first, so a name such as eth0 that exists there fails; make the pair under temporary
    names, move the ends, then rename them."""
    ta, tb = f"tva{os.getpid() % 100000}", f"tvb{os.getpid() % 100000}"
    sh("ip", "link", "add", ta, "type", "veth", "peer", "name", tb)
    for tmp, ns in ((ta, ns_a), (tb, ns_b)):
        sh("ip", "link", "set", tmp, "netns", ns)
    sh("ip", "-n", ns_a, "link", "set", ta, "name", dev_a)
    sh("ip", "-n", ns_b, "link", "set", tb, "name", dev_b)


class Lab:
    def __init__(self, hdev=HDEV, forward=False, v=4):
        """With *forward*, destination addresses live in a third namespace behind the host (interface eth1).
        *v* is the address family of the whole lab, 4 or 6."""
        self.hdev, self.forward, self.v = hdev, forward, v
        self.plen = 128 if v == 6 else 32
        for n in (H, C, S):
            sh("ip", "netns", "del", n, check=False)
            sh("ip", "netns", "add", n)
        veth(hdev, H, CDEV, C)
        links = [(H, hdev), (C, CDEV)]
        if forward:
            veth(FDEV, H, SDEV, S)
            sh("ip", "netns", "exec", H, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1" if v == 6 else "net.ipv4.ip_forward=1")
            links += [(H, FDEV), (S, SDEV)]
        for n, dev in links:
            sh("ip", "netns", "exec", n, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0",
               "net.ipv4.icmp_ratelimit=0",
               "net.ipv4.icmp_msgs_per_sec=1000000", "net.ipv4.icmp_msgs_burst=100000", check=False)
            if v == 6:      # no address autoconfiguration, no duplicate-address wait, no ICMPv6 rate limit
                sh("ip", "netns", "exec", n, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0", "net.ipv6.conf.default.disable_ipv6=0",
                   "net.ipv6.conf.all.accept_dad=0", "net.ipv6.conf.default.accept_dad=0", "net.ipv6.conf.all.accept_ra=0",
                   "net.ipv6.conf.default.accept_ra=0", "net.ipv6.conf.all.autoconf=0", "net.ipv6.conf.default.autoconf=0",
                   "net.ipv6.icmp.ratelimit=0", check=False)
            sh("ip", "-n", n, "link", "set", "lo", "up")
            sh("ip", "-n", n, "link", "set", dev, "up")
        self.mac = {(n, d): json.loads(sh("ip", "-j", "-n", n, "link", "show", d).stdout)[0]["address"] for n, d in links}
        self.hosts, self.sources = set(), set()      # an address lives on one side only
        self._add(H, hdev, C, CDEV, HOST[v]); self.add_source(CLIENT[v])
        if forward:
            up_h, up_s = UPLINK[v]
            self._add(H, FDEV, S, SDEV, up_h); self._add(S, SDEV, H, FDEV, up_s)
            sh("ip", "-n", S, "route", "replace", "default", "via", up_h, "dev", SDEV, "onlink")
        else:
            self.hosts.add(HOST[v])
        me = os.path.abspath(__file__)
        pipe = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.server = subprocess.Popen(["ip", "netns", "exec", S if forward else H, sys.executable, me, "--server"], **pipe)
        self.client = subprocess.Popen(["ip", "netns", "exec", C, sys.executable, me, "--client"], **pipe)

    def _add(self, ns, dev, other, odev, ip):
        full = f"{ip}/{128 if ':' in ip else 32}"
        sh("ip", "-n", ns, "addr", "add", full, "dev", dev, *(["nodad"] if ":" in ip else []))
        sh("ip", "-n", other, "route", "replace", full, "dev", odev)
        sh("ip", "-n", other, "neigh", "replace", ip, "lladdr", self.mac[(ns, dev)], "dev", odev, "nud", "permanent")

    def add_host(self, ip):
        if ip in self.sources:
            return False
        if ip not in self.hosts:
            if self.forward:        # the address is behind the host: route to it, and route the client through the host
                self._add(S, SDEV, H, FDEV, ip)
                sh("ip", "-n", C, "route", "replace", f"{ip}/{self.plen}", "dev", CDEV)
                sh("ip", "-n", C, "neigh", "replace", ip, "lladdr", self.mac[(H, self.hdev)], "dev", CDEV, "nud", "permanent")
            else:
                self._add(H, self.hdev, C, CDEV, ip)
            self.hosts.add(ip)
        return True

    def add_source(self, ip):
        if ip in self.hosts:
            return False
        if ip not in self.sources:
            self._add(C, CDEV, H, self.hdev, ip); self.sources.add(ip)
        return True

    def load(self, text, v=None):
        v = v or self.v
        tool = "ip6tables" if v == 6 else "iptables"
        p = sh("ip", "netns", "exec", H, f"{tool}-restore", input=text, check=False)
        if p.returncode:
            return None
        # conntrack-tools 1.4.6 (Ubuntu 22.04) flushes only IPv4 entries unless the family is given
        for family in ("ipv4", "ipv6"):
            sh("ip", "netns", "exec", H, "conntrack", "-f", family, "-F", check=False)
        return sh("ip", "netns", "exec", H, f"{tool}-save", "-t", "filter").stdout

    def send(self, probes):
        try:
            open(ICMP_LOG, "w").close()
        except OSError:
            pass
        want = [[p, d, 0 if p == "icmpt" else dp] for p, _, _, d, dp in probes if p != "icmp"]
        self.server.stdin.write(json.dumps(want) + "\n"); self.server.stdin.flush()
        if self.server.stdout.readline().strip() != "ok":
            raise RuntimeError("server died")
        self.client.stdin.write(json.dumps(probes) + "\n"); self.client.stdin.flush()
        return json.loads(self.client.stdout.readline())

    def close(self):
        try:
            os.unlink(ICMP_LOG)
        except OSError:
            pass
        for p in (self.server, self.client):
            p.kill()
        for n in (H, C, S):
            sh("ip", "netns", "del", n, check=False)


ADDR = {4: re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3})(?:/([\d.]+))?(?![\w.])"),
        6: re.compile(r"(?<![\w.:])([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?:/(\d+))?(?![\w.:])")}


def usable(a):
    return not (a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local or (a.version == 4 and int(a) == 0xFFFFFFFF)
                or (a.version == 4 and int(a) >> 24 in (0, 240, 255)) or (a.version == 6 and a.ipv4_mapped))


def addresses(text, v):
    """Addresses near the edges of every network the text mentions, split by -s and -d."""
    src, dst = [], []
    for line in text.splitlines():
        if not line.startswith("-A"):
            continue
        for opt, spec in re.findall(r"(-s|-d|--src-range|--dst-range)\s+(?:!\s+)?(\S+)", line):
            bucket = src if opt in ("-s", "--src-range") else dst
            for part in re.split(r"[,]|(?<=\d)-(?=[\da-f])", spec):
                try:
                    net = ipaddress.ip_network(part, strict=False)
                except ValueError:
                    continue
                if net.version != v:
                    continue
                base, size = int(net.network_address), net.num_addresses
                for n in (base, base + 1, base + size - 1, base + size, base - 1):
                    if 0 <= n < 2 ** net.max_prefixlen:
                        a = ipaddress.ip_address(n) if v == 4 else ipaddress.IPv6Address(n)
                        if usable(a):
                            bucket.append(str(a))
    return list(dict.fromkeys(src)), list(dict.fromkeys(dst))


def ports(text, opts):
    found = []
    for line in text.splitlines():
        if line.startswith("-A"):
            for spec in re.findall(rf"(?:{opts})\s+(?:!\s+)?([\d,:]+)", line):
                for n in re.findall(r"\d+", spec):
                    for p in (int(n), int(n) + 1, int(n) - 1):
                        if 0 < p < 65536:
                            found.append(p)
    return list(dict.fromkeys(found))


_next_sport = [20000]


def make_probes(lab, saved, v, rng, count):
    src, dst = addresses(saved, v)
    rng.shuffle(src); rng.shuffle(dst)
    first = [BEHIND[v]] if lab.forward else [HOST[v]]
    dsts = [d for d in first + dst[:3] if lab.add_host(d)]
    srcs = [s for s in [CLIENT[v]] + src[:6] if lab.add_source(s)]
    dports = ports(saved, "--dports?|--ports") ; rng.shuffle(dports)
    sports = ports(saved, "--sports?|--ports"); rng.shuffle(sports)
    dpool = list(dict.fromkeys(dports[:10] + [22, 80, 443, 53, 4000]))
    out, seen = [], set()
    for _ in range(count * 4):
        if len(out) >= count:
            break
        proto = rng.choice(["tcp"] * 5 + ["udp"] * 4 + ["icmp"] * 2 + ["icmpt"] * 3)
        s, d = rng.choice(srcs), rng.choice(dsts)
        if proto == "icmp":
            p = (proto, s, None, d, None)
        elif proto == "icmpt":
            # message types that connection tracking treats as the start of an exchange and that the kernel leaves alone
            # (neighbour and router discovery are checked for hop limit 255 and dropped before a raw socket sees them)
            kind, code = rng.choice([(8, 0), (8, 0), (13, 0), (15, 0), (17, 0)] if v == 4 else [(128, 0), (128, 0), (139, 0)])
            p = (proto, s, kind, d, code)
        else:
            dp = rng.choice(dports[:8]) if dports and rng.random() < 0.6 else rng.choice(dpool)
            if sports and rng.random() < 0.6:
                sp = rng.choice(sports)
            else:
                _next_sport[0] = 20000 + (_next_sport[0] - 19999) % 12000
                sp = _next_sport[0]
            p = (proto, s, sp, d, dp)
        key = p if proto == "icmpt" else (p[0], p[1], p[3], p[4], p[2] if sports else None)
        if key not in seen:
            seen.add(key); out.append(p)
    return out


def compare(lab, parsed, trace, Packet, saved, v, rng, count=24, chain="INPUT"):
    """[(probe, kernel verdict, ruleglass result)] for random probes against the loaded rules."""
    probes = make_probes(lab, saved, v, rng, count)
    real = lab.send(probes)
    out = []
    for (proto, s, sp, d, dp), k in zip(probes, real):
        icmp = "icmpv6" if v == 6 else "icmp"
        is_icmp = proto in ("icmp", "icmpt")
        kind = (128 if v == 6 else 8, 0) if proto == "icmp" else (sp, dp) if proto == "icmpt" else None
        res = trace(parsed, chain, Packet(proto=icmp if is_icmp else proto, src=s, dst=d, sport=None if is_icmp else sp,
                                          dport=None if is_icmp else dp, iif=lab.hdev, icmp_type=kind,
                                          oif=FDEV if lab.forward else None, state="NEW",
                                          tcp_flags=("syn",) if proto == "tcp" else None))     # connect() sends a SYN
        out.append(((proto, s, sp, d, dp), k, res))
    return out


if __name__ == "__main__":
    {"--server": server, "--client": client}[sys.argv[1]]()
