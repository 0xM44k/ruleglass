"""Check that ruleglass picks the outgoing interface from `ip route` after DNAT, against the kernel.

    sudo python3 tools/kernel_reroute.py

The host forwards between a client side (eth0) and a server side (eth1). A DNAT rule sends connections for the
host's own address to a server behind eth1, and each ruleset's FORWARD chain names an interface, address or port.
`ruleglass trace --all-tables --routes` is given the host's real `ip route` output, and the answer is compared
with a real TCP connection. Exit status 1 if any disagree.
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)
import kernel_lab as L
from ruleglass.conn import connect
from ruleglass.parse import parse
from ruleglass.routes import parse_routes
from ruleglass.trace import Packet, trace

NAT = "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n{}COMMIT\n"
DNAT = "-A PREROUTING -d {host} -p tcp --dport 8080 -j DNAT --to-destination {behind}:80\n"
CASES = [
    ("accept by outgoing interface", "-o eth1 -j ACCEPT"),
    ("accept the wrong interface", "-o eth0 -j ACCEPT"),
    ("accept by new address and port", "-d {behind} -o eth1 -p tcp --dport 80 -j ACCEPT"),
    ("accept the old address", "-d {host} -j ACCEPT"),
    ("accept the old port", "-p tcp --dport 8080 -j ACCEPT"),
    ("interface in and out", "-i eth0 -o eth1 -j ACCEPT"),
    ("reject the server side", "-o eth1 -j DROP"),
    ("accept the new address on the client side", "-d {behind} -o eth0 -j ACCEPT"),
]


def connect_from_client(lab, probe):
    """Send one probe from the client without asking the server side to listen on the host's own address."""
    lab.client.stdin.write(json.dumps([probe]) + "\n"); lab.client.stdin.flush()
    return json.loads(lab.client.stdout.readline())[0]


def main():
    lab = L.Lab(forward=True, v=4)
    host, behind, client = L.HOST[4], L.BEHIND[4], L.CLIENT[4]
    lab.add_host(behind)
    lab.send([("tcp", client, 41000, behind, 80)])          # opens the server's listener on port 80
    bad, n = [], 0
    try:
        for name, rule in CASES:
            text = ("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
                    "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
                    f"-A FORWARD {rule.format(host=host, behind=behind)}\nCOMMIT\n"
                    + NAT.format(DNAT.format(host=host, behind=behind)))
            lab.load(text, 4)
            L.sh("ip", "netns", "exec", L.H, "iptables-restore", input=text)
            L.sh("ip", "netns", "exec", L.H, "conntrack", "-F", check=False)
            real = connect_from_client(lab, ("tcp", client, 41001 + n, host, 8080))
            saved = L.sh("ip", "netns", "exec", L.H, "iptables-save").stdout
            routes = parse_routes(L.sh("ip", "netns", "exec", L.H, "ip", "route", "show").stdout
                                  + L.sh("ip", "netns", "exec", L.H, "ip", "route", "show", "table", "local").stdout)
            res = trace(parse(saved), "FORWARD", Packet(proto="tcp", src=client, dst=host, sport=41001 + n, dport=8080,
                        iif=L.HDEV, tcp_flags=("syn",)), full=True, routes=routes)
            n += 1
            ok = res["verdict"] == "UNCERTAIN" or res["verdict"] == real
            print(f"{'ok ' if ok else 'BAD'} {name:<40} kernel={real:<7} ruleglass={res['verdict']}")
            if not ok:
                bad.append((name, saved, res))
    finally:
        lab.close()
    print(f"{n} rulesets, {len(bad)} disagreements")
    for name, saved, res in bad:
        print("----", name); print(saved); print(res["notes"], res["outcomes"][:1])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
