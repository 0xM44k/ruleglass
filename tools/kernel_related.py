"""Check what ruleglass says about an ICMP error coming back for a datagram the host sent, against the kernel.

    sudo python3 tools/kernel_related.py [--ipv6]

The host sends a UDP datagram to a closed port on the client; the client answers with ICMP port unreachable, which
connection tracking calls RELATED. Whether the host's INPUT rules let it in is read from the socket error.
Each ruleset is judged by `ruleglass connect --errors` and by the kernel. Exit status 1 if any disagree.
"""
import argparse, os, socket, subprocess, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)
from ruleglass.conn import connect
from ruleglass.parse import parse
from ruleglass.trace import Packet
import kernel_lab as L

IPT = {
    "accept everything": ":INPUT ACCEPT [0:0]\n",
    "only established": ":INPUT DROP [0:0]\n-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\n",
    "related and established": ":INPUT DROP [0:0]\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n",
    "state module": ":INPUT DROP [0:0]\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n",
    "only new": ":INPUT DROP [0:0]\n-A INPUT -m conntrack --ctstate NEW -j ACCEPT\n",
    "only invalid": ":INPUT DROP [0:0]\n-A INPUT -m conntrack --ctstate INVALID -j ACCEPT\n",
    "udp and related": ":INPUT DROP [0:0]\n-A INPUT -p udp -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n",
    "any destination-unreachable": ":INPUT DROP [0:0]\n-A INPUT -p {icmp} -m {icmp} --{icmp}-type destination-unreachable -j ACCEPT\n",
    "echo only": ":INPUT DROP [0:0]\n-A INPUT -p {icmp} -m {icmp} --{icmp}-type echo-request -j ACCEPT\n",
    "port-unreachable code": ":INPUT DROP [0:0]\n-A INPUT -p {icmp} -m {icmp} --{icmp}-type port-unreachable -j ACCEPT\n",
    "host-unreachable code": ":INPUT DROP [0:0]\n-A INPUT -p {icmp} -m {icmp} --{icmp}-type host-unreachable -j ACCEPT\n",
    "drop related first": ":INPUT ACCEPT [0:0]\n-A INPUT -m conntrack --ctstate RELATED -j DROP\n",
    "drop icmp": ":INPUT ACCEPT [0:0]\n-A INPUT -p {icmp} -j DROP\n",
    "reject icmp": ":INPUT ACCEPT [0:0]\n-A INPUT -p {icmp} -j REJECT\n",
}
NFT = {
    "nft related": "table inet f { chain input { type filter hook input priority 0; policy drop; ct state related,established accept; }; }",
    "nft established": "table inet f { chain input { type filter hook input priority 0; policy drop; ct state established accept; }; }",
    "nft icmp type": "table inet f { chain input { type filter hook input priority 0; policy drop; {nft} type destination-unreachable accept; }; }",
    "nft other icmp type": "table inet f { chain input { type filter hook input priority 0; policy drop; {nft} type echo-request accept; }; }",
    "nft new only": "table inet f { chain input { type filter hook input priority 0; policy drop; ct state new accept; }; }",
}


def kernel_says(lab, v):
    """True if the ICMP error got in: the socket reports a refused connection instead of timing out."""
    code = ("import socket,sys\n"
            f"s=socket.socket(socket.AF_INET{'6' if v == 6 else ''},socket.SOCK_DGRAM)\n"
            f"s.bind(('{L.HOST[v]}',41000)); s.settimeout(0.6); s.connect(('{L.CLIENT[v]}',45999))\n"
            "try:\n s.send(b'x'); s.recv(10); print('answer')\nexcept ConnectionRefusedError: print('error')\nexcept socket.timeout: print('silence')\n")
    out = L.sh("ip", "netns", "exec", L.H, sys.executable, "-c", code).stdout.strip()
    return out == "error"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ipv6", action="store_true"); a = ap.parse_args()
    v = 6 if a.ipv6 else 4
    lab = L.Lab(v=v)
    names = {"icmp": "icmpv6" if v == 6 else "icmp", "nft": "icmpv6" if v == 6 else "icmp"}
    bad, n = [], 0
    try:
        for name, body in IPT.items():
            text = "*filter\n" + body.replace("{icmp}", names["icmp"]) + ":FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
            saved = lab.load(text, v)
            if saved is None:
                print("refused:", name); continue
            parsed = parse(saved)
            got = connect(parsed, "OUTPUT", Packet(proto="udp", src=L.HOST[v], dst=L.CLIENT[v], sport=41000, dport=45999, oif=L.HDEV), errors=True)
            kernel = kernel_says(lab, v)
            ok = (got["result"] == "works") == kernel if got["result"] != "uncertain" else True
            n += 1
            print(f"{'ok ' if ok else 'BAD'} {name:<30} kernel={'error got in' if kernel else 'blocked':<14} ruleglass={got['result']}")
            if not ok:
                bad.append((name, saved, got))
        for name, body in NFT.items():
            L.sh("ip", "netns", "exec", L.H, "nft", "flush", "ruleset")
            L.sh("ip", "netns", "exec", L.H, "iptables-restore" if v == 4 else "ip6tables-restore", input="*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
            L.sh("ip", "netns", "exec", L.H, "nft", "-f", "-", input=body.replace("{nft}", names["nft"]))
            L.sh("ip", "netns", "exec", L.H, "conntrack", "-F", check=False)
            js = L.sh("ip", "netns", "exec", L.H, "nft", "-j", "list", "ruleset").stdout
            got = connect(parse(js), "OUTPUT", Packet(proto="udp", src=L.HOST[v], dst=L.CLIENT[v], sport=41000, dport=45999, oif=L.HDEV, family=v), errors=True)
            kernel = kernel_says(lab, v)
            ok = (got["result"] == "works") == kernel if got["result"] != "uncertain" else True
            n += 1
            print(f"{'ok ' if ok else 'BAD'} {name:<30} kernel={'error got in' if kernel else 'blocked':<14} ruleglass={got['result']}")
            if not ok:
                bad.append((name, js, got))
    finally:
        lab.close()
    print(f"{n} rulesets, {len(bad)} disagreements")
    for name, text, got in bad:
        print("----", name); print(text); print(json.dumps(got, indent=1, default=str)[:1500])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
