import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ruleglass.conn import connect
from ruleglass.parse import parse
from ruleglass.trace import Packet


def filt(body, policy="DROP"):
    return f"*filter\n:INPUT {policy} [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n{body}\nCOMMIT\n"


RAW = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n{}COMMIT\n"
ASSIGN = "-A PREROUTING -p tcp --dport 21 -j CT --helper ftp\n"
KEEP = "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n-A INPUT -p tcp --dport 21 -j ACCEPT"


def udp_error(text):
    pkt = Packet(proto="udp", src="198.51.100.1", dst="198.51.100.2", sport=41000, dport=45999, oif="eth0")
    return connect(parse(text), "OUTPUT", pkt, errors=True)


def ftp(text, port=50000):
    pkt = Packet(proto="tcp", src="198.51.100.2", dst="198.51.100.1", sport=40000, dport=21, iif="eth0")
    return connect(parse(text), "INPUT", pkt, full=True, helper="ftp", data_port=port)


class IcmpError(unittest.TestCase):
    def test_related_lets_the_error_in(self):
        res = udp_error(filt("-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"))
        self.assertEqual(res["result"], "works")
        self.assertEqual(res["steps"][1]["state"], "RELATED")

    def test_established_alone_does_not(self):
        res = udp_error(filt("-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT"))
        self.assertEqual((res["result"], res["blocked_at"]), ("blocked", "ICMP port unreachable"))

    def test_a_rule_for_the_icmp_type_does(self):
        self.assertEqual(udp_error(filt("-A INPUT -p icmp -m icmp --icmp-type port-unreachable -j ACCEPT"))["result"], "works")
        self.assertEqual(udp_error(filt("-A INPUT -p icmp -m icmp --icmp-type host-unreachable -j ACCEPT"))["result"], "blocked")

    def test_a_udp_rule_does_not_cover_the_icmp_error(self):
        self.assertEqual(udp_error(filt("-A INPUT -p udp -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"))["result"], "blocked")

    def test_tcp_is_refused(self):
        with self.assertRaises(ValueError):
            connect(parse(filt("")), "INPUT", Packet(proto="tcp", dport=1), errors=True)


class FtpHelper(unittest.TestCase):
    def test_helper_and_related(self):
        res = ftp(RAW.format(ASSIGN) + filt(KEEP))
        self.assertEqual(res["result"], "works")
        self.assertEqual(res["steps"][-1]["state"], "RELATED")

    def test_no_helper_rule_means_the_data_connection_is_new(self):
        res = ftp(RAW.format("") + filt(KEEP))
        self.assertEqual((res["result"], res["blocked_at"]), ("blocked", "FTP data connection (passive)"))
        self.assertTrue(any("No CT rule assigns" in n for n in res["notes"]))

    def test_helper_without_related_accepted(self):
        res = ftp(RAW.format(ASSIGN) + filt("-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\n-A INPUT -p tcp --dport 21 -j ACCEPT"))
        self.assertEqual(res["result"], "blocked")

    def test_an_open_passive_port_works_without_a_helper(self):
        res = ftp(RAW.format("") + filt(KEEP + "\n-A INPUT -p tcp --dport 50000 -j ACCEPT"))
        self.assertEqual(res["result"], "works")

    def test_helper_for_another_port_is_not_assigned(self):
        res = ftp(RAW.format("-A PREROUTING -p tcp --dport 2121 -j CT --helper ftp\n") + filt(KEEP))
        self.assertEqual(res["result"], "blocked")

    def test_the_helper_needs_the_raw_table(self):
        with self.assertRaises(ValueError):
            connect(parse(filt(KEEP)), "INPUT", Packet(proto="tcp", dport=21), helper="ftp", data_port=50000)

    def test_nft_helper_statement(self):
        import json
        base = {"family": "inet", "table": "f"}
        data = {"nftables": [
            {"table": dict(base, name="f", handle=1)},
            {"ct helper": dict(base, name="ftp-std", handle=2, type="ftp", protocol="tcp")},
            {"chain": dict(base, name="pre", handle=3, type="filter", hook="prerouting", prio=-300, policy="accept")},
            {"chain": dict(base, name="input", handle=4, type="filter", hook="input", prio=0, policy="drop")},
            {"rule": dict(base, chain="pre", handle=5, expr=[
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 21}},
                {"ct helper": "ftp-std"}])},
            {"rule": dict(base, chain="input", handle=6, expr=[
                {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": None}])},
            {"rule": dict(base, chain="input", handle=7, expr=[
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 21}}, {"accept": None}])},
        ]}
        res = ftp(json.dumps(data))
        self.assertEqual(res["result"], "works", res["notes"])


if __name__ == "__main__":
    unittest.main()
