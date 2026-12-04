import json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ruleglass.parse import parse
from ruleglass.routes import RouteError, parse_routes
from ruleglass.trace import Packet, trace

TEXT = """default via 192.168.1.1 dev eth0 proto dhcp metric 100
default via 192.168.2.1 dev wlan0 proto dhcp metric 600
10.0.0.0/24 dev eth1 proto kernel scope link src 10.0.0.1
10.5.0.0/16 via 10.0.0.9 dev eth2
10.5.7.0/24 via 10.0.0.9 dev eth1
blackhole 10.9.0.0/16
unreachable 10.8.0.0/16
10.6.0.0/16 proto static
\tnexthop via 10.0.0.2 dev eth1 weight 1
\tnexthop via 10.0.0.3 dev eth2 weight 1
10.7.0.0/16 proto static
\tnexthop via 10.0.0.2 dev eth1 weight 1
\tnexthop via 10.0.0.3 dev eth1 weight 1
local 192.168.1.20 dev eth0 table local
"""


def rules(body):
    return f"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n{body}\nCOMMIT\n"


class Lookup(unittest.TestCase):
    def setUp(self):
        self.r = parse_routes(TEXT)

    def test_longest_prefix_wins(self):
        self.assertEqual(self.r.lookup("10.5.7.1"), ("dev", "eth1"))
        self.assertEqual(self.r.lookup("10.5.8.1"), ("dev", "eth2"))
        self.assertEqual(self.r.lookup("10.0.0.77"), ("dev", "eth1"))

    def test_default_route_with_the_lowest_metric(self):
        self.assertEqual(self.r.lookup("8.8.8.8"), ("dev", "eth0"))

    def test_blocking_routes(self):
        self.assertEqual(self.r.lookup("10.9.1.1"), ("blocked", "blackhole"))
        self.assertEqual(self.r.lookup("10.8.1.1"), ("blocked", "unreachable"))

    def test_multipath(self):
        self.assertEqual(self.r.lookup("10.6.1.1")[0], "unknown")         # two different interfaces
        self.assertEqual(self.r.lookup("10.7.1.1"), ("dev", "eth1"))       # both next hops use eth1

    def test_no_route_without_a_default(self):
        self.assertEqual(parse_routes("10.0.0.0/24 dev eth1").lookup("9.9.9.9"), ("none", None))

    def test_local_addresses(self):
        self.assertEqual(self.r.local, ["192.168.1.20"])

    def test_json_output(self):
        data = [{"dst": "default", "gateway": "192.168.1.1", "dev": "eth0", "metric": 100},
                {"dst": "10.0.0.0/24", "dev": "eth1"}, {"type": "blackhole", "dst": "10.9.0.0/16"},
                {"dst": "10.6.0.0/16", "nexthops": [{"dev": "eth1"}, {"dev": "eth2"}]}]
        r = parse_routes(json.dumps(data))
        self.assertEqual(r.lookup("10.0.0.5"), ("dev", "eth1"))
        self.assertEqual(r.lookup("10.9.0.1"), ("blocked", "blackhole"))
        self.assertEqual(r.lookup("10.6.0.1")[0], "unknown")
        self.assertEqual(r.lookup("1.1.1.1"), ("dev", "eth0"))

    def test_ipv6(self):
        r = parse_routes("default via fe80::1 dev eth0 metric 1024\n2001:db8:1::/64 dev eth1 metric 256")
        self.assertEqual(r.lookup("2001:db8:1::5"), ("dev", "eth1"))
        self.assertEqual(r.lookup("2001:db8:2::5"), ("dev", "eth0"))
        self.assertEqual(r.lookup("10.0.0.1")[0], "none")                  # an IPv4 address does not use an IPv6 route

    def test_unreadable_line(self):
        with self.assertRaises(RouteError):
            parse_routes("10.0.0.0/33 dev eth0")


class WithTrace(unittest.TestCase):
    R = parse_routes(TEXT)

    def go(self, body, **kw):
        return trace(parse(rules(body)), "FORWARD", Packet(proto="tcp", sport=1000, dport=80, **kw), routes=self.R)

    def test_the_interface_comes_from_the_table(self):
        self.assertEqual(self.go("-A FORWARD -o eth1 -j ACCEPT", dst="10.0.0.5")["verdict"], "ACCEPT")
        self.assertEqual(self.go("-A FORWARD -o eth1 -j ACCEPT", dst="10.5.8.1")["verdict"], "DROP")

    def test_a_route_to_nowhere_drops_the_packet_before_the_firewall(self):
        res = self.go("-A FORWARD -j ACCEPT", dst="10.9.1.1")
        self.assertEqual(res["verdict"], "DROP")
        self.assertIn("blackhole", res["outcomes"][0]["by"])

    def test_without_a_default_route_an_unknown_destination_is_dropped(self):
        res = trace(parse(rules("-A FORWARD -j ACCEPT")), "FORWARD", Packet(proto="tcp", dst="9.9.9.9", sport=1, dport=1),
                    routes=parse_routes("10.0.0.0/24 dev eth1"))
        self.assertIn("no route", res["outcomes"][0]["by"])

    def test_an_interface_given_by_hand_is_kept(self):
        self.assertEqual(self.go("-A FORWARD -o eth2 -j ACCEPT", dst="10.0.0.5", oif="eth2")["verdict"], "ACCEPT")

    def test_after_dnat_the_new_destination_is_routed(self):
        text = ("*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n"
                "-A PREROUTING -d 192.168.1.20 -p tcp --dport 80 -j DNAT --to-destination 10.0.0.5:80\nCOMMIT\n"
                + rules("-A FORWARD -o eth1 -j ACCEPT"))
        pkt = lambda: Packet(proto="tcp", src="203.0.113.5", dst="192.168.1.20", sport=1000, dport=80, iif="eth0")
        res = trace(parse(text), "FORWARD", pkt(), full=True, routes=self.R)
        self.assertEqual(res["verdict"], "ACCEPT")
        # the same ruleset with the other interface refuses it
        other = text.replace("-o eth1", "-o eth0")
        self.assertEqual(trace(parse(other), "FORWARD", pkt(), full=True, routes=self.R)["verdict"], "DROP")


if __name__ == "__main__":
    unittest.main()


class DefaultFamily(unittest.TestCase):
    def test_gatewayless_default_follows_the_table(self):
        v6 = "2001:db8:1::/64 dev d0 metric 256\ndefault dev d2 metric 1024"
        self.assertEqual(parse_routes(v6).lookup("2001:db8:ffff::1"), ("dev", "d2"))
        v4 = "10.0.0.0/24 dev d0\ndefault dev d2"
        self.assertEqual(parse_routes(v4).lookup("9.9.9.9"), ("dev", "d2"))

    def test_json_default_follows_the_table(self):
        data = [{"dst": "2001:db8:1::/64", "dev": "d0"}, {"dst": "default", "dev": "d2", "metric": 1024}]
        self.assertEqual(parse_routes(json.dumps(data)).lookup("2001:db8:ffff::1"), ("dev", "d2"))

    def test_explicit_family(self):
        self.assertEqual(parse_routes("default dev d2", family=6).lookup("2001:db8::1"), ("dev", "d2"))
