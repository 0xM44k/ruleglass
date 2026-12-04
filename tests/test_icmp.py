"""ICMP and ICMPv6 type matching. The nft fixture is the JSON `nft -j list ruleset` printed for the rules shown in it."""
import json, os, sys, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from ruleglass import diffrules
from ruleglass.conn import connect
from ruleglass.icmp import accepts, parse_type
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace


def rs(body, policy="DROP"):
    return f"*filter\n:INPUT {policy} [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n{body}\nCOMMIT\n"


def verdict(text, **kw):
    return trace(parse(text), "INPUT", Packet(**kw))["verdict"]


class Names(unittest.TestCase):
    def test_names_numbers_and_codes(self):
        self.assertEqual(parse_type("echo-request", 4), (8, None))
        self.assertEqual(parse_type("ping", 6), (128, None))
        self.assertEqual(parse_type("port-unreachable", 4), (3, 3))
        self.assertEqual(parse_type("port-unreachable", 6), (1, 4))
        self.assertEqual(parse_type("3/1", 4), (3, 1))
        self.assertEqual(parse_type("13", 4), (13, None))
        self.assertIsNone(parse_type("any", 4))
        self.assertEqual(parse_type("nd-neighbor-solicit", 6), (135, None))

    def test_bad_names(self):
        for bad in ("nonsense", "300", "3/", "echo-request/1"):
            with self.assertRaises(ValueError):
                parse_type(bad, 4)

    def test_matching_and_unknowns(self):
        self.assertTrue(accepts([(3, None)], (3, 1)))
        self.assertFalse(accepts([(3, 3)], (3, 1)))
        self.assertIsNone(accepts([(3, 3)], (3, None)))
        self.assertIsNone(accepts([(8, None)], None))
        self.assertTrue(accepts([None], None))
        self.assertTrue(accepts([(8, None), (0, None)], (0, 0)))


class Iptables(unittest.TestCase):
    RULES = rs("-A INPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT\n-A INPUT -p icmp -m icmp --icmp-type 3/3 -j ACCEPT\n"
               "-A INPUT -p icmpv6 -m icmp6 --icmpv6-type neighbour-solicitation -j ACCEPT")

    def test_only_the_named_types_get_in(self):
        self.assertEqual(verdict(self.RULES, proto="icmp", icmp_type=(8, 0)), "ACCEPT")
        self.assertEqual(verdict(self.RULES, proto="icmp", icmp_type=(0, 0)), "DROP")
        self.assertEqual(verdict(self.RULES, proto="icmp", icmp_type=(3, 3)), "ACCEPT")
        self.assertEqual(verdict(self.RULES, proto="icmp", icmp_type=(3, 1)), "DROP")
        self.assertEqual(verdict(self.RULES, proto="icmpv6", icmp_type=(135, 0)), "ACCEPT")
        self.assertEqual(verdict(self.RULES, proto="icmpv6", icmp_type=(128, 0)), "DROP")

    def test_a_packet_without_a_type_is_uncertain(self):
        self.assertEqual(verdict(self.RULES, proto="icmp"), "UNCERTAIN")

    def test_negation(self):
        text = rs("-A INPUT -p icmp -m icmp ! --icmp-type echo-request -j DROP", policy="ACCEPT")
        self.assertEqual(verdict(text, proto="icmp", icmp_type=(8, 0)), "ACCEPT")
        self.assertEqual(verdict(text, proto="icmp", icmp_type=(13, 0)), "DROP")

    def test_the_type_rule_never_matches_another_protocol(self):
        self.assertEqual(verdict(self.RULES, proto="tcp", dport=22, sport=1000, icmp_type=None), "DROP")

    def test_icmp_is_ipv4_and_icmpv6_is_ipv6(self):
        self.assertEqual(Packet(proto="icmpv6").family, 6)
        self.assertEqual(Packet(proto="icmp").family, 4)
        with self.assertRaises(ValueError):
            Packet(proto="icmp", src="2001:db8::1")

    def test_unknown_type_name_is_a_parse_error(self):
        parsed = parse(rs("-A INPUT -p icmp --icmp-type nonsense -j ACCEPT"))
        self.assertTrue(parsed["errors"])


class Nft(unittest.TestCase):
    """Rules: icmp type { echo-request, destination-unreachable } accept; icmpv6 type nd-neighbor-solicit accept;
    icmp type != echo-reply log drop; policy drop."""
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "tests", "fixtures", "nft-icmp-types.json")) as f:
            cls.parsed = parse(f.read())

    def go(self, **kw):
        return trace(self.parsed, "INPUT", Packet(**kw))["verdict"]

    def test_set_and_names(self):
        self.assertEqual(self.go(proto="icmp", icmp_type=(8, 0)), "ACCEPT")
        self.assertEqual(self.go(proto="icmp", icmp_type=(3, 1)), "ACCEPT")
        self.assertEqual(self.go(proto="icmp", icmp_type=(13, 0)), "DROP")
        self.assertEqual(self.go(proto="icmp", icmp_type=(0, 0)), "DROP")     # reaches the policy: not "!= echo-reply"
        self.assertEqual(self.go(proto="icmpv6", icmp_type=(135, 0)), "ACCEPT")
        self.assertEqual(self.go(proto="icmpv6", icmp_type=(128, 0)), "DROP")

    def test_no_type_is_uncertain(self):
        self.assertEqual(self.go(proto="icmp"), "UNCERTAIN")


class Connections(unittest.TestCase):
    def test_a_ping_is_allowed_by_type(self):
        text = rs("-A INPUT -p icmp -m icmp --icmp-type echo-request -j ACCEPT", policy="DROP")
        res = connect(parse(text), "INPUT", Packet(proto="icmp"))
        self.assertEqual(res["result"], "works", res)

    def test_a_ping_is_refused_when_only_other_types_are_allowed(self):
        text = rs("-A INPUT -p icmp -m icmp --icmp-type timestamp-request -j ACCEPT", policy="DROP")
        self.assertEqual(connect(parse(text), "INPUT", Packet(proto="icmp"))["result"], "blocked")

    def test_only_a_ping_can_be_followed(self):
        with self.assertRaises(ValueError):
            connect(parse(rs("")), "INPUT", Packet(proto="icmp", icmp_type=(13, 0)))


class Diff(unittest.TestCase):
    def test_opening_every_type_is_shown(self):
        old = parse(rs("-A INPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT"))
        new = parse(rs("-A INPUT -p icmp -j ACCEPT"))
        res = diffrules.diff_rulesets(old, new)
        opened = [c for c in res["changes"] if c["kind"] == "opened"]
        self.assertTrue(opened)
        self.assertTrue(all(c.get("icmp_type") != (8, 0) for c in opened))
        self.assertEqual(res["summary"]["closed"], 0)

    def test_narrowing_to_ping_only_is_shown_as_closed(self):
        old = parse(rs("-A INPUT -p icmp -j ACCEPT"))
        new = parse(rs("-A INPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT"))
        res = diffrules.diff_rulesets(old, new)
        self.assertGreater(res["summary"]["closed"], 0)
        self.assertEqual(res["summary"]["opened"], 0)


if __name__ == "__main__":
    unittest.main()
