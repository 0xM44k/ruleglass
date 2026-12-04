"""RG003 across user chains, and `iptables -S` input. The ufw fixtures were written by ufw 0.36.2."""
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from ruleglass.analyze import analyze  # noqa: E402
from ruleglass.parse import ParseError, parse  # noqa: E402


def ruleset(body, chains=("A", "B"), policy="DROP"):
    head = f"*filter\n:INPUT {policy} [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
    head += "".join(f":{c} - [0:0]\n" for c in chains)
    return head + body + "\nCOMMIT\n"


def open_ports(text):
    return sorted((f["chain"], f["title"].split("port ")[1].split(")")[0]) for f in analyze(parse(text)) if f["id"] == "RG003")


def ssh(chain, extra=""):
    return f"-A {chain} {extra}-p tcp -m tcp --dport 22 -j ACCEPT"


class Chains(unittest.TestCase):
    def check(self, body, expected, **kw):
        self.assertEqual(open_ports(ruleset(body, **kw)), expected, body)

    def test_accept_in_a_user_chain(self):
        self.check("-A INPUT -j A\n-A A -j B\n" + ssh("B"), [("B", "22")])

    def test_port_named_on_the_jump(self):
        self.check("-A INPUT -p tcp -m tcp --dport 22 -j A\n-A A -j ACCEPT", [("A", "22")])

    def test_source_or_interface_on_the_way_restricts(self):
        self.check("-A INPUT -s 10.0.0.0/8 -j A\n" + ssh("A"), [])
        self.check("-A INPUT -i eth1 -j A\n" + ssh("A"), [])
        self.check("-A INPUT ! -s 10.0.0.0/8 -j A\n" + ssh("A"), [])

    def test_guards_that_turn_outsiders_away(self):
        for guard in ("-A A ! -s 10.0.0.0/8 -j RETURN", "-A A ! -s 10.0.0.0/8 -j DROP", "-A A ! -i lo -j RETURN", "-A A -j DROP"):
            self.check(f"-A INPUT -j A\n{guard}\n" + ssh("A"), [])

    def test_a_block_on_one_documentation_range_does_not_hide_the_port(self):
        self.check("-A INPUT -s 198.51.100.0/24 -j DROP\n" + ssh("INPUT"), [("INPUT", "22")])

    def test_uncertain_guards_are_followed_both_ways(self):
        self.check("-A INPUT -d 192.0.2.1 -j DROP\n-A INPUT -m recent --update -j DROP\n-A INPUT -j A\n" + ssh("A"), [("A", "22")])

    def test_earlier_drop_in_the_caller(self):
        self.check("-A INPUT -p tcp -m tcp --dport 22 -j DROP\n-A INPUT -j A\n" + ssh("A"), [])

    def test_goto_does_not_come_back(self):
        self.check("-A INPUT -g A\n-A A -p udp -j DROP\n" + ssh("INPUT"), [])
        self.check("-A INPUT -j A\n-A A -p udp -j DROP\n" + ssh("INPUT"), [("INPUT", "22")])
        self.check("-A INPUT -j A\n-A A -g B\n-A A -j DROP\n-A B -p udp -j DROP\n" + ssh("INPUT"), [("INPUT", "22")])

    def test_unused_chain_is_not_open(self):
        self.check(ssh("A"), [])

    def test_loop_ends(self):
        self.check("-A INPUT -j A\n-A A -j B\n-A B -j A\n" + ssh("B"), [("B", "22")])

    def test_forward_chain(self):
        self.check("-A FORWARD -j A\n" + ssh("A"), [("A", "22")])

    def test_ipv6(self):
        self.check("-A INPUT -s fd00::/8 -j DROP\n" + ssh("INPUT"), [("INPUT", "22")])
        self.check("-A INPUT -j A\n-A A ! -s fd00::/8 -j RETURN\n" + ssh("A"), [])

    def test_deeply_nested_chains(self):
        names = [f"C{i}" for i in range(3000)]
        body = "-A INPUT -j C0\n" + "".join(f"-A C{i} -j C{i + 1}\n" for i in range(2999)) + ssh("C2999")
        self.check(body, [("C2999", "22")], chains=names)

    def test_large_ruleset_stays_quick(self):
        body = "".join(f"-A A -s 10.{i // 250}.{i % 250}.1 -j DROP\n" for i in range(5000)) + ssh("A")
        parsed = parse(ruleset("-A INPUT -j A\n" + body))
        from ruleglass.analyze import open_services
        started = time.time()
        found = open_services(parsed["tables"]["filter"]["chains"], ("198.51.100.199", "203.0.113.213"))
        self.assertEqual(len(found), 1)
        self.assertLess(time.time() - started, 20)


class Listing(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, "tests", "fixtures", name), encoding="utf-8") as fh:
            return fh.read()

    def test_ufw_ruleset(self):
        for name in ("ufw.rules", "ufw-list.txt"):
            self.assertEqual(open_ports(self.read(name)), [("ufw-user-input", "22"), ("ufw-user-limit-accept", "5432")], name)

    def test_listing_matches_save_format(self):
        saved, listed = parse(self.read("ufw.rules")), parse(self.read("ufw-list.txt"))
        self.assertEqual(listed["errors"], [])
        shape = lambda p: {c: (v["policy"], [(r["target"], r["conds"]) for r in v["rules"]])
                           for c, v in p["tables"]["filter"]["chains"].items()}
        self.assertEqual(shape(listed), shape(saved))

    def test_counters_from_verbose_listing(self):
        parsed = parse("-P INPUT DROP -c 5 300\n-A INPUT -c 1 60 -p tcp -m tcp --dport 22 -j ACCEPT\n")
        rule = parsed["tables"]["filter"]["chains"]["INPUT"]["rules"][0]
        self.assertEqual([c[0] for c in rule["conds"]], ["proto", "dport"])
        self.assertEqual(parsed["tables"]["filter"]["chains"]["INPUT"]["policy"], "DROP")

    def test_nat_listing_and_bare_rules_are_refused(self):
        with self.assertRaises(ParseError) as e:
            parse("-P PREROUTING ACCEPT\n-A PREROUTING -p tcp -j DNAT --to-destination 10.0.0.1\n")
        self.assertIn("nat", str(e.exception))
        with self.assertRaises(ParseError):
            parse("-A INPUT -p tcp -j ACCEPT\n")


if __name__ == "__main__":
    unittest.main()
