"""Regression tests for faults found by review in 0.3.1."""
import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ruleglass.analyze import analyze
from ruleglass.diffrules import build_probes, diff_rulesets
from ruleglass.parse import parse


def rules(*lines):
    return parse("*filter\n:INPUT DROP [0:0]\n" + "\n".join(lines) + "\nCOMMIT\n")


def open_ports(*lines):
    return [f["title"] for f in analyze(rules(*lines)) if f["id"] == "RG003"]


class OpenPorts(unittest.TestCase):
    def test_source_naming_every_address_is_not_a_restriction(self):
        self.assertEqual(len(open_ports("-A INPUT -s 0.0.0.0/0 -p tcp --dport 22 -j ACCEPT")), 1)
        self.assertEqual(len(open_ports("-A INPUT -s ::/0 -p tcp --dport 22 -j ACCEPT")), 1)

    def test_real_restrictions_stay_quiet(self):
        self.assertEqual(open_ports("-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT",
                                    "-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 3306 -j ACCEPT"), [])

    def test_tcp_services_are_not_claimed_for_udp(self):
        self.assertEqual(open_ports("-A INPUT -p udp --dport 3306 -j ACCEPT",
                                    "-A INPUT -p udp --dport 22 -j ACCEPT",
                                    "-A INPUT -p sctp --dport 22 -j ACCEPT"), [])

    def test_services_that_use_udp_are_still_reported(self):
        self.assertEqual(len(open_ports("-A INPUT -p udp --dport 11211 -j ACCEPT")), 1)
        self.assertEqual(len(open_ports("-A INPUT -p udp --dport 3000:4000 -j ACCEPT")), 1)      # 3389 only

    def test_negated_udp_still_covers_tcp(self):
        self.assertEqual(len(open_ports("-A INPUT ! -p udp --dport 22 -j ACCEPT")), 1)


class Ipv6Diff(unittest.TestCase):
    OLD = "-A INPUT -s 2001:db8:1::/48 -p tcp --dport 22 -j ACCEPT"
    NEW = "-A INPUT -d 2001:db8:2::1/128 -p tcp --dport 443 -j ACCEPT"

    def test_samples_are_ipv6_only(self):
        result = diff_rulesets(rules(self.OLD), rules(self.OLD, self.NEW))
        self.assertTrue(result["summary"]["opened"])
        for change in result["changes"]:
            for field in ("src", "dst"):
                self.assertIn(":", change[field] or ":", change)

    def test_ipv4_rulesets_have_no_ipv6_samples(self):
        probes, _ = build_probes([rules("-A INPUT -s 10.0.0.0/8 -j ACCEPT")])
        self.assertFalse([p for p in probes if p["src"] and ":" in p["src"]])


if __name__ == "__main__":
    unittest.main()
