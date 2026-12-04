"""Cases found by comparing ruleglass with the kernel on rules written by ufw and the iptables test suite."""
import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ruleglass.analyze import analyze
from ruleglass.diffrules import diff_rulesets
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace


def rules(*lines, policy="DROP", chains=""):
    return parse(f"*filter\n:INPUT {policy} [0:0]\n:FORWARD DROP [0:0]\n{chains}" + "".join(l + "\n" for l in lines) + "COMMIT\n")


def verdict(parsed, chain="INPUT", **packet):
    packet.setdefault("proto", "tcp")
    packet.setdefault("dport", 22)
    res = trace(parsed, chain, Packet(**packet))
    return res["verdict"], res.get("possible")


class NonTerminalTargets(unittest.TestCase):
    def test_marking_and_logging_targets_fall_through(self):
        for target in ("MARK --set-xmark 0x1/0xffffffff", "CONNMARK --set-mark 1", "AUDIT --type accept", "TCPMSS --set-mss 500",
                       "SET --add-set seen src", "TEE --gateway 10.0.0.1", "HMARK --hmark-tuple src --hmark-mod 1", "IDLETIMER --timeout 1 --label a"):
            parsed = rules(f"-A INPUT -p tcp -j {target}", "-A INPUT -p tcp -j ACCEPT")
            self.assertEqual(verdict(parsed)[0], "ACCEPT", target)
            self.assertNotIn("RG004", [f["id"] for f in analyze(parsed)], target)

    def test_a_queued_packet_can_be_accepted_or_dropped(self):
        for policy in ("ACCEPT", "DROP"):
            parsed = rules("-A INPUT -p tcp -j NFQUEUE --queue-num 3", policy=policy)
            self.assertEqual(verdict(parsed), ("UNCERTAIN", ["ACCEPT", "DROP"]))


class DestinationType(unittest.TestCase):
    ufw = rules("-A INPUT -j NOT-LOCAL", "-A INPUT -p tcp --dport 22 -j ACCEPT",
                "-A NOT-LOCAL -m addrtype --dst-type LOCAL -j RETURN", "-A NOT-LOCAL -m addrtype --dst-type MULTICAST -j RETURN",
                "-A NOT-LOCAL -j DROP", chains=":NOT-LOCAL - [0:0]\n")

    def test_a_packet_to_the_host_is_local(self):
        res = trace(self.ufw, "INPUT", Packet(proto="tcp", dport=22))
        self.assertEqual(res["verdict"], "ACCEPT")
        self.assertIn("--dst-type", res["notes"][0])

    def test_the_assumption_can_be_changed_or_switched_off(self):
        self.assertEqual(verdict(self.ufw, dst_type="broadcast")[0], "DROP")
        self.assertEqual(verdict(self.ufw, dst_type="unknown")[0], "UNCERTAIN")

    def test_the_address_decides_when_it_can(self):
        parsed = rules("-A INPUT -m addrtype --dst-type MULTICAST -j ACCEPT")
        self.assertEqual(verdict(parsed, dst="224.0.0.251", proto="udp")[0], "ACCEPT")
        self.assertEqual(verdict(parsed, dst="192.0.2.1")[0], "DROP")

    def test_negation_forwarding_and_output(self):
        parsed = rules("-A INPUT -m addrtype ! --dst-type LOCAL -j ACCEPT",
                       "-A FORWARD -m addrtype --dst-type LOCAL -j ACCEPT", "-A OUTPUT -m addrtype --dst-type LOCAL -j DROP")
        self.assertEqual(verdict(parsed)[0], "DROP")
        self.assertEqual(verdict(parsed, "FORWARD")[0], "DROP")
        self.assertEqual(verdict(parsed, "OUTPUT")[0], "UNCERTAIN")

    def test_a_group_only_rule_cannot_match_a_packet_to_the_host(self):
        parsed = rules("-A INPUT -d 224.0.0.251/32 -p udp --dport 5353 -j ACCEPT")
        self.assertEqual(verdict(parsed, proto="udp", dport=5353)[0], "DROP")
        wider = rules("-A INPUT -d 192.0.2.0/24 -p udp --dport 5353 -j ACCEPT")
        self.assertEqual(verdict(wider, proto="udp", dport=5353)[0], "UNCERTAIN")

    def test_source_type_and_interface_limits_stay_unknown(self):
        for match in ("--src-type LOCAL", "--dst-type LOCAL --limit-iface-in"):
            self.assertEqual(verdict(rules(f"-A INPUT -m addrtype {match} -j ACCEPT"))[0], "UNCERTAIN", match)


class DiffBetweenUncertainRules(unittest.TestCase):
    old = rules("-A INPUT -p tcp --dport 22 -m set --match-set admins src -j ACCEPT")
    new = rules("-A INPUT -p tcp --dport 22 -m limit --limit 5/sec -j ACCEPT")

    def test_a_different_unknown_rule_is_not_unchanged(self):
        summary = diff_rulesets(self.old, self.new)["summary"]
        self.assertEqual((summary["undetermined"] > 0, summary["opened"]), (True, 0))

    def test_the_same_rules_and_a_changed_comment_are_unchanged(self):
        commented = rules('-A INPUT -p tcp --dport 22 -m comment --comment "office \\"vpn\\"" -m set --match-set admins src -j ACCEPT')
        for new in (self.old, commented):
            summary = diff_rulesets(self.old, new)["summary"]
            self.assertEqual((summary["undetermined"], summary["opened"], summary["closed"]), (0, 0, 0))


if __name__ == "__main__":
    unittest.main()
