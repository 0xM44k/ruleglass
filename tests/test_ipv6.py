"""Behaviour that differs for IPv6, found by running the kernel fuzz on a kernel with IPv6 (GitHub Actions)."""
import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace


def verdict(body, **kw):
    text = f"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n{body}\nCOMMIT\n"
    return trace(parse(text), "INPUT", Packet(**kw))["verdict"]


class AddrType(unittest.TestCase):
    """For IPv6, `-m addrtype --dst-type UNICAST` is true of the host's own address as well; for IPv4 it is not."""
    def test_a_local_address_is_unicast_in_ipv6(self):
        rule = "-A INPUT -m addrtype --dst-type UNICAST -j ACCEPT"
        self.assertEqual(verdict(rule, proto="tcp", src="2001:db8::2", dst="2001:db8::1", sport=1, dport=1), "ACCEPT")

    def test_a_local_address_is_not_unicast_in_ipv4(self):
        rule = "-A INPUT -m addrtype --dst-type UNICAST -j ACCEPT"
        self.assertEqual(verdict(rule, proto="tcp", src="192.0.2.2", dst="192.0.2.1", sport=1, dport=1), "DROP")

    def test_local_still_matches_in_ipv6(self):
        rule = "-A INPUT -m addrtype --dst-type LOCAL -j ACCEPT"
        self.assertEqual(verdict(rule, proto="tcp", src="2001:db8::2", dst="2001:db8::1", sport=1, dport=1), "ACCEPT")

    def test_multicast_is_not_unicast_in_ipv6(self):
        rule = "-A INPUT -m addrtype --dst-type UNICAST -j ACCEPT"
        self.assertEqual(verdict(rule, proto="udp", src="2001:db8::2", dst="ff02::fb", sport=1, dport=5353), "DROP")
        rule = "-A INPUT -m addrtype --dst-type MULTICAST -j ACCEPT"
        self.assertEqual(verdict(rule, proto="udp", src="2001:db8::2", dst="ff02::fb", sport=1, dport=5353), "ACCEPT")

    def test_route_dependent_types_stay_uncertain(self):
        rule = "-A INPUT -m addrtype --dst-type ANYCAST -j ACCEPT"
        self.assertEqual(verdict(rule, proto="tcp", src="2001:db8::2", dst="2001:db8::1", sport=1, dport=1, dst_type="UNICAST"), "UNCERTAIN")


if __name__ == "__main__":
    unittest.main()
