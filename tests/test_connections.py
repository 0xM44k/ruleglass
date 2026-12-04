"""Following all tables (NAT, mangle, raw) and whole connections.

The behaviour asserted here was observed on a Linux kernel with tools/conn_fuzz.py.
"""
import json, os, subprocess, sys, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from ruleglass.analyze import analyze
from ruleglass.conn import connect
from ruleglass.diffrules import diff_rulesets, to_text
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace

ROUTER = ("192.0.2.1",)


def tables(nat="", filt="", raw="", mangle="", policy=("DROP", "DROP", "ACCEPT")):
    return ("*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n" + raw + "COMMIT\n"
            "*mangle\n:PREROUTING ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n" + mangle + "COMMIT\n"
            "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n" + nat + "COMMIT\n"
            f"*filter\n:INPUT {policy[0]} [0:0]\n:FORWARD {policy[1]} [0:0]\n:OUTPUT {policy[2]} [0:0]\n" + filt + "COMMIT\n")


FORWARD_WEB = tables(nat="-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.0.0.5:80\n",
                     filt="-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
                          "-A FORWARD -d 10.0.0.5/32 -p tcp -m tcp --dport 80 -j ACCEPT\n")
WEB = dict(proto="tcp", src="203.0.113.9", dst="192.0.2.1", sport=40000, dport=8080, iif="eth0", oif="eth1")


def full(text, chain="INPUT", local=ROUTER, **packet):
    return trace(parse(text), chain, Packet(**packet), full=True, local=local)


def conn(text, chain="INPUT", full=True, local=ROUTER, **packet):
    return connect(parse(text), chain, Packet(**packet), full=full, local=local)


class AllTables(unittest.TestCase):
    def test_port_forward_changes_the_path_and_the_packet(self):
        res = full(FORWARD_WEB, **WEB)
        self.assertEqual(res["verdict"], "ACCEPT")
        outcome = res["outcomes"][0]
        self.assertEqual(outcome["rewrites"], {"dst": "10.0.0.5", "dport": 80})
        self.assertEqual(outcome["route"], "FORWARD")
        self.assertIn("After address translation the packet takes the FORWARD path.", res["notes"])
        # without --all-tables the filter chains see the packet as it arrived
        self.assertEqual(trace(parse(FORWARD_WEB), "INPUT", Packet(**WEB))["verdict"], "DROP")

    def test_destination_not_known_to_be_local_follows_both_paths(self):
        res = full(FORWARD_WEB, local=(), proto="tcp", dport=8080, iif="eth0", oif="eth1")
        self.assertEqual(res["verdict"], "UNCERTAIN")
        self.assertEqual(res["possible"], ["ACCEPT", "DROP"])

    def test_redirect_goes_to_the_host(self):
        text = tables(nat="-A PREROUTING -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 3128\n",
                      filt="-A INPUT -p tcp -m tcp --dport 3128 -j ACCEPT\n")
        res = full(text, "FORWARD", proto="tcp", src="203.0.113.9", dst="198.51.100.4", dport=80)
        self.assertEqual(res["verdict"], "ACCEPT")
        self.assertEqual(res["outcomes"][0]["route"], "INPUT")

    def test_marks_set_in_mangle_are_matched_later(self):
        text = tables(mangle="-A PREROUTING -p tcp -m tcp --dport 22 -j MARK --set-xmark 0x1/0xffffffff\n",
                      filt="-A INPUT -m mark --mark 0x1 -j ACCEPT\n")
        self.assertEqual(full(text, proto="tcp", dport=22)["verdict"], "ACCEPT")
        self.assertEqual(full(text, proto="tcp", dport=23)["verdict"], "DROP")
        self.assertEqual(trace(parse(text), "INPUT", Packet("tcp", dport=22))["verdict"], "UNCERTAIN")

    def test_notrack_makes_the_packet_untracked(self):
        text = tables(raw="-A PREROUTING -p udp -m udp --dport 53 -j CT --notrack\n",
                      filt="-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT\n")
        res = full(text, proto="udp", dport=53)
        self.assertEqual(res["verdict"], "ACCEPT")
        self.assertEqual(res["outcomes"][0]["rewrites"], {"untracked": True})

    def test_translation_status_only_when_something_changes(self):
        # redirecting a port to itself leaves the connection untranslated, so `! --ctstate DNAT` still matches
        text = tables(nat="-A PREROUTING -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 443\n",
                      filt="-A INPUT -m conntrack --ctstate DNAT -j ACCEPT\n")
        self.assertEqual(full(text, proto="tcp", dst="192.0.2.1", dport=443)["verdict"], "DROP")
        text = text.replace("--to-ports 443", "--to-ports 8443")
        self.assertEqual(full(text, proto="tcp", dst="192.0.2.1", dport=443)["verdict"], "ACCEPT")

    def test_syn_matching(self):
        text = tables(filt="-A INPUT -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m conntrack --ctstate NEW -j DROP\n"
                           "-A INPUT -p tcp -j ACCEPT\n")
        self.assertEqual(full(text, proto="tcp", tcp_flags=("ack",))["verdict"], "DROP")
        self.assertEqual(full(text, proto="tcp", tcp_flags=("syn",))["verdict"], "ACCEPT")
        self.assertEqual(full(text, proto="tcp")["verdict"], "UNCERTAIN")


class Connections(unittest.TestCase):
    def test_port_forward_with_replies(self):
        res = conn(FORWARD_WEB, **WEB)
        self.assertEqual(res["result"], "works", res)
        self.assertEqual([s["state"] for s in res["steps"]], ["NEW"] + ["ESTABLISHED"] * 4)
        self.assertEqual([s["chain"] for s in res["steps"]], ["FORWARD"] * 5)

    def test_missing_established_rule_blocks_the_reply(self):
        res = conn(FORWARD_WEB.replace("-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n", ""), **WEB)
        self.assertEqual((res["result"], res["blocked_at"]), ("blocked", "SYN,ACK"))

    def test_reply_filtered_on_the_way_out(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
                "-A OUTPUT -p tcp --sport 22 --tcp-flags SYN,ACK SYN,ACK -j ACCEPT\nCOMMIT\n")
        res = conn(text, full=False, proto="tcp", src="203.0.113.9", sport=50000, dport=22, iif="eth0")
        self.assertEqual((res["result"], res["blocked_at"]), ("blocked", "data back"))

    def test_untracked_answer_to_a_translated_connection_goes_astray(self):
        text = tables(nat="-A PREROUTING -p udp -m udp --dport 5353 -j REDIRECT --to-ports 53\n",
                      raw="-A OUTPUT -p udp -m udp --sport 53 -j CT --notrack\n", policy=("ACCEPT", "ACCEPT", "ACCEPT"))
        res = conn(text, proto="udp", src="203.0.113.9", dst="192.0.2.1", sport=5000, dport=5353)
        self.assertEqual((res["result"], res["blocked_at"]), ("blocked", "answer"))
        self.assertTrue(res["steps"][-1]["astray"])

    def test_redirect_that_may_change_nothing(self):
        text = tables(nat="-A PREROUTING -p udp -j REDIRECT --to-ports 53\n",
                      raw="-A OUTPUT -p udp -j CT --notrack\n", policy=("ACCEPT", "ACCEPT", "ACCEPT"))
        packet = dict(proto="udp", src="203.0.113.9", dst="192.0.2.1", sport=5000, dport=53)
        # one address: the redirect certainly rewrites it to itself
        self.assertEqual(conn(text, **packet)["result"], "works")
        # two: which one the interface carries is not known
        self.assertEqual(conn(text, local=("192.0.2.1", "192.0.2.2"), **packet)["result"], "uncertain")
        # a packet for another host is certainly rewritten
        packet["dst"] = "198.51.100.4"
        res = conn(text, "FORWARD", local=("192.0.2.1", "192.0.2.2"), **packet)
        self.assertEqual((res["result"], res["blocked_at"]), ("blocked", "answer"))

    def test_answer_that_may_be_untracked(self):
        # which address the answer leaves with is not known, so neither is whether the notrack rule takes it
        text = tables(nat="-A PREROUTING -p udp -j REDIRECT --to-ports 80\n",
                      raw="-A OUTPUT ! -s 198.18.5.5/32 -j CT --notrack\n", policy=("ACCEPT", "ACCEPT", "ACCEPT"))
        res = conn(text, "FORWARD", local=("192.0.2.1", "192.0.2.2"), proto="udp", src="203.0.113.9", dst="198.51.100.4",
                   sport=5000, dport=22)
        self.assertEqual(res["result"], "uncertain")
        self.assertIn("or UNTRACKED", res["steps"][1]["state"])

    def test_partly_tracked_tcp_is_not_decided(self):
        text = tables(raw="-A PREROUTING -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -j CT --notrack\n",
                      policy=("ACCEPT", "ACCEPT", "ACCEPT"))
        res = conn(text, proto="tcp", src="203.0.113.9", dst="192.0.2.1", sport=5000, dport=22)
        self.assertEqual(res["result"], "uncertain")

    def test_an_echo_reply_cannot_open_a_connection(self):
        text = tables(raw="-A PREROUTING -p icmp -j CT --notrack\n", policy=("ACCEPT", "ACCEPT", "ACCEPT"))
        res = conn(text, proto="icmp", src="203.0.113.9", dst="192.0.2.1")
        self.assertEqual(res["steps"][1]["state"], "INVALID")

    def test_rejects_what_it_cannot_follow(self):
        parsed = parse(tables())
        with self.assertRaisesRegex(ValueError, "--proto"):
            connect(parsed, "INPUT", Packet())
        with self.assertRaisesRegex(ValueError, "--state"):
            connect(parsed, "INPUT", Packet("tcp", state="ESTABLISHED"))


class PortForwards(unittest.TestCase):
    DOCKER = tables(nat="-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n"
                        "-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.17.0.2:5432\n",
                    filt="-A FORWARD -o docker0 -j DOCKER\n"
                         "-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 5432 -j ACCEPT\n"
                    ).replace(":POSTROUTING ACCEPT [0:0]\n", ":POSTROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n"
                    ).replace(":OUTPUT ACCEPT [0:0]\n-A FORWARD", ":OUTPUT ACCEPT [0:0]\n:DOCKER - [0:0]\n-A FORWARD")

    def found(self, text):
        return [f for f in analyze(parse(text)) if f["id"] == "RG006"]

    def test_published_database_port_is_reported(self):
        findings = self.found(self.DOCKER)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("172.17.0.2", findings[0]["detail"])
        self.assertIn("leaves on docker0", findings[0]["detail"])

    def test_source_restriction_or_filter_drop_silences_it(self):
        self.assertEqual(self.found(self.DOCKER.replace("-A DOCKER ! -i docker0 -p tcp", "-A DOCKER -s 10.0.0.0/8 -p tcp")), [])
        self.assertEqual(self.found(self.DOCKER.replace("-o docker0 -p tcp -m tcp --dport 5432 -j ACCEPT",
                                                        "-o docker0 -p tcp -m tcp --dport 5432 -j DROP")), [])

    def test_shadowed_nat_rule(self):
        text = tables(nat="-A PREROUTING -p tcp -j REDIRECT --to-ports 80\n"
                          "-A PREROUTING -p tcp -m tcp --dport 22 -j DNAT --to-destination 10.0.0.2\n")
        self.assertIn(("RG002", "nat PREROUTING"), [(f["id"], f["chain"]) for f in analyze(parse(text))])


class FullDiff(unittest.TestCase):
    def test_a_moved_forward_is_a_change_even_when_accepted_both_times(self):
        both = FORWARD_WEB.replace("-d 10.0.0.5/32 ", "")
        res = diff_rulesets(parse(both), parse(both.replace("10.0.0.5:80", "10.0.0.6:80")), "FORWARD", full=True, local=ROUTER)
        self.assertGreater(res["summary"]["changed"], 0)
        self.assertIn("10.0.0.6", to_text(res))
        # the filter chains alone cannot see it
        res = diff_rulesets(parse(both), parse(both.replace("10.0.0.5:80", "10.0.0.6:80")), "FORWARD")
        self.assertEqual(res["summary"]["changed"], 0)


class Cli(unittest.TestCase):
    def run_cli(self, *args, stdin):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        return subprocess.run([sys.executable, "-m", "ruleglass", *args], capture_output=True, text=True, env=env, input=stdin)

    def test_connect_output_and_exit_code(self):
        args = ("connect", "-", "--all-tables", "--local", "192.0.2.1", "--proto", "tcp", "--src", "203.0.113.9",
                "--dst", "192.0.2.1", "--sport", "40000", "--dport", "8080", "--in", "eth0", "--out", "eth1", "--fail-on", "blocked")
        ok = self.run_cli(*args, stdin=FORWARD_WEB)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(ok.stdout.startswith("WORKS"), ok.stdout)
        self.assertIn("destination becomes 10.0.0.5", ok.stdout)
        bad = self.run_cli(*args, stdin=tables())
        self.assertEqual(bad.returncode, 1)
        self.assertTrue(bad.stdout.startswith("BLOCKED at the SYN packet"), bad.stdout)
        data = json.loads(self.run_cli(*args, "--format", "json", stdin=FORWARD_WEB).stdout)
        self.assertEqual(data["result"], "works")

    def test_tcp_flags_option(self):
        good = self.run_cli("trace", "-", "--proto", "tcp", "--tcp-flags", "syn,ack", stdin=tables())
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(self.run_cli("trace", "-", "--proto", "tcp", "--tcp-flags", "hello", stdin=tables()).returncode, 2)


if __name__ == "__main__":
    unittest.main()
