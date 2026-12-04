"""`nft -j list ruleset` input. The JSON here has the shapes nft 1.0.9 prints."""
import json, os, sys, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from ruleglass.analyze import analyze
from ruleglass.diffrules import diff_rulesets
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def field(protocol, name):
    return {"payload": {"protocol": protocol, "field": name}}


def ct(key):
    return {"ct": {"key": key}}


def meta(key):
    return {"meta": {"key": key}}


ACCEPT, DROP = {"accept": None}, {"drop": None}


def ruleset(*chains, sets=(), family="inet"):
    """*chains*: (name, hook or None, type, priority, policy, [expression lists])."""
    items = [{"metainfo": {"json_schema_version": 1}}, {"table": {"family": family, "name": "t"}}]
    items += [{"set": dict(s, family=family, table="t")} for s in sets]
    handle = 0
    for name, hook, kind, priority, policy, rules in chains:
        chain = {"family": family, "table": "t", "name": name}
        if hook:
            chain.update(type=kind, hook=hook, prio=priority, policy=policy)
        items.append({"chain": chain})
        for expressions in rules:
            handle += 1
            items.append({"rule": {"family": family, "table": "t", "chain": name, "handle": handle, "expr": expressions}})
    return json.dumps({"nftables": items})


def inbound(*rules, policy="drop"):
    return ruleset(("in", "input", "filter", 0, policy, list(rules)))


def verdict(text, chain="INPUT", **packet):
    return trace(parse(text), chain, Packet(**packet))["verdict"]


class Matching(unittest.TestCase):
    def test_ports_sets_and_states(self):
        text = inbound([match(ct("state"), {"set": ["established", "related"]}, "in"), ACCEPT],
                       [match(field("tcp", "dport"), {"set": [22, {"range": [8000, 8100]}]}), ACCEPT])
        self.assertEqual(parse(text)["errors"], [])
        for port, wanted in ((22, "ACCEPT"), (8050, "ACCEPT"), (8101, "DROP"), (23, "DROP")):
            self.assertEqual(verdict(text, proto="tcp", dport=port, src="192.0.2.1"), wanted, port)
        self.assertEqual(verdict(text, proto="tcp", dport=23, state="ESTABLISHED"), "ACCEPT")
        self.assertEqual(verdict(text, proto="udp", dport=22), "DROP")

    def test_named_set_and_changing_set(self):
        trusted = {"name": "trusted", "type": "ipv4_addr", "elem": [{"prefix": {"addr": "10.0.0.0", "len": 8}}]}
        text = ruleset(("in", "input", "filter", 0, "drop", [[match(field("ip", "saddr"), "@trusted"), ACCEPT]]), sets=[trusted])
        self.assertEqual(verdict(text, src="10.1.2.3", proto="tcp"), "ACCEPT")
        self.assertEqual(verdict(text, src="192.0.2.1", proto="tcp"), "DROP")
        text = ruleset(("in", "input", "filter", 0, "drop", [[match(field("ip", "saddr"), "@trusted"), ACCEPT]]),
                       sets=[dict(trusted, flags=["timeout"])])
        self.assertEqual(verdict(text, src="192.0.2.1", proto="tcp"), "UNCERTAIN")

    def test_negation_of_flag_sets(self):
        # `ct state ! established,related`: true when the state is neither
        text = inbound([match(ct("state"), ["established", "related"], "!"), DROP], policy="accept")
        self.assertEqual(verdict(text, proto="tcp", state="NEW"), "DROP")
        self.assertEqual(verdict(text, proto="tcp", state="ESTABLISHED"), "ACCEPT")
        # `tcp flags ! syn`: true when SYN is not set
        text = inbound([match(field("tcp", "flags"), "syn", "!"), DROP], policy="accept")
        self.assertEqual(verdict(text, proto="tcp", tcp_flags=("ack",)), "DROP")
        self.assertEqual(verdict(text, proto="tcp", tcp_flags=("syn", "ack")), "ACCEPT")
        text = inbound([match(ct("status"), "dnat", "!"), DROP], policy="accept")
        self.assertEqual(verdict(text, proto="tcp", nat=()), "DROP")
        self.assertEqual(verdict(text, proto="tcp", nat=("DNAT",)), "ACCEPT")

    def test_unknown_operator_is_not_guessed(self):
        text = inbound([match(field("tcp", "dport"), 22, "!"), ACCEPT])
        self.assertEqual(verdict(text, proto="tcp", dport=23), "UNCERTAIN")

    def test_state_compared_with_a_list_matches_everything(self):
        text = inbound([match(ct("state"), {"|": ["established", "related"]}, "!="), ACCEPT])
        self.assertEqual(verdict(text, proto="tcp", state="ESTABLISHED"), "ACCEPT")
        found = {f["id"]: f for f in analyze(parse(text))}
        self.assertEqual(found["RG007"]["severity"], "high")
        self.assertIn("matches every packet", found["RG007"]["title"])
        self.assertEqual(found["RG007"]["handle"], 1)

    def test_verdict_map(self):
        vmap = {"vmap": {"key": field("tcp", "dport"), "data": {"set": [[22, ACCEPT], [23, DROP]]}}}
        text = inbound([vmap], policy="accept")
        self.assertEqual(verdict(text, proto="tcp", dport=23), "DROP")
        self.assertEqual(verdict(text, proto="tcp", dport=24), "ACCEPT")

    def test_unknown_statement_leaves_the_verdict_open(self):
        res = trace(parse(inbound([{"tproxy": {"port": 1}}, ACCEPT])), "INPUT", Packet("tcp", dport=1))
        self.assertEqual(res["verdict"], "UNCERTAIN")
        self.assertIn("statement tproxy", json.dumps(res))

    def test_object_that_cannot_be_read_is_an_error(self):
        doc = json.loads(inbound())
        doc["nftables"].append({"rule": {"family": "inet", "table": "t", "chain": "missing", "handle": 9, "expr": [DROP]}})
        self.assertTrue(parse(json.dumps(doc))["errors"])


class Chains(unittest.TestCase):
    def test_a_drop_in_any_base_chain_is_final(self):
        text = ruleset(("first", "input", "filter", 0, "accept", [[match(field("tcp", "dport"), 22), ACCEPT]]),
                       ("second", "input", "filter", 10, "accept", [[match(field("tcp", "dport"), 22), DROP]]))
        self.assertEqual(verdict(text, proto="tcp", dport=22), "DROP")

    def test_same_priority_with_different_verdicts_is_uncertain(self):
        text = ruleset(("a", "input", "filter", 0, "accept", [[DROP]]),
                       ("b", "input", "filter", 0, "accept", [[{"reject": None}]]))
        res = trace(parse(text), "INPUT", Packet("tcp", dport=1))
        self.assertEqual(res["verdict"], "UNCERTAIN")
        self.assertEqual(res["possible"], ["DROP", "REJECT"])

    def test_interfaces_a_stage_does_not_know(self):
        text = ruleset(("early", "prerouting", "filter", -150, "accept", [[match(meta("oifname"), "eth1"), DROP]]))
        self.assertEqual(verdict(text, "FORWARD", proto="tcp", iif="eth0", oif="eth1"), "ACCEPT")

    def test_no_filter_chain_hooked(self):
        text = ruleset(("lonely", None, None, None, None, [[DROP]]))
        self.assertIn("RG008", [f["id"] for f in analyze(parse(text))])

    def test_dormant_table_is_ignored(self):
        doc = json.loads(inbound(policy="drop"))
        doc["nftables"][1]["table"]["flags"] = "dormant"
        self.assertEqual(verdict(json.dumps(doc), proto="tcp"), "ACCEPT")

    def test_open_service_found_across_chains(self):
        open_db = inbound([match(field("tcp", "dport"), 5432), ACCEPT])
        self.assertIn("RG003", [f["id"] for f in analyze(parse(open_db))])
        closed_later = ruleset(("in", "input", "filter", 0, "drop", [[match(field("tcp", "dport"), 5432), ACCEPT]]),
                               ("guard", "input", "filter", 10, "accept", [[match(field("tcp", "dport"), 5432), DROP]]))
        self.assertNotIn("RG003", [f["id"] for f in analyze(parse(closed_later))])


class Migration(unittest.TestCase):
    OLD = ("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
           "-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")

    def new(self, length):
        source = {"prefix": {"addr": "192.0.2.0", "len": length}}
        return ruleset(("INPUT", "input", "filter", 0, "drop",
                        [[match(field("ip", "saddr"), source), match(field("tcp", "dport"), 22), ACCEPT]]),
                       ("FORWARD", "forward", "filter", 0, "drop", []), family="ip")

    def test_same_behaviour_and_a_widened_range(self):
        old = parse(self.OLD)
        self.assertEqual(diff_rulesets(old, parse(self.new(24)))["summary"]["opened"], 0)
        res = diff_rulesets(old, parse(self.new(23)))
        self.assertGreater(res["summary"]["opened"], 0)
        self.assertIn("192.0.3.0", res["groups"][0]["src"])


if __name__ == "__main__":
    unittest.main()
