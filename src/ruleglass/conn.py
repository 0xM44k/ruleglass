"""Follow a whole connection through a ruleset, packet by packet.

A single trace has to be told the connection state. Here the state follows from the packets before it, the
way connection tracking assigns it: the opening packet is NEW, the answer and everything after it is
ESTABLISHED, and a packet that a notrack rule exempts is UNTRACKED. Replies take the reverse path, and
when all tables are followed, address translation chosen for the first packet is applied to the later ones
and undone for the replies. A TCP connection with only some packets exempted is reported as uncertain.
ICMP follows a ping and its answer.
"""
from __future__ import annotations

import ipaddress

from .trace import Packet, moved, trace

REVERSE = {"INPUT": "OUTPUT", "OUTPUT": "INPUT", "FORWARD": "FORWARD"}
# (name, direction, TCP flags). "out" is the direction of the opening packet.
STEPS = {
    "tcp": (("SYN", "out", ("syn",)), ("SYN,ACK", "back", ("syn", "ack")), ("ACK", "out", ("ack",)),
            ("data", "out", ("psh", "ack")), ("data back", "back", ("psh", "ack"))),
    "udp": (("datagram", "out", None), ("answer", "back", None), ("next datagram", "out", None)),
    "icmp": (("echo request", "out", None), ("echo reply", "back", None), ("next request", "out", None)),
}
STEPS["icmpv6"] = STEPS["icmp"]
# What each ICMP step carries: a ping and its answer.
# A datagram to a port nobody listens on is answered by an ICMP error, which connection tracking calls RELATED.
ERROR_STEPS = {"udp": (("datagram", "out", None), ("ICMP port unreachable", "back", None))}
ICMP_TYPES = {"icmp": {"echo request": (8, 0), "echo reply": (0, 0), "next request": (8, 0)},
              "icmpv6": {"echo request": (128, 0), "echo reply": (129, 0), "next request": (128, 0)}}
ERROR_TYPES = {4: ("icmp", (3, 3)), 6: ("icmpv6", (1, 4))}


def _packet(proto, src, dst, sport, dport, iif, oif, state, dst_type, family, flags, nat, mapping, local, icmp_type=None):
    p = Packet(proto, None, None, sport, dport, iif, oif, state, dst_type, family=family, tcp_flags=flags, nat=nat,
               icmp_type=icmp_type)
    p.src, p.dst, p.mapping, p.local = src, dst, mapping, local
    return p


def _address(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None                       # described in words: not known


def _later(first, route, after, direction, state, flags, full, local, icmp_type=None, error=False):
    """A packet after the first one, as it arrives. *after* is the first packet as it got through."""
    # only a packet of a tracked connection has anything rewritten for it in advance
    tracked = state == "ESTABLISHED"
    nat = after.nat if full and tracked else None
    family = first.family or after.family
    if direction == "out":
        mapping = {}
        if tracked and moved(first, after):
            stage = "output" if route == "OUTPUT" else "prerouting"
            mapping[stage] = {"dst": after.dst, "dport": after.dport, "dst_type": after.dst_type,
                              "redirected": after.redirected}
        return _packet(first.proto, first.src, first.dst, first.sport, first.dport, first.iif, first.oif, state,
                       first.dst_type, family, flags, nat, mapping, local, icmp_type), route
    back = REVERSE[route]
    iif = {"INPUT": None, "OUTPUT": first.oif, "FORWARD": first.oif or after.oif}[route]
    oif = {"INPUT": first.iif, "OUTPUT": None, "FORWARD": first.iif}[route]
    dst, dport, dst_type = first.src, first.sport, {"INPUT": "LOCAL"}.get(back, "UNICAST")
    mapping = {}
    if after.leaves_as is not None and back != "OUTPUT" and tracked:
        # The answer is addressed to what source NAT put in its place, and is turned back before filtering.
        mapping["prerouting"] = {"dst": dst, "dport": dport, "dst_type": None}
        dst, dport, dst_type = _address(after.leaves_as), after.leaves_port or dport, None
    if error:
        proto, icmp_type = ERROR_TYPES[6 if (after.dst is not None and after.dst.version == 6) or first.family == 6 else 4]
        return _packet(proto, after.dst, dst, None, None, iif, oif, state, dst_type, family, None, nat, mapping, local,
                       icmp_type), back
    return _packet(first.proto, after.dst, dst, after.dport, dport, iif, oif, state, dst_type, family, flags,
                   nat, mapping, local, icmp_type), back


def _destination(before, after):
    """Whether the destination address or port differs: "yes", "no" or "maybe"."""
    if after.dport != before.dport:
        return "maybe" if before.dport is None else "yes"
    if not (after.redirected or after.moved or after.dst != before.dst):
        return "no"
    if after.dst is not None and before.dst is not None:
        return "no" if after.dst == before.dst else "yes"
    # An address is not known. A redirect picks one of the host's own, which a packet already sent to the
    # host may carry.
    elsewhere = before.dst_type not in (None, "LOCAL") or (
        after.local and before.dst is not None and str(before.dst) not in after.local)
    return "yes" if after.redirected and elsewhere else "maybe"


def _rewritten(before, after, from_host):
    """Whether a packet that got through as *after* left with other addresses than *before*: "yes", "no" or "maybe"."""
    to = _destination(before, after)
    if to == "yes" or after.leaves_port not in (None, before.sport):
        return "yes"
    if after.leaves_as is None or after.leaves_as == str(before.src):
        return to
    if " " in after.leaves_as and from_host:
        return "maybe"                    # the host's own packets may already carry that interface's address
    return "yes"


def _astray(first, after, sent, got, state, route, direction):
    """(whether a later packet that gets through still arrives as the other end expects, why not)."""
    translated = _rewritten(first, after, route == "OUTPUT")
    if got.state in ("UNTRACKED", None) and translated != "no":
        # nat rules chose a translation for the connection that this packet is not, or may not be, given
        changed = translated if got.state else "maybe"
        why = "Connection tracking never sees the {} packet, so the connection's address translation is not applied to it."
    elif state == "NEW":
        changed = _rewritten(sent, got, route == ("OUTPUT" if direction == "out" else "INPUT"))
        why = "A nat rule rewrites the {} packet on its own, so it may not arrive as the other end expects."
    else:
        return "no", None
    return changed, why


def connect(parsed, chain, pkt, full=False, local=(), errors=False, helper=None, data_port=None, routes=None):
    """Trace each packet of a connection that opens with *pkt* on *chain*.

    Returns {"result": "works" | "blocked" | "uncertain", "blocked_at": step name or None, "steps": [...],
    "notes": [...]}. A step that is uncertain is assumed to get through, so that the later ones can be shown.
    """
    if pkt.proto not in STEPS:
        raise ValueError("connect follows tcp, udp and icmp: give --proto")
    if pkt.icmp_type is not None and pkt.icmp_type[0] not in (8, 128):
        raise ValueError("connect follows a ping; leave --icmp-type out or give echo-request")
    if helper:
        if helper != "ftp" or pkt.proto != "tcp":
            raise ValueError("--helper models the passive data connection of FTP only; give --proto tcp --helper ftp")
        if data_port is None:
            raise ValueError("--helper needs --data-port, the port the server offers for the data connection")
        if not (full or parsed.get("hooks") is not None):
            raise ValueError("--helper needs --all-tables: the helper is assigned by a CT rule in the raw table")
    if errors and pkt.proto != "udp":
        raise ValueError("--errors follows the ICMP error a closed UDP port sends back; give --proto udp")
    if pkt.state != "NEW":
        raise ValueError("connect works out the connection state itself; leave --state at NEW")
    nft = parsed.get("hooks") is not None
    steps, notes, result, blocked = [], [], "works", None
    route, after, opened_by, answered = chain, None, None, False
    exempt = set()                     # whether the packets so far were exempted from tracking: {True, False}
    for number, (name, direction, flags) in enumerate(ERROR_STEPS["udp"] if errors else STEPS[pkt.proto]):
        error = errors and number == 1
        # connection tracking: an entry exists once a tracked packet got through; a packet is ESTABLISHED if
        # it answers that packet, or if an answer has been seen
        established = opened_by is not None and (direction != opened_by or answered)
        state = "ESTABLISHED" if established else "NEW"
        if state == "NEW" and direction == "back" and pkt.proto != "udp":
            state = "INVALID"           # a SYN,ACK or an echo reply cannot open a connection
        if error:
            state = "RELATED"           # the error names the datagram that caused it
        flags = flags if pkt.proto == "tcp" else None
        icmp_type = ICMP_TYPES.get(pkt.proto, {}).get(name)
        if number == 0:
            sent = _packet(pkt.proto, pkt.src, pkt.dst, pkt.sport, pkt.dport, pkt.iif, pkt.oif, "NEW", pkt.dst_type,
                           pkt.family, flags, None, {}, (), icmp_type)
            hop = chain
        else:
            sent, hop = _later(pkt, route, after, direction, state, flags, full, (), icmp_type, error)
        res = trace(parsed, hop, sent, full=full, local=local, packets=True, routed=state == "ESTABLISHED", routes=routes)
        accepted = sorted((o for o in res["outcomes"] if o["verdict"] == "ACCEPT"), key=lambda o: len(o["uncertain"]))
        seen = [o.pop("packet") for o in accepted]
        for o in res["outcomes"]:
            o.pop("packet", None)
        step = {"step": name, "direction": direction, "chain": hop, "state": state, "verdict": res["verdict"],
                "possible": res["possible"], "outcomes": res["outcomes"]}
        steps.append(step)
        # what was assumed about the destination matters for the packet the caller described, not for its replies
        notes += [n for n in res["notes"]
                  if not n.startswith("NAT rules judge") and (number == 0 or not n.startswith("Took the destination"))]
        if number == 0 and accepted and (nft or full):
            step["chain"] = accepted[0].get("route", chain)
        # a state of None means a notrack rule may or may not have applied
        for o in seen:
            exempt |= {True, False} if o.state is None else {o.state == "UNTRACKED"}
        if res["verdict"] != "ACCEPT":
            if res["verdict"] != "UNCERTAIN" or "ACCEPT" not in res["possible"] or not accepted:
                result = "uncertain" if res["verdict"] == "UNCERTAIN" else "blocked"
                blocked = name
                break
            result = "uncertain"
        got = seen[0]
        if number > 0:
            fates = [_astray(pkt, after, sent, p, state, route, direction) for p in seen]
            lost, why = next((f for f in fates if f[0] != "no"), fates[0])
            if lost == "yes" and any(f[0] != "yes" for f in fates):
                lost = "maybe"                # it depends on which way the packet got through
            if lost == "yes":
                notes.append(why.format(name))
                result, blocked = ("uncertain" if result == "uncertain" else "blocked"), name
                step["astray"] = True
                break
            if lost == "maybe":
                notes.append(why.format(name))
                result = "uncertain"
        if got.state is None:
            step["state"] = f"{state} or UNTRACKED"
        if got.state == "UNTRACKED":
            step["state"] = "UNTRACKED"
        elif opened_by is None and state != "INVALID":
            opened_by = direction
        elif opened_by is not None and direction != opened_by:
            answered = True
        if number == 0:
            after = got
            if nft or full:
                route = accepted[0].get("route", chain)
            if len({(p.dst, p.dport, p.leaves_as) for p in seen}) > 1:
                result = "uncertain"
                notes.append("The first packet can be translated in more than one way; the later steps follow the first of them.")
    if helper and blocked is None and after is not None:
        # The control connection got through. Its data connection is RELATED only if a rule assigned the FTP
        # helper to it; otherwise connection tracking sees an ordinary new connection to an unknown port.
        assigned = {"?": (True, False), helper: (True,)}.get(after.helper, (False,))
        verdicts = []
        for related in assigned:
            sent = _packet("tcp", pkt.src, pkt.dst, None, data_port, pkt.iif, pkt.oif, "RELATED" if related else "NEW",
                           pkt.dst_type, pkt.family, ("syn",), None, {}, ())
            res = trace(parsed, route, sent, full=full, local=local, packets=True, routed=True, routes=routes)
            for o in res["outcomes"]:
                o.pop("packet", None)
            verdicts.append((related, res))
        kinds = {r["verdict"] for _, r in verdicts}
        shown = verdicts[0][1]
        steps.append({"step": "FTP data connection (passive)", "direction": "out", "chain": route,
                      "state": " or ".join("RELATED" if rel else "NEW" for rel, _ in verdicts),
                      "verdict": shown["verdict"] if len(kinds) == 1 else "UNCERTAIN",
                      "possible": sorted(set().union(*(r["possible"] for _, r in verdicts))), "outcomes": shown["outcomes"]})
        if kinds != {"ACCEPT"}:
            result = "uncertain" if kinds & {"UNCERTAIN"} or len(kinds) > 1 or result == "uncertain" else "blocked"
            blocked = "FTP data connection (passive)"
        if not any(rel for rel, _ in verdicts):
            notes.append("No CT rule assigns the ftp helper to this connection, so its data connection is not RELATED. "
                         "Without `-j CT --helper ftp` (raw table) or `ct helper set` the kernel does not track it as FTP.")
        elif after.helper == "?":
            notes.append("A CT rule may or may not assign the ftp helper to this connection.")
        if full and after.translations:
            notes.append("Address translation was not applied to the data connection.")
    if pkt.proto == "tcp" and len(exempt) > 1:
        # TCP tracking follows the handshake: having missed packets, it may call later ones INVALID
        result = "uncertain"
        notes.append("Only some of this connection's packets are tracked. What connection tracking then makes of "
                     "the tracked ones follows the TCP state machine, which is not modelled.")
    if full is False and any(c["rules"] for t, table in parsed["tables"].items() if t != "filter" for c in table["chains"].values()):
        notes.append("nat/mangle/raw rules were not followed; add --all-tables.")
    return {"result": result, "blocked_at": blocked, "steps": steps, "notes": list(dict.fromkeys(notes))}
