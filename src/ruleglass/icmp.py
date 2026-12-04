"""ICMP and ICMPv6 type names, and what a rule's `--icmp-type` or `icmp type` accepts.

A type is a pair (number, code); a code of None means any code. Names follow iptables (libxt_icmp, libip6t_icmp6)
and nftables, and were compared with what those programs print back.
"""
from __future__ import annotations

V4 = {
    "echo-reply": (0, None), "pong": (0, None),
    "destination-unreachable": (3, None), "network-unreachable": (3, 0), "host-unreachable": (3, 1),
    "protocol-unreachable": (3, 2), "port-unreachable": (3, 3), "fragmentation-needed": (3, 4),
    "source-route-failed": (3, 5), "network-unknown": (3, 6), "host-unknown": (3, 7),
    "network-prohibited": (3, 9), "host-prohibited": (3, 10), "TOS-network-unreachable": (3, 11),
    "TOS-host-unreachable": (3, 12), "communication-prohibited": (3, 13), "host-precedence-violation": (3, 14),
    "precedence-cutoff": (3, 15), "source-quench": (4, None), "redirect": (5, None), "network-redirect": (5, 0),
    "host-redirect": (5, 1), "TOS-network-redirect": (5, 2), "TOS-host-redirect": (5, 3),
    "echo-request": (8, None), "ping": (8, None), "router-advertisement": (9, None), "router-solicitation": (10, None),
    "time-exceeded": (11, None), "ttl-exceeded": (11, None), "ttl-zero-during-transit": (11, 0),
    "ttl-zero-during-reassembly": (11, 1), "parameter-problem": (12, None), "ip-header-bad": (12, 0),
    "required-option-missing": (12, 1), "timestamp-request": (13, None), "timestamp-reply": (14, None),
    "address-mask-request": (17, None), "address-mask-reply": (18, None),
}
V6 = {
    "destination-unreachable": (1, None), "no-route": (1, 0), "communication-prohibited": (1, 1),
    "beyond-scope": (1, 2), "address-unreachable": (1, 3), "port-unreachable": (1, 4), "failed-policy": (1, 5),
    "reject-route": (1, 6), "packet-too-big": (2, None), "time-exceeded": (3, None), "ttl-exceeded": (3, None),
    "ttl-zero-during-transit": (3, 0), "ttl-zero-during-reassembly": (3, 1), "parameter-problem": (4, None),
    "bad-header": (4, 0), "unknown-header-type": (4, 1), "unknown-option": (4, 2),
    "echo-request": (128, None), "ping": (128, None), "echo-reply": (129, None), "pong": (129, None),
    "mld-listener-query": (130, None), "mld-listener-report": (131, None),
    "mld-listener-done": (132, None), "mld-listener-reduction": (132, None),
    "router-solicitation": (133, None),
    "router-advertisement": (134, None),
    "neighbour-solicitation": (135, None), "neighbor-solicitation": (135, None),
    "neighbour-advertisement": (136, None), "neighbor-advertisement": (136, None),
    "redirect": (137, None),
}
# Names only nftables knows. Each was checked with `nft -nn` on a rule that uses it.
NFT4 = {"info-request": (15, None), "info-reply": (16, None)}
NFT6 = {"nd-router-solicit": (133, None), "nd-router-advert": (134, None), "nd-neighbor-solicit": (135, None),
        "nd-neighbor-advert": (136, None), "nd-redirect": (137, None), "router-renumbering": (138, None),
        "ind-neighbor-solicit": (141, None), "ind-neighbor-advert": (142, None), "mld2-listener-report": (143, None)}
TABLES = {4: {**V4, **NFT4}, 6: {**V6, **NFT6}}


def parse_type(text, family):
    """'8', '3/3', 'echo-request' or 'any' -> (number, code) or None for any type."""
    text = text.strip()
    if text == "any":
        return None
    table = TABLES[family]
    name = text if text in table else next((k for k in table if k.lower() == text.lower()), None)
    if name is not None:
        return table[name]
    num, slash, code = text.partition("/")
    if not num.isdigit() or (slash and not code.isdigit()):
        raise ValueError(f"unknown ICMP type {text!r}")
    n, c = int(num), (int(code) if slash else None)
    if n > 255 or (c is not None and c > 255):
        raise ValueError(f"ICMP type out of range: {text!r}")
    return (n, c)


def accepts(wanted, packet_type):
    """Whether a packet of *packet_type* is one of the *wanted* types (a list; None in it means any type).
    True, False or None (the packet's type or code is not known)."""
    seen = [_one(w, packet_type) for w in wanted]
    return True if True in seen else None if None in seen else False


def _one(wanted, packet_type):
    if wanted is None:
        return True
    if packet_type is None:
        return None
    n, c = wanted
    pn, pc = packet_type
    if pn != n:
        return False
    if c is None:
        return True
    return None if pc is None else pc == c
