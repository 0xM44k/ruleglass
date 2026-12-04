# ruleglass

ruleglass reads a Linux firewall ruleset and answers questions about it: would this packet get through, would the whole connection work, which sensitive ports are open, and what does a rule change newly allow? It works on text you give it (`iptables-save`, `ip6tables-save`, `iptables -S` or `nft -j list ruleset`) and never touches the running firewall.

## Install and run

Python 3.9 or newer, no other dependencies.

```bash
pip install git+https://github.com/0xM44k/ruleglass
```

```bash
sudo iptables-save > rules.v4                 # you run the export yourself
sudo nft -j list ruleset > rules.json         # or the nftables one

ruleglass analyze rules.v4
ruleglass trace rules.v4 --chain INPUT --proto tcp --src 203.0.113.9 --dport 22 --in eth0 --state NEW
ruleglass connect rules.v4 --all-tables --local 192.0.2.1 --proto tcp --src 203.0.113.9 --dst 192.0.2.1 --sport 50000 --dport 443 --in eth0
ruleglass diff rules.old rules.new --fail-on opened
```

## A worked example

[`examples/docker-host.rules`](examples/docker-host.rules) is a made-up host with the usual surprise: the INPUT chain only allows SSH, yet a published container port is reachable from anywhere, because it is rewritten in the `nat` table and travels through `FORWARD`.

```bash
f=examples/docker-host.rules
ruleglass analyze $f      # RG006: PostgreSQL (port 5432) is forwarded from any source
ruleglass trace $f --proto tcp --src 203.0.113.9 --dst 192.0.2.1 --dport 5432 --in eth0 --state NEW
                          # DROP, with a note that the nat rules were not followed
ruleglass connect $f --all-tables --local 192.0.2.1 --proto tcp --src 203.0.113.9 \
  --dst 192.0.2.1 --sport 50000 --dport 5432 --in eth0 --out docker0
                          # WORKS: every packet of the connection gets through.
```

## What the answers mean

`trace` returns **ACCEPT**, **DROP**, **REJECT** or **UNCERTAIN**. A match that cannot be evaluated offline (`-m limit`, `-m recent`, a set that changes at run time) or a packet field you did not give is treated as "maybe". Both branches are followed, and if they end differently the answer is `UNCERTAIN: could be ACCEPT or DROP`, with the rules and fields it depends on. A definite verdict means every branch agreed. A ruleset with too many open branches stops at a step budget and says so.

Logging, marking and accounting targets let the packet carry on. `NFQUEUE` hands it to a program on the host, so both `ACCEPT` and `DROP` are possible.

Unless you say otherwise, a packet traced through `INPUT` is taken to be addressed to the host and one traced through `FORWARD` to a single host elsewhere, and the output says when that mattered. This is what lets `-m addrtype --dst-type`, which `ufw` relies on, be answered. Use `--dst-type broadcast` or `--dst-type unknown` where the assumption is wrong.

## Following every table

By default `trace` and `diff` look at the filter chains only. With `--all-tables` the packet goes through `raw`, `mangle`, `nat` and `filter` chains in the order the kernel runs them, and ruleglass applies what they do: DNAT, SNAT, REDIRECT, MASQUERADE, firewall marks and `NOTRACK`. The output shows how the packet changed. Pass `--local ADDR` (repeatable) for the host's own addresses so that it can tell whether a rewritten packet is for the host or is forwarded.

```bash
ruleglass trace rules.v4 --all-tables --local 192.0.2.1 --proto tcp --dst 192.0.2.1 --dport 8080 --in eth0
```

ruleglass does not read the routing table. Name the outgoing interface with `--out` when rules depend on it.

## Whole connections

A first packet getting through does not mean the connection works. `connect` follows it both ways and works out the connection-tracking state of each packet itself:

| Protocol | Packets followed |
| --- | --- |
| TCP | SYN, SYN-ACK, ACK, data, data back |
| UDP | datagram, answer, next datagram |
| ICMP | echo request, echo reply, next request |

The result is `WORKS`, `BLOCKED` (with the packet that fails) or `UNCERTAIN`. It also catches connections where every packet is accepted but a reply ends up at the wrong address, for example when `NOTRACK` bypasses a translation on the way back. `--fail-on blocked` exits 1 unless every packet certainly gets through, which makes it usable as a check in a pipeline.

## nftables

Give any command the output of `nft -j list ruleset`. Base chains are followed by hook and priority, a drop in any of them is final, and named sets, anonymous sets, ranges and verdict maps are read. Expressions that are not understood count as "maybe", and objects that cannot be read are reported.

## Comparing two rulesets

`ruleglass diff OLD NEW` answers the review question for a firewall change. It traces representative packets through both rulesets and reports each difference as `NEWLY ALLOWED`, `NEWLY BLOCKED`, `CHANGED` (a different refusal, or with `--all-tables` a different translation) or `UNDETERMINED`.

```bash
ruleglass diff rules.old rules.new                        # INPUT chain, new connections
ruleglass diff rules.old rules.new --chain FORWARD --all-tables --local 192.0.2.1
ruleglass diff rules.old rules.new --states all --format json
ruleglass diff rules.v4 rules.json                        # iptables against its nftables translation
```

Probes are not random. They are placed in every cell that the two rulesets' own port ranges, networks, interface names and protocols create (each range's low end and the port after its high end, each network's first and one-past-last address, one interface and one protocol that no rule names), so a change in those fields does not fall between probes. Ports 1 to 65535 are covered.

## Static checks

| ID | Finding |
| --- | --- |
| RG001 | INPUT or FORWARD accepts whatever no rule matches |
| RG002 | Rule can never match, because an earlier one provably covers it |
| RG003 | Sensitive port (SSH, RDP, databases and so on) accepted from any source and interface |
| RG004 | Jump to a chain that does not exist |
| RG005 | Chain that nothing jumps to |
| RG006 | Port forward that sends a sensitive service on from any source and that the filter chains let through (or may) |
| RG007 | `ct state` compared with a plain list, which matches every packet or none |
| RG008 | nftables ruleset in which no filter chain is attached to a hook |
| RG010 | `raw`, `mangle` or `nat` rules exist and need `--all-tables` to be followed |

`RG000` reports a line that could not be read. `--format sarif` output works with GitHub code scanning.

RG007 is worth a note. `ct state != established,related` looks like "anything new or invalid", but nftables compares the packet's single state with both bits together, so it is true for every packet. The form that means what it says is `ct state != { established, related }`.

## How it was tested

Version 0.6.0 was compared with the Linux kernel on 2026-11-30 (kernel 6.18, iptables 1.8.10, nft 1.0.9) in throw-away network namespaces. Real TCP, UDP and ICMP traffic was sent, a definite verdict had to equal what the kernel did, and an `UNCERTAIN` one had to include it.

| What was compared | Agreed | Reported uncertain | Disagreed |
| --- | --- | --- | --- |
| Rules written by ufw, fail2ban and Shorewall, and saved rulesets from the iptables test suite (one made by firewalld); `INPUT` and `FORWARD` | 11,380 | 219 | 0 |
| Each filter rule in the iptables project's match tests, one at a time | 2,753 | 1,788 | 0 |
| Random multi-chain filter rulesets (849) | 22,728 | 2,365 | 0 |
| Random rulesets mixing in the matches from those tests (193) | 4,885 | 724 | 0 |
| Random native nftables rulesets, to the host (820) | 24,010 | 590 | 0 |
| Random native nftables rulesets, through the host (783) | 22,859 | 631 | 0 |
| Whole connections through all tables, iptables rules (591 rulesets) | 23,231 | 409 | 0 |
| The same with the rules translated to nftables (340 rulesets) | 13,324 | 276 | 0 |

Rule listings that iptables refused to load were skipped, and two rules with non-contiguous masks were not read. `RG003` was also checked against rule counters on 231 rulesets (1,848 connections, no mismatches). Earlier runs of the connection check found two wrong answers (a redirect that changes nothing reported as `BLOCKED`, and a reply that may skip connection tracking reported as `WORKS`). Both are fixed, covered by tests, and the table comes from runs made afterwards.

The same work turned up a problem outside ruleglass: `iptables-restore-translate` 1.8.10 (Ubuntu package 1.8.10-3ubuntu2) drops the negation from `-m conntrack ! --ctstate DNAT` and `SNAT`, so the translated rule means the opposite. This was confirmed with real connections in a network namespace. If you migrate such a rule, check the translation by hand.

Version 0.7.0 added checks that run on every push in GitHub Actions (Ubuntu 24.04, kernel 7.0.0-aws, iptables 1.8.10, nft 1.0.9), because the machine used for the table above has IPv6 switched off. In one run:

| What was compared | Result |
| --- | --- |
| Random filter rulesets with ICMP type matches, IPv4 (316 rulesets, 1,933 type probes) | 8,858 definite answers agreed, 552 uncertain ones included the kernel's answer, 0 disagreements |
| The same, IPv6 (312 rulesets, 1,693 type probes) | 8,757 agreed, 538 uncertain, 0 disagreements |
| ICMP errors that conntrack calls `RELATED`, IPv4 and IPv6 (iptables and nftables rules) | 0 disagreements |
| FTP passive transfer with and without the helper (11 rulesets) | 0 disagreements |
| Routing tables against `ip route get`, IPv4 and IPv6 (6,398 lookups, two random tables of 40) | 0 different; 2 multipath lookups were left undecided |
| Outgoing interface after DNAT (8 rulesets) | 0 disagreements |

To run the checks yourself (Linux, root; they work in their own namespaces and change nothing outside them):

```bash
sudo python3 tools/kernel_rules.py rules.v4            # your own filter rules against your kernel
sudo python3 tools/kernel_fuzz.py --seconds 300        # random filter rulesets
sudo python3 tools/conn_fuzz.py --seconds 300          # real connections through all tables (--nft for nftables)
sudo python3 tools/nft_fuzz.py --seconds 300           # random nftables rulesets (--forward for FORWARD)
sudo python3 tools/kernel_diff.py --open-services      # RG003 against the rules the kernel used
sudo python3 tools/kernel_related.py                   # ICMP errors and RELATED (--ipv6 for IPv6)
sudo python3 tools/kernel_ftp.py                       # FTP helper with a real passive transfer
sudo python3 tools/kernel_routes.py --tables 40        # --routes lookups against `ip route get` (--ipv6)
sudo python3 tools/kernel_reroute.py                   # outgoing interface after DNAT
```

## Limits

- The random-ruleset check also runs on Linux 6.8 (Ubuntu 22.04, iptables 1.8.7) and on arm64 (kernel 7.0). On 6.8 it found a few disagreements the other two do not show (2 of about 8,800 probes for IPv4 and 29 of about 8,800 for IPv6 in one run); all were a packet the kernel accepted and ruleglass dropped. The cause is not known, so those two steps do not fail the build on 6.8. The ICMP, FTP, routing and DNAT checks agree there.
- IPv6 was checked against a real kernel only on GitHub Actions (kernel 7.0, `ip6tables` and `nft`), not on the machine where the IPv4 runs were made. Sets that change at run time and IPv6 extension headers are not modelled.
- Routing is computed only from the `ip route` output you give with `--routes` (longest prefix, then lowest metric). Policy routing (`ip rule`), marks used for routing and per-interface source addresses are not read. A multipath route whose next hops leave on different interfaces gives an unknown outgoing interface. Without `--routes` you name the outgoing interface yourself, and without `--local` both the host and the forwarded path are followed. The address `REDIRECT` rewrites to is known only when exactly one `--local` address is given.
- Re-routing after NAT in `OUTPUT`, and connections from the host to itself over loopback, are not modelled.
- Connection tracking covers the packets `connect` follows. `RELATED` is modelled for ICMP errors (`--errors`) and for the FTP passive data connection (`--helper ftp`); other helpers (SIP, H.323, TFTP and so on) are not. There is no TCP state machine, and a TCP connection that is only partly tracked is reported as `UNCERTAIN`.
- RG006 needs the forwarding rule to name the port. RG003 reports ports named in rules, not a blanket accept. The list of sensitive ports is a judgement call.
- When an iptables ruleset is compared with its nftables translation, some probes come out `UNDETERMINED`: two matches that cannot be evaluated are recognised as the same only by their rule text, which differs between the formats.
- In nftables input, sets that change at run time are unknown, the order of two chains with the same hook and priority is undefined (reported as uncertain when it matters), and `arp`, `bridge` and `netdev` tables are ignored. `nft` leaves some implied tests out of its listing. The listing of rules created through `iptables-nft` lacks their options, so export those with `iptables-save`.
- A non-contiguous mask such as `10.0.12.0/255.0.255.0` is not read; the rule counts as "maybe".
- `iptables -S` input is read as the filter table.
- This is a review aid. Test a change on the real system before relying on it.

## Still to do

- Conntrack helpers other than FTP.
- `ip rule` policy routing.

## Development

```bash
python -m unittest discover -s tests
```

There are 177 tests. Design notes are in [docs/RESEARCH.md](docs/RESEARCH.md).

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
