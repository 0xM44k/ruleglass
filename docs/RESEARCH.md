# Research record (2026-10-26)

Method: web search plus fetches. Search result pages gave titles only.

## Observed

- [kinkie/iptsim](https://github.com/kinkie/iptsim) (fetched): a Python tool that ingests `iptables-save` output and traces which rules a packet would traverse; GPL-3.0; the page gave no feature list, usage or stated limitations, so I cannot compare features. It says it was inspired by iptables-simulate from INQNET GmbH (I did not read that).
- Search also surfaced a web "firewall rule logic simulator" page; I did not open it.
- Because I read so little of the existing tools, ruleglass makes **no claim to be better or first**. Its design choices are the things I could reason about independently.

## Design choices

- **Three-valued matching.** Real rulesets contain matches an offline tool cannot evaluate (`-m limit`, `-m recent`, `-m set`, `-m owner`, ...) and traces often omit fields (such as the input interface). Rather than guess, a rule whose result depends on something unknown is "maybe", both branches are explored, and the answer is `UNCERTAIN: could be ACCEPT or DROP` with the exact rules and missing fields it depends on. A definite verdict means every branch agreed.
- **Static findings only where sound.** Shadowed-rule detection (a later rule that can never match) fires only when the earlier rule is terminal, has no negations or unknown matches, and set containment on addresses, port ranges, interface and state is provable. It makes no claim otherwise.
- **Filter chains by default, every table on request.** NAT, mangle and raw can change a packet before filtering. Without `--all-tables` ruleglass says so whenever those tables contain rules; with it, they are followed in the kernel's hook order and the rewritten packet is what later chains see. Routing is not computed: where it matters, the caller names the interface and the host's addresses.
- **Connections, not only first packets.** `connect` derives the conntrack state of each later packet from what happened to the earlier ones, and reverses the address translation for replies. Cases it cannot decide (partly tracked TCP, translation that depends on unknown matches) are reported as uncertain.
- **One packet model for two formats.** `nft -j list ruleset` is converted into the same chains and conditions as `iptables-save`. Anything without an equivalent becomes an unknown match, never a guess.

## Validated against the real kernel (limited)

`tools/kernel_diff.py` loads random rulesets into a throw-away network namespace (iptables v1.8.10, nf_tables backend, run as root in a cloud container), makes real TCP connections over loopback, and compares connect success / timeout / refusal with ruleglass's trace. It parses the kernel's **own** `iptables-save` output, so it also tests the parser against real formatting. Result on 2026-10-26: **1,184 probes across seeds 1–4, 0 disagreements** (all verdicts definite; no uncertain cases occurred).

What that covers: INPUT chain, new TCP connections over `lo`, source/destination addresses and networks (including negation), destination ports (single, range, multiport, negated), `-i lo`/`l+`/`! -i lo`, protocol, user chains, `RETURN`, `-g`, `LOG`, ACCEPT/DROP/REJECT, ACCEPT and DROP policies. What it does **not** cover: FORWARD/OUTPUT, IPv6, other interfaces, source ports, connection states other than NEW, `-m limit` or any other unsupported match, UDP/ICMP, NAT interplay.

## Re-run on 2026-11-27

The harness listened with a small backlog and never accepted connections, so longer runs filled the queue and recorded real ACCEPTs as DROP (57 false mismatches at seed 11, 120 rulesets). It now accepts and closes each connection. With that fix, seeds 1, 3, 11 and 21 at 120 rulesets each gave 2,960 definite verdicts, 0 disagreements, within the same coverage as above.

## Checks added for 0.4.0

Run as root in a throw-away network namespace in a cloud container, iptables v1.8.10 (nf_tables).

- RG003 against the kernel: seeds 1 (150 rulesets) and 2 to 4 (250 each), 832 loadable rulesets and 6,656 loopback connections. Rule counters showed which rules accepted each connection; the analyser and the kernel named the same open rules and ports in every ruleset (362 findings). Covered: nested user chains, `-j`, `-g`, `RETURN`, `DROP`, `LOG`, source networks with negation, `-i lo`, single, range, list and negated ports. Not covered: IPv6, UDP, FORWARD, unsupported matches.
- `iptables -S` and `iptables -S -v` parsed to the same rules and findings as `iptables-save` for 478 listings.
- A ruleset created by ufw 0.36.2 (`tests/fixtures`): the open ports allowed with `ufw allow` and `ufw limit` are reported, a port limited to `10.0.0.0/8` is not.

## Checks added for 0.6.0

Run as root in throw-away network namespaces, kernel 6.18, iptables 1.8.10 (nf_tables), nft 1.0.9. The numbers are in the README.

- `tools/conn_fuzz.py`: a client, the host under test and a server behind it; random `raw`, `mangle`, `nat` and `filter` rules; real TCP, UDP and ICMP connections from the client and from the host itself. Echo servers report which address answered and which source they saw, so a translation that sends a reply astray counts as a failure.
- Deliberately breaking six behaviours in the tracer (one at a time) made the fuzzer report disagreements each time, so it does detect that class of fault.
- Faults this found and that are now fixed: an `nft` negation read as a positive match; replies of untracked or untranslated connections being rewritten by NAT rules; a translation that changes nothing being recorded as DNAT.
- `tools/nft_fuzz.py`: random native nftables rulesets, compared packet by packet.
- Rule listings made with `iptables-restore-translate` were compared with their originals. This showed that version 1.8.10 (Ubuntu 1.8.10-3ubuntu2) drops the negation in `-m conntrack ! --ctstate DNAT` and `SNAT`; confirmed with real connections. Not checked against newer upstream versions.

## Not verified

- Rulesets from production servers, Docker or Kubernetes hosts were not tested; the README lists what was.
- IPv6 packets: the test kernel had no IPv6 support.
- nftables text syntax is not read; use `nft -j list ruleset`. `arp`, `bridge` and `netdev` tables are ignored.
- `RELATED` connections, conntrack helpers, ICMP types and routing decisions are not modelled.
- The sensitive-port list and severities are my judgement.
