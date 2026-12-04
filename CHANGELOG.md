# Changelog

## 0.7.1 — 2026-12
- The kernel checks now also run on Ubuntu 22.04 (Linux 6.8) and on arm64. They found two problems in the test tools, both fixed: older iproute2 could not create the veth pairs when the name `eth0` already existed on the host, and older conntrack-tools flushed only IPv4 connection tracking. On Linux 6.8 the random-ruleset check still shows a few disagreements that are not explained (see the README).

## 0.7.0 — 2026-12
- ICMP types and codes are matched (`--icmp-type echo-request`, `3/3` or a number), for iptables (`--icmp-type`, and `--icmpv6-type` in ip6tables) and nftables (`icmp type`, `icmpv6 type`), with the names each tool accepts.
- `connect --errors` follows the ICMP error a closed UDP port sends back and applies `RELATED`; ICMP errors from connection tracking are checked for IPv4 and IPv6.
- `connect --helper ftp [--data-port N]` follows the passive data connection, including `CT --helper` rules in `raw` and the case where a `NOTRACK` rule comes first.
- `--routes FILE` takes `ip route` or `ip -j route` output (add `table local` for local addresses), so the outgoing interface after NAT no longer has to be named. Longest prefix wins, then the lowest metric; blackhole, unreachable and prohibit routes are understood, and a multipath route that splits over interfaces is reported as unknown. A `default` route with no gateway takes the family of the rest of the table.
- IPv6: `addrtype` is evaluated with IPv6 rules, and ICMPv6 types are named as the tools name them.
- New kernel checks in `tools/` (`kernel_related.py`, `kernel_ftp.py`, `kernel_routes.py`, `kernel_reroute.py`, and `--ipv6` for `kernel_fuzz.py`), run on every push in GitHub Actions.
- 50 new tests (177 total).

## 0.6.0 — 2026-11
- Reads nftables rulesets (`nft -j list ruleset`).
- `--all-tables` follows `raw`, `mangle`, `nat` and `filter` chains in kernel order and applies NAT, marks and `NOTRACK`; `--local` names the host's addresses. Works with `trace`, `connect` and `diff`.
- New `connect` command: follows a TCP, UDP or ICMP connection in both directions, deriving connection state, and reports where it breaks.
- New checks: `RG006` (sensitive service forwarded from any source), `RG007` (`ct state` compared with a plain list), `RG008` (no filter chain hooked). `RG002`, `RG004` and `RG005` now cover all tables.
- `--tcp-flags` and `--mark` describe the packet further.
- `diff` can report a changed translation, and can compare an iptables ruleset with its nftables translation.
- Reviews that relied on 0.5.0 output should be rerun: NAT targets now end their chain, and new findings can appear on unchanged rules.
- `tools/conn_fuzz.py` and `tools/nft_fuzz.py` check these against the kernel.
- 37 new tests (127 total).

## 0.5.0 — 2026-11
Found by comparing with a live kernel on rules written by ufw, Shorewall, fail2ban and the iptables test suite.

- Fixed: `diff` reported "no difference" when a probe was `UNCERTAIN` in both rulesets for different rules, which could hide a change that opens a port. It is now `UNDETERMINED`.
- Fixed: `MARK`, `CONNMARK`, `AUDIT`, `SET`, `TCPMSS`, `TEE` and other pass-through targets ended a trace as uncertain. `NFQUEUE` now answers "`ACCEPT` or `DROP`".
- `-m addrtype --dst-type` is evaluated, with a stated assumption about the destination and a `--dst-type` option. On a stock `ufw` ruleset most ports were `UNCERTAIN` before. Review any pipeline that relied on that.
- `--fail-on any` and `--fail-on opened` see the results above, so their outcome can change.
- `tools/kernel_rules.py` checks your own rule files against your kernel; `tools/kernel_fuzz.py` does it with random rulesets.
- An unused empty chain is no longer described as having rules that never run.
- Piping the output into a command that stops reading early, such as `head`, ended in a Python traceback. On Linux and macOS it now exits quietly with status 141.
- An empty dump (what `iptables-save` leaves when it fails or when no table is loaded) now says so and suggests `iptables -S`.
- Packaging uses the current licence format (building from source needs setuptools 77 or newer). Tests now also run on Python 3.14.
- 12 new tests (90 total).

## 0.4.0 — 2026-11
- `RG003` follows `-j` and `-g` into user chains, so open ports in `ufw` style rulesets are reported. Earlier versions looked at `INPUT` and `FORWARD` rules only.
- `RG003` no longer reports a rule that an earlier rule certainly hides from outside addresses.
- Reads `iptables -S` output, with or without `-v`.
- New kernel check for `RG003` (`tools/kernel_diff.py --open-services`) and fixtures written by `ufw`.
- 18 new tests (78 total).

## 0.3.2 — 2026-11
Fixes from a review of 0.3.1:

- `RG003` now reports an open sensitive port when the rule says `-s 0.0.0.0/0` or `-s ::/0`.
- `RG003` follows the protocol: a UDP rule is no longer reported as an open TCP service (RDP and Memcached are still reported over UDP).
- `diff` on IPv6 rulesets samples IPv6 addresses only; it listed an IPv4 source before.
- 7 new tests (60 total).

## 0.3.1 — 2026-11
Correctness fixes. Several inputs gave a confident wrong answer in 0.3.0.
- Rules with the `[packets:bytes]` prefix from `iptables-save -c` are now read; before, they were dropped and the trace answered from the chain policy.
- A rule that cannot be parsed stays in place as an uncertain match, and the trace and diff say so, instead of being skipped.
- `!` no longer carries over from an unrecognised option to the next condition; `-I` rules go where iptables would put them; `--ctstate DNAT/SNAT` is treated as unknown.
- `diff` now probes protocols no rule names, the address block below every mentioned network, and interfaces that match a wildcard but not an exact name. It shows port ranges (not only the first port), source ports and state.
- Traces: logging rules no longer multiply branches; very large and heavily uncertain rulesets no longer crash with a recursion error or stop early.
- RG003 no longer reports rules that cannot match new connections.
- `tools/kernel_diff.py` accepts connections, so long runs no longer report false mismatches when a listen backlog fills.
- 14 new tests (53 total).

## 0.3.0 — 2026-11
- New `ruleglass diff OLD NEW`: reports what a ruleset change newly allows, newly blocks, changes, or leaves undetermined, using probes placed at every range, network and interface boundary the rulesets mention. `--fail-on opened|any` gates CI; text and JSON output.
- 11 new tests (39 total), including a brute-force check that the probe set represents every packet of a small domain, validated by mutation.
- Reported tool version now matches the package (it previously said 0.1.0).

## 0.2.0 — 2026-10
Added `analyze --format sarif`, so findings can go straight into GitHub code scanning or another SARIF viewer.

## 0.1.0 — 2026-10
Initial release. See the README for features and limits.
