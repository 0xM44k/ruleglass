"""Compare ruleglass with the kernel on your own rule files (or any others), using real packets.

    sudo python3 tools/kernel_rules.py rules.v4 [more files...] [--report out.json]

Each file's filter table is loaded into a throw-away namespace, for packets to the host (INPUT) and through it
(FORWARD), once per interface name the file mentions. A rule accepting established traffic is put first, and
OUTPUT is left open for INPUT tests, so that replies get back. Exit status 1 if any verdict disagrees.
"""
import argparse, collections, json, os, random, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)
from ruleglass.parse import parse
from ruleglass.trace import Packet, trace
import kernel_lab as lab_


def filter_table(text):
    m = re.search(r"^\*filter\n.*?^COMMIT", text, re.M | re.S)
    return re.sub(r"^\[\d+:\d+\] ", "", m.group(0), flags=re.M) + "\n" if m else None


def prepare(text, chain):
    """Keep replies flowing: accept established traffic first, and (for INPUT tests) leave OUTPUT open."""
    lines = text.splitlines()
    if chain == "INPUT":
        lines = [re.sub(r"^:OUTPUT \S+", ":OUTPUT ACCEPT", l) for l in lines if not l.startswith("-A OUTPUT ")]
    at = next(i for i, l in enumerate(lines) if l.startswith(("-A", "-I", "COMMIT")))
    lines.insert(at, f"-A {chain} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
    return "\n".join(lines) + "\n"


ap = argparse.ArgumentParser(); ap.add_argument("files", nargs="+"); ap.add_argument("--report"); ap.add_argument("--rounds", type=int, default=6); ap.add_argument("--seed", type=int, default=11)
args = ap.parse_args()
rng = random.Random(args.seed)
total, report = collections.Counter(), []
for path in args.files:
    name = os.path.basename(path)
    raw = open(path).read()
    table = filter_table(raw)
    row = collections.Counter()
    if table is None:
        print(name, "has no *filter table in iptables-save format; skipped"); continue
    ifaces = ["eth0"] + sorted({i for i in re.findall(r"-i ([\w.-]+)", table or "") if i not in ("lo", "eth0", "eth1")})[:4]
    for chain in ("INPUT", "FORWARD"):
        for dev in ifaces:
            lab = lab_.Lab(hdev=dev, forward=chain == "FORWARD")
            try:
                saved = lab.load(prepare(table, chain), 4)
                if saved is None:
                    row["refused by this kernel"] += 1
                    continue
                parsed = parse(saved)
                for _ in range(args.rounds):
                    lab.load(prepare(table, chain), 4)
                    for probe, kernel, res in lab_.compare(lab, parsed, trace, Packet, saved, 4, rng, 60, chain):
                        if kernel.startswith("ERROR"):
                            row["probe error"] += 1; continue
                        definite = res["verdict"] != "UNCERTAIN"
                        ok = kernel == res["verdict"] if definite else kernel in res["possible"]
                        row[f"{chain} {'definite' if definite else 'uncertain'} {'agree' if ok else 'WRONG'}"] += 1
                        if not ok:
                            report.append({"file": name, "chain": chain, "iface": dev, "probe": probe, "kernel": kernel, "ruleglass": res["verdict"], "path": res["outcomes"][:2]})
            finally:
                lab.close()
    print(name, dict(row), flush=True)
    total.update(row)
print("TOTAL", dict(total))
if args.report:
    with open(args.report, "w") as fh:
        json.dump(report, fh, indent=1)
for r in report[:5]:
    print(json.dumps(r)[:700])
sys.exit(1 if report or not total else 0)
