#!/usr/bin/env python3
"""Every number in "Diagnostic pilot result (13 Dec 2026)" (docs/findings/wifi_real.md), recomputed. Read-only.

    .venv/bin/python src/lab/diag/diag_summary.py [DIAG_DIR] [--isoref-logs DIR]

DIAG_DIR is one captures/diag/<UTC>_PILOT_wifi_real_diag/ (default: the 12 Dec 2026 run). It prints:
  1. the per-round medians from diag.log and measures (a) and (b) (Client log);
  2. per test, each packet's time per leg from the three captures, and the pooled netem lateness of
     measure (c) (Packet-level (pcap)): uplink = hl-rsta to hl-rap, downlink = hl-rap to hl-rsta, netem up =
     hl-rap (in) to hl-ifbr (out), netem down = hl-ifbr (request out) to hl-rap (reply out), which includes
     the kernel's echo reply time (or, for the UDP tests, the server's hold);
  3. the 50-ping isolation references of wifi-sim's 14 sessions and of the three wifi-real attempts of
     12 Dec 2026 (Client log).
The captures and logs are gitignored, so this needs the machine that holds them. tcpdump reads the pcaps; no root.
"""

from __future__ import annotations

import argparse
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DIAG = REPO / "captures" / "diag" / "20261212T182318Z_PILOT_wifi_real_diag"
LOGS = REPO / "data" / "generated" / "lab"
IFACES = ("hl-rsta", "hl-rap", "hl-ifbr")
UDP_PORT = "45999"
WIFI_SIM = ("20261206T074553Z", "20261206T075034Z", "20261206T075531Z", "20261206T080237Z", "20261206T081002Z",
            "20261206T081638Z", "20261206T082333Z", "20261206T083000Z", "20261206T083644Z", "20261206T084344Z",
            "20261206T085100Z", "20261206T085732Z", "20261206T090421Z", "20261206T090904Z")
WIFI_REAL = ("20261212T152717Z_wifi_pilot", "20261212T153134Z_session", "20261212T153544Z_session")
ARM = re.compile(r"ARM (\S+?)(?:\(.*?\))? (v[46]) int=(\S+) .*?median(?:_ms)?=(\S+)")
ICMP = re.compile(r"(\S+) (IP6?) .*echo (request|reply), id (\d+), seq (\d+)")
UDP = re.compile(r"(\S+) IP \S+?\.(\d+) > \S+?\.(\d+): UDP")


def percentile(values, p: float) -> float:
    """The value at 0-based index int(p * n) of the sorted values, as used for the published figures. This is at
    most one rank above the nearest-rank percentile that hlr_ping_summary (wifi_real.sh) prints."""
    v = sorted(values)
    return v[min(len(v) - 1, int(p * len(v)))]


def arms(log_text: str) -> list[dict]:
    """The log's tests in order: round (1-3, or None for the tests without a qdisc), test, family, interval, median."""
    rnd, out = None, []
    for line in log_text.splitlines():
        if line.startswith("== round"):
            rnd = int(line.split()[2])
        elif line.startswith("== no qdisc"):
            rnd = None
        elif m := ARM.match(line):
            out.append({"round": rnd, "test": m[1], "family": m[2], "interval": m[3], "median": float(m[4])})
    return out


def measures(rows: list[dict]) -> dict[str, list[float]]:
    """Measures (a) and (b) of the committed rule, per round."""
    g = {(r["round"], r["test"], r["family"], r["interval"]): r["median"] for r in rows}
    return {"a": [round(g[n, "netem0/0", "v4", "0.2"] - g[n, "netem0/0", "v4", "0.02"], 3) for n in (1, 2, 3)],
            "b": [round(g[n, "hold20", "v4", "0.1"] - g[n, "hold0", "v4", "0.1"] - 20, 3) for n in (1, 2, 3)]}


def flows(texts: dict[str, str]) -> list[dict]:
    """Per test in the order of its first packet: {(iface, 'request'|'reply', seq): time in s}."""
    found: dict[tuple, dict] = {}
    for iface in IFACES:
        count: Counter = Counter()
        for line in texts[iface].splitlines():
            if m := ICMP.match(line):
                key, kind, seq = (m[2], m[4]), m[3], int(m[5])
            elif m := UDP.match(line):
                kind = "request" if m[3] == UDP_PORT else "reply"
                key = ("UDP", m[2] if kind == "request" else m[3])
                count[key, kind] += 1
                seq = count[key, kind]
            else:
                continue
            found.setdefault(key, {})[iface, kind, seq] = float(m[1])
    return list(found.values())


def legs(flow: dict) -> list[dict]:
    """Per answered packet, ms on each leg; netem_up/netem_down are None when hl-ifbr never saw it."""
    out = []
    for seq in sorted({s for _, _, s in flow}):
        sta_out, ap_in, ifb = (flow.get((i, "request", seq)) for i in IFACES)
        ap_out, sta_in = flow.get(("hl-rap", "reply", seq)), flow.get(("hl-rsta", "reply", seq))
        if None in (sta_out, ap_in, ap_out, sta_in):
            continue
        out.append({"uplink": 1e3 * (ap_in - sta_out), "downlink": 1e3 * (sta_in - ap_out),
                    "server": 1e3 * (ap_out - ap_in),
                    "netem_up": None if ifb is None else 1e3 * (ifb - ap_in),
                    "netem_down": None if ifb is None else 1e3 * (ap_out - ifb)})
    return out


def read_diag(diag: Path) -> list[tuple[dict, list[dict]]]:
    """(test, legs per packet) for every test of one diagnostic run."""
    texts = {i: subprocess.run(["tcpdump", "-nn", "-tt", "-r", str(diag / f"{i}.pcap")], capture_output=True,
                               text=True, check=True).stdout for i in IFACES}
    rows, fl = arms((diag / "diag.log").read_text()), flows(texts)
    if len(rows) != len(fl):
        raise ValueError(f"{len(rows)} tests in diag.log but {len(fl)} flows in the captures")
    return [(r, legs(f)) for r, f in zip(rows, fl)]


def isorefs(text: str) -> list[dict]:
    """The last ISOREF line of each family in one log."""
    last = {}
    for m in re.finditer(r"ISOREF (v[46]) (median_ms=.*)", text):
        last[m[1]] = {k: float(v) for k, v in re.findall(r"(median_ms|min_ms|max_ms)=([\d.]+)", m[2])}
    return list(last.values())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("diag", nargs="?", type=Path, default=DIAG)
    ap.add_argument("--isoref-logs", type=Path, default=LOGS)
    a = ap.parse_args(argv)
    data = read_diag(a.diag)
    rows = [r for r, _ in data]

    print("== medians per round, ms [Client log]")
    for k in dict.fromkeys((r["test"], r["family"], r["interval"]) for r in rows if r["round"]):
        v = [r["median"] for r in rows if r["round"] and (r["test"], r["family"], r["interval"]) == k]
        print(f"{k[0]:<11} {k[1]} {k[2]:>4} s  {'  '.join(f'{x:7.3f}' for x in v)}   range {max(v) - min(v):.3f}")
    for r in rows:
        if r["round"] is None:
            print(f"{r['test']:<14} {r['family']} {r['interval']:>4} s  {r['median']:.3f}")
    for name, v in measures(rows).items():
        print(f"measure ({name}) per round {v}  median {statistics.median(v):.3f}")

    print("\n== ms per leg: median / p95 [Packet-level (pcap)]")
    late = defaultdict(list)
    for r, ls in data:
        cols = [f"{leg} " + (f"{statistics.median(v):.3f}/{percentile(v, .95):.3f}" if v else "-")
                for leg in ("uplink", "server", "downlink", "netem_up", "netem_down")
                for v in [[x[leg] for x in ls if x[leg] is not None]]]
        print(f"{r['round'] or '-'} {r['test']:<14} {r['family']} {r['interval']:>4} n={len(ls)}  " + "  ".join(cols))
        if (r["test"], r["family"], r["interval"]) == ("netem10/10", "v4", "0.1"):
            for leg in ("netem_up", "netem_down"):
                late[leg] += [x[leg] - 10 for x in ls]
    for leg, v in late.items():
        print(f"measure (c) {leg}: {len(v)} packets, late by median {statistics.median(v):.3f}, "
              f"p95 {percentile(v, .95):.3f}, max {max(v):.3f}")

    print("\n== 50-ping isolation references, ms [Client log]")
    for name, files in (("wifi-sim", [f"{s}_session" for s in WIFI_SIM]), ("wifi-real", WIFI_REAL)):
        refs = [x for f in files for x in isorefs((a.isoref_logs / f"{f}.log").read_text())]
        for label, v in (("median - 20", [x["median_ms"] - 20 for x in refs]),
                         ("max - min", [x["max_ms"] - x["min_ms"] for x in refs])):
            print(f"{name:<9} {label:<11} n={len(v)}  min {min(v):.2f}  median {statistics.median(v):.2f}  max {max(v):.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
