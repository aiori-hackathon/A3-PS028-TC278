"""Numbers behind the wifi-real-v2 prediction (docs/findings/wifi_real_v2.md), from data that already exist. Read-only.

    .venv/bin/python src/analysis/wifi_real_v2_predict.py            # the prediction's inputs and results
    .venv/bin/python src/analysis/wifi_real_v2_predict.py --order    # the campaign's fixed run order

Inputs: the v1 diagnostic pilot's pings with netem at 10 ms each way (captures of 12 Dec 2026, all 0.1 s and
0.2 s tests) and the inter-family attempt delays of wifi-sim's S1 and S2 runs. No wifi-real-v2 data.

Win rate in a near-crossover cell (IPv6 RTT N, client c), exact over all combinations, one pilot round at a time
and then averaged over the three rounds:

    P(IPv6 wins) = P(N + x6 < A + 20 + x4)

A is an attempt delay of client c; x6 and x4 are what single IPv6 and IPv4 pings of the same round took beyond
20 ms. Variants, reported next to it and never instead of it:
  ordered   only the uplink and the server side (netem included) of each ping: assumes that frames to the station
            are delivered in the order in which they left hl-rap;
  phi       the committed jitter model, Phi((T - mu) / sigma), with T = A + 20 + x4 (medians) and IPv6's sigma;
  phi2      the same with sigma = sqrt(sigma4^2 + sigma6^2).

Cell medians are simulated (fixed seed): per block one round is drawn, then one ping per run from that round.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import random
import statistics
import sys
from bisect import bisect_left
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[2]
CLIENTS = ("curl", "chromium")
SCENARIOS = ("C0", "S1", "S2", "S3", "S4", "S5", "S6")
BLOCKS, PAIRS = 20, 100
CROSSOVER = {"curl": ("Gv6d200", 220), "chromium": ("Gv6d300", 320)}


def block_order(block: int) -> list[tuple[str, str]]:
    """The 14 runs of one block, in order. Fixed by the block number only."""
    runs = [(c, s) for s in SCENARIOS for c in CLIENTS]
    random.Random(f"wifi-real-v2 block {block}").shuffle(runs)
    return runs


def pair_order(pair: int) -> list[str]:
    """Which client runs first in one crossover pair."""
    clients = list(CLIENTS)
    random.Random(f"wifi-real-v2 pair {pair}").shuffle(clients)
    return clients


def win_fraction(delays, x6, x4, rtt_ms: float) -> float:
    """Share of all (attempt delay, IPv6 ping, IPv4 ping) combinations in which IPv6 completes first."""
    v6 = sorted(x6)
    return statistics.fmean(bisect_left(v6, a + 20 + y - rtt_ms) / len(v6) for a in delays for y in x4)


def phi(t: float, mu: float, sigma: float) -> float:
    return statistics.NormalDist().cdf((t - mu) / sigma)


def simulate_cells(extra: dict, delays: dict, blocks: int, draws: int, seed: int = 20261213) -> dict[str, list[float]]:
    """Medians and penalties of a campaign of `blocks` blocks, `draws` times."""
    rng, rounds, out = random.Random(seed), sorted(extra), {}
    for _ in range(draws):
        rs = [rng.choice(rounds) for _ in range(blocks)]
        med = {"C0": statistics.median(20 + rng.choice(extra[r]["v6"]) for r in rs),
               "S3": statistics.median(170 + rng.choice(extra[r]["v6"]) for r in rs),
               "S4/S5/S6": statistics.median(20 + rng.choice(extra[r]["v6"]) for r in rs)}
        for c in CLIENTS:
            med[f"S1/S2 {c}"] = statistics.median(rng.choice(delays[c]) + 20 + rng.choice(extra[r]["v4"]) for r in rs)
        for k, v in med.items():
            out.setdefault(f"median {k}", []).append(v)
            if k != "C0":
                out.setdefault(f"penalty {k}", []).append(v - med["C0"])
    return out


def _diag():
    path = REPO / "src" / "lab" / "diag" / "diag_summary.py"
    spec = importlib.util.spec_from_file_location("diag_summary", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_inputs() -> tuple[dict, dict, dict]:
    ds, extra, ordered = _diag(), {}, {}
    for r, ls in ds.read_diag(ds.DIAG):
        if r["test"] == "netem10/10" and r["interval"] in ("0.1", "0.2"):
            for store, part in ((extra, lambda x: x["uplink"] + x["server"] + x["downlink"] - 20),
                                (ordered, lambda x: x["uplink"] + x["server"] - 20)):
                store.setdefault(r["round"], {}).setdefault(r["family"], []).extend(part(x) for x in ls)
    delays: dict[str, list[float]] = {c: [] for c in CLIENTS}
    for path in sorted((REPO / "data" / "generated" / "runs").glob("*_S[12]_*.json")):
        rec = json.loads(path.read_text())
        if rec["environment"].get("session_id") in ds.WIFI_SIM:
            client = "chromium" if "chromium" in path.name else "curl"
            delays[client].append(rec["metrics"]["inter_family_attempt_delay_ms"]["value"])
    return extra, ordered, delays


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--order", action="store_true")
    if ap.parse_args(argv).order:
        for b in range(1, BLOCKS + 1):
            print(f"| {b} | " + ", ".join(f"{s} {c}" for c, s in block_order(b)) + " |")
        print("crossover pairs with chromium first:",
              " ".join(str(p) for p in range(1, PAIRS + 1) if pair_order(p)[0] == "chromium"))
        return 0
    extra, ordered, delays = load_inputs()
    for r, fam in extra.items():
        print(f"round {r}: " + "  ".join(f"{f} n={len(v)} median {statistics.median(v):.2f} sd {statistics.pstdev(v):.2f}"
                                         for f, v in sorted(fam.items())))
    for c in CLIENTS:
        cell, rtt = CROSSOVER[c]
        a = delays[c]
        rows = {n: [win_fraction(a, s[r]["v6"], s[r]["v4"], rtt) for r in extra]
                for n, s in (("pilot RTT spread", extra), ("ordered", ordered))}
        t = statistics.median(a) + 20 + statistics.fmean(statistics.median(extra[r]["v4"]) for r in extra)
        mu = rtt + statistics.fmean(statistics.median(extra[r]["v6"]) for r in extra)
        s6, s4 = (statistics.fmean(statistics.pstdev(extra[r][f]) for r in extra) for f in ("v6", "v4"))
        print(f"\n{c} {cell}: attempt delay n={len(a)} median {statistics.median(a):.3f}; T {t:.2f} mu {mu:.2f} "
              f"sigma6 {s6:.2f} sigma4 {s4:.2f}")
        for n, v in rows.items():
            print(f"  {n:<17} {statistics.fmean(v):.3f}   per pilot round {[round(x, 3) for x in v]}")
        print(f"  phi {phi(t, mu, s6):.3f}   phi2 {phi(t, mu, math.hypot(s4, s6)):.3f}")
    print(f"\nsimulated {BLOCKS}-block campaign, ms: 2.5 %, median, 97.5 %")
    for k, v in simulate_cells(extra, delays, BLOCKS, 10000).items():
        v.sort()
        print(f"  {k:<24} {v[250]:8.2f} {v[5000]:8.2f} {v[9750]:8.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
