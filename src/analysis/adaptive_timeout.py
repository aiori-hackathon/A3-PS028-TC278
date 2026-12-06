"""Adaptive Happy Eyeballs timeout policies for curl, scored offline on runs already measured.

    .venv/bin/python src/analysis/adaptive_timeout.py             # score, print, write the data file and figures
    .venv/bin/python src/analysis/adaptive_timeout.py --check     # recompute and compare with the data file
    .venv/bin/python src/analysis/adaptive_timeout.py --data-only
    .venv/bin/python src/analysis/adaptive_timeout.py --from-data # re-render the figures from the data file only

Scoring takes about 15 minutes on 16 cores (the bootstrap rescoring dominates); --check takes as long.

The design is fixed in docs/findings/adaptive_timeout_preregistration.md, which was committed before this code
existed. That file is the specification; this module implements it and changes none of it.

- Every scored slot is a measured run of dataset he-sweep (curl@heN, N in GRID): its TCP setup time, winning
  family and SYN count are Packet-level (pcap). Nothing is interpolated between timeouts. A wait that is not on
  the grid is snapped up to the next measured value.
- Every number computed over sequences is Derived (pcap − lab RTT); the oracle is the existing per-run metric
  (winning family's lab RTT), unchanged.
- Policies see only outcomes of earlier connections in the same sequence (Observation). The condition of a slot
  and the run drawn for it never reach a policy.
- A policy or family that needs a cell he-sweep lacks (IPv4-first order, condition S4) is reported "unscored",
  never filled in.

Writes docs/figures/adaptive_timeout_data.json, docs/figures/fig6_adaptive_timeout_full.{svg,png} and
docs/figures/slides/slide_adaptive_timeout.{svg,png}. Curl only. Nothing here says what any client implements.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "docs" / "figures"
DATA_FILE = "adaptive_timeout_data.json"
REPORT_NAME = "fig6_adaptive_timeout_full"
SLIDE_NAME = "slide_adaptive_timeout"
DATASET = "he-sweep"

GRID = (50, 100, 150, 200, 250, 300, 400, 500)   # measured curl@heN timeouts (ms)
RFC_MIN = 100            # RFC 8305 s5 / HEv3 -06 s6 recommended Minimum Connection Attempt Delay
DEFAULT = 200            # curl's documented default (curl@he200)
V6_FIRST, V4_FIRST = "v6-first", "v4-first"
SLOTS = 60
SEEDS = range(1000, 2000)
BOOT_REPS, BOOT_SEED, BOOT_SEEDS = 200, 20261206, range(1000, 1200)
UNDEFINED_BELOW_MS = 1.0   # |gap denominator| below this: the share is "undefined"

FAMILIES = {
    "A": [("C0", 20), ("S1", 20), ("C0", 20)],
    "B": [("C0", 20), ("S3", 20), ("C0", 20)],
    "C": [("S1", 20), ("S3", 20), ("C0", 20)],
    "D": {"markov": ("C0", "S1", "S3"), "dwell": 10},
    "E": {"markov": ("C0", "S1", "S3"), "dwell": 3},
    "F": [("C0", 20), ("S1", 10), ("S4", 10), ("C0", 20)],
}
FAMILY_NOTE = {"A": "IPv6 outage and recovery", "B": "IPv6 slower but working",
               "C": "broken IPv6 recovers through a slow phase", "D": "Markov, mean dwell 10",
               "E": "Markov, mean dwell 3", "F": "IPv4 outage while a policy may be IPv4-first"}


# --- measured cells ----------------------------------------------------------------------------

@dataclass(frozen=True)
class Outcome:
    """One measured run, as a slot sees it. All fields come from the pcap except oracle_ms (derived)."""
    run_id: str
    setup_ms: float
    winner: str          # "v4" or "v6"
    v6_lost: bool        # an IPv6 attempt is in the pcap and IPv4 won
    syns: int            # SYNs on both families, retransmissions included
    oracle_ms: float | None


Cells = dict  # (condition, order, wait_ms) -> list[Outcome] in repetition order


class MissingCell(LookupError):
    """A policy reached a (condition, order, wait) that no dataset measured."""


def outcome_of(run) -> Outcome:
    fams = [a["family"] for a in run.attempts]
    return Outcome(run_id=run.run_id, setup_ms=run.setup_ms, winner=run.winner,
                   v6_lost=run.winner == "v4" and "v6" in fams,
                   syns=sum(1 + int(a.get("syn_retransmits") or 0) for a in run.attempts),
                   oracle_ms=run.oracle_setup_ms)


def load_cells(dataset: str = DATASET) -> tuple[Cells, dict]:
    """The curl@heN cells of he-sweep, normal (IPv6-first) order, through summarise.build's refusal rules."""
    from analysis.summarise import build, load_dataset
    _, runs, summary = build(manifest=load_dataset(dataset))
    cells: Cells = {}
    for r in sorted(runs, key=lambda r: (r.client, r.scenario, r.repetition)):
        if not r.client.startswith("curl@he"):
            continue     # plain curl is the validation control, not a grid point
        if not r.success or r.setup_ms is None or r.winner not in ("v4", "v6"):
            raise ValueError(f"{r.run_id}: not a usable run for scoring")
        cells.setdefault((r.scenario, V6_FIRST, int(r.client[len("curl@he"):])), []).append(outcome_of(r))
    he200 = summary["dataset"]["clients"]["curl@he200"]
    prov = {"dataset": dataset, "runs_used": sum(len(v) for v in cells.values()),
            "curl_version": he200["versions"], "code_versions": he200["code_versions"]}
    return cells, prov


def snap_up(wait: float) -> int:
    """The smallest measured timeout >= wait; above the grid, the largest. Fixed before scoring."""
    for g in GRID:
        if g >= wait:
            return g
    return GRID[-1]


# --- what a policy sees and decides ------------------------------------------------------------

@dataclass(frozen=True)
class Decision:
    order: str     # V6_FIRST or V4_FIRST; both families are always tried (there is no single-family option)
    wait_ms: int   # Connection Attempt Delay before the second family


@dataclass(frozen=True)
class Observation:
    """An earlier connection's outcome: the only input a policy gets. No condition, no run id."""
    order: str
    wait_ms: int
    winner: str
    setup_ms: float
    v6_lost: bool
    syns: int


class Policy:
    name = "policy"

    def choose(self) -> Decision:
        raise NotImplementedError

    def observe(self, obs: Observation) -> None:
        pass


class Fixed(Policy):
    def __init__(self, wait_ms: int):
        self.wait, self.name = wait_ms, f"fixed {wait_ms}"

    def choose(self) -> Decision:
        return Decision(V6_FIRST, self.wait)


class Trivial(Policy):
    """100 ms after a connection whose IPv6 attempt lost; otherwise (and with no history) 200 ms."""
    name = "trivial"

    def __init__(self, short: int = RFC_MIN):
        self.short, self.last_lost = short, False

    def choose(self) -> Decision:
        return Decision(V6_FIRST, self.short if self.last_lost else DEFAULT)

    def observe(self, obs: Observation) -> None:
        self.last_lost = obs.v6_lost


class _Suspect(Policy):
    """Shared suspect-mode bookkeeping: K starts at k0, doubles after each failed probe, capped at 32."""

    def __init__(self, short: int = RFC_MIN, k0: int = 4):
        self.short, self.k0 = short, k0
        self.suspect, self.left, self.k = False, 0, k0
        self.kind = "normal"     # what the last choose() was: normal, suspect slot or probe

    def _enter(self):
        self.suspect, self.k, self.left = True, self.k0, self.k0

    def _probe_failed(self):
        self.k = min(2 * self.k, 32)
        self.left = self.k

    def _leave(self):
        self.suspect, self.k, self.left = False, self.k0, 0


class Adaptive(_Suspect):
    """EDS-style: an expiring IPv6 failure memory plus an EWMA of IPv6 setup time (pre-registration s3)."""
    name = "adaptive"

    def __init__(self, short: int = RFC_MIN, k0: int = 4):
        super().__init__(short, k0)
        self.ewma: float | None = None

    def normal_wait(self) -> int:
        return DEFAULT if self.ewma is None else snap_up(max(DEFAULT, 1.5 * self.ewma))

    def choose(self) -> Decision:
        if self.left > 0:
            self.kind = "suspect"
            return Decision(V6_FIRST, self.short)
        self.kind = "probe" if self.suspect else "normal"
        return Decision(V6_FIRST, self.normal_wait())

    def observe(self, obs: Observation) -> None:
        if obs.winner == "v6":
            self.ewma = obs.setup_ms if self.ewma is None else 0.3 * obs.setup_ms + 0.7 * self.ewma
            self._leave()
        elif obs.v6_lost and self.kind != "suspect" and obs.wait_ms >= DEFAULT:
            self._probe_failed() if self.suspect else self._enter()
        elif self.kind == "suspect":
            self.left -= 1


class AdaptiveRtt(_Suspect):
    """W from the last 8 IPv6 wins (mean + 4 sd, clamped to [100, 500], snapped up); probes at 2W (s3)."""
    name = "adaptive-rtt"
    reorder = False

    def __init__(self, short: int = RFC_MIN, k0: int = 4):
        super().__init__(short, k0)
        self.h: deque[float] = deque(maxlen=8)

    def w(self) -> int:
        if len(self.h) < 2:
            return DEFAULT
        return snap_up(min(max(statistics.mean(self.h) + 4 * statistics.stdev(self.h), RFC_MIN), GRID[-1]))

    def choose(self) -> Decision:
        if self.left > 0:
            self.kind = "suspect"
            return Decision(V4_FIRST, DEFAULT) if self.reorder else Decision(V6_FIRST, self.short)
        if self.suspect:
            self.kind = "probe"
            return Decision(V6_FIRST, snap_up(max(DEFAULT, 2 * self.w())))
        self.kind = "normal"
        return Decision(V6_FIRST, self.w())

    def observe(self, obs: Observation) -> None:
        if obs.winner == "v6":
            if obs.setup_ms > self.w():
                self.h.clear()          # the path got slower: restart the history from this sample
            self.h.append(obs.setup_ms)
            self._leave()
        elif obs.v6_lost:           # IPv4 won after an IPv6 attempt (in normal order)
            if self.kind == "normal":
                self._enter()
            elif self.kind == "probe":
                self._probe_failed()
            else:
                self.left -= 1
        elif self.kind == "suspect":   # reorder only: IPv4 went first and won, IPv6 was never needed
            self.left -= 1


class AdaptiveReorder(AdaptiveRtt):
    """Comparison only: as adaptive-rtt, but suspect slots put IPv4 FIRST (IPv6 fallback after 200 ms).
    It breaks IPv6-first for a while. IPv4 losing while first (IPv6 wins the fallback) ends suspect mode
    at once, which observe() already does: any IPv6 win leaves suspect mode."""
    name = "adaptive-reorder"
    reorder = True


class UCB1(Policy):
    """Online-learning baseline: UCB1 over the waits >= 100 ms, reward = -setup_ms/1000, ties to the shorter."""
    name = "ucb1"
    ARMS = tuple(g for g in GRID if g >= RFC_MIN)

    def __init__(self):
        self.n = [0] * len(self.ARMS)
        self.s = [0.0] * len(self.ARMS)
        self.t, self.last = 0, 0

    def choose(self) -> Decision:
        if 0 in self.n:
            i = self.n.index(0)
        else:
            ln = math.log(self.t)
            i = max(range(len(self.ARMS)), key=lambda j: (self.s[j] / self.n[j] + math.sqrt(2 * ln / self.n[j]), -j))
        self.last = i
        return Decision(V6_FIRST, self.ARMS[i])

    def observe(self, obs: Observation) -> None:
        self.t += 1
        self.n[self.last] += 1
        self.s[self.last] += -obs.setup_ms / 1000


def policies() -> dict:
    """name -> factory. Each sequence gets a fresh instance: history starts empty (one network per sequence)."""
    out = {f"fixed {g}": (lambda g=g: Fixed(g)) for g in GRID}
    out |= {"trivial": Trivial, "adaptive": Adaptive, "adaptive-rtt": AdaptiveRtt,
            "adaptive-reorder": AdaptiveReorder, "ucb1": UCB1}
    return out


HEADLINE = "adaptive-rtt"
BELOW_MIN = "below RFC 8305's recommended minimum"


# --- sequences ---------------------------------------------------------------------------------

def conditions(family: str, seed: int) -> list[str]:
    spec = FAMILIES[family]
    if isinstance(spec, list):
        return [c for c, n in spec for _ in range(n)]
    rng = random.Random(f"path:{family}:{seed}")
    states, cur, out = spec["markov"], spec["markov"][0], []
    for i in range(SLOTS):
        if i and rng.random() < 1 / spec["dwell"]:
            cur = rng.choice([s for s in states if s != cur])
        out.append(cur)
    return out


def rep_draws(family: str, seed: int, n_reps: int = 10) -> list[int]:
    """Repetition index per slot, independent of any policy (common random numbers)."""
    rng = random.Random(f"rep:{family}:{seed}")
    return [rng.randrange(n_reps) for _ in range(SLOTS)]


def run_sequence(policy: Policy, conds: list[str], reps: list[int], cells: Cells) -> list[tuple]:
    """Slots as (condition, decision, outcome). choose() is called before the slot's run is drawn."""
    out = []
    for cond, r in zip(conds, reps):
        d = policy.choose()
        key = (cond, d.order, d.wait_ms)
        if key not in cells:
            raise MissingCell(key)
        o = cells[key][r]
        policy.observe(Observation(d.order, d.wait_ms, o.winner, o.setup_ms, o.v6_lost, o.syns))
        out.append((cond, d, o))
    return out


# --- metrics -----------------------------------------------------------------------------------

def _pct(xs: list[float], q: float) -> float:
    """Nearest-rank percentile (a measured value, never interpolated)."""
    s = sorted(xs)
    return s[max(0, math.ceil(q / 100 * len(s)) - 1)]


def _r(x, nd=3):
    return None if x is None else round(x, nd)


def family_slots(factory, family: str, seeds, cells: Cells) -> list[tuple]:
    slots = []
    for seed in seeds:
        conds, reps = conditions(family, seed), rep_draws(family, seed)
        for (cond, d, o), r in zip(run_sequence(factory(), conds, reps, cells), reps):
            base = cells[(cond, V6_FIRST, DEFAULT)][r]          # the he200 run with this slot's r
            slots.append((cond, d, o, base))
    return slots


def metrics(slots: list[tuple]) -> dict:
    t = [o.setup_ms for _, _, o, _ in slots]
    s1 = [o.setup_ms for c, _, o, _ in slots if c == "S1"]
    s3 = [(o, b) for c, _, o, b in slots if c == "S3"]
    moved = [(o, b) for o, b in s3 if o.winner == "v4"]
    base = statistics.fmean(b.setup_ms for _, _, _, b in slots)
    oracle = statistics.fmean(b.oracle_ms for _, _, _, b in slots)
    mean = statistics.fmean(t)
    den = base - oracle
    waits = [d.wait_ms for _, d, _, _ in slots]
    return {
        "slots": len(slots), "mean_ms": _r(mean), "median_ms": _r(statistics.median(t)),
        "p95_ms": _r(_pct(t, 95)), "max_ms": _r(max(t)),
        "s1_mean_ms": _r(statistics.fmean(s1)) if s1 else None,
        "s3_mean_ms": _r(statistics.fmean(o.setup_ms for o, _ in s3)) if s3 else None,
        "ipv6_share": _r(sum(o.winner == "v6" for _, _, o, _ in slots) / len(slots), 4),
        "s3_ipv6_share": _r(sum(o.winner == "v6" for o, _ in s3) / len(s3), 4) if s3 else None,
        "s3_moved_to_ipv4": len(moved),
        "s3_saved_ms_per_moved_slot": _r(statistics.fmean(b.setup_ms - o.setup_ms for o, b in moved)) if moved else None,
        "syns_per_connection": _r(sum(o.syns for _, _, o, _ in slots) / len(slots), 4),
        "share_waits_below_rfc_min": _r(sum(w < RFC_MIN for w in waits) / len(waits), 4),
        "share_ipv4_first": _r(sum(d.order == V4_FIRST for _, d, _, _ in slots) / len(slots), 4),
        "fixed200_mean_ms": _r(base), "oracle_mean_ms": _r(oracle),
        "gap_denominator_ms": _r(den),
        "gap_closed_share": "undefined" if abs(den) < UNDEFINED_BELOW_MS else _r((base - mean) / den, 4),
    }


def hull_time(points: list[tuple[float, float]], share: float) -> float | None:
    """Lower convex hull of (S3 IPv6 share, mean time) at `share`: the best per-connection random mix of
    two fixed timeouts that reaches exactly this share (each connection still uses a measured timeout)."""
    best = None
    for s1, t1 in points:
        for s2, t2 in points:
            if s1 == s2:
                if abs(s1 - share) < 1e-12:
                    best = t1 if best is None else min(best, t1)
                continue
            lam = (share - s1) / (s2 - s1)
            if 0 <= lam <= 1:
                t = t1 + lam * (t2 - t1)
                best = t if best is None else min(best, t)
    return best


def headline(res: dict) -> dict | None:
    """Does adaptive-rtt lie above (beat) the frontier of fixed timeouts >= 100 ms, at its S3 IPv6 share?"""
    pts = [(res[f"fixed {g}"]["s3_ipv6_share"], res[f"fixed {g}"]["mean_ms"]) for g in GRID if g >= RFC_MIN]
    p = res.get(HEADLINE)
    if not p or p.get("unscored") or p["s3_ipv6_share"] is None:
        return None
    h = hull_time(pts, p["s3_ipv6_share"])
    return {"s3_ipv6_share": p["s3_ipv6_share"], "policy_mean_ms": p["mean_ms"], "hull_mean_ms": _r(h),
            "hull_minus_policy_ms": _r(h - p["mean_ms"])}


def score(cells: Cells, seeds=SEEDS, families=tuple(FAMILIES), pols: dict | None = None) -> dict:
    pols = pols or policies()
    out = {}
    for fam in families:
        res = {}
        for name, factory in pols.items():
            try:
                res[name] = metrics(family_slots(factory, fam, seeds, cells))
            except MissingCell as e:
                c, o, w = e.args[0]
                res[name] = {"unscored": f"needs cell ({c}, {o}, {w} ms), not in {DATASET}: dataset policy-cells"}
        out[fam] = res
    return out


def best_fixed(res: dict, minimum: int = 0) -> dict | None:
    c = [(res[f"fixed {g}"]["mean_ms"], g) for g in GRID if g >= minimum and "mean_ms" in res[f"fixed {g}"]]
    if not c:
        return None
    t, g = min(c)
    return {"wait_ms": g, "mean_ms": t, "label": BELOW_MIN if g < RFC_MIN else ""}


# --- uncertainty: bootstrap over the 10 runs within each cell ----------------------------------

BOOT_KEYS = ("mean_ms", "s1_mean_ms", "s3_ipv6_share", "syns_per_connection", "gap_closed_share")


def resample(cells: Cells, rng: random.Random) -> Cells:
    return {k: [v[rng.randrange(len(v))] for _ in v] for k, v in cells.items()}


def score_sets(cells: Cells, seed_sets: dict, families=tuple(FAMILIES), pols: dict | None = None) -> dict:
    """score() for several seed sets at once: each seed's sequence is run once and shared by every set that
    contains it, so a set's numbers are exactly what score() gives for that set alone."""
    pols = pols or policies()
    seeds = sorted({s for ss in seed_sets.values() for s in ss})
    out = {name: {} for name in seed_sets}
    for fam in families:
        for name in seed_sets:
            out[name][fam] = {}
        for p, factory in pols.items():
            try:
                per_seed = {s: family_slots(factory, fam, [s], cells) for s in seeds}
            except MissingCell as e:
                c, o, w = e.args[0]
                for name in seed_sets:
                    out[name][fam][p] = {"unscored": f"needs cell ({c}, {o}, {w} ms), not in {DATASET}: "
                                                     "dataset policy-cells"}
                continue
            for name, ss in seed_sets.items():
                out[name][fam][p] = metrics([x for s in ss for x in per_seed[s]])
    return out


# The registered bootstrap rescored seeds 1000-1199 (BOOT_SEEDS). In the Markov families that sample of paths
# differs from the 1000-seed point estimate, so a full-seed bootstrap (SEEDS) is computed beside it, from the
# same resampled cells in every replicate. It was added after scoring and is labelled so; it replaces nothing.
BOOT_SETS = {"preregistered": BOOT_SEEDS, "full_seeds": SEEDS}


def _boot_one(args) -> dict:
    cells, b, families = args
    rc = resample(cells, random.Random(f"boot:{BOOT_SEED}:{b}"))
    out = {}
    for name, sc in score_sets(rc, BOOT_SETS, families).items():
        out[name] = {}
        for fam, res in sc.items():
            out[name][fam] = {p: {k: m.get(k) for k in BOOT_KEYS} for p, m in res.items() if "unscored" not in m}
            h = headline(res)
            out[name][fam]["_headline"] = h and h["hull_minus_policy_ms"]
    return out


def _intervals(runs: list[dict], families) -> dict:
    ci = {}
    for fam in families:
        ci[fam] = {}
        for p in runs[0][fam]:
            if p == "_headline":
                xs = [r[fam][p] for r in runs if r[fam][p] is not None]
                ci[fam][p] = [_r(_pct(xs, 2.5)), _r(_pct(xs, 97.5))] if xs else None
                continue
            ci[fam][p] = {}
            for k in BOOT_KEYS:
                xs = [r[fam][p][k] for r in runs]
                if any(x is None for x in xs):
                    ci[fam][p][k] = None
                elif any(isinstance(x, str) for x in xs):
                    ci[fam][p][k] = f"undefined in {sum(isinstance(x, str) for x in xs)}/{len(xs)} replicates"
                else:
                    ci[fam][p][k] = [_r(_pct(xs, 2.5), 4), _r(_pct(xs, 97.5), 4)]
    return ci


def bootstrap(cells: Cells, families, reps: int = BOOT_REPS, workers: int | None = None) -> dict:
    """{set name: intervals} for every set in BOOT_SETS; 'preregistered' is the registered one."""
    with ProcessPoolExecutor(max_workers=workers) as ex:
        runs = list(ex.map(_boot_one, [(cells, b, families) for b in range(reps)], chunksize=4))
    return {name: _intervals([r[name] for r in runs], families) for name in BOOT_SETS}


# --- sensitivity check (labelled; not used to choose anything) ---------------------------------

SENS_K0 = (1, 2, 4, 8)
SENS_SHORT = (50, 100, 150)


def _sens_one(args) -> dict:
    cells, cls, k0, short, families = args
    sc = score(cells, SEEDS, families, {cls.name: (lambda: cls(short=short, k0=k0))})
    return {"policy": cls.name, "k0": k0, "suspect_wait_ms": short,
            "label": BELOW_MIN if short < RFC_MIN else "",
            "fixed_in_preregistration": k0 == 4 and short == RFC_MIN,
            "families": {f: {k: sc[f][cls.name][k] for k in ("mean_ms", "s1_mean_ms", "s3_ipv6_share")}
                         for f in families}}


def sensitivity(cells: Cells, families=("A", "B", "C", "D", "E")) -> list[dict]:
    jobs = [(cells, cls, k0, short, families) for cls in (Adaptive, AdaptiveRtt) for k0 in SENS_K0
            for short in SENS_SHORT]
    with ProcessPoolExecutor() as ex:
        return list(ex.map(_sens_one, jobs))


# --- expected result (copied from the pre-registration, s5; compared, never adjusted) ----------

EXPECTED = {
    "s1_mean_ms": {"A": {"fixed 50": 72, "fixed 100": 122, "fixed 200": 222, "fixed 300": 323, "trivial": 127,
                         "adaptive": 137, "adaptive-rtt": 132, "adaptive-reorder": 46, "ucb1": [250, 300]},
                   "C": {"fixed 50": 72, "fixed 100": 122, "fixed 200": 222, "fixed 300": 323, "trivial": 127,
                         "adaptive": 137, "adaptive-rtt": 157, "adaptive-reorder": 71, "ucb1": [250, 300]},
                   "D": {"trivial": [125, 140], "adaptive": [140, 165], "adaptive-rtt": [135, 180], "ucb1": [230, 300]},
                   "E": {"trivial": [135, 170], "adaptive": [160, 210], "adaptive-rtt": [140, 200], "ucb1": [230, 300]},
                   "F": {"trivial": 132, "adaptive": 142, "adaptive-rtt": 132, "adaptive-reorder": 51}},
    "s3_ipv6_share": {"B": {"fixed 100": 0, "fixed 200": 1, "trivial": 1, "adaptive": 1, "adaptive-rtt": 0.75,
                            "adaptive-reorder": 0.75},
                      "C": {"fixed 100": 0, "fixed 200": 1, "trivial": 0, "adaptive": 0.45, "adaptive-rtt": 0.45,
                            "adaptive-reorder": 0.45},
                      "D": {"trivial": [0.3, 0.8], "adaptive": [0.6, 0.95], "adaptive-rtt": [0.4, 0.8]},
                      "E": {"trivial": [0.3, 0.8], "adaptive": [0.5, 0.9], "adaptive-rtt": [0.3, 0.7]}},
    "syns_per_connection": {"A": {"fixed 200": 1.33, "fixed 100": 1.33, "trivial": 1.33, "adaptive": 1.33,
                                  "adaptive-rtt": 1.33, "adaptive-reorder": 1.05},
                            "B": {"fixed 200": 1.0, "fixed 100": 1.33, "trivial": 1.0, "adaptive": 1.0,
                                  "adaptive-rtt": 1.08},
                            "C": {"fixed 200": 1.33, "fixed 100": 1.67, "trivial": 1.67, "adaptive": 1.52,
                                  "adaptive-rtt": 1.52}},
    "gap_closed_share": {"A": {"fixed 50": 0.75, "fixed 100": 0.50, "trivial": 0.48, "adaptive": 0.43,
                               "adaptive-rtt": 0.45, "fixed 300": -0.50},
                         "B": {"fixed 50": "undefined", "fixed 100": "undefined", "trivial": "undefined",
                               "adaptive": "undefined", "adaptive-rtt": "undefined", "fixed 300": "undefined"},
                         "C": {"fixed 50": 1.24, "fixed 100": 0.74, "trivial": 0.72, "adaptive": 0.56,
                               "adaptive-rtt": 0.46}},
    "headline": {"B": "on the hull (not above)", "C": "behind the hull", "D": "on or behind", "E": "on or behind"},
}


def expected_vs_measured(sc: dict) -> list[dict]:
    rows = []
    for metric, by_fam in EXPECTED.items():
        if metric == "headline":
            continue
        for fam, by_pol in by_fam.items():
            for pol, exp in by_pol.items():
                m = sc.get(fam, {}).get(pol, {})
                got = m.get(metric) if "unscored" not in m else "unscored"
                rows.append({"metric": metric, "family": fam, "policy": pol, "expected": exp, "measured": got})
    return rows


# --- collect, report, figures ------------------------------------------------------------------

def collect(boot_reps: int = BOOT_REPS) -> dict:
    cells, prov = load_cells()
    sc = score(cells)
    fams = [f for f in FAMILIES if f != "F"]
    boot = bootstrap(cells, fams, boot_reps)
    ci, ci_full = boot["preregistered"], boot["full_seeds"]
    heads = {}
    hpols = {p: f for p, f in policies().items() if p == HEADLINE or (p.startswith("fixed ") and int(p[6:]) >= RFC_MIN)}
    for f in ("B", "C", "D", "E"):
        h = headline(sc[f])
        if h:
            lo_hi = ci[f]["_headline"]
            h["ci95_hull_minus_policy_ms"] = lo_hi
            h["above_frontier"] = bool(lo_hi and lo_hi[0] > 0)
            full = ci_full[f]["_headline"]
            h["corrected_after_scoring_not_preregistered"] = {
                "ci95_hull_minus_policy_ms_full_seeds": full, "above_frontier_full_seeds": bool(full and full[0] > 0)}
            # Not pre-registered, descriptive: the bootstrap rescored seeds 1000-1199 only, so its interval is
            # centred on that sequence sample, not on the 1000-seed point. Both are shown, with each 200-seed
            # block, so that sequence-sampling spread (outside the registered interval) is visible.
            blocks = [range(s, s + 200) for s in range(SEEDS.start, SEEDS.stop, 200)]
            h["not_preregistered"] = {
                "hull_minus_policy_ms_on_bootstrap_seeds": headline(score(cells, BOOT_SEEDS, (f,), hpols)[f])[
                    "hull_minus_policy_ms"],
                "hull_minus_policy_ms_by_200_seed_block": [headline(score(cells, b, (f,), hpols)[f])[
                    "hull_minus_policy_ms"] for b in blocks]}
        heads[f] = h
    best = {f: {"overall": best_fixed(sc[f]), "at_least_100": best_fixed(sc[f], RFC_MIN)}
            for f in FAMILIES if "mean_ms" in sc[f]["fixed 200"]}
    return {
        "preregistration": "docs/findings/adaptive_timeout_preregistration.md",
        "provenance": prov,
        "evidence": {"slot": "Packet-level (pcap)", "sequence_metrics": "Derived (pcap − lab RTT)",
                     "why": "Interpretation"},
        "grid_ms": list(GRID),
        "cells": [{"condition": c, "order": o, "wait_ms": w, "runs": len(v),
                   "median_setup_ms": _r(statistics.median(x.setup_ms for x in v)),
                   "winners": sorted({x.winner for x in v}), "syns": sorted({x.syns for x in v}),
                   "below_rfc_min": w < RFC_MIN}
                  for (c, o, w), v in sorted(cells.items())],
        "effective_sample": "10 measured runs per cell; the bootstrap resamples runs within cells, never sequences",
        "families": {f: {"note": FAMILY_NOTE[f], "spec": FAMILIES[f]} for f in FAMILIES},
        "results": sc, "ci95": ci,
        "ci95_full_seeds_corrected_after_scoring_not_preregistered": ci_full,
        "best_fixed_in_hindsight": best, "headline": heads,
        "expected_vs_measured": expected_vs_measured(sc),
        "sensitivity_check": sensitivity(cells),
    }


def data_json(d: dict) -> str:
    return json.dumps(d, indent=1, ensure_ascii=False) + "\n"


SHOWN = ("fixed 100", "fixed 200", "fixed 300", "trivial", "adaptive", "adaptive-rtt", "ucb1")


def text_report(d: dict) -> str:
    lines = ["Adaptive Happy Eyeballs timeout (curl, he-sweep, offline). Slots: Packet-level (pcap); "
             "sequence metrics: Derived (pcap − lab RTT)."]
    for f, res in d["results"].items():
        lines.append(f"\nFamily {f} ({FAMILY_NOTE[f]})")
        lines.append(f"  {'policy':17} {'mean':>7} {'p95':>7} {'S1 mean':>8} {'S3 v6':>6} {'SYN/c':>6} {'gap':>9}")
        for p, m in res.items():
            if "unscored" in m:
                lines.append(f"  {p:17} unscored: {m['unscored']}")
                continue
            lines.append(f"  {p:17} {m['mean_ms']:>7} {m['p95_ms']:>7} {str(m['s1_mean_ms']):>8} "
                         f"{str(m['s3_ipv6_share']):>6} {m['syns_per_connection']:>6} {str(m['gap_closed_share']):>9}")
        if f in d["best_fixed_in_hindsight"]:
            b = d["best_fixed_in_hindsight"][f]
            lines.append(f"  best fixed in hindsight: {b['overall']['wait_ms']} ms {b['overall']['label']}; "
                         f">= 100 ms: {b['at_least_100']['wait_ms']} ms")
        h = d["headline"].get(f)
        if h:
            n = h["not_preregistered"]
            lines.append(f"  headline: hull − adaptive-rtt = {h['hull_minus_policy_ms']} ms "
                         f"(95% {h['ci95_hull_minus_policy_ms']}); above frontier: {h['above_frontier']}; "
                         f"[corrected after scoring, not pre-registered: full-seed 95% "
                         f"{h['corrected_after_scoring_not_preregistered']['ci95_hull_minus_policy_ms_full_seeds']}] "
                         f"[not pre-registered: {n['hull_minus_policy_ms_on_bootstrap_seeds']} on the bootstrap "
                         f"seeds, blocks {n['hull_minus_policy_ms_by_200_seed_block']}]")
    return "\n".join(lines)


def _points(d: dict, fam: str):
    res = d["results"][fam]
    fixed = [(g, res[f"fixed {g}"]) for g in GRID]
    adapt = [(p, res[p]) for p in ("trivial", "adaptive", "adaptive-rtt", "ucb1") if "mean_ms" in res[p]]
    return fixed, adapt


FIG_FAMILIES = ("B", "C", "D", "E")
REPORT_SIZE = (1100, 1150)
FIXED_COLOUR = "#2a78d6"       # curl's colour: every point is a curl outcome
POL_STYLE = {"trivial": ("#52514e", "square"), "adaptive": ("#eb6834", "diamond"),
             "adaptive-rtt": ("#b8122f", "star"), "ucb1": ("#6a3d9a", "triangle-up")}


def _fixed_labels(fixed) -> list[str]:
    """Timeout labels for the fixed curve; a point within 4 ms of the last labelled one is left unlabelled."""
    out, last, prev_share = [], None, None
    for g, m in fixed:
        show = last is None or abs(m["mean_ms"] - last) >= 4 or m["s3_ipv6_share"] != prev_share
        out.append((f"{g}*" if g < RFC_MIN else f"{g}") if show else "")
        if show:
            last = m["mean_ms"]
        prev_share = m["s3_ipv6_share"]
    return out


def fig_report(d: dict):
    """Mean TCP setup time against the share of S3 slots won by IPv6, per family (B-E): the fixed-timeout
    curve, trivial, adaptive, adaptive-rtt, ucb1 and the oracle. All Derived (pcap − lab RTT)."""
    from plotly.subplots import make_subplots

    from analysis import figures as F
    go = F._go()
    fig = make_subplots(rows=2, cols=2, shared_xaxes=True, horizontal_spacing=0.09, vertical_spacing=0.1,
                        subplot_titles=[f"{f}: {FAMILY_NOTE[f]}" for f in FIG_FAMILIES])
    for i, fam in enumerate(FIG_FAMILIES):
        row, col = i // 2 + 1, i % 2 + 1
        fixed, adapt = _points(d, fam)
        fig.add_trace(go.Scatter(
            x=[m["s3_ipv6_share"] for _, m in fixed], y=[m["mean_ms"] for _, m in fixed], mode="lines+markers+text",
            text=_fixed_labels(fixed), textposition="middle left",
            textfont={"size": 15, "color": F.INK2}, line={"color": FIXED_COLOUR, "width": F.LINE, "dash": "dash"},
            marker={"size": 9, "color": FIXED_COLOUR}, showlegend=False), row=row, col=col)
        orc = d["results"][fam]["fixed 200"]["oracle_mean_ms"]
        fig.add_trace(go.Scatter(x=[-0.25, 1.1], y=[orc, orc], mode="lines", showlegend=False,
                                 line={"color": F.INK2, "width": F.LINE, "dash": "dash"}), row=row, col=col)
        for p, m in adapt:
            c, sym = POL_STYLE[p]
            fig.add_trace(go.Scatter(x=[m["s3_ipv6_share"]], y=[m["mean_ms"]], mode="markers", showlegend=False,
                                     marker={"size": F.MARK + (6 if p == HEADLINE else 0), "color": c, "symbol": sym,
                                             "line": {"color": F.INK, "width": 2}}), row=row, col=col)
        fig.update_xaxes(F._axis("S3 slots won by IPv6" if row == 2 else "", range=[-0.3, 1.12],
                                 tickvals=[0, 0.25, 0.5, 0.75, 1], tickformat=".0%"), row=row, col=col)
        fig.update_yaxes(F._axis("Mean TCP setup (ms)" if col == 1 else "", rangemode="tozero"), row=row, col=col)
    keys = [F._legend_key(go, "derived", "fixed timeout, ms (* below RFC 8305's recommended minimum)",
                          mode="lines+markers", line={"color": FIXED_COLOUR, "width": F.LINE, "dash": "dash"},
                          marker={"size": 9, "color": FIXED_COLOUR}),
            F._legend_key(go, "derived", "oracle (winning family's lab RTT, he200 runs)", mode="lines",
                          line={"color": F.INK2, "width": F.LINE, "dash": "dash"})]
    for p in POL_STYLE:
        c, sym = POL_STYLE[p]
        keys.append(F._legend_key(go, "derived", p, mode="markers",
                                  marker={"size": F.MARK, "color": c, "symbol": sym, "line": {"color": F.INK, "width": 2}}))
    for k in keys:
        fig.add_trace(k)
    lay = F._base_layout(REPORT_SIZE, "Adaptive timeout against fixed timeouts (curl, he-sweep runs)",
                         margin={"l": 100, "r": 20, "t": 110, "b": 250})
    lay["legend"].update({"orientation": "h", "x": 0, "y": -0.12, "yanchor": "top"})
    fig.update_layout(**lay)
    for a in fig.layout.annotations:
        a.font = {"size": F.F_LEGEND, "color": F.INK}
    return fig


def fig_slide(d: dict):
    """Slide version: families B and C, direct labels, no legend box."""
    from plotly.subplots import make_subplots

    from analysis import slide_figures as SF
    go = SF._go()
    fams = ("B", "C")
    fig = make_subplots(rows=1, cols=2, shared_yaxes=True, horizontal_spacing=0.06,
                        subplot_titles=[f"{f}: {FAMILY_NOTE[f]}" for f in fams])
    for a in fig.layout.annotations:
        a.font = {"size": SF.PANEL, "color": SF.INK}
    for i, fam in enumerate(fams, 1):
        fixed, adapt = _points(d, fam)
        fig.add_trace(go.Scatter(x=[m["s3_ipv6_share"] for _, m in fixed], y=[m["mean_ms"] for _, m in fixed],
                                 mode="lines+markers", line={"color": FIXED_COLOUR, "width": SF.LINE, "dash": "dash"},
                                 marker={"size": SF.MARK - 2, "color": FIXED_COLOUR}), row=1, col=i)
        orc = d["results"][fam]["fixed 200"]["oracle_mean_ms"]
        fig.add_trace(go.Scatter(x=[-0.1, 1.1], y=[orc, orc], mode="lines",
                                 line={"color": SF.MUTED, "width": SF.LINE, "dash": "dash"}), row=1, col=i)
        SF._label(fig, 0.25, orc, "oracle", xref=f"x{'' if i == 1 else i}", yref="y", xanchor="center",
                  yanchor="bottom", font={"size": SF.LABEL, "color": SF.MUTED})
        for p, m in adapt:
            if p == "ucb1":
                continue
            c, sym = POL_STYLE[p]
            fig.add_trace(go.Scatter(x=[m["s3_ipv6_share"]], y=[m["mean_ms"]], mode="markers",
                                     marker={"size": SF.MARK + (6 if p == HEADLINE else 2), "color": c, "symbol": sym}),
                          row=1, col=i)
        fig.update_xaxes(SF._axis("S3 slots won by IPv6", range=[-0.12, 1.12], tickvals=[0, 0.5, 1],
                                  tickformat=".0%"), row=1, col=i)
    fig.update_yaxes(SF._ygrid(rangemode="tozero"))
    fig.update_yaxes(title={"text": "mean TCP setup (ms)", "font": {"size": SF.AXIS, "color": SF.INK}}, row=1, col=1)
    fig.update_layout(**SF._layout(SLIDE_NAME, margin={"l": 60, "r": 12, "t": 30, "b": 80}))
    SF._label(fig, 0.0, 0.0, "<span style='color:#2a78d6'>- - fixed 50–500 ms</span>   "
              "<span style='color:#52514e'>■ trivial</span>   <span style='color:#eb6834'>◆ adaptive</span>   "
              "<span style='color:#b8122f'>★ adaptive-rtt</span>   Derived (pcap − lab RTT)",
              xref="paper", yref="paper", xanchor="left", yanchor="top", yshift=-48,
              font={"size": SF.LABEL, "color": SF.MUTED})
    return fig


def render(d: dict, out: Path = OUT, slides_out: Path = OUT / "slides") -> list[Path]:
    from analysis import figures as F
    from analysis import slide_figures as SF
    return F.render({REPORT_NAME: (fig_report(d), REPORT_SIZE)}, out) + SF.render({SLIDE_NAME: fig_slide(d)}, slides_out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true")
    g.add_argument("--data-only", action="store_true")
    g.add_argument("--from-data", action="store_true", help="render the figures from the data file; score nothing")
    a = ap.parse_args(argv)
    if a.from_data:
        for p in render(json.loads((OUT / DATA_FILE).read_text(encoding="utf-8"))):
            print(f"wrote {p.relative_to(REPO)}")
        return 0
    d = collect()
    text = data_json(d)
    path = OUT / DATA_FILE
    if a.check:
        ok = path.exists() and path.read_text(encoding="utf-8") == text
        print(f"{path.relative_to(REPO)}: {'up to date' if ok else 'OUT OF DATE: re-run adaptive_timeout.py'}")
        return 0 if ok else 1
    print(text_report(d))
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path.relative_to(REPO)}")
    if not a.data_only:
        for p in render(d):
            print(f"wrote {p.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

