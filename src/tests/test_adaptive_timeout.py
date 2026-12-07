"""Adaptive timeout policies (analysis/adaptive_timeout.py) on synthetic cells shaped like he-sweep's medians.

The slot-by-slot walks in the pre-registration (docs/findings/adaptive_timeout_preregistration.md, s5) are
reproduced here on constant cells, so a policy that drifts from its specification fails a test.
"""

from __future__ import annotations

import dataclasses
import random
import statistics

import pytest

from analysis import adaptive_timeout as at
from analysis.adaptive_timeout import GRID, V4_FIRST, V6_FIRST, Outcome


def _o(setup, winner, lost, syns, oracle):
    return Outcome("synthetic", setup, winner, lost, syns, oracle)


def synth_cells(with_v4_first: bool = False, with_s4: bool = False, reps: int = 10) -> dict:
    cells = {}
    for w in GRID:
        cells[("C0", V6_FIRST, w)] = [_o(20.6, "v6", False, 1, 21.0)] * reps
        cells[("S1", V6_FIRST, w)] = [_o(w + 22.0, "v4", True, 2, 21.0)] * reps
        cells[("S3", V6_FIRST, w)] = ([_o(w + 22.0, "v4", True, 2, 21.0)] * reps if w < 150
                                      else [_o(171.0, "v6", False, 2 if w == 150 else 1, 171.0)] * reps)
        if with_s4:
            cells[("S4", V6_FIRST, w)] = [_o(20.6, "v6", False, 1, 21.0)] * reps
    if with_v4_first:
        for c in ("C0", "S1", "S3"):
            cells[(c, V4_FIRST, 200)] = [_o(21.0, "v4", False, 1, 21.0)] * reps
        cells[("S4", V4_FIRST, 200)] = [_o(221.0, "v6", False, 2, 21.0)] * reps
    return cells


def walk(policy, family, cells=None, seed=1000):
    cells = cells or synth_cells()
    return at.run_sequence(policy, at.conditions(family, seed), at.rep_draws(family, seed), cells)


def s1_setups(slots):
    return [o.setup_ms for c, _, o in slots if c == "S1"]


def s3_v6_share(slots):
    s3 = [o for c, _, o in slots if c == "S3"]
    return sum(o.winner == "v6" for o in s3) / len(s3)


# --- snap rule, sequences -----------------------------------------------------------------------

@pytest.mark.parametrize("x,want", [(23, 50), (50, 50), (100, 100), (101, 150), (256.5, 300), (342, 400),
                                    (500, 500), (844, 500)])
def test_snap_up_goes_to_next_measured_timeout(x, want):
    assert at.snap_up(x) == want


def test_fixed_families_have_the_registered_phases():
    assert at.conditions("A", 1) == ["C0"] * 20 + ["S1"] * 20 + ["C0"] * 20
    assert at.conditions("C", 7) == ["S1"] * 20 + ["S3"] * 20 + ["C0"] * 20
    assert at.conditions("F", 3) == ["C0"] * 20 + ["S1"] * 10 + ["S4"] * 10 + ["C0"] * 20


def test_markov_families_are_seeded_and_start_healthy():
    a, b = at.conditions("D", 1234), at.conditions("D", 1234)
    assert a == b and len(a) == at.SLOTS and a[0] == "C0"
    assert set(a) <= {"C0", "S1", "S3"}
    switches = sum(at.conditions("E", s)[i] != at.conditions("E", s)[i - 1] for s in range(1000, 1100)
                   for i in range(1, at.SLOTS))
    assert 0.25 < switches / (100 * (at.SLOTS - 1)) < 0.42     # about 1/3 for mean dwell 3


def test_rep_draws_do_not_depend_on_the_policy():
    assert at.rep_draws("B", 1500) == at.rep_draws("B", 1500)
    assert all(0 <= r < 10 for r in at.rep_draws("B", 1500))


# --- leakage ------------------------------------------------------------------------------------

def test_observation_carries_no_condition_or_run():
    names = {f.name for f in dataclasses.fields(at.Observation)}
    assert names == {"order", "wait_ms", "winner", "setup_ms", "v6_lost", "syns"}
    assert not names & {"condition", "scenario", "run_id", "repetition", "oracle_ms"}


@pytest.mark.parametrize("name", ["trivial", "adaptive", "adaptive-rtt", "ucb1", "fixed 200"])
def test_changing_later_slots_never_changes_an_earlier_decision(name):
    factory = at.policies()[name]
    cells = synth_cells()
    rng = random.Random(5)
    for _ in range(30):
        conds = [rng.choice(["C0", "S1", "S3"]) for _ in range(at.SLOTS)]
        reps = [rng.randrange(10) for _ in range(at.SLOTS)]
        i = rng.randrange(1, at.SLOTS)
        alt = conds[:i] + [rng.choice(["C0", "S1", "S3"]) for _ in range(at.SLOTS - i)]
        d1 = [d for _, d, _ in at.run_sequence(factory(), conds, reps, cells)]
        d2 = [d for _, d, _ in at.run_sequence(factory(), alt, reps, cells)]
        assert d1[:i + 1] == d2[:i + 1]      # slot i itself is decided before its condition is used


# --- guarantees ---------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["trivial", "adaptive", "adaptive-rtt", "ucb1"])
def test_never_below_100_and_always_ipv6_first(name):
    cells = synth_cells()
    for fam in ("A", "B", "C", "D", "E"):
        for seed in range(1000, 1050):
            for _, d, _ in walk(at.policies()[name](), fam, cells, seed):
                assert d.wait_ms >= at.RFC_MIN
                assert d.order == V6_FIRST


def test_reorder_is_never_ipv4_only_and_puts_ipv4_first_only_in_suspect_mode():
    cells = synth_cells(with_v4_first=True, with_s4=True)
    for fam in ("A", "C", "F"):
        slots = walk(at.AdaptiveReorder(), fam, cells)
        assert {d.order for _, d, _ in slots} == {V6_FIRST, V4_FIRST}
        assert all(d.wait_ms == 200 for _, d, _ in slots if d.order == V4_FIRST)   # IPv6 fallback after 200 ms
        assert all(d.wait_ms >= at.RFC_MIN for _, d, _ in slots)


# --- the pre-registered walks (s5) on median-shaped cells ------------------------------------------

def test_trivial_walks():
    a = walk(at.Trivial(), "A")
    assert s1_setups(a) == [222.0] + [122.0] * 19
    assert s3_v6_share(walk(at.Trivial(), "B")) == 1.0
    assert s3_v6_share(walk(at.Trivial(), "C")) == 0.0       # a loss at 100 keeps it at 100 through S3


def test_adaptive_walks():
    a = s1_setups(walk(at.Adaptive(), "A"))
    assert sorted(a) == sorted([222.0] * 3 + [122.0] * 17)
    assert [i for i, x in enumerate(a) if x == 222.0] == [0, 5, 14]     # failure, probe after 4, probe after 8
    assert s3_v6_share(walk(at.Adaptive(), "B")) == 1.0
    assert s3_v6_share(walk(at.Adaptive(), "C")) == 0.45


def test_adaptive_rtt_walks():
    a = walk(at.AdaptiveRtt(), "A")
    assert [d.wait_ms for c, d, _ in a][:3] == [200, 200, 100]          # < 2 samples: 200; then C0 history -> 100
    assert s1_setups(a) == [122.0] * 5 + [222.0] + [122.0] * 8 + [222.0] + [122.0] * 5
    c = walk(at.AdaptiveRtt(), "C")
    assert statistics.fmean(s1_setups(c)) == pytest.approx((222 + 2 * 422 + 17 * 122) / 20)
    assert s3_v6_share(c) == 0.45
    b = walk(at.AdaptiveRtt(), "B")
    assert s3_v6_share(b) == 0.75
    s3_waits = [d.wait_ms for cnd, d, _ in b if cnd == "S3"]
    assert s3_waits[:7] == [100, 100, 100, 100, 100, 200, 200]          # loss at W, 4 suspect, probe, restart


def test_adaptive_rtt_restarts_history_when_the_path_got_slower():
    p = at.AdaptiveRtt()
    for _ in range(5):
        p.choose()
        p.observe(at.Observation(V6_FIRST, p.w(), "v6", 20.6, False, 1))
    assert p.w() == 100
    p.choose()
    p.observe(at.Observation(V6_FIRST, 100, "v6", 171.0, False, 1))     # a win slower than W
    assert list(p.h) == [171.0] and p.w() == 200


def test_adaptive_rtt_probe_waits_twice_w_and_k_doubles_to_32():
    p = at.AdaptiveRtt()
    lost = lambda w: at.Observation(V6_FIRST, w, "v4", w + 22.0, True, 2)
    d = p.choose()
    p.observe(lost(d.wait_ms))                      # no history: W = 200, loss -> suspect, K = 4
    ks, probes = [], []
    for _ in range(200):
        d = p.choose()
        if p.kind == "probe":
            probes.append(d.wait_ms)
        p.observe(lost(d.wait_ms))
        if p.kind == "probe":
            ks.append(p.k)
    assert set(probes) == {400}
    assert ks[:5] == [8, 16, 32, 32, 32]


def test_reorder_walks_and_symmetric_exit():
    cells = synth_cells(with_v4_first=True, with_s4=True)
    a = s1_setups(walk(at.AdaptiveReorder(), "A", cells))
    assert statistics.fmean(a) == pytest.approx((122 + 2 * 222 + 17 * 21) / 20)
    f = walk(at.AdaptiveReorder(), "F", cells)
    s4 = [(d, o) for c, d, o in f if c == "S4"]
    assert s4[0][0].order == V4_FIRST and s4[0][1].setup_ms == 221.0     # IPv4 lost while first: IPv6 fallback won
    assert all(d.order == V6_FIRST for d, _ in s4[1:])                   # suspect mode left at once


def test_ucb1_plays_each_arm_once_first():
    waits = [d.wait_ms for _, d, _ in walk(at.UCB1(), "A")]
    assert waits[:7] == [100, 150, 200, 250, 300, 400, 500]


# --- metrics ------------------------------------------------------------------------------------

def test_missing_cell_is_reported_unscored_not_filled():
    sc = at.score(synth_cells(), seeds=range(1000, 1003), families=("A", "F"),
                  pols={"adaptive-reorder": at.AdaptiveReorder, "fixed 200": lambda: at.Fixed(200)})
    assert "unscored" in sc["A"]["adaptive-reorder"]
    assert "unscored" in sc["F"]["fixed 200"] and "S4" in sc["F"]["fixed 200"]["unscored"]


def test_gap_share_undefined_when_denominator_is_tiny_and_never_clipped():
    sc = at.score(synth_cells(), seeds=range(1000, 1003), families=("B", "C"),
                  pols={"fixed 50": lambda: at.Fixed(50), "fixed 300": lambda: at.Fixed(300)})
    assert sc["B"]["fixed 50"]["gap_closed_share"] == "undefined"
    assert sc["C"]["fixed 50"]["gap_closed_share"] > 1          # S3 moved to IPv4 below the S3 oracle
    a = at.score(synth_cells(), seeds=range(1000, 1003), families=("A",), pols={"fixed 300": lambda: at.Fixed(300)})
    assert a["A"]["fixed 300"]["gap_closed_share"] < 0


def test_metrics_counts_syns_and_moved_s3_slots():
    m = at.score(synth_cells(), seeds=range(1000, 1002), families=("B",),
                 pols={"fixed 100": lambda: at.Fixed(100)})["B"]["fixed 100"]
    assert m["s3_ipv6_share"] == 0 and m["s3_moved_to_ipv4"] == 40
    assert m["s3_saved_ms_per_moved_slot"] == pytest.approx(171.0 - 122.0)
    assert m["syns_per_connection"] == pytest.approx(80 / 60, abs=1e-4)


def test_percentile_is_a_measured_value():
    xs = [1.0, 2.0, 3.0, 4.0, 100.0]
    assert at._pct(xs, 95) == 100.0 and at._pct(xs, 50) == 3.0


def test_hull_mixes_two_measured_timeouts():
    pts = [(0.0, 54.4), (1.0, 70.7), (1.0, 70.8)]
    assert at.hull_time(pts, 0.75) == pytest.approx(54.4 + 0.75 * 16.3)
    assert at.hull_time(pts, 0.0) == 54.4
    assert at.hull_time([(0.0, 1.0)], 0.5) is None


def test_resample_keeps_cell_sizes_and_only_uses_measured_runs():
    cells = synth_cells()
    rc = at.resample(cells, random.Random(1))
    assert rc.keys() == cells.keys()
    assert all(len(rc[k]) == len(cells[k]) and set(rc[k]) <= set(cells[k]) for k in cells)


def test_expected_table_names_only_known_policies():
    names = set(at.policies())
    for metric, by_fam in at.EXPECTED.items():
        if metric != "headline":
            assert all(set(v) <= names for v in by_fam.values())


def test_score_sets_gives_each_set_exactly_what_score_gives_it_alone():
    cells = synth_cells()
    pols = {"adaptive-rtt": at.AdaptiveRtt, "fixed 100": lambda: at.Fixed(100)}
    sets = {"pre": range(1000, 1004), "full": range(1000, 1010)}
    both = at.score_sets(cells, sets, ("A", "D"), pols)
    for name, ss in sets.items():
        assert both[name] == at.score(cells, ss, ("A", "D"), pols)


def test_bootstrap_keeps_the_registered_intervals_and_adds_the_full_seed_set():
    assert at.BOOT_SETS["preregistered"] == at.BOOT_SEEDS == range(1000, 1200)
    assert at.BOOT_SETS["full_seeds"] == at.SEEDS
