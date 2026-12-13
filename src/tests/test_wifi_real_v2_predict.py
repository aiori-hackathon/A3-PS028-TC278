"""The wifi-real-v2 prediction's arithmetic and its fixed run order (no capture, no lab)."""

from pathlib import Path

import pytest

from analysis import wifi_real_v2_predict as v2

DOC = Path(__file__).resolve().parents[2] / "docs" / "findings" / "wifi_real_v2.md"


def test_every_block_has_each_cell_once_and_the_order_is_the_documented_one():
    cells = {(c, s) for c in v2.CLIENTS for s in v2.SCENARIOS}
    text = DOC.read_text()
    for b in range(1, v2.BLOCKS + 1):
        order = v2.block_order(b)
        assert len(order) == 14 and set(order) == cells
        assert f"| {b} | " + ", ".join(f"{s} {c}" for c, s in order) + " |" in text
    chromium_first = " ".join(str(p) for p in range(1, v2.PAIRS + 1) if v2.pair_order(p)[0] == "chromium")
    assert f"Chromium first: {chromium_first}." in text


def test_win_fraction_counts_combinations_and_a_tie_is_not_an_ipv6_win():
    # IPv6 completes at 220 + x6, IPv4 at 201 + 20 + 1 = 222: x6 = 0 and 1 win, 2 (a tie) and 3 do not
    assert v2.win_fraction([201.0], [0, 1, 2, 3], [1.0], 220) == 0.5
    assert v2.win_fraction([201.0], [0.0], [5.0], 100) == 1.0


def test_phi_and_simulated_penalties_without_spread():
    assert v2.phi(5, 5, 1) == 0.5
    sim = v2.simulate_cells({1: {"v4": [2.0], "v6": [2.0]}}, {"curl": [201.0], "chromium": [301.0]}, 20, 2)
    assert sim["penalty S1/S2 curl"] == pytest.approx([201, 201]) and sim["penalty S3"] == pytest.approx([150, 150])
    assert sim["median C0"] == [22, 22]
