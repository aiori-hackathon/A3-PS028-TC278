"""Scoring of the wifi-real-v2 campaign on synthetic campaigns: one built to the prediction, then one change at a time."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from analysis import wifi_real_v2 as a
from analysis.wifi_real_v2_predict import CROSSOVER, block_order, pair_order

REPO = Path(__file__).resolve().parents[2]
SIM = a.wifi_sim_cells(json.loads(a.WIFI_SIM_DATA.read_text(encoding="utf-8")))
DOC = (REPO / "docs" / "findings" / "wifi_real_v2.md").read_text(encoding="utf-8")
DELAYS = {"curl": [200.9], "chromium": [301.0]}


def wrap(v):
    return {"value": v, "status": "computed"} if v is not None else {"value": None, "status": "not_observed"}


def family(radio, loss=0):
    return {"configured": {"loss_pct": loss}, "median_ms": {"radio_ms": radio}, "link_radio_ms": [radio] * 20,
            "ping": {"sent": 20, "received": 20}, "rtt_ms": [20.5 + radio] * 20}


def campaign(blocks=20, pairs=100, v6_pair_wins=76):
    """(events, records) of a campaign that meets every prediction."""
    events, records = [], {}

    def add(kind, number, pos, client, scenario):
        wob = (number % 5) * 0.5                     # 0 to 2 ms: the drift of L2 and the spread of T6
        radio = 1.2 + wob
        delay = {"curl": 200.9, "chromium": 301.0}[client]
        if kind == "pair":
            winner, setup = ("v6" if number <= v6_pair_wins else "v4"), 222.0
        else:
            winner = "v4" if scenario in ("S1", "S2") else "v6"
            setup = {"S1": delay + 20.5, "S2": delay + 20.5, "S3": 170.5}.get(scenario, 20.5) + radio
        second = delay if scenario in ("S1", "S2") or kind == "pair" else None
        att = [{"family": "v6", "first_syn_ns": 10**18}]
        att += [{"family": "v4", "first_syn_ns": 10**18 + round(second * 1e6)}] if second else []
        check = {"pass": True, "problems": [], "families": {"v4": family(radio), "v6": family(radio)}}
        rid = f"{kind}{number}_{pos}_{scenario}_{client}"
        records[rid] = {
            "run_id": rid, "client": {"name": client}, "scenario": {"id": scenario, "measured_rtt_ms": {}},
            "packet_observations": {"winning_family": wrap(winner), "attempts": wrap(att)},
            "metrics": {"tcp_setup_time_ms": wrap(setup), "inter_family_attempt_delay_ms": wrap(second),
                        "dns_time_ms": wrap(SIM[client, scenario]["dns"] if kind == "block" else 1.0)},
            "link": {"unit": {"number": number}, "air": {"air_retries": 0, "air_failed": 0},
                     "winning_handshake": {"server_side_handshake_ms": 170.5 if scenario == "S3" else 20.5,
                                           "radio_handshake_ms": radio},
                     "netem_checks": {"pre": [check], "post": check}}}
        small = {f: {"loss_pct": 0, "radio_ms": radio, "sent": 20, "received": 20} for f in ("v4", "v6")}
        events.append({"event": "run", "kind": kind, "number": number, "unit_try": 1, "run_id": rid, "record": rid,
                       "valid": True, "reasons": [], "client": client, "scenario": scenario,
                       "checks": [{"when": w, "problems": [], "families": copy.deepcopy(small)} for w in ("pre", "post")]})
    units = [("block", b, block_order(b)) for b in range(1, blocks + 1)]
    units += [("pair", p, [(c, CROSSOVER[c][0]) for c in pair_order(p)]) for p in range(1, pairs + 1)]
    for kind, number, runs in units:
        events.append({"event": "unit_start", "kind": kind, "number": number, "unit_try": 1})
        for pos, (c, s) in enumerate(runs, 1):
            add(kind, number, pos, c, s)
        events.append({"event": "unit_end", "kind": kind, "number": number, "unit_try": 1, "complete": True, "reason": "complete"})
    return events, records


def analyse(events, records):
    res = a.analyse(events, records.__getitem__, SIM, DELAYS, resamples=200)
    return res, {s["id"]: s["held"] for s in res["scores"]}


def test_a_campaign_built_to_the_prediction_holds_everywhere():
    res, held = analyse(*campaign())
    want = ["W1", "W2", "D1", "T1", "T2", "T3", "T4", "T5", "T6", "P1", "P2", "P3", "P4", "P5", "N1", "L1", "L2", "L3",
            "L4", "K1", "K2", "X1 curl", "X1 chromium", "X2"]
    assert {k: held[k] for k in want} == {k: True for k in want}, res["scores"]
    assert set(held) - set(want) == {"X1, own pings curl", "X1, own pings chromium"}
    assert res["complete"] == {"block": list(range(1, 21)), "pair": list(range(1, 101))}
    assert "curl     S1" in a.report(res) and "FAILED" not in a.report(res)


def each(records, pick, change):
    for r in records.values():
        if pick(r):
            change(r)


def in_cell(*scenarios, client=None):
    return lambda r: r["scenario"]["id"] in scenarios and client in (None, r["client"]["name"])


def shift(ms):
    return lambda r: r["metrics"]["tcp_setup_time_ms"].update(value=r["metrics"]["tcp_setup_time_ms"]["value"] + ms)


@pytest.mark.parametrize("pick,change,fails", [
    (in_cell("S3", client="curl"), lambda r: r["packet_observations"]["winning_family"].update(value="v4"), {"W1", "W2"}),
    (in_cell("S1", client="curl"), lambda r: r["metrics"]["inter_family_attempt_delay_ms"].update(value=205.0), {"D1"}),
    (in_cell("S1", client="curl"), shift(8), {"T3", "P1", "P5"}),
    (in_cell("S4"), shift(-3), {"T1", "T5", "P4"}),
    (in_cell("S6"), lambda r: r["metrics"]["dns_time_ms"].update(value=310.0), {"N1"}),
    (in_cell("S3"), lambda r: r["link"]["winning_handshake"].update(server_side_handshake_ms=172.0), {"L4"}),
    (in_cell("C0"), lambda r: r["link"]["air"].update(air_retries=2), {"K2"}),
])
def test_a_change_fails_exactly_its_own_predictions(pick, change, fails):
    events, records = campaign()
    each(records, pick, change)
    _, held = analyse(events, records)
    assert {k for k, v in held.items() if v is False} == fails


def test_link_predictions_count_the_checks_of_invalid_runs():
    events, records = campaign()
    runs = [e for e in events if e["event"] == "run"]
    for e in runs[:30]:
        e["valid"] = False
        e["reasons"] = ["check after the run: v4: netem client to server took 12 ms"]
        e["checks"][1]["problems"] = ["v4: netem client to server took 12 ms", "v4: 1 packets in the v6 band of ap"]
        for f in e["checks"][1]["families"].values():
            f.update(received=18, radio_ms=9.0)
    _, held = analyse(events, records)
    assert held["K1"] is False and held["L3"] is False


def test_only_complete_units_and_valid_runs_are_analysed():
    events, records = campaign(blocks=3, pairs=2)
    next(e for e in events if e["event"] == "unit_end" and e["number"] == 3)["complete"] = False
    bad = dict(next(e for e in events if e["event"] == "run"), valid=False, reasons=["x"], run_id="again")
    sel = a.select([*events, bad, {"event": "unit_start", "kind": "pair", "number": 3, "unit_try": 1}])
    assert sel["complete"] == {"block": [1, 2], "pair": [1, 2]} and len(sel["runs"]) == 2 * 14 + 4
    assert [(u["kind"], u["number"], u["reason"]) for u in sel["incomplete"]] == [("block", 3, "complete"), ("pair", 3, "no end")]
    assert [r["run_id"] for r in sel["invalid"]] == ["again"]


@pytest.mark.parametrize("wins,held", [(67, False), (68, True), (84, True), (85, False)])
def test_x1_limits_for_curl_are_the_documented_ones(wins, held):
    assert "68–84 wins for curl and 70–86 for Chromium" in DOC
    _, got = analyse(*campaign(blocks=0, pairs=100, v6_pair_wins=wins))
    assert got["X1 curl"] is held


@pytest.mark.parametrize("wins,held", [(69, False), (70, True), (86, True), (87, False)])
def test_x1_limits_for_chromium(wins, held):
    _, got = analyse(*campaign(blocks=0, pairs=100, v6_pair_wins=wins))
    assert got["X1 chromium"] is held


def test_nothing_is_scored_without_data():
    res, held = analyse([], {})
    assert set(held.values()) == {None} and res["cells"]["curl", "C0"]["setup"] is None
    assert "not scored" in a.report(res)


def test_the_scored_ranges_are_the_frozen_ones():
    for text in ("**21.0–25.0 ms**", "**171.0–175.0 ms**", "**222.0–226.5 ms**", "**322.0–326.5 ms**", "**199–204 ms**",
                 "**299–304 ms**", "**148–152.5 ms**", "**−2.5 to +2.5 ms**", "200.3–202.0 ms, Chromium 300.3–302.0 ms",
                 "between 0.9 and 3.5 ms", "at least 1.0 ms in at least 12 of 14 cells", "20.0–21.3 ms", "170.0–171.3 ms",
                 "| **0.76** | **0.78** |", "| 0.80 | 0.82 |", "| 0.80 | 0.81 |", "| 0.71 | 0.73 |"):
        assert text in DOC, text
    assert set(a.SETUP.values()) == {(21.0, 25.0), (171.0, 175.0), (222.0, 226.5), (322.0, 326.5)}
    assert set(a.PENALTY.values()) == {(199.0, 204.0), (299.0, 304.0), (148.0, 152.5), (-2.5, 2.5)}
    assert len(a.SETUP) == 14 and len(a.PENALTY) == 12
