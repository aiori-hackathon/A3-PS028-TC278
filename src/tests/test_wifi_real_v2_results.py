"""The wifi-real-v2 manifests, the results file and the text that quotes it (no captures needed)."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from analysis import summarise as sm
from analysis import wifi_real_v2_results as rs
from analysis.metrics import wilson_ci
from analysis.wifi_real_v2_predict import CROSSOVER
from tests.test_wifi_real_v2_runner import FakeLab, record_of, runner  # noqa: F401  (runner is a fixture)

REPO = Path(__file__).resolve().parents[2]
DATA = json.loads(rs.DATA.read_text(encoding="utf-8"))
TEXT = (REPO / "docs" / "findings" / "wifi_real_v2.md").read_text(encoding="utf-8")
RESULTS, EXPLORATORY = TEXT.split("\n## Results (13 December 2026)\n")[1].split("\n## Exploratory (after seeing the data)\n")


@pytest.mark.parametrize("name,cells,reps", [("wifi-real-v2", 14, 20), ("wifi-real-v2-crossover", 2, 100)])
def test_manifests(name, cells, reps):
    m = sm.load_manifest(sm.DATASETS_DIR / f"{name}.md", require_header=True)
    assert len(m.shape.cells) == cells and m.shape.reps == reps and m.shape.link == "wifi-real-v2"
    assert {s for _, _, s in m.sessions} == {"20261213T131545Z"}
    with pytest.raises(sm.DatasetError, match="wifi_real_v2_results.py, not by summarise.py"):
        sm.load_dataset(name)
    text = m.path.read_text(encoding="utf-8")
    assert sm.REAL_RADIO_LABEL in text and re.search(r"never certified like lab data, counted in no\s+total", text)
    if name.endswith("crossover"):
        assert set(m.shape.cells) == {(c, s) for c, (s, _) in CROSSOVER.items()}


def test_results_file_is_labelled_and_out_of_every_total():
    assert DATA["label"] == sm.REAL_RADIO_LABEL and DATA["certified"] is False and DATA["counted_in_totals"] is False
    assert [(d["name"], d["runs"], d["certified"], d["counted_in_totals"]) for d in DATA["datasets"]] == [
        ("wifi-real-v2", 280, False, False), ("wifi-real-v2-crossover", 200, False, False)]


def test_every_prediction_is_in_the_text_with_its_verdict():
    scored = {s["id"]: s["held"] for s in DATA["scores"] if s["held"] is not None}
    said = {m[1].lower(): m[2] == "held" for m in re.finditer(r"^\| ([A-Z]\d(?: \w+)?) \| (held|\*\*FAILED\*\*) \|", RESULTS, re.M)}
    assert said == {k.lower(): v for k, v in scored.items()} and len(said) == 24
    assert [k for k, v in scored.items() if not v] == ["T6", "L4", "X1 curl", "X2"]
    assert "**20 of 24 held, 4 failed.**" in RESULTS and "never tested, except M1" in RESULTS
    assert "shaped by the v1 pilot" in RESULTS


def test_cell_table_matches_the_data():
    for key, v in DATA["cells"].items():
        name = key.replace("chromium/", "Chromium ").replace("curl/", "curl ")
        row = next(x for x in RESULTS.splitlines() if x.startswith(f"| {name} |"))
        assert f"| {v['v6_wins']}/20 | {v['setup']['median']:.2f} [" in row


def test_t6_check_in_the_text():
    t = DATA["t6_check"]
    assert all(x["differ"] == 0 for x in t["recomputed"].values())
    assert {k: v["runs"] for k, v in t["recomputed"].items()} == {"wifi-real-v2": 280, "core": 280, "veth-control-43": 80,
                                                                  "wifi-sim": 280}
    rows = [(s, r) for s, rows in t["raw"].items() for r in rows]
    assert len(rows) == 30
    for s, r in rows:
        assert f"| {s} | {r['block']} | {r['setup_ms']:.3f} | {r['recomputed_ms']:.3f} | {r['radio_ms']:.3f} |" in RESULTS
        assert r["capture"] in RESULTS


def test_exploratory_numbers():
    x = DATA["exploratory"]
    v4 = x["v4_left_first"]
    assert (x["same_order_at_client"], x["runs"], x["v6_left_first"]) == (200, 200, {"runs": 165, "v6_won": 165})
    assert v4["largest_gap_at_client_ms"] < rs.TOGETHER_MS
    assert f"| curl, `Gv6d200` | {v4['curl']['runs']} | {v4['curl']['v6_won']} | 0 |" in EXPLORATORY
    assert f"| Chromium, `Gv6d300` | {v4['chromium']['runs']} | 0 | {v4['chromium']['v4_won']} |" in EXPLORATORY
    assert f"{x['departure_order_differs_without_uplink']} of\n200 runs" in EXPLORATORY
    assert "no reason is claimed" in EXPLORATORY and "It is unexplained." in EXPLORATORY
    ci = wilson_ci(75, 100)
    assert f"[{ci['lo']:.2f}, {ci['hi']:.2f}]" in RESULTS


TCPDUMP = """1797167914.100000000 IP6 2001:db8:28:6::1.50000 > 2001:db8:28:6::2.80: Flags [S], seq 100, win 64800, length 0
1797167914.300000000 IP 192.0.2.1.50001 > 192.0.2.2.80: Flags [S], seq 200, win 64240, length 0
1797167914.322000000 IP 192.0.2.2.80 > 192.0.2.1.50001: Flags [S.], seq 700, ack 201, win 65160, length 0
1797167914.322050000 IP 192.0.2.1.50001 > 192.0.2.2.80: Flags [.], ack 701, win 63, length 0
1797167914.322100000 IP 192.0.2.1.50001 > 192.0.2.2.80: Flags [P.], seq 201:275, ack 701, win 63, length 74: HTTP
"""


def test_setup_time_from_tcpdump_text():
    assert rs.setup_from_text(TCPDUMP) == {"setup_ms": 222.05, "packets": [1, 3, 4]}


def test_check_runs_finds_what_is_wrong(runner, tmp_path, monkeypatch):  # noqa: F811
    FakeLab(monkeypatch)
    runner.environment["git_commit"] = "abc1234"
    recs = []
    for n in (1, 2):
        recs.append(record_of(tmp_path, runner.run("block", n, 1, "curl", "S1", 1)))
        recs[-1]["cross_checks"] = {"status": "agree", "conflicts": []}     # the fake capture has no HTTP response
    shape, sessions = sm.Shape(("curl",), ("S1",), 2, link="wifi-real-v2"), [("curl", "S1", "20261214T100000Z")]
    assert rs.check_runs("wifi-real-v2", shape, sessions, recs) == []

    def broken(change):
        bad = copy.deepcopy(recs)
        change(bad)
        return " ".join(rs.check_runs("wifi-real-v2", shape, sessions, bad))
    assert "runs, not one each" in broken(lambda b: b.pop())
    assert "runs, not one each" in broken(lambda b: b[1]["link"]["unit"].update(number=1))
    assert "not a block run" in broken(lambda b: b[0]["link"]["unit"].update(kind="pair"))
    assert "invalid" in broken(lambda b: b[0]["link"].update(validity={"valid": False, "reasons": ["x"]}))
    assert "-dirty" in broken(lambda b: b[0]["environment"].update(git_commit="abc-dirty"))
    assert "the manifest declares" in broken(lambda b: b[0]["scenario"].update(id="S2"))
