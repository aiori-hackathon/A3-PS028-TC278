"""QUIC against TCP: the pre-registration stays as committed, the QUIC manifests are read and refused
correctly, and each cell is checked item by item against the expectations (synthetic rows, no lab data)."""

import pytest

from analysis import quic_vs_tcp as q
from analysis import summarise as sm


def test_pre_registration_is_unchanged():
    # Committed in e72aeff, before any QUIC run. The results code reads these; it never changes them.
    a, b = q.EXPECT["A"]["chromium"], q.EXPECT["B"]
    assert {c: a[c]["setup_expected_ms"] for c in q.CELLS} == {
        "C0": 26.49, "S1": 329.693, "S2": 328.213, "S3": 177.525, "S6": 27.826}
    assert q.TOL == {"inter_family_ms": 10.0, "second_attempt_ms": 10.0, "setup_ms": 5.0, "setup_long_rtt_ms": 10.0,
                     "s6_after_aaaa_ms": (0.0, 5.0), "hev3_resolution_delay_ms": (45.0, 60.0),
                     "s1_give_up_s": (4.0, 11.0)}
    assert b["chromium"]["S2"]["setup_expected_ms"] == 627.365
    assert b["chromium@hev3"]["S6"]["winners"] == {"v6": 0, "v4": 20, "none": 0}
    assert q.EXPECT["A"]["chromium@hev3"] is q.EXPECT["A"]["chromium"]


def _manifest(tmp_path, name="quic-x", scheme="quic", rows=None, extra=""):
    rows = rows if rows is not None else [
        "| 1 | chromium@hev3 | C0 | `20261206T203357Z` | ok |",
        "| 2 | chromium@hev3 | S2 | `20261206T205559Z` + `20261207T044721Z` | resumed |"]
    (tmp_path / f"{name}.md").write_text(
        f"---\nclients: [chromium@hev3]\nscenarios: [C0, S2]\nreps: 20\nscheme: {scheme}\n{extra}---\n# x\n\n"
        "## Sessions in the dataset\n\n| # | Client | Scenario | Session | Note |\n|---|---|---|---|---|\n"
        + "\n".join(rows) + "\n\n## Notes\n", encoding="utf-8")
    return name


def test_manifest_with_a_resumed_cell_and_a_replaced_run(tmp_path):
    name = _manifest(tmp_path, extra="replaced_runs: [20261206T205627Z_S2_chromium-hev3_r02]\n")
    m = q.load_manifest(name, tmp_path)
    assert m["cells"][("chromium@hev3", "S2")] == ["20261206T205559Z", "20261207T044721Z"]
    assert m["replaced_runs"] == ["20261206T205627Z_S2_chromium-hev3_r02"]


@pytest.mark.parametrize("kw, msg", [
    ({"scheme": "https"}, "scheme must be quic"),
    ({"rows": ["| 1 | chromium@hev3 | C0 | `20261206T203357Z` | ok |"]}, "expected one row per client x scenario"),
    ({"rows": ["| 1 | chromium@hev3 | C0 | `20261206T203357Z` | ok |", "| 2 | chromium@hev3 | C0 | `20261206T203357Z` |",
               "| 3 | chromium@hev3 | S2 | `20261206T205559Z` |"]}, "listed twice"),
    ({"rows": ["| 1 | chromium@hev3 | C0 | `20261206T203357Z` | ok |", "| 2 | curl | S2 | `20261206T205559Z` |"]},
     "cannot read session row"),
    ({"extra": "link: wifi-hwsim\n"}, "header keys unknown"),
])
def test_manifest_refusals(tmp_path, kw, msg):
    with pytest.raises(q.QuicDatasetError, match=msg):
        q.load_manifest(_manifest(tmp_path, **kw), tmp_path)


def test_summarise_refuses_a_quic_manifest_and_names_the_tool(tmp_path):
    name = _manifest(tmp_path)
    with pytest.raises(sm.DatasetError, match="quic_vs_tcp.py"):
        sm.load_manifest(tmp_path / f"{name}.md", require_header=True)


def test_committed_quic_manifests_read():
    plain, hev3 = q.load_manifest("quic"), q.load_manifest("quic-hev3")
    assert plain["clients"] == ["chromium"] and hev3["clients"] == ["chromium@hev3"]
    assert len(plain["cells"]) == len(hev3["cells"]) == 5 and plain["replaced_runs"] == []
    assert hev3["cells"][("chromium@hev3", "S2")] == ["20261206T205559Z", "20261207T044721Z"]
    assert hev3["replaced_runs"] == ["20261206T205627Z_S2_chromium-hev3_r02"]
    for m in (plain, hev3):
        text = m["path"].read_text(encoding="utf-8")
        assert "with QUIC forced by a test flag" in text and "fixed 0.5 s tail wait" in text


def _row(winner="v6", setup=27.0, families=("v6",), v6_starts=(0.0,), first_family="v6", answers=None, **kw):
    r = {"run_id": "x", "rep": 1, "session": "S", "success": winner != "none", "error": None, "winner": winner,
         "setup_ms": setup, "inter_family_ms": None, "dns_ms": 1.0, "rtt_ms": {"v4": 20.5, "v6": 20.5},
         "excess_ms": None if setup is None else setup - 20.5, "attempts": len(families), "families": list(families),
         "first_family": first_family, "v6_attempt_starts_ms": list(v6_starts), "v4_initial": "v4" in families,
         "to_lab_server_443": True, "server_datagrams": 0 if winner == "none" else 5,
         "initial_retransmission_ms": [[]], "client_initial_datagrams_ms": [[0.0, 0.05]],
         "last_client_packet_ms": [30.0], "connection_close": [], "retry_vn_0rtt": 0, "resumption_checks_ok": True,
         "hrr": False, "enable_features_switch": "--enable-features=CDPScreenshotNewSurface",
         "hev3_netlog_events": 0, "hev3_consistent": True, "client_s": 0.9, "icmp_errors": [], "tcp_attempts": 0,
         "answer_ms": answers or {"A": -1.0, "AAAA": -1.0, "HTTPS": -1.2}, "aaaa_answer_after_client_exit_ms": -100.0}
    r.update(kw)
    return r


def _failed(give_up=4000.6, icmp=()):
    return _row(winner="none", setup=None, server_datagrams=0, initial_retransmission_ms=[[301.0, 902.0, 2104.0]],
                client_initial_datagrams_ms=[[0.0, 0.04, 301.0, 902.0, 2104.0, give_up]],
                last_client_packet_ms=[give_up], error="Page.goto: net::ERR_QUIC_PROTOCOL_ERROR at https://x/",
                client_s=4.8, icmp_errors=list(icmp),
                connection_close=[{"from": "client", "reason": "25:No recent network activity after 4000600us."}])


def _verdict(setting, cell, rows, hyp):
    c = q.quic_cell(rows)
    return q.compare_cell(q.EXPECT[hyp][setting][cell], c, rows)


def test_c0_inside_every_window_matches_both_hypotheses():
    rows = [_row(setup=27.0) for _ in range(20)]
    for h in ("A", "B"):
        assert all(c["ok"] for c in _verdict("chromium", "C0", rows, h))


def test_setup_outside_the_tolerance_is_a_miss_with_its_number():
    checks = _verdict("chromium", "C0", [_row(setup=31.6) for _ in range(20)], "A")
    bad = [c for c in checks if not c["ok"]]
    assert [c["item"] for c in bad] == ["quic_setup_time_ms (median)"] and "+5.110" in bad[0]["observed"]


def test_s1_failed_load_matches_b_and_misses_a():
    rows = [_failed() for _ in range(20)]
    assert all(c["ok"] for c in _verdict("chromium", "S1", rows, "B"))
    missed = {c["item"] for c in _verdict("chromium", "S1", rows, "A") if not c["ok"]}
    assert missed == {"winners v6/v4/none", "quic_inter_family_attempt_delay_ms", "second IPv6 attempt",
                      "quic_setup_time_ms (median)"}


def test_one_give_up_below_four_seconds_is_a_per_run_miss():
    rows = [_failed() for _ in range(19)] + [_failed(give_up=3999.627)]
    bad = [c for c in _verdict("chromium@hev3", "S1", rows, "B") if not c["ok"]]
    assert len(bad) == 1 and "1 of 20 runs outside (3999.627)" in bad[0]["observed"]
    assert bad[0]["margin_ms"] == pytest.approx(-0.373)


def test_any_icmp_error_misses_the_failed_load_wording_and_says_where_it_was():
    dns = {"iface": "hl-ctlc", "direction": "sent", "family": "v4", "type": 3, "code": 3, "after_client_exit": False}
    rows = [_failed(icmp=[dns])] + [_failed() for _ in range(19)]
    bad = [c for c in _verdict("chromium", "S1", rows, "B") if not c["ok"]]
    assert [c["item"] for c in bad] == ["no ICMP error"]
    assert "1 of 20 runs, 0 of them on the QUIC path" in bad[0]["observed"]


def test_s6_hev3_v4_win_after_the_a_answer_matches_b_and_misses_a():
    rows = [_row(winner="v4", families=("v4",), v6_starts=(), first_family="v4",
                 answers={"A": -52.2, "AAAA": 248.9, "HTTPS": -52.4}) for _ in range(20)]
    assert all(c["ok"] for c in _verdict("chromium@hev3", "S6", rows, "B"))
    missed = {c["item"] for c in _verdict("chromium@hev3", "S6", rows, "A") if not c["ok"]}
    assert missed == {"winners v6/v4/none", "S6: family of the first Initial", "S6: first Initial after the AAAA answer"}


def test_near_miss_is_a_pass_closer_than_one_ms_to_an_edge():
    rows = [_row(answers={"A": -300.0, "AAAA": -4.6, "HTTPS": -300.0}) for _ in range(20)]
    checks = _verdict("chromium", "S6", rows, "A")
    near = q.near_misses(checks)
    assert [c["item"] for c in near] == ["S6: first Initial after the AAAA answer"]
    assert near[0]["margin_ms"] == pytest.approx(0.4)


def test_figure_points_label_winners_and_failed_loads():
    st = {"median": 27.0, "q1": 26.5, "q3": 27.5}
    tcp = {s: {"runs": 20, "winners": {"v6": 20, "v4": 0, "none": 0}, "ttsc_ms": st} for s in q.CELLS}
    cells = [{"setting": "chromium", "cell": s, "runs": 20, "setup_ms": st,
              "winners": {"v6": 20, "v4": 0, "none": 0}} for s in q.CELLS if s != "S1"]
    cells.append({"setting": "chromium", "cell": "S1", "runs": 20, "setup_ms": None,
                  "winners": {"v6": 0, "v4": 0, "none": 20}, "failed_load": {"give_up_ms": {"median": 4000.6}}})
    pts = q._fig_points({"tcp_reference": {"cells": tcp}, "cells": cells})
    s1 = [p for p in pts if p["cell"] == "S1" and p["series"] == "chromium"][0]
    assert s1["st"] is None and s1["label"] == "chromium: no winner 20/20, failed load, gave up at 4.0 s"
    assert {p["label"] for p in pts if p["cell"] == "C0"} == {"v6 20/20"}
    assert q.FIGURE_LABEL == "QUIC forced by a test flag"
