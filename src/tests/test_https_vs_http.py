"""The HTTPS-versus-HTTP comparison (analysis/https_vs_http.py) on synthetic rows: checks against EXPECT."""

from __future__ import annotations

import pytest

from analysis import https_vs_http as hv
from tests.test_https import _record


def http_rows(winner="v6", setup=20.7, n=20, spread=0.05):
    return [{"run_id": f"h{i}", "winner": winner, "setup_ms": round(setup + spread * (i % 5 - 2), 3), "dns_ms": 1.1}
            for i in range(n)]


def https_rows(winner="v6", setup=20.7, ttsc_extra=21.5, rtt=21.1, n=20, spread=0.05):
    rows = []
    for i in range(n):
        s = round(setup + spread * (i % 5 - 2), 3)
        t = round(s + ttsc_extra, 3)
        rows.append({"run_id": f"s{i}", "winner": winner, "setup_ms": s, "dns_ms": 1.2, "ttsc_ms": t, "rtt_win_ms": rtt,
                     "secure_minus_setup_ms": round(t - s, 3), "excess_ms": round(t - s - rtt, 3),
                     "parts_ms": {"ack_to_client_hello": 0.1, "client_hello_to_server_last_byte": 21.2,
                                  "server_last_byte_to_client_encrypted": 0.2},
                     "version": "TLS 1.3", "hrr": False, "client_hello_bytes": 512, "client_hello_segments": 1,
                     "connections_with_client_hello": 1, "key_exchange_group": "x25519"})
    return rows


def test_matching_cell_passes_every_check():
    c = hv.compare_cell(http_rows(), https_rows())
    assert all(v["match"] for v in c["checks"].values())
    assert c["https"]["secure"]["excess_ms"]["median"] == 0.4
    assert c["https"]["tls"]["versions"] == {"TLS 1.3": 20}


def test_winning_family_difference_is_a_mismatch():
    https = https_rows()
    https[3]["winner"] = "v4"
    c = hv.compare_cell(http_rows(), https)
    assert c["checks"]["winning_family"]["match"] is False


@pytest.mark.parametrize("shift,match", [(0.5, True), (3.0, False), (-3.0, False)])
def test_tcp_setup_needs_both_a_large_shift_and_disjoint_cis(shift, match):
    c = hv.compare_cell(http_rows(), https_rows(setup=20.7 + shift))
    assert c["checks"]["tcp_setup"]["match"] is match


def test_large_shift_with_overlapping_cis_is_not_a_mismatch():
    c = hv.compare_cell(http_rows(spread=2.0), https_rows(setup=22.0, spread=2.0))
    assert c["checks"]["tcp_setup"]["cis_overlap"] is True and c["checks"]["tcp_setup"]["match"] is True


@pytest.mark.parametrize("extra,match", [(21.1 - 2.0, True), (21.1 + 5.0, True), (21.1 - 2.5, False), (21.1 + 8.0, False)])
def test_secure_excess_window(extra, match):
    c = hv.compare_cell(http_rows(), https_rows(ttsc_extra=extra))
    assert c["checks"]["secure"]["match"] is match


def test_compare_lists_every_mismatch_and_undetermined_cell():
    http = {("curl", "C0"): http_rows(), ("curl", "S1"): http_rows("v4", 222.2)}
    https = {("curl", "C0"): https_rows(ttsc_extra=40.0),
             ("curl", "S1"): [dict(r, ttsc_ms=None, excess_ms=None) for r in https_rows("v4", 222.2)]}
    d = hv.compare(http, https)
    kinds = {(m["scenario"], m["check"], m.get("undetermined", False)) for m in d["mismatches"]}
    assert kinds == {("C0", "secure", False), ("S1", "secure", True)}
    assert "MISMATCH" in hv.text_report(d) and "n/a" in hv.text_report(d)


def test_run_row_from_a_real_https_record(tmp_path):
    row = hv.run_row(_record(tmp_path))
    assert row["winner"] == "v6" and row["ttsc_ms"] == 40.11 and row["setup_ms"] == 20.03
    assert row["secure_minus_setup_ms"] == 20.08 and row["rtt_win_ms"] == 20.5
    assert row["excess_ms"] == -0.42
    p = row["parts_ms"]
    assert p == {"ack_to_client_hello": 0.03, "client_hello_to_server_last_byte": 20.0,
                 "server_last_byte_to_client_encrypted": 0.05}
    assert round(sum(p.values()), 3) == row["secure_minus_setup_ms"]


def test_run_row_from_an_http_record_has_no_tls_fields():
    from tests.test_orchestrate import _s1_record
    row = hv.run_row(_s1_record())
    assert set(row) == {"run_id", "winner", "setup_ms", "dns_ms"}


def test_expectations_are_the_declared_ones():
    """Changing these after the HTTPS data exist would be tuning; the test pins the declared values."""
    assert hv.EXPECT["tcp_setup_ms"] == {"max_abs_median_difference": 1.0, "and_cis_disjoint": True}
    assert hv.EXPECT["secure_excess_ms"]["window"] == [-2.0, 5.0]
