"""The HTTPS-versus-HTTP comparison (analysis/https_vs_http.py) on synthetic rows: checks against EXPECT."""

from __future__ import annotations

import json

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


# --- kernel confound ------------------------------------------------------------------------------

K38, K43 = "7.0.0-38-generic", "7.0.0-43-generic"


def test_different_kernels_are_a_confound_with_the_known_shift():
    kc = hv.kernel_confound({"http": [K38], "https": [K43]}, [])
    assert kc["differ"] and kc["known_shift"]["delta_median_ms"] == -0.618
    assert kc["known_shift"]["cis_overlap"] is False
    assert "proposed_control" not in kc                       # no TCP setup mismatch: nothing to propose


def test_tcp_setup_mismatch_across_kernels_proposes_the_same_kernel_control():
    d = hv.compare({("curl", "S1"): http_rows(setup=222.2)}, {("curl", "S1"): https_rows(setup=220.0)})
    kc = hv.kernel_confound({"http": [K38], "https": [K43]}, d["mismatches"])
    pc = kc["proposed_control"]
    assert kc["tcp_setup_mismatches"] == ["curl S1"]
    assert pc["scenarios"] == ["C0", "S1"] and pc["clients"] == ["curl", "chromium"] and pc["reps"] == 20
    assert pc["kernel"] == [K43]
    assert pc["command"].endswith("--only C0:curl,C0:chromium,S1:curl,S1:chromium")
    assert "--scheme" not in pc["command"]                    # the control is plain HTTP
    d["kernel_confound"] = kc
    text = hv.text_report(d)
    assert "CONFOUND: kernels differ" in text and "-0.618 ms" in text
    assert "run the same-kernel HTTP control before explaining it by TLS" in text


def test_same_kernel_is_no_confound_and_secure_mismatch_alone_proposes_nothing():
    d = hv.compare({("curl", "C0"): http_rows()}, {("curl", "C0"): https_rows(ttsc_extra=40)})
    assert [m["check"] for m in d["mismatches"]] == ["secure"]
    assert not hv.kernel_confound({"http": [K43], "https": [K43]}, d["mismatches"])["differ"]
    assert "proposed_control" not in hv.kernel_confound({"http": [K38], "https": [K43]}, d["mismatches"])


# --- same-kernel control and NetLog -----------------------------------------------------------------

def test_same_kernel_control_splits_the_shift_and_leaves_the_checks_alone():
    d = hv.compare({("curl", "S1"): http_rows(setup=222.2), ("curl", "S2"): http_rows(setup=222.2)},
                   {("curl", "S1"): https_rows(setup=221.4), ("curl", "S2"): https_rows(setup=221.4)})
    before = [dict(m) for m in d["mismatches"]]
    hv.add_same_kernel(d, {("curl", "S1"): http_rows(setup=221.3)})
    s1, s2 = d["cells"]
    assert s1["setup_steps"]["kernel"]["delta_median_ms"] == -0.9
    assert s1["setup_steps"]["tls"]["delta_median_ms"] == 0.1
    assert s1["setup_steps"]["tls_within_expectation"] is True
    assert s1["same_kernel_http"]["n"] == 20 and s1["setup_steps"]["winners_same_kernel_match"]
    assert "same_kernel_http" not in s2                        # only the cells the control covers
    assert d["mismatches"] == before                           # pre-registered checks unchanged


def _netlog(events, tmp_path):
    types = {"SSL_CONNECT": 1, "CERT_VERIFIER_JOB": 2, "CERT_VERIFIER_REQUEST_BOUND_TO_JOB": 3}
    phases = {"PHASE_NONE": 0, "PHASE_BEGIN": 1, "PHASE_END": 2}
    ev = [{"time": str(t), "type": types[n], "phase": phases[p], "source": {"id": sid, "type": 0}, "params": prm}
          for t, n, p, sid, prm in events]
    path = tmp_path / "n.json"
    path.write_text(json.dumps({"constants": {"logEventTypes": types, "logEventPhase": phases}, "events": ev}))
    return path


def test_netlog_tls_reads_the_cert_verifier_job_of_the_completed_socket(tmp_path):
    """Order as Chromium logs it: the job begins before the socket's request is bound to it."""
    path = _netlog([(100, "SSL_CONNECT", "PHASE_BEGIN", 7, {}),
                    (121, "CERT_VERIFIER_JOB", "PHASE_BEGIN", 9, {}),
                    (121, "CERT_VERIFIER_REQUEST_BOUND_TO_JOB", "PHASE_NONE", 7, {"source_dependency": {"id": 9}}),
                    (126, "CERT_VERIFIER_JOB", "PHASE_END", 9, {}),
                    (127, "SSL_CONNECT", "PHASE_END", 7, {"cipher_suite": 4865})], tmp_path)
    assert hv.netlog_tls(path) == {"ssl_connect_ms": 27, "cert_verifier_job_ms": 5}


def test_netlog_tls_without_a_completed_connect_or_job_is_none(tmp_path):
    assert hv.netlog_tls(_netlog([(100, "SSL_CONNECT", "PHASE_BEGIN", 7, {})], tmp_path)) is None
    assert hv.netlog_tls(_netlog([(100, "SSL_CONNECT", "PHASE_BEGIN", 7, {}),
                                  (127, "SSL_CONNECT", "PHASE_END", 7, {"cipher_suite": 4865})], tmp_path)) is None
