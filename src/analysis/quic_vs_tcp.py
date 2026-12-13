"""QUIC against TCP for Chromium: expectations, fixed before any QUIC run (pre-registration).

All results are "with QUIC forced by --origin-to-force-quic-on (a test flag)". Nothing here or in the
results says anything about normal browsing, where Chromium learns of QUIC through Alt-Svc or DNS
HTTPS records and TCP remains available.

Two settings, the same five cells (C0, S1, S2, S3, S6), 20 runs per cell:
  chromium        Chromium defaults (HappyEyeballsV3 at its default, disabled)
  chromium@hev3   identical, plus --enable-features=HappyEyeballsV3

Two hypotheses, both committed in the same commit, before the pilot:
  A  what Chromium's TCP results (dataset https-core, 5 Dec 2026) lead us to expect.
  B  a reading of the Chromium source at 156.0.8078.4 (commit f842f52e). Interpretation (source
     reading) only: the claims in the results rest on packets, not on the source.
A mismatch against either is a finding to report, never something to tune away.

Metrics used (new names; the TCP metrics are not redefined, see docs/run_record_schema.md, 0.8):
  quic_setup_time_ms                  first client Initial of the run to the first client 1-RTT
                                      (short-header) packet on the winning attempt
  quic_inter_family_attempt_delay_ms  second family's first client Initial minus the first family's
  attempt                             one client 4-tuple plus the client's original DCID
The nearest TCP counterpart of quic_setup_time_ms is time_to_secure_connection_ms (TTSC), which also
ends at the client's first packet under application keys. QUIC folds the transport and TLS handshakes
into one round trip, so hypothesis A expects E = TTSC(https-core) - one RTT of the winning family.
"""

from __future__ import annotations

CELLS = ("C0", "S1", "S2", "S3", "S6")
SETTINGS = ("chromium", "chromium@hev3")
REPS = 20

# Chromium in https-core (manifest docs/datasets/https-core.md), medians over 20 records per cell, read
# from the records on 2026-12-06. rtt_ms is the winning family's pre-run ping median.
REFERENCE = {
    "dataset": "https-core",
    "client": "chromium",
    "cells": {
        "C0": {"session": "20261205T082449Z", "winners": {"v6": 20, "v4": 0, "none": 0}, "tcp_setup_ms": 20.088,
               "ttsc_ms": 46.615, "inter_family_ms": None, "dns_ms": 0.764, "winning_rtt_ms": 20.125},
        "S1": {"session": "20261205T083406Z", "winners": {"v6": 0, "v4": 20, "none": 0}, "tcp_setup_ms": 321.568,
               "ttsc_ms": 350.093, "inter_family_ms": 300.949, "dns_ms": 0.839, "winning_rtt_ms": 20.4},
        "S2": {"session": "20261205T084345Z", "winners": {"v6": 0, "v4": 20, "none": 0}, "tcp_setup_ms": 321.162,
               "ttsc_ms": 348.763, "inter_family_ms": 300.853, "dns_ms": 0.792, "winning_rtt_ms": 20.55,
               "v6_rtt_ms": 621.0},
        "S3": {"session": "20261205T085249Z", "winners": {"v6": 20, "v4": 0, "none": 0}, "tcp_setup_ms": 170.182,
               "ttsc_ms": 348.525, "inter_family_ms": None, "dns_ms": 0.915, "winning_rtt_ms": 171.0},
        "S6": {"session": "20261205T092035Z", "winners": {"v6": 20, "v4": 0, "none": 0}, "tcp_setup_ms": 21.021,
               "ttsc_ms": 48.876, "inter_family_ms": None, "dns_ms": 301.318, "winning_rtt_ms": 21.05},
    },
    # Chromium's overhead beyond two round trips in C0 over TCP+TLS: TTSC - 2 x RTT = 46.615 - 2 x 20.125.
    "c0_overhead_ms": 6.365,
}


def _e(cell: str) -> float:
    c = REFERENCE["cells"][cell]
    return round(c["ttsc_ms"] - c["winning_rtt_ms"], 3)


# Tolerances (project choices; no RFC defines QUIC timing).
TOL = {
    "inter_family_ms": 10.0,       # |median - expected|
    "second_attempt_ms": 10.0,     # |median - expected|
    "setup_ms": 5.0,               # |median quic_setup_time_ms - E|
    "setup_long_rtt_ms": 10.0,     # hypothesis B, S2 (621 ms RTT, Initial retransmissions expected)
    "s6_after_aaaa_ms": (0.0, 5.0),            # first Initial after the AAAA answer arrives
    "hev3_resolution_delay_ms": (45.0, 60.0),  # B, chromium@hev3, S6: first Initial after the A answer
    "s1_give_up_s": (4.0, 11.0),   # B, S1: last client packet after the first Initial
}
NAV_LIMIT_S = 60  # the runner's navigation limit for QUIC runs (client_chromium.py)

# What a failed load must look like (hypothesis B, S1, both settings). Packet-level unless marked.
FAILED_LOAD_S1 = {
    "packets": [
        "client Initials go only to [2001:db8:28:6::2]:443, from one source port, with one original DCID "
        "(one attempt)",
        "the first flight is one or two Initial datagrams (Chromium's ClientHello was 1,914-2,010 bytes over TCP)",
        "retransmissions repeat the ClientHello's CRYPTO offsets (decrypted Initial); the gaps between "
        "successive retransmission flights do not shrink (background: RFC 9002 section 6.2.1 backoff; no "
        "gap value is pre-registered)",
        "no server packet, no ICMP error, no IPv4 Initial, no TCP SYN",
        "the client's last packet on the attempt is 4-11 s after its first Initial (background: the pinned "
        "quiche has kInitialIdleTimeoutSecs = 5 and kMaxTimeForCryptoHandshakeSecs = 10, "
        "quiche/quic/core/quic_constants.h:159,163 at a1628192), and it sends nothing on that attempt after it",
    ],
    "client_log": [
        "Playwright reports a navigation error containing net::ERR_QUIC_PROTOCOL_ERROR (Interpretation "
        "(source reading): net/quic/quic_chromium_client_session.cc:2258 runs the connect callback with "
        "ERR_QUIC_PROTOCOL_ERROR when the connection closes before the handshake)",
        f"the error comes before the {NAV_LIMIT_S} s navigation limit (not a Playwright timeout)",
    ],
    "record": "a full record with outcome.success false; a valid outcome, not a harness error",
}

_HTCP = {  # hypothesis A, per cell (the same for both settings: there are no HEv3-on TCP data)
    "C0": {"winners": {"v6": 20, "v4": 0, "none": 0}, "inter_family_ms": None, "second_v6_attempt_ms": None,
           "setup_expected_ms": _e("C0"), "setup_tol_ms": TOL["setup_ms"]},
    "S1": {"winners": {"v6": 0, "v4": 20, "none": 0}, "inter_family_ms": REFERENCE["cells"]["S1"]["inter_family_ms"],
           "second_v6_attempt_ms": 250.0, "setup_expected_ms": _e("S1"), "setup_tol_ms": TOL["setup_ms"]},
    "S2": {"winners": {"v6": 0, "v4": 20, "none": 0}, "inter_family_ms": REFERENCE["cells"]["S2"]["inter_family_ms"],
           "second_v6_attempt_ms": 250.0, "setup_expected_ms": _e("S2"), "setup_tol_ms": TOL["setup_ms"]},
    "S3": {"winners": {"v6": 20, "v4": 0, "none": 0}, "inter_family_ms": None, "second_v6_attempt_ms": None,
           "setup_expected_ms": _e("S3"), "setup_tol_ms": TOL["setup_ms"]},
    "S6": {"winners": {"v6": 20, "v4": 0, "none": 0}, "inter_family_ms": None, "second_v6_attempt_ms": None,
           "setup_expected_ms": _e("S6"), "setup_tol_ms": TOL["setup_ms"],
           "first_initial_family": "v6", "first_initial_after_aaaa_ms": TOL["s6_after_aaaa_ms"],
           "dns_ms_about": REFERENCE["cells"]["S6"]["dns_ms"]},
}

_S2_B_SETUP = round(REFERENCE["cells"]["S2"]["v6_rtt_ms"] + REFERENCE["c0_overhead_ms"], 3)   # 627.365

_B_DEFAULT = {  # hypothesis B, chromium (HappyEyeballsV3 off): one QUIC attempt to the first address
    "C0": {**_HTCP["C0"]},
    "S1": {"winners": {"v6": 0, "v4": 0, "none": 20}, "inter_family_ms": None, "second_v6_attempt_ms": None,
           "setup_expected_ms": None, "failed_load": FAILED_LOAD_S1},
    "S2": {"winners": {"v6": 20, "v4": 0, "none": 0}, "inter_family_ms": None, "second_v6_attempt_ms": None,
           "setup_expected_ms": _S2_B_SETUP, "setup_tol_ms": TOL["setup_long_rtt_ms"],
           "note": "v6 Initial retransmissions are likely before the first server packet (about 621 ms); "
                   "recorded, no count pre-registered"},
    "S3": {**_HTCP["S3"]},
    "S6": {**_HTCP["S6"]},
}

_B_HEV3 = {  # hypothesis B, chromium@hev3
    "C0": {**_HTCP["C0"]},
    "S1": {**_B_DEFAULT["S1"]},
    "S2": {**_B_DEFAULT["S2"]},
    "S3": {**_HTCP["S3"]},
    "S6": {"winners": {"v6": 0, "v4": 20, "none": 0}, "inter_family_ms": None, "second_v6_attempt_ms": None,
           "setup_expected_ms": _e("C0"), "setup_tol_ms": TOL["setup_ms"],
           "first_initial_family": "v4", "first_initial_after_a_ms": TOL["hev3_resolution_delay_ms"],
           "note": "no v6 Initial; dns_time_ms still about 300 ms, because the AAAA query was sent before the "
                   "first Initial and is answered after it"},
}

SOURCE_READING = {  # Interpretation (source reading), Chromium 156.0.8078.4 at f842f52e
    "both": [
        "net/http/http_stream_factory_job.cc:145-148: with ShouldForceQuic the main job uses QUIC",
        "net/http/http_stream_factory_job_controller.cc:925-926: no DNS-ALPN H3 job when QUIC is forced",
        "net/quic/quic_session_pool.cc:2877-2881 and net/quic/crypto/proof_verifier_chromium.cc:427-430: "
        "QUIC accepts a non-built-in root only for hosts in --origin-to-force-quic-on; verification still runs",
    ],
    "chromium": [
        "net/base/features.cc:126: kHappyEyeballsV3 FEATURE_DISABLED_BY_DEFAULT",
        "net/quic/quic_session_pool_direct_job.cc:190-229: one QuicSessionAttempt to ip_endpoints.front() "
        "(comment: 'This logic only knows how to try one endpoint result')",
    ],
    "chromium@hev3": [
        "net/http/http_stream_factory_job_controller.cc:908-913: with HEv3 on, the request goes to the HttpStreamPool",
        "net/http/http_stream_pool_job.cc:44-46: a forced-QUIC group allows only QUIC (no TCP-based attempt)",
        "net/http/http_stream_pool_attempt_manager.cc:1343-1346: one QUIC attempt ('Support multiple QUIC attempts' "
        "is a TODO); :1650-1676: it goes to ipv6_endpoints[0], else ipv4_endpoints[0]",
        "net/http/http_stream_pool_attempt_manager.cc:922-926: when the QUIC attempt fails and TCP is not allowed, "
        "the request fails",
        "net/dns/dns_task_results_manager.cc:80-84 and 283-316: when A arrives before AAAA, the IPv4 endpoints "
        "are published after a 50 ms resolution delay; :341-343: endpoints wait for the HTTPS-record answer",
    ],
}

EXPECT = {
    "framing": "with QUIC forced by --origin-to-force-quic-on (a test flag)",
    "cells": CELLS, "settings": SETTINGS, "reps": REPS, "tolerances": TOL,
    "A": {"chromium": _HTCP, "chromium@hev3": _HTCP},
    "B": {"chromium": _B_DEFAULT, "chromium@hev3": _B_HEV3},
    "source_reading": SOURCE_READING,
    "mismatch_rules": [
        "winner counts (v6 / v4 / none) differ from the hypothesis",
        "quic_inter_family_attempt_delay_ms observed where the hypothesis has none, or the reverse, or its "
        "median is more than tolerances.inter_family_ms from the expected value",
        "a second v6 attempt (new DCID and source port to the same address) absent where expected, present where "
        "not, or its median start more than tolerances.second_attempt_ms from the expected value",
        "|median quic_setup_time_ms - setup_expected_ms| > setup_tol_ms (cells with an expected setup)",
        "S6: a first Initial of another family than first_initial_family, or outside the window after the "
        "named DNS answer",
        "S1 under B: any item of the failed-load description not met",
    ],
}


# =====================================================================================================
# Results (added after the campaign, 7 Dec 2026). Everything above this line is the pre-registration
# and is not changed: the code below reads it and reports each cell against it.
#
#     .venv/bin/python src/analysis/quic_vs_tcp.py            # print the comparison, write the data file and figures
#     .venv/bin/python src/analysis/quic_vs_tcp.py --check    # recompute and compare with the data file
#     .venv/bin/python src/analysis/quic_vs_tcp.py --data-only
#
# Datasets: docs/datasets/quic.md (chromium) and docs/datasets/quic-hev3.md (chromium@hev3), certified
# here through check_batch (scheme quic), and the TCP reference https-core through summarise's own
# refusal rules. Writes docs/figures/quic_vs_tcp_data.json, the report figure
# docs/figures/fig7_quic_vs_tcp_full.{svg,png} and the slide figure docs/figures/slides/slide_quic_vs_tcp.{svg,png}.
# =====================================================================================================

import argparse  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import statistics  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[2]
DATASETS_DIR = REPO / "docs" / "datasets"
RUNS_DIR = REPO / "data" / "generated" / "runs"
OUT = REPO / "docs" / "figures"
DATA_FILE = "quic_vs_tcp_data.json"
REPORT_NAME = "fig7_quic_vs_tcp_full"
SLIDE_NAME = "slide_quic_vs_tcp"
QUIC_DATASETS = {"chromium": "quic", "chromium@hev3": "quic-hev3"}
TCP_DATASET = "https-core"
FIGURE_LABEL = "QUIC forced by a test flag"
SERVER_V6, SERVER_V4 = "2001:db8:28:6::2", "192.0.2.2"
QUIC_PATH_IFACES = ("hl-v4c", "hl-v6c")
NEAR_MS = 1.0   # reporting aid only (not a window): a value inside its window by less than this is listed

TAG_PKT, TAG_LOG, TAG_DER, TAG_INT = ("Packet-level (pcap)", "Client log", "Derived (pcap − lab RTT)",
                                      "Interpretation")
_MANIFEST_KEYS = {"title", "description", "clients", "scenarios", "reps", "scheme", "replaced_runs"}
_ROW = re.compile(r"^\|\s*\d+\s*\|\s*(chromium(?:@hev3)?)\s*\|\s*(C0|S\d)\s*\|([^|]*)\|")


class QuicDatasetError(Exception):
    pass


# --- manifests ---------------------------------------------------------------------------------------

def load_manifest(name: str, datasets_dir: Path = DATASETS_DIR) -> dict:
    """A QUIC manifest: the https-core format with scheme: quic. A cell may list more than one session
    (a batch completed by a re-run); a run the batch check flags must be named in replaced_runs."""
    from analysis.summarise import DatasetError, _front_matter
    path = datasets_dir / f"{name}.md"
    if not path.is_file():
        raise QuicDatasetError(f"no dataset manifest {path}")
    try:
        header, body = _front_matter(path, path.read_text(encoding="utf-8"))
    except DatasetError as exc:
        raise QuicDatasetError(str(exc)) from exc
    if header is None:
        raise QuicDatasetError(f"{path}: no header")
    unknown = sorted(set(header) - _MANIFEST_KEYS)
    missing = sorted({"clients", "scenarios", "reps", "scheme"} - set(header))
    if unknown or missing:
        raise QuicDatasetError(f"{path}: header keys unknown {unknown}, missing {missing}")
    if header["scheme"] != "quic":
        raise QuicDatasetError(f"{path}: scheme must be quic, got {header['scheme']!r}")
    clients, scenarios, reps = header["clients"], header["scenarios"], header["reps"]
    if not set(clients) <= set(SETTINGS) or not set(scenarios) <= set(CELLS):
        raise QuicDatasetError(f"{path}: clients must be from {SETTINGS} and scenarios from {CELLS}")
    if isinstance(reps, bool) or not isinstance(reps, int) or reps < 1:
        raise QuicDatasetError(f"{path}: reps must be a whole number of at least 1")
    replaced = header.get("replaced_runs") or []
    if not isinstance(replaced, list) or not all(isinstance(x, str) for x in replaced):
        raise QuicDatasetError(f"{path}: replaced_runs must be a list of run IDs")
    try:
        section = body.split("## Sessions in the dataset", 1)[1].split("\n## ", 1)[0]
    except IndexError as exc:
        raise QuicDatasetError(f"{path}: no 'Sessions in the dataset' section") from exc
    cells: dict[tuple[str, str], list[str]] = {}
    for line in section.splitlines():
        m = _ROW.match(line)
        if not m:
            if re.match(r"^\|\s*\d+\s*\|", line):
                raise QuicDatasetError(f"{path}: cannot read session row: {line.strip()}")
            continue
        key = (m[1], m[2])
        sessions = re.findall(r"`(\d{8}T\d{6}Z)`", m[3])
        if key in cells or not sessions:
            raise QuicDatasetError(f"{path}: cell {key} listed twice or without a session")
        cells[key] = sessions
    want = {(c, s) for c in clients for s in scenarios}
    if set(cells) != want:
        raise QuicDatasetError(f"{path}: expected one row per client x scenario {sorted(want)}, got {sorted(cells)}")
    return {"name": name, "path": path, "clients": list(clients), "scenarios": list(scenarios), "reps": reps,
            "replaced_runs": list(replaced), "cells": cells}


def certified_records(manifest: dict, repo: Path = REPO) -> dict[tuple[str, str], list[dict]]:
    """One good record per repetition and cell, from check_batch (scheme quic). Refuses a cell with a
    missing repetition, a batch problem, or a flagged run that the manifest does not name as replaced."""
    from analysis.check_batch import check_batch
    out, seen_replaced = {}, set()
    for (client, scen), sessions in manifest["cells"].items():
        res = check_batch(client, scen, manifest["reps"], sessions, repo=repo, scheme="quic")
        flagged = {r.run_id for r in res.runs if not r.good}
        unlisted = sorted(flagged - set(manifest["replaced_runs"]))
        good_but_listed = sorted({r.run_id for r in res.runs if r.good} & set(manifest["replaced_runs"]))
        if res.batch_problems or res.missing_reps or unlisted or good_but_listed:
            raise QuicDatasetError(f"{manifest['name']} {client}/{scen}: batch problems {res.batch_problems}, "
                                   f"missing repetitions {res.missing_reps}, flagged runs not in replaced_runs "
                                   f"{unlisted}, replaced_runs that pass {good_but_listed}")
        seen_replaced |= flagged
        good = sorted((r for r in res.runs if r.good), key=lambda r: r.rep)
        out[(client, scen)] = [json.loads((repo / "data" / "generated" / "runs" / f"{r.run_id}.json")
                                          .read_text(encoding="utf-8")) for r in good]
    stray = sorted(set(manifest["replaced_runs"]) - seen_replaced)
    if stray:
        raise QuicDatasetError(f"{manifest['name']}: replaced_runs not found among the cells' runs: {stray}")
    return out


# --- per run ---------------------------------------------------------------------------------------

def _val(f: dict | None):
    return f.get("value") if f and f.get("status") == "computed" else None


def _ms(ns: int, ref: int) -> float:
    return round((ns - ref) / 1e6, 3)


def pcap_facts(rec: dict, repo: Path = REPO) -> dict:
    """What the record does not hold, from its capture: ICMP errors (where and which way), TCP attempts,
    and the DNS answer times for www.hl.test relative to the first client Initial."""
    from analysis.parse_pcap import parse
    ts = rec["timestamps"]
    tl = parse(repo / rec["evidence"]["pcap_path"], (ts["client_start_epoch_ns"], ts["capture_end_epoch_ns"]))
    ifmap = rec["environment"].get("capture_interfaces", {})
    end = ts["client_end_epoch_ns"]
    icmp = [{"iface": ifmap.get(str(p.ifindex), str(p.ifindex)), "direction": "sent" if p.outgoing else "received",
             "family": p.family, "type": p.icmp_type, "code": p.icmp_code, "after_client_exit": p.ts_ns > end}
            for p in tl.icmp_errors]
    att = rec["quic"]["attempts_detail"]["value"] or []
    t0 = min((a["first_initial_ns"] for a in att), default=None)
    answers = {}
    for d in tl.dns:
        if d.qname.rstrip(".") == "www.hl.test" and d.response_ns is not None and d.qtype not in answers:
            answers[d.qtype] = d.response_ns
    return {"icmp_errors": icmp, "tcp_attempts": len(tl.attempts),
            "answer_ms": {k: (_ms(v, t0) if t0 is not None else None) for k, v in sorted(answers.items())},
            "aaaa_answer_after_client_exit_ms": _ms(answers["AAAA"], end) if "AAAA" in answers else None}


def run_row(rec: dict, repo: Path | None = REPO) -> dict:
    m, q = rec["metrics"], rec["quic"]
    att = q["attempts_detail"]["value"] or []
    t0 = min((a["first_initial_ns"] for a in att), default=None)
    first = min(att, key=lambda a: a["first_initial_ns"]) if att else None
    winner = rec["packet_observations"]["winning_family"]["value"]
    rtt = {f: rec["scenario"]["measured_rtt_ms"][f].get("value") for f in ("v4", "v6")}
    setup = _val(m["quic_setup_time_ms"])
    ts = rec["timestamps"]
    row = {
        "run_id": rec["run_id"], "rep": rec["scenario"]["repetition"], "session": rec["environment"]["session_id"],
        "success": bool(rec["outcome"]["success"]), "error": rec["outcome"]["error"],
        "winner": winner or "none", "setup_ms": setup,
        "inter_family_ms": _val(m["quic_inter_family_attempt_delay_ms"]), "dns_ms": _val(m["dns_time_ms"]),
        "rtt_ms": rtt, "excess_ms": round(setup - rtt[winner], 3) if setup is not None and rtt.get(winner) else None,
        "attempts": len(att), "families": sorted(a["family"] for a in att),
        "first_family": first["family"] if first else None,
        "v6_attempt_starts_ms": sorted(_ms(a["first_initial_ns"], t0) for a in att if a["family"] == "v6"),
        "v4_initial": any(a["family"] == "v4" for a in att),
        "to_lab_server_443": all(a["dst"] in (SERVER_V4, SERVER_V6) for a in att),
        "server_datagrams": sum(a.get("server_datagrams", 0) for a in att),
        "initial_retransmission_ms": [list(a["initial_retransmission_ms"]) for a in att],
        "client_initial_datagrams_ms": [list(a["client_initial_datagrams_ms"]) for a in att],
        "last_client_packet_ms": [a.get("last_client_packet_ms") for a in att],
        "connection_close": [a["connection_close"] for a in att if a.get("connection_close")],
        "retry_vn_0rtt": q["retry_packets"] + q["version_negotiation_packets"] + q["zero_rtt_packets"],
        "resumption_checks_ok": all(v.get("value") is True or v.get("status") == "not_observed"
                                    for v in q["resumption_checks"].values()),
        "hrr": any((a.get("server_hello") or {}).get("hrr") for a in att),
        "enable_features_switch": q["client_settings"].get("enable_features_switch"),
        "hev3_netlog_events": q["client_settings"]["happy_eyeballs_v3_netlog"]["http_stream_pool_events"],
        "hev3_consistent": q["client_settings"]["happy_eyeballs_v3_netlog"]["consistent"],
        "client_s": round((ts["client_end_epoch_ns"] - ts["client_start_epoch_ns"]) / 1e9, 3),
    }
    if repo is not None:
        row.update(pcap_facts(rec, repo))
    return row


def tcp_row(rec: dict) -> dict:
    m = rec["metrics"]
    att = rec["packet_observations"]["attempts"]["value"] or []
    t0 = min((a["first_syn_ns"] for a in att), default=None)
    return {"run_id": rec["run_id"], "success": bool(rec["outcome"]["success"]),
            "winner": rec["packet_observations"]["winning_family"]["value"] or "none",
            "tcp_setup_ms": _val(m["tcp_setup_time_ms"]), "ttsc_ms": _val(m.get("time_to_secure_connection_ms")),
            "inter_family_ms": _val(m["inter_family_attempt_delay_ms"]), "dns_ms": _val(m["dns_time_ms"]),
            "families": sorted(a["family"] for a in att),
            "v6_attempt_starts_ms": sorted(_ms(a["first_syn_ns"], t0) for a in att if a["family"] == "v6"),
            "v6_syn_retransmits": sum(a["syn_retransmits"] for a in att if a["family"] == "v6")}


# --- per cell --------------------------------------------------------------------------------------

def _stats(xs) -> dict | None:
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    q = statistics.quantiles(xs, n=4, method="inclusive") if len(xs) > 1 else [xs[0]] * 3
    return {"n": len(xs), "median": round(statistics.median(xs), 3), "q1": round(q[0], 3), "q3": round(q[2], 3),
            "min": round(xs[0], 3), "max": round(xs[-1], 3)}


def _winners(rows) -> dict:
    return {k: sum(1 for r in rows if r["winner"] == k) for k in ("v6", "v4", "none")}


def _second_v6(rows) -> list[float]:
    return [r["v6_attempt_starts_ms"][1] for r in rows if len(r["v6_attempt_starts_ms"]) > 1]


def _patterns(rows) -> dict:
    out: dict[str, int] = {}
    for r in rows:
        k = "+".join(r["families"]) or "none"
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items()))


def quic_cell(rows: list[dict]) -> dict:
    retx = [r["initial_retransmission_ms"][0] for r in rows if r["initial_retransmission_ms"]]
    n_retx = sorted({len(x) for x in retx})
    failed = [r for r in rows if r["winner"] == "none"]
    icmp = [e for r in rows for e in r.get("icmp_errors", [])]
    icmp_groups: dict[str, int] = {}
    for e in icmp:
        k = (f"{e['direction']} on {e['iface']} (ICMP{'v6' if e['family'] == 'v6' else ''} type {e['type']} code "
             f"{e['code']}){', after the client exit' if e['after_client_exit'] else ''}")
        icmp_groups[k] = icmp_groups.get(k, 0) + 1
    c = {
        "runs": len(rows), "sessions": sorted({r["session"] for r in rows}),
        "success": sum(r["success"] for r in rows),
        "errors": sorted({str(r["error"]) for r in rows if r["error"]}),
        "winners": _winners(rows), "attempt_families": _patterns(rows),
        "inter_family_observed_runs": sum(r["inter_family_ms"] is not None for r in rows),
        "inter_family_ms": _stats(r["inter_family_ms"] for r in rows),
        "second_v6_attempt_runs": len(_second_v6(rows)), "second_v6_attempt_ms": _stats(_second_v6(rows)),
        "setup_ms": _stats(r["setup_ms"] for r in rows),
        "excess_ms": _stats(r["excess_ms"] for r in rows),
        "dns_ms": _stats(r["dns_ms"] for r in rows),
        "rtt_ms": {f: _stats(r["rtt_ms"][f] for r in rows) for f in ("v4", "v6")},
        "initial_retransmissions_per_run": n_retx,
        "initial_retransmission_ms": [_stats(x[i] for x in retx if len(x) > i) for i in range(max(n_retx or [0]))],
        "retry_vn_0rtt_packets": sum(r["retry_vn_0rtt"] for r in rows),
        "hrr_runs": sum(r["hrr"] for r in rows),
        "resumption_checks_ok_runs": sum(r["resumption_checks_ok"] for r in rows),
        "enable_features_switch": sorted({str(r["enable_features_switch"]) for r in rows}),
        "hev3_netlog_events": _stats(r["hev3_netlog_events"] for r in rows),
        "hev3_consistent_runs": sum(bool(r["hev3_consistent"]) for r in rows),
        "client_s": _stats(r["client_s"] for r in rows),
        "icmp_errors": dict(sorted(icmp_groups.items())),
        "icmp_error_runs_before_exit": sum(any(not e["after_client_exit"] for e in r.get("icmp_errors", []))
                                           for r in rows),
        "tcp_attempts": sum(r.get("tcp_attempts", 0) for r in rows),
    }
    if failed:
        c["failed_load"] = {
            "give_up_ms": _stats(r["last_client_packet_ms"][0] for r in failed),
            "close_reasons": sorted({f"{cc['from']}: {cc['reason'].split(' after')[0]}"
                                     for r in failed for cc in r["connection_close"]}),
            "first_flight_datagrams": sorted({_first_flight(r) for r in failed}),
            "retransmission_gaps_ms": [_stats(g[i] for g in map(_gaps, failed) if len(g) > i)
                                       for i in range(max(len(_gaps(r)) for r in failed))],
        }
    if rows and "answer_ms" in rows[0]:
        c["dns_answer_ms"] = {k: _stats(r["answer_ms"].get(k) for r in rows) for k in ("A", "AAAA", "HTTPS")}
        c["first_initial_after_answer_ms"] = {k: _stats(-r["answer_ms"][k] for r in rows if k in r["answer_ms"])
                                              for k in ("A", "AAAA", "HTTPS")}
        c["aaaa_answer_after_client_exit_ms"] = _stats(r["aaaa_answer_after_client_exit_ms"] for r in rows)
        c["aaaa_answer_after_client_exit_runs"] = sum((r["aaaa_answer_after_client_exit_ms"] or -1) > 0 for r in rows)
    return c


def tcp_cell(rows: list[dict]) -> dict:
    return {"runs": len(rows), "success": sum(r["success"] for r in rows), "winners": _winners(rows),
            "attempt_families": _patterns(rows), "tcp_setup_ms": _stats(r["tcp_setup_ms"] for r in rows),
            "ttsc_ms": _stats(r["ttsc_ms"] for r in rows),
            "inter_family_observed_runs": sum(r["inter_family_ms"] is not None for r in rows),
            "inter_family_ms": _stats(r["inter_family_ms"] for r in rows),
            "second_v6_attempt_runs": len(_second_v6(rows)), "second_v6_attempt_ms": _stats(_second_v6(rows)),
            "v6_syn_retransmits": sum(r["v6_syn_retransmits"] for r in rows),
            "dns_ms": _stats(r["dns_ms"] for r in rows)}


def _first_flight(r: dict) -> int:
    """Client Initial datagrams before the attempt's first retransmission (all of them if none)."""
    ms, retx = r["client_initial_datagrams_ms"][0], r["initial_retransmission_ms"][0]
    return sum(1 for x in ms if not retx or x < retx[0])


def _gaps(r: dict) -> list[float]:
    """Gaps between successive retransmission flights; the first is from the end of the first flight."""
    ms, retx = r["client_initial_datagrams_ms"][0], r["initial_retransmission_ms"][0]
    if not retx:
        return []
    flight_end = max(x for x in ms if x < retx[0])
    pts = [flight_end] + retx
    return [round(pts[i] - pts[i - 1], 3) for i in range(1, len(pts))]


# --- against the pre-registration -------------------------------------------------------------------

def _check(item: str, expected, observed, ok: bool, tag: str, margin: float | None = None) -> dict:
    return {"item": item, "expected": expected, "observed": observed, "ok": bool(ok), "tag": tag,
            "margin_ms": None if margin is None else round(margin, 3)}


def _window(item: str, values: list[float], lo: float, hi: float, tag: str) -> dict:
    """A per-run window: every run must lie inside. margin = the smallest distance to an edge (negative
    when a run lies outside)."""
    if not values:
        return _check(item, f"{lo:g}–{hi:g} ms in every run", "not observed", False, tag)
    margin = min(min(v - lo, hi - v) for v in values)
    out = [v for v in values if not lo <= v <= hi]
    obs = (f"median {statistics.median(values):.3f}, range {min(values):.3f}–{max(values):.3f}; "
           f"{len(out)} of {len(values)} runs outside" + (f" ({', '.join(f'{v:.3f}' for v in sorted(out))})" if out else ""))
    return _check(item, f"{lo:g}–{hi:g} ms in every run", obs, not out, tag, margin)


def compare_cell(spec: dict, cell: dict, rows: list[dict]) -> list[dict]:
    checks = [_check("winners v6/v4/none", spec["winners"], cell["winners"], cell["winners"] == spec["winners"],
                     TAG_PKT)]
    exp, n_obs = spec["inter_family_ms"], cell["inter_family_observed_runs"]
    if exp is None:
        checks.append(_check("quic_inter_family_attempt_delay_ms", "not observed",
                             "not observed" if not n_obs else f"observed in {n_obs} runs", n_obs == 0, TAG_PKT))
    else:
        med = (cell["inter_family_ms"] or {}).get("median")
        checks.append(_check("quic_inter_family_attempt_delay_ms", f"{exp:g} ± {TOL['inter_family_ms']:g}",
                             "not observed (only one family sent an Initial)" if med is None else f"median {med}",
                             med is not None and abs(med - exp) <= TOL["inter_family_ms"], TAG_PKT,
                             None if med is None else TOL["inter_family_ms"] - abs(med - exp)))
    exp, n2 = spec["second_v6_attempt_ms"], cell["second_v6_attempt_runs"]
    if exp is None:
        checks.append(_check("second IPv6 attempt", "none", "none" if not n2 else f"in {n2} runs", n2 == 0, TAG_PKT))
    else:
        med = (cell["second_v6_attempt_ms"] or {}).get("median")
        checks.append(_check("second IPv6 attempt", f"at {exp:g} ± {TOL['second_attempt_ms']:g} ms",
                             "none (one attempt per run)" if med is None else f"median {med}",
                             med is not None and abs(med - exp) <= TOL["second_attempt_ms"], TAG_PKT,
                             None if med is None else TOL["second_attempt_ms"] - abs(med - exp)))
    if spec.get("setup_expected_ms") is not None:
        e, tol = spec["setup_expected_ms"], spec["setup_tol_ms"]
        med = (cell["setup_ms"] or {}).get("median")
        checks.append(_check("quic_setup_time_ms (median)", f"{e:g} ± {tol:g}",
                             "not observed (no run completed a handshake)" if med is None
                             else f"{med} (difference {med - e:+.3f})",
                             med is not None and abs(med - e) <= tol, TAG_PKT,
                             None if med is None else tol - abs(med - e)))
    if "first_initial_family" in spec:
        fams = sorted({r["first_family"] for r in rows})
        checks.append(_check("S6: family of the first Initial", f"{spec['first_initial_family']} in every run",
                             ", ".join(f"{f} {sum(r['first_family'] == f for r in rows)}" for f in fams),
                             fams == [spec["first_initial_family"]], TAG_PKT))
    for key, qtype in (("first_initial_after_aaaa_ms", "AAAA"), ("first_initial_after_a_ms", "A")):
        if key in spec:
            lo, hi = spec[key]
            vals = [-r["answer_ms"][qtype] for r in rows if qtype in r.get("answer_ms", {})]
            checks.append(_window(f"S6: first Initial after the {qtype} answer", vals, lo, hi, TAG_PKT))
    if "failed_load" in spec:
        checks += failed_load_checks(rows)
    return checks


def failed_load_checks(rows: list[dict]) -> list[dict]:
    """The pre-registered failed-load description (B, S1), item by item, every run."""
    n = len(rows)

    def count(pred):
        return sum(1 for r in rows if pred(r))

    one = count(lambda r: r["attempts"] == 1 and r["families"] == ["v6"] and r["to_lab_server_443"])
    ff = sorted({_first_flight(r) for r in rows if r["attempts"]})
    retx = count(lambda r: r["attempts"] == 1 and len(r["initial_retransmission_ms"][0]) >= 1)
    nonshrink = count(lambda r: r["attempts"] == 1 and all(b >= a for a, b in zip(_gaps(r), _gaps(r)[1:])))
    icmp_runs = count(lambda r: bool(r.get("icmp_errors")))
    icmp_path = count(lambda r: any(e["iface"] in QUIC_PATH_IFACES for e in r.get("icmp_errors", [])))
    give_up = [r["last_client_packet_ms"][0] for r in rows if r["attempts"] == 1]
    errs = count(lambda r: "net::ERR_QUIC_PROTOCOL_ERROR" in str(r["error"]))
    return [
        _check("one attempt: IPv6 only, one source port, one original DCID", f"{n} of {n} runs",
               f"{one} of {n} runs", one == n, TAG_PKT),
        _check("first flight: one or two Initial datagrams", "1 or 2", ff, bool(ff) and set(ff) <= {1, 2}, TAG_PKT),
        _check("retransmissions repeat the ClientHello's CRYPTO offsets", f"{n} of {n} runs",
               f"{retx} of {n} runs", retx == n, TAG_PKT),
        _check("gaps between retransmission flights do not shrink", f"{n} of {n} runs",
               f"{nonshrink} of {n} runs", nonshrink == n, TAG_PKT),
        _check("no server packet", "0", count(lambda r: r["server_datagrams"] > 0), all(
            r["server_datagrams"] == 0 for r in rows), TAG_PKT),
        _check("no ICMP error", "none in any run",
               f"ICMP errors in {icmp_runs} of {n} runs, {icmp_path} of them on the QUIC path (hl-v4c, hl-v6c)",
               icmp_runs == 0, TAG_PKT),
        _check("no IPv4 Initial", "0", count(lambda r: r["v4_initial"]), not any(r["v4_initial"] for r in rows),
               TAG_PKT),
        _check("no TCP SYN", "0", sum(r.get("tcp_attempts", 0) for r in rows),
               not any(r.get("tcp_attempts", 0) for r in rows), TAG_PKT),
        _window("last client packet after the first Initial (give-up)", give_up, 4000.0, 11000.0, TAG_PKT),
        _check("navigation error net::ERR_QUIC_PROTOCOL_ERROR", f"{n} of {n} runs", f"{errs} of {n} runs",
               errs == n, TAG_LOG),
        _check(f"error before the {NAV_LIMIT_S} s navigation limit (client process time)", f"< {NAV_LIMIT_S} s",
               f"max {max(r['client_s'] for r in rows):.3f} s", max(r["client_s"] for r in rows) < NAV_LIMIT_S,
               TAG_LOG),
        _check("full record with outcome.success false", f"{n} of {n} runs", f"{count(lambda r: not r['success'])} "
               f"of {n} runs", count(lambda r: not r["success"]) == n, TAG_LOG),
    ]


def near_misses(checks: list[dict]) -> list[dict]:
    return [c for c in checks if c["ok"] and c["margin_ms"] is not None and c["margin_ms"] < NEAR_MS]


# --- collect -------------------------------------------------------------------------------------------

def collect_setting(setting: str, repo: Path = REPO, datasets_dir: Path = DATASETS_DIR) -> dict:
    m = load_manifest(QUIC_DATASETS[setting], datasets_dir)
    if m["clients"] != [setting]:
        raise QuicDatasetError(f"{m['name']}: expected clients [{setting}], got {m['clients']}")
    recs = certified_records(m, repo)
    return {"dataset": str(m["path"].relative_to(REPO)) if m["path"].is_relative_to(REPO) else m["path"].name,
            "replaced_runs": m["replaced_runs"],
            "rows": {s: [run_row(r, repo) for r in recs[(setting, s)]] for s in m["scenarios"]},
            "provenance": {
                "code_versions": sorted({r["environment"]["git_commit"] for v in recs.values() for r in v}),
                "kernels": sorted({r["environment"]["kernel"] for v in recs.values() for r in v}),
                "client_versions": sorted({r["client"]["version"] for v in recs.values() for r in v}),
                "playwright": sorted({r["client"]["config"]["playwright_version"] for v in recs.values() for r in v}),
                "server": sorted({r["environment"]["server"] for v in recs.values() for r in v}),
                "server_config_sha256": sorted({r["quic"]["server"]["config_sha256"] for v in recs.values() for r in v}),
                "sessions": {s: sorted({r["environment"]["session_id"] for r in recs[(setting, s)]})
                             for s in m["scenarios"]}}}


def collect_tcp() -> dict:
    from analysis.summarise import load_dataset, load_runs
    from analysis.syn_retransmit import load_records
    m = load_dataset(TCP_DATASET)
    load_runs(m.sessions, expected=m.shape.reps, repo=None, adaptive=m.shape.adaptive, scheme=m.shape.scheme)
    sessions = {sid for c, s, sid in m.sessions if c == "chromium" and s in CELLS}
    recs = load_records(sessions)
    return {s: tcp_cell([tcp_row(r) for r in sorted(recs[("chromium", s)], key=lambda r: r["scenario"]["repetition"])])
            for s in CELLS}


def build(settings: dict[str, dict], tcp: dict) -> dict:
    cells, mismatches, near = [], [], []
    for setting, d in settings.items():
        for scen, rows in d["rows"].items():
            cell = quic_cell(rows)
            checks = {h: compare_cell(EXPECT[h][setting][scen], cell, rows) for h in ("A", "B")}
            for h, cs in checks.items():
                mismatches += [{"setting": setting, "cell": scen, "hypothesis": h, **c} for c in cs if not c["ok"]]
                near += [{"setting": setting, "cell": scen, "hypothesis": h, **c} for c in near_misses(cs)]
            cells.append({"setting": setting, "cell": scen, "dataset": d["dataset"], **cell, "checks": checks,
                          "verdict": {h: "match" if all(c["ok"] for c in cs) else "mismatch"
                                      for h, cs in checks.items()}})
    return {"framing": EXPECT["framing"], "figure_label": FIGURE_LABEL,
            "tags": {"winners, attempts, Initials, setup, DNS, ICMP": TAG_PKT,
                     "navigation error, NetLog feature state, client process time": TAG_LOG,
                     "excess_ms (setup − winning family's ping RTT)": TAG_DER},
            "near_miss_rule": f"a check that passes by less than {NEAR_MS:g} ms (reporting aid, not a window)",
            "provenance": {s: {**d["provenance"], "dataset": d["dataset"], "replaced_runs": d["replaced_runs"]}
                           for s, d in settings.items()},
            "tcp_reference": {"dataset": f"docs/datasets/{TCP_DATASET}.md", "client": "chromium", "cells": tcp},
            "cells": cells, "mismatches": mismatches, "near_misses": near}


def collect(repo: Path = REPO) -> dict:
    return build({s: collect_setting(s, repo) for s in SETTINGS}, collect_tcp())


def dataset_summary(name: str) -> dict:
    """One QUIC dataset on its own (used by summary_fingerprint for the rebuilt-summary hash)."""
    setting = {v: k for k, v in QUIC_DATASETS.items()}[name]
    d = collect_setting(setting)
    return {"dataset": d["dataset"], "cells": {s: quic_cell(rows) for s, rows in d["rows"].items()},
            "provenance": d["provenance"]}


def data_json(d: dict) -> str:
    return json.dumps(d, indent=1, ensure_ascii=False, sort_keys=False) + "\n"


def _f(st: dict | None, key: str = "median") -> str:
    return "—" if not st else f"{st[key]:.3f}"


def text_report(d: dict) -> str:
    out = [f"QUIC against TCP, Chromium, {d['framing']}", ""]
    out.append("cell  setting         winners v6/v4/none  attempts            setup median [IQR]          "
               "excess (pcap − RTT)  A         B")
    for c in d["cells"]:
        w = c["winners"]
        st = c["setup_ms"]
        setup = "—" if not st else f"{st['median']:.3f} [{st['q1']:.3f}–{st['q3']:.3f}]"
        out.append(f"{c['cell']:5} {c['setting']:15} {w['v6']:>2}/{w['v4']:>2}/{w['none']:>2}            "
                   f"{', '.join(f'{k} {v}' for k, v in c['attempt_families'].items()):19} {setup:27} "
                   f"{_f(c['excess_ms']):20} {c['verdict']['A']:9} {c['verdict']['B']}")
    out += ["", "TCP reference (https-core, Chromium):"]
    for s, t in d["tcp_reference"]["cells"].items():
        out.append(f"{s:5} winners {t['winners']}, attempts {t['attempt_families']}, TCP setup {_f(t['tcp_setup_ms'])}, "
                   f"TTSC {_f(t['ttsc_ms'])}, inter-family {_f(t['inter_family_ms'])}, "
                   f"second v6 SYN {_f(t['second_v6_attempt_ms'])} ({t['second_v6_attempt_runs']} runs)")
    out += ["", "Mismatches:"]
    out += [f"  {m['setting']} {m['cell']} vs {m['hypothesis']}: {m['item']}: expected {m['expected']}, observed "
            f"{m['observed']}" for m in d["mismatches"]] or ["  none"]
    out += ["", f"Near-misses ({d['near_miss_rule']}):"]
    out += [f"  {m['setting']} {m['cell']} vs {m['hypothesis']}: {m['item']}: {m['observed']} (margin {m['margin_ms']} ms)"
            for m in d["near_misses"]] or ["  none"]
    return "\n".join(out)


# --- figures ---------------------------------------------------------------------------------------

_SERIES = (  # (key, legend name, marker); identity is never colour alone: each series has its own marker
    ("tcp", "TCP + TLS 1.3, https-core", "square-open"),
    ("chromium", "QUIC, chromium (HEv3 off)", "triangle-up"),
    ("chromium@hev3", "QUIC, chromium@hev3 (HEv3 on)", "diamond-open"),
)


def _fig_points(d: dict) -> list[dict]:
    """One point per cell and series: x = median (setup or TTSC), IQR, label = winning family."""
    pts = []
    for s in CELLS:
        t = d["tcp_reference"]["cells"][s]
        w = {k: v for k, v in t["winners"].items() if v}
        pts.append({"series": "tcp", "cell": s, "st": t["ttsc_ms"],
                    "label": ", ".join(f"{k} {v}/{t['runs']}" for k, v in w.items())})
        for c in d["cells"]:
            if c["cell"] == s:
                w = {k: v for k, v in c["winners"].items() if v}
                lab = ", ".join(f"{k} {v}/{c['runs']}" for k, v in w.items())
                if c["winners"]["none"] == c["runs"] and c.get("failed_load"):
                    lab = (f"{c['setting']}: no winner {c['runs']}/{c['runs']}, failed load, gave up at "
                           f"{c['failed_load']['give_up_ms']['median'] / 1000:.1f} s")
                pts.append({"series": c["setting"], "cell": s, "st": c["setup_ms"], "label": lab})
    return pts


def fig_report(d: dict):
    from analysis import figures as F
    go = F._go()
    ys = {s: len(CELLS) - i for i, s in enumerate(CELLS)}
    off = {"tcp": 0.3, "chromium": 0.0, "chromium@hev3": -0.3}
    colour = {"tcp": F.MUTED, "chromium": F.CLIENT["chromium"]["colour"], "chromium@hev3": F.INK}
    fig = go.Figure()
    pts = _fig_points(d)
    for key, name, sym in _SERIES:
        p = [x for x in pts if x["series"] == key]
        has = [x for x in p if x["st"]]
        fig.add_trace(go.Scatter(
            x=[x["st"]["median"] for x in has], y=[ys[x["cell"]] + off[key] for x in has], mode="markers", name=name,
            marker={"size": F.MARK + 4, "symbol": sym, "color": colour[key], "line": {"color": colour[key], "width": 3}},
            error_x={"type": "data", "symmetric": False, "thickness": F.LINE / 2, "width": 0, "color": colour[key],
                     "array": [x["st"]["q3"] - x["st"]["median"] for x in has],
                     "arrayminus": [x["st"]["median"] - x["st"]["q1"] for x in has]}))
        for x in p:
            fig.add_annotation(x=(x["st"]["median"] if x["st"] else 0), y=ys[x["cell"]] + off[key], xref="x", yref="y",
                               text=x["label"], showarrow=False, xanchor="left", xshift=16 if x["st"] else 0,
                               font={"size": F.F_NOTE - 4, "color": F.INK2})
    lay = F._base_layout(F.FULL, f"QUIC setup and winning family per cell ({FIGURE_LABEL})",
                         margin={"l": 90, "r": 30, "t": 80, "b": 230})
    lay["legend"].update({"orientation": "v", "x": 0.99, "y": 0.02, "xanchor": "right", "yanchor": "bottom"})
    fig.update_layout(**lay)
    fig.update_yaxes(F._axis("", tickvals=[ys[s] for s in CELLS], ticktext=list(CELLS), range=[0.55, len(CELLS) + 0.45]))
    fig.update_xaxes(F._axis("ms, median and IQR, Packet-level (pcap)", range=[0, 800]))
    fig.add_annotation(x=0, y=-0.3, xref="paper", yref="paper", xanchor="left", yanchor="top", showarrow=False,
                       align="left", font={"size": F.F_NOTE - 2, "color": F.INK2},
                       text="Both start at the run's earliest Initial / SYN. QUIC (quic_setup_time_ms) ends at the "
                            "client's earliest 1-RTT packet;<br>TCP (time_to_secure_connection_ms) at its earliest "
                            "encrypted TLS record. HEv3 = HappyEyeballsV3.<br>"
                            "Labels: winning family, runs won / runs; 20 runs per point. Chromium 156.0.8078.4.<br>"
                            "QUIC is forced for one lab origin; nothing here describes normal browsing.")
    return fig


def fig_slide(d: dict):
    from analysis import slide_figures as SF
    from analysis.figures import CLIENT
    go = SF._go()
    ys = {s: len(CELLS) - i for i, s in enumerate(CELLS)}
    off = {"tcp": 0.25, "chromium": 0.0, "chromium@hev3": -0.25}
    colour = {"tcp": SF.MUTED, "chromium": CLIENT["chromium"]["colour"], "chromium@hev3": SF.INK}
    fig = go.Figure()
    pts = _fig_points(d)
    for key, _name, sym in _SERIES:
        has = [x for x in pts if x["series"] == key and x["st"]]
        fig.add_trace(go.Scatter(x=[x["st"]["median"] for x in has], y=[ys[x["cell"]] + off[key] for x in has],
                                 mode="markers", marker={"size": SF.MARK + 2, "symbol": sym, "color": colour[key],
                                                         "line": {"color": colour[key], "width": 2}}))
        for x in (x for x in pts if x["series"] == key):
            SF._label(fig, x["st"]["median"] if x["st"] else 0, ys[x["cell"]] + off[key], x["label"], xanchor="left",
                      xshift=10 if x["st"] else 2, font={"size": SF.LABEL - 3, "color": SF.MUTED},
                      bgcolor="#ffffff", borderpad=1)   # keeps the gridline from running through the text
    fig.update_layout(**SF._layout(SLIDE_NAME, margin={"l": 40, "r": 12, "t": 30, "b": 72},
                                   paper_bgcolor="#ffffff", plot_bgcolor="#ffffff"))   # opaque, or the label boxes show faint edges
    fig.update_yaxes(SF._ygrid(tickvals=[ys[s] for s in CELLS], ticktext=list(CELLS), range=[0.5, len(CELLS) + 0.5]))
    fig.update_xaxes(SF._axis("ms (pcap)", range=[0, 800]))
    SF._label(fig, 0.0, 1.0, f"{FIGURE_LABEL}", xref="paper", yref="paper", xanchor="left", yanchor="bottom",
              yshift=6, font={"size": SF.LABEL, "color": SF.INK})
    SF._label(fig, 0.0, 0.0, "□ TCP+TLS (https-core)   ▲ QUIC chromium   ◇ QUIC chromium@hev3   label: winner, runs",
              xref="paper", yref="paper", xanchor="left", yanchor="top", yshift=-46,
              font={"size": SF.LABEL - 1, "color": SF.MUTED})
    return fig


def render(d: dict, out: Path = OUT, slides_out: Path = OUT / "slides") -> list[Path]:
    from analysis import figures as F
    from analysis import slide_figures as SF
    return F.render({REPORT_NAME: (fig_report(d), F.FULL)}, out) + SF.render({SLIDE_NAME: fig_slide(d)}, slides_out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true")
    g.add_argument("--data-only", action="store_true")
    a = ap.parse_args(argv)
    d = collect()
    text = data_json(d)
    path = OUT / DATA_FILE
    if a.check:
        ok = path.exists() and path.read_text(encoding="utf-8") == text
        print(f"{path.relative_to(REPO)}: {'up to date' if ok else 'OUT OF DATE: re-run quic_vs_tcp.py'}")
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
