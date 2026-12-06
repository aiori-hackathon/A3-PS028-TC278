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
