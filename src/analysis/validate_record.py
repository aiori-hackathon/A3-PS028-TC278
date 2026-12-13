"""Validate HappyLab run records against schema versions 0.1-0.10.

The schema is documented in docs/run_record_schema.md. Standard library only.

Usage: python -m analysis.validate_record FILE [FILE ...]   (with src/ on the path)
Exit code 0 if every file is valid, 1 otherwise.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis.names import (FILE_TOKEN_PATTERN, GENERATED_ID_PATTERN, InvalidName, file_token,  # noqa: E402
                            is_generated_id, label_of, parse_client)

# Written for plain-HTTP runs. It stays 0.5, so a plain-HTTP record is exactly what it was before HTTPS.
SCHEMA_VERSION = "0.5"
# Written for HTTPS runs (orchestrate.py --scheme https).
HTTPS_SCHEMA_VERSION = "0.6"
# Written for runs over the wifi-hwsim lab variant (orchestrate.py --link wifi; plain HTTP only).
LINK_SCHEMA_VERSION = "0.7"
# Written for QUIC runs (orchestrate.py --scheme quic; Chromium only, veth only).
QUIC_SCHEMA_VERSION = "0.8"
# Written for runs over the wifi-real testbed (orchestrate.py --link wifi-real; plain HTTP only).
LINK_REAL_SCHEMA_VERSION = "0.9"
# Written by the wifi-real-v2 campaign (src/runner/wifi_real_v2.py; plain HTTP only).
LINK_V2_SCHEMA_VERSION = "0.10"
# 0.1 records (Milestone 1 harness runs) stay valid; 0.2 adds the required cross_checks block;
# 0.3 adds two optional blocks: profile (measurement cost) and adaptive (stopping-rule state);
# 0.4 adds the optional client.variant (curl@he<N>) and allows generated extension scenario IDs;
# 0.5 adds scenario.verify_observed (what the pre-run verify measured, point or band mode) and the
# optional win-fraction fields of the adaptive block (win_ci_width, after_this_run.win);
# 0.6 adds HTTPS runs: the top-level tls block and metrics.time_to_secure_connection_ms, both
# required together and only for a run whose URL is https://. Every 0.5 rule applies to 0.6.
# 0.7 adds the top-level link block, required in 0.7 and only there: a run over a lab link other than
# the veth pair (wifi-hwsim). Every 0.5 rule applies to 0.7; a 0.7 run is plain HTTP (no tls block).
# A record without a link block is a veth record (record_link).
# 0.8 adds QUIC runs: the top-level quic block, required in 0.8 and only there, and the metrics
# quic_setup_time_ms and quic_inter_family_attempt_delay_ms. In 0.8 tcp_setup_time_ms and
# inter_family_attempt_delay_ms are 'not_applicable' (no TCP), packet_observations.attempts holds QUIC
# attempts, there is no tls block, and the URL is https://. The only client is chromium or chromium@hev3.
# Every 0.5 rule not named here applies to 0.8. Records of every earlier version validate unchanged.
# 0.9 adds runs over the wifi-real testbed (two real radios): the link block of 0.7, required in 0.9 and
# only there, with link.type 'wifi-real', the testbed's radio drivers, and two more keys: link_excess_ms
# (the session's characterised excess E per family, by which the verify targets were raised) and air (the
# per-run deltas of the AP's station counters: air_retries, air_failed, rx_drop_misc, beacon_loss; null
# where the driver reports none). Every 0.5 rule applies to 0.9; a 0.9 run is plain HTTP (no tls block).
# 0.10 (after 0.9; versions are compared as strings in these sets, never as numbers) adds runs of the
# wifi-real-v2 design over the same radios: link.type 'wifi-real-v2', no link_excess_ms, and the checks from
# captures (netem_checks), the extra captures, the per-leg times of each attempt and the run's validity.
SUPPORTED_VERSIONS = {"0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "0.10"}
SINCE_0_3 = {"0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "0.10"}
SINCE_0_4 = {"0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "0.10"}
SINCE_0_5 = {"0.5", "0.6", "0.7", "0.8", "0.9", "0.10"}
QUIC_METRICS = ("quic_setup_time_ms", "quic_inter_family_attempt_delay_ms")
QUIC_KEYS = {"port", "evidence", "hidden_by_protection", "version", "attempts_detail", "retry_packets",
             "version_negotiation_packets", "zero_rtt_packets", "resumption_checks", "datagram_anomalies", "notes",
             "framing", "limitation", "server", "client_settings", "verify_udp"}
QUIC_COUNTS = ("retry_packets", "version_negotiation_packets", "zero_rtt_packets")
# Optional in the quic block: capture_stop, the quiet-link tail wait (records from 7 Dec 2026 on; the
# quic and quic-hev3 datasets were captured with the fixed 0.5 s tail wait and have none).
QUIC_OPTIONAL_KEYS = {"capture_stop"}
CAPTURE_STOP_KEYS = {"rule", "min_s", "cap_s", "quiet_rtts", "rtt_family", "rtt_ms", "rtt_basis", "quiet_s",
                     "ended_by", "waited_s", "quiet_at_stop_s"}
QUIC_FRAMING = "with QUIC forced by --origin-to-force-quic-on (a test flag)"
HEV3_FLAG = "--hev3"
LINK_TYPES = {"veth", "wifi-hwsim", "wifi-real", "wifi-real-v2"}
LINK_KEYS = {"type", "label", "limitation", "static", "pre_capture", "post_capture", "band_deltas", "checks"}
LINK_REAL_KEYS = LINK_KEYS | {"link_excess_ms", "air"}
LINK_V2_KEYS = LINK_KEYS | {"air", "unit", "netem_checks", "captures", "attempt_legs", "winning_handshake", "validity"}
LINK_V2_CAPTURES = {"hl-rsta", "hl-rap", "hl-ifbr"}
LINK_AIR_KEYS = {"air_retries", "air_failed", "rx_drop_misc", "beacon_loss"}
# The link type each link schema version carries, and the radio drivers its link.static must name.
LINK_TYPE_OF_VERSION = {"0.7": "wifi-hwsim", "0.9": "wifi-real", "0.10": "wifi-real-v2"}
LINK_DRIVERS = {"wifi-hwsim": {"phy_ap_driver": "mac80211_hwsim", "phy_sta_driver": "mac80211_hwsim"},
                "wifi-real": {"phy_ap_driver": "rtw88_8821au", "phy_sta_driver": "rtw89_8852bte"},
                "wifi-real-v2": {"phy_ap_driver": "rtw88_8821au", "phy_sta_driver": "rtw89_8852bte"}}
LINK_CHECKS = {"default_band_quiet", "client_qdisc_clean", "no_reassociation", "power_save_off", "rfkill_unblocked"}
# link.static keys that must name the radio driver (read in each phy's own namespace; never blank)
LINK_DRIVER_KEYS = ("phy_ap_driver", "phy_sta_driver")
LINK_DRIVER = "mac80211_hwsim"
TLS_METRIC = "time_to_secure_connection_ms"
TLS_WRAPPED = {"version": str, "cipher_suite": str, "key_exchange_group": str, "hello_retry_request": bool,
               "client_hello_bytes": int, "client_hello_segments": int, "connections_with_client_hello": int,
               "winning_connection": dict}
TLS_KEYS = set(TLS_WRAPPED) | {"scheme", "port", "evidence", "hidden_by_encryption", "trust", "server_config"}
TLS_TRUST_KEYS = {"ca_sha256", "server_cert_sha256", "client_trust"}
VERIFY_MODES = {"point", "band"}
OPTIONAL_KEYS_0_3 = {"profile", "adaptive"}
ADAPTIVE_DECISIONS = {"continue", "stop"}
ADAPTIVE_REASONS = {"ci_width_reached", "max_reps_reached"}
CROSS_CHECK_STATUSES = {"agree", "conflict", "not_yet_computed", "not_applicable"}

STATUSES = {"computed", "not_yet_computed", "not_observed", "not_applicable"}
SCENARIO_IDS = {"C0", "S1", "S2", "S3", "S4", "S5", "S6", "X1", "harness-test"}
CLIENT_NAMES = {"curl", "chromium"}
FAMILIES = {"v4", "v6"}
ATTEMPT_RESULTS = {"won", "failed", "abandoned", "no_reply"}

TOP_LEVEL_KEYS = {
    "schema_version", "run_id", "scenario", "client", "environment",
    "timestamps", "outcome", "evidence", "packet_observations", "metrics",
}
PACKET_OBSERVATION_KEYS = {"winning_family", "attempts", "failed_or_abandoned_attempts"}
METRIC_KEYS = {
    "dns_time_ms", "tcp_setup_time_ms", "inter_family_attempt_delay_ms", "scenario_penalty_ms",
}
NON_NEGATIVE_METRICS = {"dns_time_ms", "tcp_setup_time_ms", "inter_family_attempt_delay_ms"}

RUN_ID_RE = re.compile(
    rf"^\d{{8}}T\d{{6}}Z_(?P<scenario>C0|S[1-6]|X1|harness-test|{GENERATED_ID_PATTERN})"
    rf"_(?P<client>{FILE_TOKEN_PATTERN})_r\d{{2,}}$"
)
HE_FLAG = "--happy-eyeballs-timeout-ms"
CURL_HE_DEFAULT = "default (not set)"


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _check_wrapped(errors: list[str], path: str, field: Any) -> bool:
    """Check the {value, status[, note]} shape. Returns True if the value should be type-checked."""
    if not isinstance(field, dict):
        errors.append(f"{path}: must be an object with 'value' and 'status'")
        return False
    missing = {"value", "status"} - field.keys()
    if missing:
        errors.append(f"{path}: missing {sorted(missing)}")
        return False
    extra = field.keys() - {"value", "status", "note"}
    if extra:
        errors.append(f"{path}: unexpected keys {sorted(extra)}")
    if "note" in field and not isinstance(field["note"], str):
        errors.append(f"{path}.note: must be a string")
    status = field["status"]
    if status not in STATUSES:
        errors.append(f"{path}.status: {status!r} not in {sorted(STATUSES)}")
        return False
    if status == "computed":
        if field["value"] is None:
            errors.append(f"{path}: status 'computed' but value is null")
            return False
        return True
    if field["value"] is not None:
        errors.append(f"{path}: status {status!r} requires value null")
    return False


def _require_keys(errors: list[str], path: str, obj: Any, keys: set[str]) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{path}: must be an object")
        return False
    missing = keys - obj.keys()
    if missing:
        errors.append(f"{path}: missing {sorted(missing)}")
    return True


def _check_attempt(errors: list[str], path: str, a: Any, quic: bool = False) -> None:
    if quic:
        _check_quic_attempt(errors, path, a)
        return
    keys = {"family", "dst", "src_port", "first_syn_ns", "syn_retransmits", "result"}
    if not _require_keys(errors, path, a, keys):
        return
    if a.get("family") not in FAMILIES:
        errors.append(f"{path}.family: must be one of {sorted(FAMILIES)}")
    if not isinstance(a.get("dst"), str):
        errors.append(f"{path}.dst: must be a string")
    for k in ("src_port", "first_syn_ns", "syn_retransmits"):
        if k in a and not (_is_int(a[k]) and a[k] >= 0):
            errors.append(f"{path}.{k}: must be a non-negative integer")
    if a.get("result") not in ATTEMPT_RESULTS:
        errors.append(f"{path}.result: must be one of {sorted(ATTEMPT_RESULTS)}")


def _check_quic_attempt(errors: list[str], path: str, a: Any) -> None:
    keys = {"family", "dst", "src_port", "original_dcid", "first_initial_ns", "initial_retransmits", "result"}
    if not _require_keys(errors, path, a, keys):
        return
    if a.get("family") not in FAMILIES:
        errors.append(f"{path}.family: must be one of {sorted(FAMILIES)}")
    if not isinstance(a.get("dst"), str):
        errors.append(f"{path}.dst: must be a string")
    if not (isinstance(a.get("original_dcid"), str) and re.fullmatch(r"[0-9a-f]{0,40}", a["original_dcid"])):
        errors.append(f"{path}.original_dcid: must be hex (at most 20 bytes)")
    for k in ("src_port", "first_initial_ns"):
        if k in a and not (_is_int(a[k]) and a[k] >= 0):
            errors.append(f"{path}.{k}: must be a non-negative integer")
    r = a.get("initial_retransmits")
    if r is not None and not (_is_int(r) and r >= 0):
        errors.append(f"{path}.initial_retransmits: must be a non-negative integer or null (no Initial decrypted)")
    if a.get("result") not in ATTEMPT_RESULTS:
        errors.append(f"{path}.result: must be one of {sorted(ATTEMPT_RESULTS)}")


def _check_quic(errors: list[str], q: Any) -> None:
    """The 0.8 quic block: packet-level QUIC facts plus the run's server and client QUIC settings."""
    if not _require_keys(errors, "quic", q, QUIC_KEYS):
        return
    extra = q.keys() - QUIC_KEYS - QUIC_OPTIONAL_KEYS
    if extra:
        errors.append(f"quic: unexpected keys {sorted(extra)}")
    if "capture_stop" in q:
        cs = q["capture_stop"]
        if not isinstance(cs, dict) or set(cs) != CAPTURE_STOP_KEYS:
            errors.append(f"quic.capture_stop: must have exactly the keys {sorted(CAPTURE_STOP_KEYS)}")
        elif cs["ended_by"] not in ("quiet", "cap") or cs["rtt_family"] not in ("v4", "v6", None):
            errors.append("quic.capture_stop: ended_by must be quiet or cap, rtt_family v4, v6 or null")
        elif not all(isinstance(cs[k], (int, float)) and not isinstance(cs[k], bool) and cs[k] >= 0
                     for k in ("min_s", "cap_s", "quiet_rtts", "quiet_s", "waited_s", "quiet_at_stop_s")):
            errors.append("quic.capture_stop: the times must be non-negative numbers")
    if q.get("port") != 443:
        errors.append("quic.port: must be 443")
    if q.get("framing") != QUIC_FRAMING:
        errors.append(f"quic.framing: must be {QUIC_FRAMING!r}")
    for k in ("evidence", "hidden_by_protection", "limitation"):
        if not (isinstance(q.get(k), str) and q[k]):
            errors.append(f"quic.{k}: must be a non-empty string")
    if "version" in q and _check_wrapped(errors, "quic.version", q["version"]) \
            and not isinstance(q["version"]["value"], str):
        errors.append("quic.version.value: must be a string")
    if "attempts_detail" in q and _check_wrapped(errors, "quic.attempts_detail", q["attempts_detail"]) \
            and not isinstance(q["attempts_detail"]["value"], list):
        errors.append("quic.attempts_detail.value: must be a list")
    for k in QUIC_COUNTS:
        if k in q and not (_is_int(q[k]) and q[k] >= 0):
            errors.append(f"quic.{k}: must be a non-negative integer")
    rc = q.get("resumption_checks")
    if not isinstance(rc, dict) or not rc:
        errors.append("quic.resumption_checks: must be a non-empty object")
    else:
        for k, v in rc.items():
            if _check_wrapped(errors, f"quic.resumption_checks.{k}", v) and not isinstance(v["value"], bool):
                errors.append(f"quic.resumption_checks.{k}.value: must be true or false")
    for k in ("datagram_anomalies", "notes"):
        if not (isinstance(q.get(k), list) and all(isinstance(x, str) for x in q[k])):
            errors.append(f"quic.{k}: must be a list of strings")
    for k in ("server", "client_settings", "verify_udp"):
        if not isinstance(q.get(k), dict):
            errors.append(f"quic.{k}: must be an object")


def _check_cross_checks(errors: list[str], cc: Any) -> None:
    """Log-versus-pcap comparison. Conflicts keep both values; nothing is chosen silently."""
    if not _require_keys(errors, "cross_checks", cc, {"status", "conflicts"}):
        return
    status, conflicts = cc.get("status"), cc.get("conflicts")
    if status not in CROSS_CHECK_STATUSES:
        errors.append(f"cross_checks.status: must be one of {sorted(CROSS_CHECK_STATUSES)}")
    if not isinstance(conflicts, list):
        errors.append("cross_checks.conflicts: must be a list")
        return
    if status == "conflict" and not conflicts:
        errors.append("cross_checks: status 'conflict' but no conflicts listed")
    if status != "conflict" and conflicts:
        errors.append(f"cross_checks: status {status!r} must have no conflicts")
    for i, c in enumerate(conflicts):
        p = f"cross_checks.conflicts[{i}]"
        if _require_keys(errors, p, c, {"field", "log_value", "pcap_value", "note"}):
            for k in ("field", "note"):
                if not isinstance(c.get(k), str):
                    errors.append(f"{p}.{k}: must be a string")


def _check_profile(errors: list[str], pr: Any) -> None:
    """Measurement cost of one run (runner measurements, not packet evidence)."""
    keys = {"wall_time_s", "wall_time_scope", "pcap_bytes", "client_peak_rss_kib", "client_peak_rss_scope"}
    if not _require_keys(errors, "profile", pr, keys):
        return
    extra = pr.keys() - keys
    if extra:
        errors.append(f"profile: unexpected keys {sorted(extra)}")
    if not (_is_number(pr.get("wall_time_s")) and pr["wall_time_s"] >= 0):
        errors.append("profile.wall_time_s: must be a non-negative number")
    if not (_is_int(pr.get("pcap_bytes")) and pr["pcap_bytes"] >= 0):
        errors.append("profile.pcap_bytes: must be a non-negative integer")
    rss = pr.get("client_peak_rss_kib")
    if rss is not None and not (_is_int(rss) and rss >= 0):
        errors.append("profile.client_peak_rss_kib: must be a non-negative integer or null")
    for k in ("wall_time_scope", "client_peak_rss_scope"):
        if k in pr and not (isinstance(pr[k], str) and pr[k]):
            errors.append(f"profile.{k}: must be a non-empty string")


def _check_ci(errors: list[str], path: str, ci: Any) -> None:
    if ci is None:
        return
    if not _require_keys(errors, path, ci, {"lo", "hi", "width", "level", "n", "resamples", "seed", "method"}):
        return
    # 0.5 ranked CIs (failed_runs ranked_highest): an end on a run without a setup time is null.
    unbounded = ci.get("unbounded") is True
    for k in ("lo", "hi", "width", "level"):
        if not _is_number(ci.get(k)) and not (unbounded and k != "level" and ci.get(k) is None):
            errors.append(f"{path}.{k}: must be a number")
    if unbounded and ci.get("width") is not None:
        errors.append(f"{path}.width: must be null for an unbounded interval")
    if _is_number(ci.get("lo")) and _is_number(ci.get("hi")) and ci["hi"] < ci["lo"]:
        errors.append(f"{path}: hi is below lo")
    for k in ("n", "resamples", "seed"):
        if not _is_int(ci.get(k)):
            errors.append(f"{path}.{k}: must be an integer")


def _check_win(errors: list[str], p: str, win: Any) -> None:
    if not _require_keys(errors, p, win, {"family", "wins", "n", "fraction", "ci", "outcomes"}):
        return
    oc = win.get("outcomes")
    if not (isinstance(oc, dict) and set(oc) == {"v6", "v4", "none"}
            and all(isinstance(x, dict) and _is_int(x.get("n")) for x in oc.values())):
        errors.append(f"{p}.outcomes: needs v6, v4 and none, each with an integer n")
    elif _is_int(win.get("n")) and sum(x["n"] for x in oc.values()) != win["n"]:
        errors.append(f"{p}.outcomes: v6 + v4 + none must equal n (no run may be dropped)")
    if win.get("family") not in FAMILIES:
        errors.append(f"{p}.family: must be v4 or v6")
    k, n = win.get("wins"), win.get("n")
    if not (_is_int(k) and _is_int(n) and 0 <= k <= n):
        errors.append(f"{p}: need integers 0 <= wins <= n")
    fr = win.get("fraction")
    if fr is not None and not (_is_number(fr) and 0 <= fr <= 1):
        errors.append(f"{p}.fraction: must be between 0 and 1 or null")
    ci = win.get("ci")
    if ci is not None and _require_keys(errors, f"{p}.ci", ci, {"lo", "hi", "width", "level", "n", "method"}):
        if not (_is_number(ci.get("lo")) and _is_number(ci.get("hi")) and 0 <= ci["lo"] <= ci["hi"] <= 1):
            errors.append(f"{p}.ci: need 0 <= lo <= hi <= 1")


def _check_adaptive(errors: list[str], ad: Any, version: str | None = None) -> None:
    """Adaptive-repetition settings and the stopping-rule state after this run."""
    keys = {"min_reps", "max_reps", "ci_width_ms", "metric", "after_this_run"}
    if not _require_keys(errors, "adaptive", ad, keys):
        return
    win_w = ad.get("win_ci_width")
    if "win_ci_width" in ad:
        if version not in SINCE_0_5:
            errors.append("adaptive.win_ci_width: only in schema 0.5 records")
        elif not (_is_number(win_w) and 0 < win_w < 1):
            errors.append("adaptive.win_ci_width: must be between 0 and 1")
    if "failed_runs" in ad:
        if version not in SINCE_0_5:
            errors.append("adaptive.failed_runs: only in schema 0.5 records")
        elif ad["failed_runs"] not in ("excluded", "ranked_highest"):
            errors.append("adaptive.failed_runs: must be 'excluded' or 'ranked_highest'")
    extra = ad.keys() - keys - {"win_ci_width", "failed_runs"}
    if extra:
        errors.append(f"adaptive: unexpected keys {sorted(extra)}")
    lo, hi = ad.get("min_reps"), ad.get("max_reps")
    if not (_is_int(lo) and _is_int(hi) and 1 <= lo <= hi):
        errors.append("adaptive: need integers 1 <= min_reps <= max_reps")
    if not (_is_number(ad.get("ci_width_ms")) and ad["ci_width_ms"] > 0):
        errors.append("adaptive.ci_width_ms: must be a positive number")
    if ad.get("metric") != "tcp_setup_time_ms":
        errors.append("adaptive.metric: must be 'tcp_setup_time_ms'")
    st = ad.get("after_this_run")
    p = "adaptive.after_this_run"
    if not _require_keys(errors, p, st, {"n_runs", "n_values", "median_ms", "ci", "decision", "reason"}):
        return
    for k in ("n_runs", "n_values"):
        if not (_is_int(st.get(k)) and st[k] >= 0):
            errors.append(f"{p}.{k}: must be a non-negative integer")
    if st.get("median_ms") is not None and not _is_number(st["median_ms"]):
        errors.append(f"{p}.median_ms: must be a number or null")
    _check_ci(errors, f"{p}.ci", st.get("ci"))
    if st.get("failed_runs", "excluded") != ad.get("failed_runs", "excluded"):
        errors.append(f"{p}.failed_runs: must match adaptive.failed_runs")
    if "win" in st:
        if version not in SINCE_0_5:
            errors.append(f"{p}.win: only in schema 0.5 records")
        else:
            _check_win(errors, f"{p}.win", st["win"])
    elif "win_ci_width" in ad:
        errors.append(f"{p}.win: required when adaptive.win_ci_width is set")
    if st.get("decision") not in ADAPTIVE_DECISIONS:
        errors.append(f"{p}.decision: must be one of {sorted(ADAPTIVE_DECISIONS)}")
    reason = st.get("reason")
    if st.get("decision") == "stop" and reason not in ADAPTIVE_REASONS:
        errors.append(f"{p}.reason: a stop needs one of {sorted(ADAPTIVE_REASONS)}")
    if st.get("decision") == "continue" and reason is not None:
        errors.append(f"{p}.reason: must be null when the decision is 'continue'")
    rep_n = st.get("n_runs")
    if _is_int(rep_n) and _is_int(hi) and rep_n > hi:
        errors.append(f"{p}.n_runs: above max_reps")


def _check_verify_observed(errors: list[str], vo: Any) -> None:
    """scenario.verify_observed (0.5): per family, the target, the mode and what ping measured."""
    if not isinstance(vo, dict) or not vo or set(vo) - FAMILIES:
        errors.append("scenario.verify_observed: must map v4/v6 to objects")
        return
    for fam, e in vo.items():
        p = f"scenario.verify_observed.{fam}"
        if not _require_keys(errors, p, e, {"mode", "target", "verify_arg", "verdict", "observed"}):
            continue
        if e.get("mode") not in VERIFY_MODES:
            errors.append(f"{p}.mode: must be one of {sorted(VERIFY_MODES)}")
        if (e.get("mode") == "band") != isinstance(e.get("target"), dict):
            errors.append(f"{p}: band mode goes with a band target (an object), point mode with a number or 'blackhole'")
        if not (isinstance(e.get("verify_arg"), str) and e["verify_arg"]):
            errors.append(f"{p}.verify_arg: must be a non-empty string")
        if e.get("verdict") not in ("PASS", "FAIL", None):
            errors.append(f"{p}.verdict: must be PASS, FAIL or null")
        obs = e.get("observed")
        if obs is None:
            continue
        if not isinstance(obs, dict):
            errors.append(f"{p}.observed: must be an object or null")
            continue
        for k, v in obs.items():
            if v is not None and not (_is_number(v) and v >= 0):
                errors.append(f"{p}.observed.{k}: must be a non-negative number or null")


def _check_variant(errors: list[str], cl: dict, version: str | None = None) -> None:
    """client.variant (0.4): a curl variant must say so in its config and pass the flag; plain curl must not.
    chromium@hev3 (0.8 only): the runner gets --hev3 and the config says HappyEyeballsV3 is enabled."""
    variant = cl.get("variant")
    argv = cl.get("argv") if isinstance(cl.get("argv"), list) else []
    cfg = cl.get("config") if isinstance(cl.get("config"), dict) else {}
    flag_values = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == HE_FLAG]
    if cl.get("name") == "chromium" and ("variant" in cl or version == QUIC_SCHEMA_VERSION):
        hev3 = cfg.get("happy_eyeballs_v3") if isinstance(cfg.get("happy_eyeballs_v3"), dict) else {}
        setting = hev3.get("setting") if isinstance(hev3.get("setting"), str) else ""
        if "variant" in cl:
            try:
                parse_client(f"chromium@{variant}")
            except InvalidName as exc:
                errors.append(f"client.variant: {exc}")
                return
            if version != QUIC_SCHEMA_VERSION:
                errors.append(f"client.variant: chromium@{variant} is measured over QUIC only "
                              f"(schema {QUIC_SCHEMA_VERSION})")
            if argv.count(HEV3_FLAG) != 1:
                errors.append(f"client.argv: variant {variant} needs exactly one '{HEV3_FLAG}'")
            if not setting.startswith("enabled"):
                errors.append("client.config.happy_eyeballs_v3.setting: must say 'enabled ...' for chromium@hev3")
        else:
            if HEV3_FLAG in argv:
                errors.append(f"client.argv: '{HEV3_FLAG}' given but client.variant is missing")
            if not setting.startswith("default"):
                errors.append("client.config.happy_eyeballs_v3.setting: must say 'default ...' for plain chromium")
        return
    if "variant" in cl:
        if not isinstance(variant, str):
            errors.append("client.variant: must be a string such as 'he200' (leave the key out for no variant)")
            return
        try:
            c = parse_client(f"{cl.get('name')}@{variant}")
        except InvalidName as exc:
            errors.append(f"client.variant: {exc}")
            return
        if flag_values != [str(c.he_timeout_ms)]:
            errors.append(f"client.argv: variant {variant} needs exactly one '{HE_FLAG} {c.he_timeout_ms}'")
        if cfg.get("happy_eyeballs_timeout_ms") != c.he_timeout_ms:
            errors.append(f"client.config.happy_eyeballs_timeout_ms: must be {c.he_timeout_ms} for variant {variant}")
    elif cl.get("name") == "curl":
        if flag_values:
            errors.append(f"client.argv: '{HE_FLAG}' given but client.variant is missing")
        if "happy_eyeballs_timeout_ms" in cfg and cfg["happy_eyeballs_timeout_ms"] != CURL_HE_DEFAULT:
            errors.append(f"client.config.happy_eyeballs_timeout_ms: must be {CURL_HE_DEFAULT!r} without a variant")


def _check_tls(errors: list[str], tls: Any) -> None:
    """The 0.6 tls block of an HTTPS run: packet-level TLS facts plus the lab trust configuration."""
    if not _require_keys(errors, "tls", tls, TLS_KEYS):
        return
    extra = tls.keys() - TLS_KEYS
    if extra:
        errors.append(f"tls: unexpected keys {sorted(extra)}")
    if tls.get("scheme") != "https":
        errors.append("tls.scheme: must be 'https'")
    if not (_is_int(tls.get("port")) and 0 < tls["port"] < 65536):
        errors.append("tls.port: must be a TCP port number")
    for k, typ in TLS_WRAPPED.items():
        if k in tls and _check_wrapped(errors, f"tls.{k}", tls[k]):
            v = tls[k]["value"]
            ok = isinstance(v, typ) and (typ is bool or not isinstance(v, bool))
            if not ok or (typ is int and v < 0):
                errors.append(f"tls.{k}.value: must be {'a non-negative integer' if typ is int else typ.__name__}")
    for k in ("evidence", "hidden_by_encryption"):
        if not (isinstance(tls.get(k), str) and tls[k]):
            errors.append(f"tls.{k}: must be a non-empty string")
    trust = tls.get("trust")
    if _require_keys(errors, "tls.trust", trust, TLS_TRUST_KEYS):
        for k in ("ca_sha256", "server_cert_sha256"):
            if not (isinstance(trust.get(k), str) and re.fullmatch(r"[0-9a-f]{64}", trust[k])):
                errors.append(f"tls.trust.{k}: must be 64 lowercase hex characters")
        if not (isinstance(trust.get("client_trust"), str) and trust["client_trust"]):
            errors.append("tls.trust.client_trust: must be a non-empty string")
    if not isinstance(tls.get("server_config"), dict):
        errors.append("tls.server_config: must be an object")


def _check_link(errors: list[str], link: Any, version: str = LINK_SCHEMA_VERSION) -> None:
    """link (0.7, 0.9, 0.10): the lab link a run used, when it is not the veth pair."""
    want_type = LINK_TYPE_OF_VERSION[version]
    keys = {"wifi-real": LINK_REAL_KEYS, "wifi-real-v2": LINK_V2_KEYS}.get(want_type, LINK_KEYS)
    if not _require_keys(errors, "link", link, keys):
        return
    extra = link.keys() - keys
    if extra:
        errors.append(f"link: unexpected keys {sorted(extra)}")
    if link.get("type") != want_type:
        errors.append(f"link.type: must be {want_type!r} in schema {version} (a veth run has no link block)")
    for k in ("label", "limitation"):
        if not (isinstance(link.get(k), str) and link[k]):
            errors.append(f"link.{k}: must be a non-empty string")
    for k in ("static", "pre_capture", "post_capture", "band_deltas"):
        if not isinstance(link.get(k), dict):
            errors.append(f"link.{k}: must be an object")
    if isinstance(link.get("static"), dict):
        for k, want in LINK_DRIVERS[want_type].items():
            if link["static"].get(k) != want:
                errors.append(f"link.static.{k}: must be {want!r}, got {link['static'].get(k)!r}")
    ch = link.get("checks")
    if not (isinstance(ch, dict) and set(ch) == LINK_CHECKS and all(isinstance(v, bool) for v in ch.values())):
        errors.append(f"link.checks: must map exactly {sorted(LINK_CHECKS)} to booleans")
    if want_type == "wifi-real":
        ex = link.get("link_excess_ms")
        if not (isinstance(ex, dict) and set(ex) == FAMILIES and all(_is_number(v) for v in ex.values())):
            errors.append("link.link_excess_ms: must map v4 and v6 to numbers (ms)")
    if want_type == "wifi-real-v2":
        _check_link_v2(errors, link)
    if want_type in ("wifi-real", "wifi-real-v2"):
        air = link.get("air")
        if not (isinstance(air, dict) and set(air) == LINK_AIR_KEYS
                and all(v is None or (_is_int(v) and v >= 0) for v in air.values())):
            errors.append(f"link.air: must map exactly {sorted(LINK_AIR_KEYS)} to non-negative integers or null")


def _check_link_v2(errors: list[str], link: dict) -> None:
    """The wifi-real-v2 parts of the link block (0.10)."""
    u = link.get("unit")
    if not (isinstance(u, dict) and set(u) == {"kind", "number", "position", "attempt"} and u["kind"] in ("block", "pair")
            and all(_is_int(u[k]) and u[k] >= (0 if k == "number" else 1) for k in ("number", "position", "attempt"))):
        errors.append("link.unit: must give kind (block or pair), number, position and attempt")
    nc = link.get("netem_checks")
    checks = nc["pre"] + [nc["post"]] if isinstance(nc, dict) and set(nc) == {"pre", "post"} and isinstance(
        nc["pre"], list) and nc["pre"] else None
    if checks is None or not all(isinstance(c, dict) and isinstance(c.get("pass"), bool) and set(
            c.get("families") or {}) == FAMILIES and c["pass"] == (not c.get("problems")) for c in checks):
        errors.append("link.netem_checks: must hold pre (a non-empty list) and post, each with pass, problems and both families")
    elif not nc["pre"][-1]["pass"]:
        errors.append("link.netem_checks.pre: the last check before the client must have passed")
    if not (isinstance(link.get("captures"), dict) and set(link["captures"]) == LINK_V2_CAPTURES):
        errors.append(f"link.captures: must describe exactly {sorted(LINK_V2_CAPTURES)}")
    if not isinstance(link.get("attempt_legs"), list):
        errors.append("link.attempt_legs: must be a list")
    wh = link.get("winning_handshake")
    if not (isinstance(wh, dict) and set(wh) == {"family", "server_side_handshake_ms", "radio_handshake_ms"}
            and all(wh[k] is None or _is_number(wh[k]) for k in ("server_side_handshake_ms", "radio_handshake_ms"))):
        errors.append("link.winning_handshake: must give family, server_side_handshake_ms and radio_handshake_ms")
    v = link.get("validity")
    if not (isinstance(v, dict) and isinstance(v.get("reasons"), list) and v.get("valid") == (not v["reasons"])):
        errors.append("link.validity: must give valid and reasons, and be valid only without a reason")


def validate(record: Any) -> list[str]:
    """Return a list of human-readable problems; an empty list means the record is valid."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["record: must be a JSON object"]

    version = record.get("schema_version")
    if version not in SUPPORTED_VERSIONS:
        errors.append(f"schema_version: must be one of {sorted(SUPPORTED_VERSIONS)}")
    top_keys = TOP_LEVEL_KEYS | ({"cross_checks"} if version != "0.1" else set())
    missing = top_keys - record.keys()
    if missing:
        errors.append(f"record: missing {sorted(missing)}")
    quic = version == QUIC_SCHEMA_VERSION
    allowed = top_keys | (OPTIONAL_KEYS_0_3 if version in SINCE_0_3 else set()) | (
        {"tls"} if version == HTTPS_SCHEMA_VERSION else set()) | (
        {"link"} if version in LINK_TYPE_OF_VERSION else set()) | ({"quic"} if quic else set())
    extra = record.keys() - allowed
    if extra:
        errors.append(f"record: unexpected keys {sorted(extra)}")
    if "cross_checks" in top_keys and "cross_checks" in record:
        _check_cross_checks(errors, record["cross_checks"])
    if version in LINK_TYPE_OF_VERSION:
        if "link" not in record:
            errors.append(f"link: required in schema {version}")
        else:
            _check_link(errors, record["link"], version)
    if quic:
        if "quic" not in record:
            errors.append(f"quic: required in schema {QUIC_SCHEMA_VERSION}")
        else:
            _check_quic(errors, record["quic"])
    if version in SINCE_0_3:
        if "profile" in record:
            _check_profile(errors, record["profile"])
        if "adaptive" in record:
            _check_adaptive(errors, record["adaptive"], version)

    # scenario
    sc = record.get("scenario")
    if _require_keys(errors, "scenario", sc,
                     {"id", "label", "repetition", "netem", "dns", "measured_rtt_ms"}):
        if sc.get("id") not in SCENARIO_IDS and not (version in SINCE_0_4 and is_generated_id(sc.get("id"))):
            errors.append(f"scenario.id: {sc.get('id')!r} not in {sorted(SCENARIO_IDS)}"
                          + (" or a generated extension ID" if version in SINCE_0_4 else ""))
        if "verify_observed" in sc:
            if version not in SINCE_0_5:
                errors.append("scenario.verify_observed: only in schema 0.5 records")
            else:
                _check_verify_observed(errors, sc["verify_observed"])
        if not isinstance(sc.get("label"), str):
            errors.append("scenario.label: must be a string")
        rep = sc.get("repetition")
        if not (_is_int(rep) and rep >= 1):
            errors.append("scenario.repetition: must be an integer >= 1")
        for k in ("netem", "dns"):
            if k in sc and sc[k] is not None and not isinstance(sc[k], dict):
                errors.append(f"scenario.{k}: must be an object or null")
        rtt = sc.get("measured_rtt_ms")
        if _require_keys(errors, "scenario.measured_rtt_ms", rtt, FAMILIES):
            for fam in sorted(FAMILIES & rtt.keys()):
                p = f"scenario.measured_rtt_ms.{fam}"
                if _check_wrapped(errors, p, rtt[fam]) and not (
                        _is_number(rtt[fam]["value"]) and rtt[fam]["value"] >= 0):
                    errors.append(f"{p}.value: must be a non-negative number")

    # client
    cl = record.get("client")
    if _require_keys(errors, "client", cl, {"name", "version", "argv", "config"}):
        if cl.get("name") not in CLIENT_NAMES:
            errors.append(f"client.name: must be one of {sorted(CLIENT_NAMES)}")
        extra_cl = cl.keys() - {"name", "version", "argv", "config"} - ({"variant"} if version in SINCE_0_4 else set())
        if extra_cl:
            errors.append(f"client: unexpected keys {sorted(extra_cl)}")
        _check_variant(errors, cl, version)
        if not (isinstance(cl.get("version"), str) and cl.get("version")):
            errors.append("client.version: must be a non-empty string")
        argv = cl.get("argv")
        if not (isinstance(argv, list) and argv and all(isinstance(x, str) for x in argv)):
            errors.append("client.argv: must be a non-empty list of strings")
        if "config" in cl and not isinstance(cl["config"], dict):
            errors.append("client.config: must be an object")

    # run_id must agree with scenario and client
    run_id = record.get("run_id")
    m = RUN_ID_RE.match(run_id) if isinstance(run_id, str) else None
    if not m:
        errors.append("run_id: must look like <yyyymmddThhmmssZ>_<scenario>_<client>_r<NN>")
    else:
        if isinstance(sc, dict) and m["scenario"] != sc.get("id"):
            errors.append("run_id: scenario part does not match scenario.id")
        if isinstance(cl, dict) and isinstance(cl.get("name"), str):
            try:
                expected = file_token(label_of(cl))
            except InvalidName:
                expected = None
            if m["client"] != expected:
                errors.append("run_id: client part does not match client.name and client.variant "
                              "('@' written as '-', e.g. curl-he200)")

    if not isinstance(record.get("environment"), dict):
        errors.append("environment: must be an object")

    # timestamps
    ts = record.get("timestamps")
    ts_keys = {"run_start_utc", "client_start_epoch_ns", "client_end_epoch_ns",
               "capture_start_epoch_ns", "capture_end_epoch_ns"}
    if _require_keys(errors, "timestamps", ts, ts_keys):
        start = ts.get("run_start_utc")
        try:
            if not (isinstance(start, str) and start.endswith("Z")):
                raise ValueError
            datetime.fromisoformat(start.replace("Z", "+00:00"))
        except ValueError:
            errors.append("timestamps.run_start_utc: must be ISO 8601 UTC ending in 'Z'")
        for k in ("client_start_epoch_ns", "client_end_epoch_ns"):
            if k in ts and not (_is_int(ts[k]) and ts[k] > 0):
                errors.append(f"timestamps.{k}: must be a positive integer")
        for k in ("capture_start_epoch_ns", "capture_end_epoch_ns"):
            if k in ts and ts[k] is not None and not (_is_int(ts[k]) and ts[k] > 0):
                errors.append(f"timestamps.{k}: must be a positive integer or null")
        for a, b in (("client_start_epoch_ns", "client_end_epoch_ns"),
                     ("capture_start_epoch_ns", "capture_end_epoch_ns")):
            if _is_int(ts.get(a)) and _is_int(ts.get(b)) and ts[b] < ts[a]:
                errors.append(f"timestamps.{b}: earlier than {a}")

    # outcome
    oc = record.get("outcome")
    if _require_keys(errors, "outcome", oc,
                     {"success", "exit_code", "http_status", "error", "source"}):
        if not isinstance(oc.get("success"), bool):
            errors.append("outcome.success: must be true or false")
        for k in ("exit_code", "http_status"):
            if k in oc and oc[k] is not None and not _is_int(oc[k]):
                errors.append(f"outcome.{k}: must be an integer or null")
        if "error" in oc and oc["error"] is not None and not isinstance(oc["error"], str):
            errors.append("outcome.error: must be a string or null")
        if not isinstance(oc.get("source"), str):
            errors.append("outcome.source: must be a string")

    # evidence
    ev = record.get("evidence")
    if _require_keys(errors, "evidence", ev, {"pcap_path", "pcap_sha256", "client_log_path",
                                               "pre_verify_ok", "post_restore_verify_ok"}):
        for k in ("pcap_path", "client_log_path"):
            if k in ev and ev[k] is not None and not isinstance(ev[k], str):
                errors.append(f"evidence.{k}: must be a string or null")
        sha = ev.get("pcap_sha256")
        if sha is not None and not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
            errors.append("evidence.pcap_sha256: must be 64 lowercase hex characters or null")
        if sha is not None and ev.get("pcap_path") is None:
            errors.append("evidence.pcap_sha256: set but pcap_path is null")
        for k in ("pre_verify_ok", "post_restore_verify_ok"):
            if k in ev and ev[k] is not None and not isinstance(ev[k], bool):
                errors.append(f"evidence.{k}: must be true, false or null")

    # packet observations
    po = record.get("packet_observations")
    if _require_keys(errors, "packet_observations", po, PACKET_OBSERVATION_KEYS):
        extra = po.keys() - PACKET_OBSERVATION_KEYS
        if extra:
            errors.append(f"packet_observations: unexpected keys {sorted(extra)}")
        if "winning_family" in po and _check_wrapped(
                errors, "packet_observations.winning_family", po["winning_family"]):
            if po["winning_family"]["value"] not in FAMILIES:
                errors.append("packet_observations.winning_family.value: must be 'v4' or 'v6'")
        if "attempts" in po and _check_wrapped(errors, "packet_observations.attempts",
                                               po["attempts"]):
            val = po["attempts"]["value"]
            if not isinstance(val, list):
                errors.append("packet_observations.attempts.value: must be a list")
            else:
                for i, a in enumerate(val):
                    _check_attempt(errors, f"packet_observations.attempts.value[{i}]", a, quic)
        p = "packet_observations.failed_or_abandoned_attempts"
        if "failed_or_abandoned_attempts" in po and _check_wrapped(
                errors, p, po["failed_or_abandoned_attempts"]):
            v = po["failed_or_abandoned_attempts"]["value"]
            if not (_is_int(v) and v >= 0):
                errors.append(f"{p}.value: must be a non-negative integer")

    # tls (0.6): an HTTPS run has the tls block and the secure-connection metric; a plain-HTTP run has neither
    has_tls = "tls" in record
    url = (cl.get("config") or {}).get("url") if isinstance(cl, dict) and isinstance(cl.get("config"), dict) else None
    if quic:
        if isinstance(cl, dict) and cl.get("name") != "chromium":
            errors.append("client.name: QUIC runs (schema 0.8) are Chromium only")
        if not (isinstance(url, str) and url.startswith("https://")):
            errors.append("client.config.url: a QUIC run fetches an https:// URL")
    elif has_tls:
        _check_tls(errors, record["tls"])
        if isinstance(url, str) and not url.startswith("https://"):
            errors.append("tls: present but client.config.url is not https://")
    elif version == HTTPS_SCHEMA_VERSION and isinstance(url, str) and url.startswith("https://"):
        errors.append("tls: required for an https:// run")
    elif isinstance(url, str) and url.startswith("https://"):
        errors.append(f"schema_version: an https:// run needs schema {HTTPS_SCHEMA_VERSION}")

    # metrics
    me = record.get("metrics")
    metric_keys = METRIC_KEYS | ({TLS_METRIC} if has_tls else set()) | (set(QUIC_METRICS) if quic else set())
    if _require_keys(errors, "metrics", me, metric_keys):
        extra = me.keys() - metric_keys
        if extra:
            errors.append(f"metrics: unexpected keys {sorted(extra)}"
                          + (f" ({TLS_METRIC} only with a tls block)" if TLS_METRIC in extra else ""))
        for k in sorted(metric_keys & me.keys()):
            p = f"metrics.{k}"
            if _check_wrapped(errors, p, me[k]):
                v = me[k]["value"]
                if not _is_number(v):
                    errors.append(f"{p}.value: must be a number")
                elif (k in NON_NEGATIVE_METRICS or k == TLS_METRIC or k in QUIC_METRICS) and v < 0:
                    errors.append(f"{p}.value: must be >= 0")
        if quic:
            for k in ("tcp_setup_time_ms", "inter_family_attempt_delay_ms"):
                f = me.get(k)
                if isinstance(f, dict) and f.get("status") != "not_applicable":
                    errors.append(f"metrics.{k}: must be 'not_applicable' in a QUIC run (schema {QUIC_SCHEMA_VERSION})")
        pen = me.get("scenario_penalty_ms")
        if isinstance(pen, dict) and pen.get("status") != "not_applicable":
            errors.append("metrics.scenario_penalty_ms: must be 'not_applicable' in a per-run record")

    return errors


def record_link(record: dict) -> str:
    """The lab link of a run: link.type for a 0.7 or 0.9 record, else 'veth' (every record without a link block)."""
    link = record.get("link") if isinstance(record, dict) else None
    return link["type"] if isinstance(link, dict) and isinstance(link.get("type"), str) else "veth"


def link_problems(record: dict) -> list[str]:
    """Per-run link checks that failed (wifi-hwsim and wifi-real records; a veth record has none)."""
    link = record.get("link") if isinstance(record, dict) else None
    if not isinstance(link, dict):
        return []
    out = []
    for k, v in sorted((link.get("checks") or {}).items()):
        if v is True:
            continue
        detail = _rfkill_detail(link) if k == "rfkill_unblocked" else ""
        out.append(f"link check failed: {k}" + (f" ({detail})" if detail else ""))
    return out


RFKILL_PHYS = ("hl-phyap", "hl-physta")
RFKILL_PHYS_OF_LINK = {"wifi-hwsim": RFKILL_PHYS, "wifi-real": ("hl-phyrap", "hl-phyrsta"),
                       "wifi-real-v2": ("hl-phyrap", "hl-phyrsta")}


def _rfkill_detail(link: dict) -> str:
    """Why rfkill_unblocked failed: a state that could not be read is named apart from a blocked radio."""
    unread, blocked = set(), set()
    for when in ("pre_capture", "post_capture"):
        states = (link.get(when) or {}).get("rfkill") or {}
        for phy in RFKILL_PHYS_OF_LINK.get(link.get("type"), RFKILL_PHYS):
            st = states.get(phy) or {}
            vals = [st.get("soft"), st.get("hard")]
            if any(x not in ("blocked", "unblocked") for x in vals):
                unread.add(phy)
            elif "blocked" in vals:
                blocked.add(phy)
    parts = []
    if unread:
        parts.append("could not read rfkill state: " + ", ".join(sorted(unread)))
    if blocked:
        parts.append("blocked: " + ", ".join(sorted(blocked)))
    return "; ".join(parts)


def record_scheme(record: dict) -> str:
    """'quic' for a run with a quic block (schema 0.8), 'https' for one with a tls block (schema 0.6), else
    'http' (every other record)."""
    if isinstance(record, dict) and "quic" in record:
        return "quic"
    return "https" if isinstance(record, dict) and "tls" in record else "http"


def validate_file(path: str | Path) -> list[str]:
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"could not read JSON: {exc}"]
    return validate(record)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    ok = True
    for name in argv:
        problems = validate_file(name)
        if problems:
            ok = False
            print(f"INVALID {name}")
            for p in problems:
                print(f"  - {p}")
        else:
            print(f"OK      {name}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
