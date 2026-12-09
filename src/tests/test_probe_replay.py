"""happylab replay: a committed example replays to numbers identical to its record; refusals are clear.

No sudo, no lab: only the committed examples/ runs and copies of them under tmp_path.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from analysis import export_csv
from analysis.dashboard import TAG_LABEL
from probe import replay as rp

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "examples"
RUNS = ("20261026T192159Z_C0_curl_r07", "20261026T193106Z_S1_curl_r08", "20261026T193420Z_S1_chromium_r01")


def record(run_id: str) -> dict:
    return json.loads((EXAMPLES / f"{run_id}.json").read_text(encoding="utf-8"))


def sha256sums() -> dict[str, str]:
    lines = (EXAMPLES / "SHA256SUMS").read_text().split("\n")
    return {name: h for h, name in (ln.split() for ln in lines if ln.strip())}


def copy_run(run_id: str, dst: Path) -> tuple[Path, Path]:
    for ext in (".json", ".pcap"):
        shutil.copy(EXAMPLES / f"{run_id}{ext}", dst / f"{run_id}{ext}")
    return dst / f"{run_id}.json", dst / f"{run_id}.pcap"


@pytest.mark.parametrize("run_id", RUNS)
def test_replay_of_example_is_identical_to_its_record(run_id):
    rec = record(run_id)
    o = rp.replay_record(EXAMPLES / f"{run_id}.json")
    assert o["record_check"] == {"status": "identical", "differences": []}
    m = o["measurements"]
    for k in ("tcp_setup_time_ms", "inter_family_attempt_delay_ms", "dns_time_ms"):
        assert {x: m[k].get(x) for x in ("value", "status", "note")} == \
            {x: rec["metrics"][k].get(x) for x in ("value", "status", "note")}, k
    for k in ("winning_family", "attempts", "failed_or_abandoned_attempts"):
        assert m[k]["value"] == rec["packet_observations"][k]["value"], k
        assert m[k]["status"] == rec["packet_observations"][k]["status"], k
    assert m["success"]["value"] is rec["outcome"]["success"]
    assert m["http_status"]["value"] == rec["outcome"]["http_status"]
    # oracle and cost of racing: the values the CSV export gives for the same record
    row = export_csv.row(rec)
    for k in ("oracle_setup_ms", "cost_of_racing_ms"):
        assert m[k]["status"] == row[f"{k}_status"]
        assert ("" if m[k]["value"] is None else str(m[k]["value"])) == row[k], k
    # the capture's SHA-256: computed, the record's, and the committed SHA256SUMS
    assert o["source"]["pcap_sha256"] == rec["evidence"]["pcap_sha256"] == sha256sums()[f"{run_id}.pcap"]
    assert o["run_id"] == run_id
    assert o["scenario"]["id"] == rec["scenario"]["id"]
    assert o["client"] == {"name": rec["client"]["name"], "variant": None, "version": rec["client"]["version"]}
    assert o["scheme"] == "http"
    assert o["provenance"]["certified"] is False and o["provenance"]["kind"] == "record"


def test_first_syn_per_family_matches_the_record_attempts():
    o = rp.replay_record(EXAMPLES / f"{RUNS[2]}.json")
    m = o["measurements"]
    assert m["first_syn_ms_by_family"]["value"] == {"v6": 0.0, "v4": 301.266}
    atts = sorted(record(RUNS[2])["packet_observations"]["attempts"]["value"], key=lambda a: a["first_syn_ns"])
    assert m["first_syn_epoch_ns_by_family"]["value"] == {"v6": atts[0]["first_syn_ns"], "v4": atts[2]["first_syn_ns"]}
    # the inter-family attempt delay is exactly the gap between the two first SYNs
    assert m["first_syn_ms_by_family"]["value"]["v4"] == m["inter_family_attempt_delay_ms"]["value"]


def test_single_family_first_syn_and_delay_not_observed():
    m = rp.replay_record(EXAMPLES / f"{RUNS[0]}.json")["measurements"]
    assert m["first_syn_ms_by_family"]["value"] == {"v6": 0.0}
    assert m["inter_family_attempt_delay_ms"]["value"] is None
    assert m["inter_family_attempt_delay_ms"]["status"] == "not_observed"


def test_evidence_tags_are_the_dashboard_wording_and_never_interpretation():
    for run_id in RUNS:
        m = rp.replay_record(EXAMPLES / f"{run_id}.json")["measurements"]
        tags = {v["evidence"] for v in m.values()}
        assert tags == {TAG_LABEL["packet"], TAG_LABEL["client"], TAG_LABEL["derived"]}
        assert TAG_LABEL["interp"] not in tags
        assert m["oracle_setup_ms"]["evidence"] == "Derived (pcap − lab RTT)"
        assert m["success"]["evidence"] == m["http_status"]["evidence"] == "Client log"
        for k in ("winning_family", "tcp_setup_time_ms", "inter_family_attempt_delay_ms", "attempts"):
            assert m[k]["evidence"] == "Packet-level (pcap)"


def test_value_is_null_unless_computed():
    for run_id in RUNS:
        for k, v in rp.replay_record(EXAMPLES / f"{run_id}.json")["measurements"].items():
            assert (v["value"] is not None) == (v["status"] == "computed"), k


def test_tampered_capture_is_refused(tmp_path):
    rec_path, pcap = copy_run(RUNS[1], tmp_path)
    data = bytearray(pcap.read_bytes())
    data[-1] ^= 0xFF
    pcap.write_bytes(bytes(data))
    with pytest.raises(rp.ProbeError, match="does not match the record's pcap_sha256"):
        rp.replay_record(rec_path, repo=tmp_path)


def test_missing_capture_is_refused(tmp_path):
    rec_path, pcap = copy_run(RUNS[1], tmp_path)
    pcap.unlink()
    with pytest.raises(rp.ProbeError, match="capture not found"):
        rp.replay_record(rec_path, repo=tmp_path)


def test_record_that_disagrees_with_its_capture_is_reported(tmp_path):
    rec_path, _ = copy_run(RUNS[1], tmp_path)
    rec = json.loads(rec_path.read_text())
    rec["metrics"]["tcp_setup_time_ms"]["value"] = 999.0
    rec_path.write_text(json.dumps(rec))
    o = rp.replay_record(rec_path, repo=tmp_path)
    assert o["record_check"] == {"status": "differs", "differences": ["metrics.tcp_setup_time_ms"]}
    assert o["measurements"]["tcp_setup_time_ms"]["value"] == 222.254   # from the capture, not the record


def quic_like(rec: dict) -> dict:
    q = json.loads(json.dumps(rec))
    q["schema_version"] = "0.8"
    q["environment"]["scheme"] = "quic"
    q["quic"] = {"port": 443}
    return q


@pytest.mark.parametrize("change", [
    lambda r: quic_like(r),
    lambda r: {**r, "quic": {"port": 443}},
    lambda r: {**r, "schema_version": "0.8"},
    lambda r: {**r, "environment": {**r["environment"], "scheme": "quic"}},
])
def test_quic_record_is_refused(tmp_path, change):
    rec_path, _ = copy_run(RUNS[1], tmp_path)
    rec_path.write_text(json.dumps(change(record(RUNS[1]))))
    with pytest.raises(rp.ProbeError, match="not supported in happylab-probe/1"):
        rp.replay_record(rec_path, repo=tmp_path)


def test_quic_scheme_for_a_lone_capture_is_refused(tmp_path):
    pcap = tmp_path / "lone.pcap"
    shutil.copy(EXAMPLES / f"{RUNS[1]}.pcap", pcap)
    with pytest.raises(rp.ProbeError, match="not supported in happylab-probe/1"):
        rp.replay_pcap(pcap, scheme="quic")


def test_pcap_beside_its_record_replays_through_the_record():
    o = rp.replay_path(EXAMPLES / f"{RUNS[1]}.pcap")
    assert o["run_id"] == RUNS[1] and o["record_check"]["status"] == "identical"


def test_pcap_only_gives_packet_values_and_nothing_that_needs_the_record(tmp_path):
    pcap = tmp_path / "lone.pcap"
    shutil.copy(EXAMPLES / f"{RUNS[1]}.pcap", pcap)
    o = rp.replay_path(pcap)
    assert o["provenance"]["kind"] == "pcap-only" and o["record_check"]["status"] == "no_record"
    assert o["run_id"] is None and o["scenario"] is None and o["client"] is None
    m = o["measurements"]
    assert m["tcp_setup_time_ms"]["value"] == 222.254 and m["winning_family"]["value"] == "v4"
    for k in ("oracle_setup_ms", "cost_of_racing_ms", "success", "http_status"):
        assert m[k]["status"] == "not_available" and m[k]["value"] is None, k


def test_invalid_record_is_refused(tmp_path):
    rec_path, _ = copy_run(RUNS[1], tmp_path)
    rec = record(RUNS[1])
    del rec["packet_observations"]
    rec_path.write_text(json.dumps(rec))
    with pytest.raises(rp.ProbeError, match="not a valid run record"):
        rp.replay_record(rec_path, repo=tmp_path)


def test_demo_session_is_labelled_demo(tmp_path):
    rec_path, _ = copy_run(RUNS[1], tmp_path)
    rec = record(RUNS[1])
    rec["environment"]["session_id"] = "demo-20261209T100000Z"
    rec_path.write_text(json.dumps(rec))
    o = rp.replay_record(rec_path, repo=tmp_path)
    assert o["provenance"]["kind"] == "demo" and o["provenance"]["certified"] is False


def test_directory_expands_to_records_then_lone_captures(tmp_path):
    copy_run(RUNS[0], tmp_path)
    shutil.copy(EXAMPLES / f"{RUNS[1]}.pcap", tmp_path / "lone.pcap")
    (tmp_path / "notes.txt").write_text("ignored")
    assert [p.name for p in rp.expand([tmp_path])] == [f"{RUNS[0]}.json", "lone.pcap"]
    assert [p.name for p in rp.expand([EXAMPLES])] == [f"{r}.json" for r in RUNS]


def test_dumps_keeps_the_minus_sign():
    line = rp.dumps(rp.replay_record(EXAMPLES / f"{RUNS[1]}.json"))
    assert "\n" not in line and "Derived (pcap − lab RTT)" in line
