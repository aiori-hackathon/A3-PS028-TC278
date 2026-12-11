"""happylab replay: a committed example replays to numbers identical to its record; everything outside
happylab-probe/1's scope is refused with a clear message.

No sudo, no lab: only the committed examples/ runs and copies of them under tmp_path.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from analysis import export_csv
from analysis.dashboard import TAG_LABEL
from analysis.summarise import load_dataset
from probe import replay as rp

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "examples"
RUNS = ("20261026T192159Z_C0_curl_r07", "20261026T193106Z_S1_curl_r08", "20261026T193420Z_S1_chromium_r01")
S1 = RUNS[1]


def record(run_id: str = S1) -> dict:
    return json.loads((EXAMPLES / f"{run_id}.json").read_text(encoding="utf-8"))


def sha256sums() -> dict[str, str]:
    lines = (EXAMPLES / "SHA256SUMS").read_text().split("\n")
    return {name: h for h, name in (ln.split() for ln in lines if ln.strip())}


def copy_run(run_id: str, dst: Path) -> tuple[Path, Path]:
    for ext in (".json", ".pcap"):
        shutil.copy(EXAMPLES / f"{run_id}{ext}", dst / f"{run_id}{ext}")
    return dst / f"{run_id}.json", dst / f"{run_id}.pcap"


def write_variant(tmp_path: Path, change) -> Path:
    """A copy of the S1 curl example (record and capture) with the record changed."""
    rec_path, _ = copy_run(S1, tmp_path)
    rec = record()
    change(rec)
    rec_path.write_text(json.dumps(rec))
    return rec_path


def later_session(dataset: str) -> tuple[str, str, str]:
    """(session, client, scenario) of the first row of a later manifest."""
    text = (REPO / "docs" / "datasets" / f"{dataset}.md").read_text(encoding="utf-8")
    m = re.search(r"^\|\s*\d+\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*`(\d{8}T\d{6}Z)`", text, re.M)
    assert m, dataset
    return m.group(3), m.group(1), m.group(2)


# --- the replayable set --------------------------------------------------------------------------------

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
    assert o["provenance"] == {"kind": "record", "dataset": "core", "certified": False,
                               "note": "session listed in the core manifest; " + rp.NOT_CERTIFIED}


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


def test_pcap_beside_its_record_replays_through_the_record():
    o = rp.replay_path(EXAMPLES / f"{S1}.pcap")
    assert o["run_id"] == S1 and o["record_check"]["status"] == "identical"


def test_directory_expands_to_records_then_lone_captures(tmp_path):
    copy_run(RUNS[0], tmp_path)
    shutil.copy(EXAMPLES / f"{S1}.pcap", tmp_path / "lone.pcap")
    (tmp_path / "notes.txt").write_text("ignored")
    assert [p.name for p in rp.expand([tmp_path])] == [f"{RUNS[0]}.json", "lone.pcap"]
    assert [p.name for p in rp.expand([EXAMPLES])] == [f"{r}.json" for r in RUNS]


def test_dumps_keeps_the_minus_sign():
    line = rp.dumps(rp.replay_record(EXAMPLES / f"{S1}.json"))
    assert "\n" not in line and "Derived (pcap − lab RTT)" in line


# --- the five replayable datasets ----------------------------------------------------------------------

def test_replayable_datasets_are_the_five_original_ones_all_plain_http_over_veth():
    assert rp.REPLAYABLE_DATASETS == ("core", "variant-control", "jitter-loss", "latency-sweep", "he-sweep")
    for name in rp.REPLAYABLE_DATASETS:
        shape = load_dataset(name).shape
        assert (shape.scheme, shape.link) == ("http", "veth"), name


def test_every_session_places_a_record_in_exactly_one_dataset():
    cells = rp.replayable_cells()   # raises if a session is listed twice among the five
    assert sum(len(load_dataset(n).sessions) for n in rp.REPLAYABLE_DATASETS) == len(cells)
    assert not set(cells) & set(rp.later_sessions()), "a session of the five is also in a later manifest"
    assert {d for d, _, _ in cells.values()} == set(rp.REPLAYABLE_DATASETS)


def test_later_datasets_are_known_by_name():
    later = set(rp.later_sessions().values())
    assert {"https-core", "wifi-sim", "veth-control-43", "quic", "quic-hev3"} <= later
    assert not later & set(rp.REPLAYABLE_DATASETS)


# --- refusals: scheme, link, dataset -------------------------------------------------------------------

def _quic(r):
    r.update(schema_version="0.8", quic={"port": 443})
    r["environment"]["scheme"] = "quic"


def _https(r):
    r.update(schema_version="0.6", tls={"scheme": "https", "port": 443})
    r["environment"]["scheme"] = "https"


def _wifi(r):
    r.update(schema_version="0.7", link={"type": "wifi-hwsim"})


@pytest.mark.parametrize("change", [
    _quic,
    lambda r: r.update(quic={"port": 443}),
    lambda r: r.update(schema_version="0.8"),
    lambda r: r["environment"].update(scheme="quic"),
], ids=["full", "quic-block", "schema-0.8", "environment-scheme"])
def test_quic_record_is_refused(tmp_path, change):
    with pytest.raises(rp.ProbeError, match=r"QUIC records \(schema 0.8, scheme quic\) are not supported in happylab-probe/1"):
        rp.replay_record(write_variant(tmp_path, change), repo=tmp_path)


@pytest.mark.parametrize("change", [
    _https,
    lambda r: r.update(tls={"scheme": "https", "port": 443}),
    lambda r: r.update(schema_version="0.6"),
    lambda r: r["environment"].update(scheme="https"),
], ids=["full", "tls-block", "schema-0.6", "environment-scheme"])
def test_https_record_is_refused(tmp_path, change):
    with pytest.raises(rp.ProbeError, match=r"HTTPS records \(schema 0.6, scheme https\) are not supported in happylab-probe/1"):
        rp.replay_record(write_variant(tmp_path, change), repo=tmp_path)


@pytest.mark.parametrize("change", [
    _wifi,
    lambda r: r.update(link={"type": "wifi-hwsim"}),
    lambda r: r.update(schema_version="0.7"),
], ids=["full", "link-block", "schema-0.7"])
def test_wifi_sim_record_is_refused(tmp_path, change):
    with pytest.raises(rp.ProbeError, match=r"wifi-sim records \(schema 0.7, link wifi-hwsim\) are not supported in happylab-probe/1"):
        rp.replay_record(write_variant(tmp_path, change), repo=tmp_path)


@pytest.mark.parametrize("dataset", ["veth-control-43", "https-core", "wifi-sim", "quic"])
def test_session_of_a_later_dataset_is_refused_and_named(tmp_path, dataset):
    """Even a record that looks plain HTTP over veth: its session places it in a later dataset."""
    sid, client, scenario = later_session(dataset)

    def change(r):
        r["environment"]["session_id"] = sid
        r["scenario"]["id"] = scenario
        name, _, variant = client.partition("@")
        r["client"]["name"] = name
        if variant:
            r["client"]["variant"] = variant
    with pytest.raises(rp.ProbeError, match=rf"session {sid} belongs to the dataset {dataset} "
                                            rf"\(docs/datasets/{dataset}.md\).*not supported in happylab-probe/1"):
        rp.replay_record(write_variant(tmp_path, change), repo=tmp_path)


@pytest.mark.parametrize("sid", ["20261208T120000Z", "20261026T190000Z"], ids=["realnet-or-later", "pilot"])
def test_session_in_no_manifest_is_refused(tmp_path, sid):
    """Realnet and any other dataset without one of the five manifests, pilots and test sessions."""
    with pytest.raises(rp.ProbeError, match=rf"session {sid} is in none of the replayable datasets "
                                            r"\(core, variant-control, jitter-loss, latency-sweep, he-sweep\); "
                                            r"pilots, other sessions and later datasets \(realnet included\) "
                                            r"are not supported in happylab-probe/1"):
        rp.replay_record(write_variant(tmp_path, lambda r: r["environment"].update(session_id=sid)), repo=tmp_path)


def test_demo_session_is_refused_by_replay(tmp_path):
    path = write_variant(tmp_path, lambda r: r["environment"].update(session_id="demo-20261209T100000Z"))
    with pytest.raises(rp.ProbeError, match="demo session demo-20261209T100000Z is in no dataset; replaying demo "
                                            "runs is not supported in happylab-probe/1"):
        rp.replay_record(path, repo=tmp_path)


def test_demo_session_is_accepted_only_with_allow_demo(tmp_path):
    path = write_variant(tmp_path, lambda r: r["environment"].update(session_id="demo-20261209T100000Z"))
    o = rp.replay_record(path, repo=tmp_path, mode="live", allow_demo=True)
    assert o["provenance"]["kind"] == "demo" and o["provenance"]["dataset"] is None


@pytest.mark.parametrize("change,said", [
    (lambda r: r["scenario"].update(id="S4"), "curl/S4"),
    (lambda r: r["client"].update(name="chromium"), "chromium/S1"),
    (lambda r: r["client"].update(variant="he200"), "curl@he200/S1"),
])
def test_record_that_does_not_match_its_sessions_cell_is_refused(tmp_path, change, said):
    with pytest.raises(rp.ProbeError, match=rf"session 20261026T192924Z is curl/S1 in docs/dataset.md, "
                                            rf"but the record says {re.escape(said)}; refusing it"):
        rp.replay_record(write_variant(tmp_path, change), repo=tmp_path)


def test_record_without_session_id_is_refused(tmp_path):
    with pytest.raises(rp.ProbeError, match="no environment.session_id, so it cannot be placed in a dataset; "
                                            "not supported in happylab-probe/1"):
        rp.replay_record(write_variant(tmp_path, lambda r: r["environment"].pop("session_id")), repo=tmp_path)


def test_capture_without_its_record_is_refused(tmp_path):
    pcap = tmp_path / "lone.pcap"
    shutil.copy(EXAMPLES / f"{S1}.pcap", pcap)
    with pytest.raises(rp.ProbeError, match=r"a capture without its run record \(lone.json beside it\) is not "
                                            r"supported in happylab-probe/1"):
        rp.replay_path(pcap)


# --- refusals: integrity ---------------------------------------------------------------------------------

def test_tampered_capture_is_refused(tmp_path):
    rec_path, pcap = copy_run(S1, tmp_path)
    data = bytearray(pcap.read_bytes())
    data[-1] ^= 0xFF
    pcap.write_bytes(bytes(data))
    with pytest.raises(rp.ProbeError, match="does not match the record's pcap_sha256"):
        rp.replay_record(rec_path, repo=tmp_path)


def test_missing_capture_is_refused(tmp_path):
    rec_path, pcap = copy_run(S1, tmp_path)
    pcap.unlink()
    with pytest.raises(rp.ProbeError, match="capture not found"):
        rp.replay_record(rec_path, repo=tmp_path)


def test_record_that_disagrees_with_its_capture_is_reported(tmp_path):
    path = write_variant(tmp_path, lambda r: r["metrics"]["tcp_setup_time_ms"].update(value=999.0))
    o = rp.replay_record(path, repo=tmp_path)
    assert o["record_check"] == {"status": "differs", "differences": ["metrics.tcp_setup_time_ms"]}
    assert o["measurements"]["tcp_setup_time_ms"]["value"] == 222.254   # from the capture, not the record


def test_invalid_record_is_refused(tmp_path):
    with pytest.raises(rp.ProbeError, match="not a valid run record"):
        rp.replay_record(write_variant(tmp_path, lambda r: r.pop("packet_observations")), repo=tmp_path)
