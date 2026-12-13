"""schemas/happylab-probe-1.schema.json: versioned, in step with the code, and every replay output validates.

The in-repo validator (probe.schema_lite) covers only the keywords the schema uses; a test pins that.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import pytest

from analysis.dashboard import TAG_LABEL
from analysis.validate_record import SUPPORTED_VERSIONS
from probe import replay as rp
from probe import schema_lite as sl

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "examples"
SCHEMA = json.loads(rp.SCHEMA_FILE.read_text(encoding="utf-8"))
RUNS = ("20261026T192159Z_C0_curl_r07", "20261026T193106Z_S1_curl_r08", "20261026T193420Z_S1_chromium_r01")


def outputs() -> list[dict]:
    return [rp.replay_record(EXAMPLES / f"{r}.json") for r in RUNS]


def test_schema_is_versioned_and_matches_the_code():
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["$id"] == rp.PROBE_SCHEMA_ID
    assert SCHEMA["$id"].endswith("/schemas/happylab-probe-1.schema.json")
    assert SCHEMA["properties"]["schema"] == {"const": rp.PROBE_SCHEMA} == {"const": "happylab-probe/1"}


def test_schema_uses_only_keywords_the_lite_validator_supports():
    assert sl.keywords_used(SCHEMA) <= sl.KEYWORDS


def test_evidence_tags_in_the_schema_are_the_dashboard_wording():
    assert SCHEMA["$defs"]["evidence"]["enum"] == [TAG_LABEL["packet"], TAG_LABEL["client"], TAG_LABEL["derived"]]
    assert TAG_LABEL["interp"] not in json.dumps(SCHEMA["$defs"]["evidence"]["enum"], ensure_ascii=False)


def test_schema_scope_is_the_code_scope():
    """Plain HTTP over veth (record versions 0.1-0.5) from the five original datasets, or a demo run."""
    assert SCHEMA["properties"]["source"]["properties"]["record_schema_version"]["enum"] == \
        list(rp.REPLAYABLE_VERSIONS) == sorted(SUPPORTED_VERSIONS - {"0.6", "0.7", "0.8", "0.9", "0.10"})
    assert SCHEMA["properties"]["scheme"] == {
        "const": "http", "description": SCHEMA["properties"]["scheme"]["description"]}
    record_branch = SCHEMA["properties"]["provenance"]["oneOf"][0]["properties"]
    assert record_branch["dataset"]["enum"] == list(rp.REPLAYABLE_DATASETS)


def test_measurement_fields_match_what_replay_emits():
    props = SCHEMA["properties"]["measurements"]["properties"]
    req = SCHEMA["properties"]["measurements"]["required"]
    for o in outputs():
        assert set(req) <= set(o["measurements"]) <= set(props)
        assert list(o) == SCHEMA["required"]


@pytest.mark.parametrize("i", range(len(RUNS)))
def test_every_example_replay_validates(i):
    assert sl.validate(outputs()[i], SCHEMA) == []


def test_live_demo_object_validates(tmp_path):
    for ext in (".json", ".pcap"):
        shutil.copy(EXAMPLES / f"{RUNS[1]}{ext}", tmp_path / f"{RUNS[1]}{ext}")
    rec = json.loads((tmp_path / f"{RUNS[1]}.json").read_text())
    rec["environment"]["session_id"] = "demo-20261209T100000Z"
    (tmp_path / f"{RUNS[1]}.json").write_text(json.dumps(rec))
    o = rp.replay_record(tmp_path / f"{RUNS[1]}.json", repo=tmp_path, mode="live", allow_demo=True)
    assert sl.validate(o, SCHEMA) == []
    # and the mode must match the provenance: a live object is a demo run, a replay is a dataset record
    assert sl.validate({**o, "mode": "replay"}, SCHEMA)
    assert sl.validate({**outputs()[0], "mode": "live"}, SCHEMA)


def _broken(change) -> dict:
    o = copy.deepcopy(outputs()[1])
    change(o)
    return o


@pytest.mark.parametrize("name,change", [
    ("value without computed", lambda o: o["measurements"]["tcp_setup_time_ms"].update(status="not_observed")),
    ("computed without value", lambda o: o["measurements"]["tcp_setup_time_ms"].update(value=None)),
    ("interpretation tag", lambda o: o["measurements"]["tcp_setup_time_ms"].update(evidence="Interpretation")),
    ("wrong tag for the field", lambda o: o["measurements"]["oracle_setup_ms"].update(evidence="Packet-level (pcap)")),
    ("ASCII minus in Derived", lambda o: o["measurements"]["cost_of_racing_ms"].update(evidence="Derived (pcap - lab RTT)")),
    ("quic scheme", lambda o: o.update(scheme="quic")),
    ("https scheme", lambda o: o.update(scheme="https")),
    ("record schema 0.6 (https)", lambda o: o["source"].update(record_schema_version="0.6")),
    ("record schema 0.7 (wifi-sim)", lambda o: o["source"].update(record_schema_version="0.7")),
    ("later dataset", lambda o: o["provenance"].update(dataset="wifi-sim")),
    ("record without a dataset", lambda o: o["provenance"].update(dataset=None)),
    ("pcap-only kind", lambda o: o["provenance"].update(kind="pcap-only")),
    ("no record", lambda o: o.update(run_id=None, scenario=None, client=None)),
    ("certified", lambda o: o["provenance"].update(certified=True)),
    ("extra top-level key", lambda o: o.update(extra=1)),
    ("unknown status", lambda o: o["measurements"]["dns_time_ms"].update(status="zero", value=None)),
    ("family outside v4/v6", lambda o: o["measurements"]["first_syn_ms_by_family"]["value"].update(v5=1.0)),
    ("bad sha256", lambda o: o["source"].update(pcap_sha256="abc")),
    ("record schema 0.8", lambda o: o["source"].update(record_schema_version="0.8")),
    ("missing measurement", lambda o: o["measurements"].pop("winning_family")),
    ("boolean as integer", lambda o: o["measurements"]["http_status"].update(value=True)),
])
def test_broken_outputs_are_rejected(name, change):
    assert sl.validate(_broken(change), SCHEMA), name


# --- validator drift: the committed schema, and the broken examples check-jsonschema rejects -------------

FIXTURES = REPO / "src" / "tests" / "fixtures" / "probe_invalid"
# Each fixture is a real replay output (C0 or S1 curl example) with exactly one change, the four checked with
# check-jsonschema 0.40.0 when the schema was written: it rejects all four and accepts both unchanged outputs.
# The second item undoes that change, so a test can show the fixture is rejected for that change only.
INVALID = {
    "extra_key_in_wrapped_value.json": ("$.measurements.inter_family_attempt_delay_ms",
                                        lambda o: o["measurements"]["inter_family_attempt_delay_ms"].pop("x")),
    "interpretation_tag.json": ("$.measurements.oracle_setup_ms",
                                lambda o: o["measurements"]["oracle_setup_ms"].update(evidence=TAG_LABEL["derived"])),
    "value_with_status_not_observed.json": ("$.measurements.tcp_setup_time_ms",
                                            lambda o: o["measurements"]["tcp_setup_time_ms"].update(status="computed")),
    "scheme_quic.json": ("$.scheme", lambda o: o.update(scheme="http")),
}


def test_schema_file_parses_and_declares_draft_2020_12():
    raw = (REPO / "schemas" / "happylab-probe-1.schema.json").read_text(encoding="utf-8")
    schema = json.loads(raw)
    assert isinstance(schema, dict)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == rp.PROBE_SCHEMA_ID


def test_the_four_invalid_fixtures_are_committed():
    assert sorted(p.name for p in FIXTURES.glob("*.json")) == sorted(INVALID)


@pytest.mark.parametrize("name", sorted(INVALID))
def test_lite_validator_rejects_each_invalid_fixture_for_its_change_only(name):
    fixture = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    where, undo = INVALID[name]
    errors = sl.validate(fixture, SCHEMA)
    assert errors, f"{name}: accepted by the in-repo validator, but check-jsonschema rejects it"
    assert all(e.startswith(where) or e.startswith("$:") for e in errors), errors
    assert any(e.startswith(where) for e in errors), errors
    repaired = copy.deepcopy(fixture)
    undo(repaired)
    assert sl.validate(repaired, SCHEMA) == [], f"{name}: still invalid once its one change is undone"


def test_lite_validator_refuses_unsupported_keywords():
    with pytest.raises(sl.SchemaError):
        sl.validate(1, {"multipleOf": 2})
    with pytest.raises(sl.SchemaError):
        sl.validate(1, {"$ref": "https://example.org/other.json"})


# --- docs/integration.md: the replayable set ---------------------------------------------------------

def _replayable_rows() -> list[list[str]]:
    text = (REPO / "docs" / "integration.md").read_text(encoding="utf-8")
    block = text.split("<!-- replayable:", 1)[1].split("\n\n", 2)[1]
    return [[c.strip() for c in ln.strip("|").split("|")] for ln in block.splitlines()[2:]]


def _ms(field: dict) -> str:
    if field["status"] == "not_observed":
        return "not observed"
    return f"{field['value']:.3f} ms".replace("-", "−")


def test_integration_doc_lists_each_example_with_its_replay_command_and_values():
    rows = _replayable_rows()
    assert len(rows) == len(RUNS)
    for row, o in zip(rows, outputs()):
        _, command, winner, setup, inter, cost = row
        assert command == f"`scripts/happylab replay examples/{o['run_id']}.json`"
        m = o["measurements"]
        assert winner == m["winning_family"]["value"]
        assert setup == _ms(m["tcp_setup_time_ms"])
        assert inter == _ms(m["inter_family_attempt_delay_ms"])
        assert cost == _ms(m["cost_of_racing_ms"])


def test_integration_doc_lists_record_versions_up_to_quic():
    text = (REPO / "docs" / "integration.md").read_text(encoding="utf-8")
    assert "Schema versions 0.1–0.10 exist (0.8 is the QUIC records, 0.9 and 0.10 the real-radio records)" in text
    assert max(SUPPORTED_VERSIONS, key=lambda v: int(v.split(".")[1])) == "0.10"
    for refusal in (rp.QUIC_REFUSAL, rp.HTTPS_REFUSAL, rp.WIFI_REFUSAL, rp.WIFI_REAL_REFUSAL):
        assert "not supported in happylab-probe/1" in refusal


def test_integration_doc_states_the_replay_scope():
    text = (REPO / "docs" / "integration.md").read_text(encoding="utf-8")
    scope = text.split("### Which records replay", 1)[1].split("\n### ", 1)[0]
    for name in rp.REPLAYABLE_DATASETS:
        assert f"`{name}`" in scope, name
    for unsupported in ("HTTPS", "QUIC", "wifi-sim", "realnet"):
        assert unsupported in scope, unsupported
    assert "not supported in happylab-probe/1" in scope
