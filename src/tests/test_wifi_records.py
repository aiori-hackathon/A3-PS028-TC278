"""wifi-hwsim records (schema 0.7, link block), and the link type in manifests, batch checks, the matrix
and the orchestrator. A veth record is exactly what it was: no link block, schema 0.5 for plain HTTP.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from analysis import check_batch as cb
from analysis import summarise as sm
from analysis.parse_pcap import parse
from analysis.validate_record import (LINK_SCHEMA_VERSION, SCHEMA_VERSION, link_problems, record_link,
                                      validate)
from runner import orchestrate as o
from runner import run_matrix, wifi_lab
from tests.test_orchestrate import FIX, GOOD_SUMMARY, VERIFY_S1_OUTPUT, _s1_record
from tests.test_wifi_lab import SNAP_POST, SNAP_PRE

REPO = Path(__file__).resolve().parents[2]
STATIC = {"link": "wifi-hwsim", "freq_mhz": "2412", "phy_ap_driver": "mac80211_hwsim", "phy_sta_driver": "mac80211_hwsim"}


def _wifi_record(post: str = SNAP_POST) -> dict:
    sc = o.load_scenarios(["S1"])
    start = datetime(2026, 12, 6, 4, 21, 56, tzinfo=timezone.utc)
    return o.build_record(
        run_id=o.make_run_id(start, "S1", 1), scenario_id="S1", sc=sc["S1"], repetition=1,
        run_start=start, client_version="curl 8.5.0", argv=o.curl_argv(), user="sr",
        environment={"kernel": "test"}, client_start_ns=1792989112200000000,
        client_end_ns=1792989112480000000, capture_start_ns=1792989112100000000,
        capture_end_ns=1792989113000000000, returncode=0, stdout="200|192.0.2.2|0.001807|0.222482|0.242880|2",
        stderr="", pre_rtt=o.parse_verify_rtt(VERIFY_S1_OUTPUT), pre_ok=True, post_ok=True,
        pcap_rel="captures/x.pcap", pcap_sha256="a" * 64, log_rel="data/generated/logs/x.log",
        timeline=parse(FIX / "s1_manual_curl.pcap"), capture_stats=o.parse_tcpdump_stats(GOOD_SUMMARY),
        link=wifi_lab.link_block(STATIC, SNAP_PRE, post))


def test_wifi_record_is_schema_07_with_a_link_block():
    r = _wifi_record()
    assert r["schema_version"] == LINK_SCHEMA_VERSION == "0.7"
    assert validate(r) == []
    assert record_link(r) == "wifi-hwsim" and link_problems(r) == []
    assert "tls" not in r


def test_veth_record_is_unchanged():
    r = _s1_record()
    assert r["schema_version"] == SCHEMA_VERSION == "0.5" and "link" not in r
    assert record_link(r) == "veth" and link_problems(r) == []


def test_link_block_rules():
    r = _wifi_record()
    no_link = copy.deepcopy(r)
    del no_link["link"]
    assert any("link: required in schema 0.7" in e for e in validate(no_link))
    in_05 = copy.deepcopy(r)
    in_05["schema_version"] = "0.5"
    assert any("unexpected keys ['link']" in e for e in validate(in_05))
    veth_type = copy.deepcopy(r)
    veth_type["link"]["type"] = "veth"
    assert any("link.type" in e for e in validate(veth_type))
    bad_checks = copy.deepcopy(r)
    bad_checks["link"]["checks"]["default_band_quiet"] = "yes"
    assert any("link.checks" in e for e in validate(bad_checks))


def test_failed_link_check_is_reported():
    r = _wifi_record(SNAP_POST.replace("ifb_counts default=0", "ifb_counts default=3"))
    assert validate(r) == []      # a valid record of a run that must not be used
    assert link_problems(r) == ["link check failed: default_band_quiet"]


def test_every_example_record_is_still_veth():
    for p in sorted((REPO / "examples").glob("*.json")):
        rec = json.loads(p.read_text())
        assert record_link(rec) == "veth" and validate(rec) == [], p.name


# --- manifests and dataset loading ----------------------------------------------------------------

HEADER = "---\nclients: [curl]\nscenarios: [S1]\nreps: 1\n{extra}---\n# t\n\n## Sessions in the dataset\n\n" \
         "| # | Client | Scenario | Session | Note |\n|---|---|---|---|---|\n| 1 | curl | S1 | `20261206T100000Z` | |\n"


@pytest.mark.parametrize("extra,link", [("", "veth"), ("link: veth\n", "veth"), ("link: wifi-hwsim\n", "wifi-hwsim")])
def test_manifest_link(tmp_path, extra, link):
    doc = tmp_path / "m.md"
    doc.write_text(HEADER.format(extra=extra))
    assert sm.load_manifest(doc, require_header=True).shape.link == link


@pytest.mark.parametrize("extra,match", [("link: wifi\n", "link must be one of"),
                                         ("link: wifi-hwsim\nscheme: https\n", "plain HTTP only")])
def test_manifest_link_refusals(tmp_path, extra, match):
    doc = tmp_path / "m.md"
    doc.write_text(HEADER.format(extra=extra))
    with pytest.raises(sm.DatasetError, match=match):
        sm.load_manifest(doc)


def _write(runs: Path, rec: dict, session: str) -> dict:
    rec = copy.deepcopy(rec)
    rec["environment"] = {"session_id": session, "git_commit": "abc1234"}
    (runs / f"{rec['run_id']}.json").write_text(json.dumps(rec))
    return rec


def test_load_runs_refuses_mixing_links(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    _write(runs, _wifi_record(), "W")
    _write(runs, _s1_record(), "V")
    assert len(sm.load_runs([("curl", "S1", "W")], runs, expected=1, repo=None, link="wifi-hwsim")) == 1
    assert len(sm.load_runs([("curl", "S1", "V")], runs, expected=1, repo=None)) == 1
    with pytest.raises(sm.DatasetError, match="is over wifi-hwsim, the dataset is veth"):
        sm.load_runs([("curl", "S1", "W")], runs, expected=1, repo=None)
    with pytest.raises(sm.DatasetError, match="is over veth, the dataset is wifi-hwsim"):
        sm.load_runs([("curl", "S1", "V")], runs, expected=1, repo=None, link="wifi-hwsim")


def test_load_runs_refuses_a_failed_link_check(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    _write(runs, _wifi_record(SNAP_POST.replace("state=off", "state=on")), "W")
    with pytest.raises(sm.DatasetError, match="link check failed: power_save_off"):
        sm.load_runs([("curl", "S1", "W")], runs, expected=1, repo=None, link="wifi-hwsim")


def _batch_tree(tmp_path, rec):
    gen = tmp_path / "data" / "generated"
    for d in ("runs", "logs"):
        (gen / d).mkdir(parents=True)
    (tmp_path / "captures").mkdir()
    (tmp_path / "captures" / f"{rec['run_id']}.pcap").write_bytes(b"x")
    rec["evidence"]["pcap_sha256"] = hashlib.sha256(b"x").hexdigest()
    rec["evidence"]["pcap_path"] = f"captures/{rec['run_id']}.pcap"
    _write(gen / "runs", rec, "S")
    (gen / "logs" / f"{rec['run_id']}.log").write_text(f"run_id: {rec['run_id']}\nscenario: S1\nsession: S\n")


def test_check_batch_link(tmp_path):
    _batch_tree(tmp_path, _wifi_record())
    ok = cb.check_batch("curl", "S1", 1, ["S"], repo=tmp_path, link="wifi-hwsim")
    assert ok.ok, cb.report(ok)
    assert "(wifi-hwsim)" in cb.report(ok)
    wrong = cb.check_batch("curl", "S1", 1, ["S"], repo=tmp_path)
    assert not wrong.ok and "record is over wifi-hwsim, the batch is veth" in cb.report(wrong)
    missing = cb.check_batch("curl", "S1", 2, ["S"], repo=tmp_path, link="wifi-hwsim")
    assert cb.rerun_commands(missing)[0].endswith("--link wifi")


def test_check_batch_flags_a_failed_link_check(tmp_path):
    _batch_tree(tmp_path, _wifi_record(SNAP_POST.replace("drops=0 requeues", "drops=2 requeues")))
    res = cb.check_batch("curl", "S1", 1, ["S"], repo=tmp_path, link="wifi-hwsim")
    assert not res.ok and "link check failed: client_qdisc_clean" in cb.report(res)


def test_check_batch_veth_report_is_unchanged(tmp_path):
    _batch_tree(tmp_path, _s1_record())
    res = cb.check_batch("curl", "S1", 1, ["S"], repo=tmp_path)
    assert res.ok and cb.report(res).startswith("BATCH curl/S1  sessions S")


# --- matrix and orchestrator ----------------------------------------------------------------------

def test_matrix_passes_and_keeps_the_link(capsys):
    assert "--link" not in run_matrix.orchestrator_cmd("S1", "curl")
    cmd = run_matrix.orchestrator_cmd("S1", "curl", link="wifi")
    assert cmd[cmd.index("--link") + 1] == "wifi"
    plan = [(1, "C0", "curl"), (2, "C0", "chromium")]
    assert run_matrix.resume_command(plan, 1, False, ["--link", "wifi"]).endswith("--from 2 --link wifi")
    assert run_matrix.main(["--dry-run", "--link", "wifi"]) == 0
    out = capsys.readouterr().out
    assert "over the wifi link" in out and out.count("--link wifi") == 14


def test_matrix_and_orchestrator_refuse_https_over_wifi():
    with pytest.raises(SystemExit):
        run_matrix.main(["--dry-run", "--link", "wifi", "--scheme", "https"])
    with pytest.raises(SystemExit):
        o.main(["--scenario", "S1", "--dry-run", "--link", "wifi", "--scheme", "https"])


def test_orchestrator_dry_run_wifi(capsys):
    assert o.main(["--scenario", "S1", "--dry-run", "--link", "wifi"]) == 0
    out = capsys.readouterr().out
    assert "schema 0.7" in out and out.count("wifi_state.sh") == 3   # session static + before and after capture
    assert out.count("wifi_isoref.sh") == 1                           # the session's C0 isolation reference


def test_orchestrator_veth_dry_run_mentions_no_wifi(capsys):
    assert o.main(["--scenario", "S1", "--dry-run"]) == 0
    out = capsys.readouterr().out.replace(str(REPO), "<repo>")   # a worktree path may itself say "wifi"
    assert "wifi" not in out and "linkstat" not in out


@pytest.mark.parametrize("requested,wifi_up,ok", [("veth", False, True), ("wifi-hwsim", True, True),
                                                   ("veth", True, False), ("wifi-hwsim", False, False)])
def test_lab_link_mismatch(requested, wifi_up, ok):
    msg = o.lab_link_mismatch(requested, wifi_up)
    assert (msg is None) == ok
    if not ok:
        assert "teardown.sh" in msg


@pytest.mark.parametrize("key,value", [("phy_ap_driver", ""), ("phy_sta_driver", "none"), ("phy_ap_driver", None)])
def test_a_record_with_a_blank_or_wrong_radio_driver_is_invalid(key, value):
    # The pilot's link block carried phy_*_driver="" (read from the host's sysfs, which never lists a lab phy).
    r = _wifi_record()
    if value is None:
        del r["link"]["static"][key]
    else:
        r["link"]["static"][key] = value
    assert any(e.startswith(f"link.static.{key}: must be 'mac80211_hwsim'") for e in validate(r))
