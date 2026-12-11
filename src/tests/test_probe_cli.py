"""happylab CLI (scripts/happylab replay): JSON Lines on stdout only, messages on stderr, exit codes.

Runs the real wrapper as a subprocess, so the ROS variables it must strip are checked too.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from probe import cli

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "examples"
HAPPYLAB = REPO / "scripts" / "happylab"
S1_CURL = "20261026T193106Z_S1_curl_r08"
RUNS = ("20261026T192159Z_C0_curl_r07", S1_CURL, "20261026T193420Z_S1_chromium_r01")


def happylab(*args: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "LD_LIBRARY_PATH")}
    env.update(env_extra or {})
    return subprocess.run([str(HAPPYLAB), *args], cwd=REPO, env=env, capture_output=True, text=True,
                          encoding="utf-8", timeout=60)


def lines(stdout: str) -> list[dict]:
    return [json.loads(ln) for ln in stdout.splitlines()]


def test_replay_examples_dir_prints_one_object_per_run():
    p = happylab("replay", "examples/")
    assert p.returncode == 0, p.stderr
    assert p.stderr == ""
    objs = lines(p.stdout)
    assert [o["run_id"] for o in objs] == list(RUNS)
    assert all(o["record_check"]["status"] == "identical" for o in objs)


def test_replay_one_record_and_its_pcap_give_the_same_object():
    a = happylab("replay", f"examples/{S1_CURL}.json")
    b = happylab("replay", f"examples/{S1_CURL}.pcap")
    assert a.returncode == b.returncode == 0
    assert a.stdout == b.stdout and len(a.stdout.splitlines()) == 1


def test_ros_variables_do_not_reach_the_probe():
    bogus = {"PYTHONPATH": "/nonexistent/ros/site-packages", "LD_LIBRARY_PATH": "/nonexistent/ros/lib"}
    p = happylab("replay", f"examples/{S1_CURL}.json", env_extra=bogus)
    assert p.returncode == 0, p.stderr
    assert lines(p.stdout)[0]["run_id"] == S1_CURL


def test_a_refused_input_exits_1_and_the_others_are_still_written(tmp_path):
    for ext in (".json", ".pcap"):
        shutil.copy(EXAMPLES / f"{S1_CURL}{ext}", tmp_path / f"{S1_CURL}{ext}")
    pcap = tmp_path / f"{S1_CURL}.pcap"
    pcap.write_bytes(pcap.read_bytes()[:-1] + b"\x00")
    p = happylab("replay", str(tmp_path / f"{S1_CURL}.json"), f"examples/{RUNS[0]}.json")
    assert p.returncode == 1
    assert "refused" in p.stderr and "pcap_sha256" in p.stderr
    assert [o["run_id"] for o in lines(p.stdout)] == [RUNS[0]]


@pytest.mark.parametrize("change,what", [
    ({"schema_version": "0.8"}, "QUIC records"),
    ({"schema_version": "0.6"}, "HTTPS records"),
    ({"schema_version": "0.7"}, "wifi-sim records"),
    ({"environment_session_id": "20261208T120000Z"}, "in none of the replayable datasets"),
])
def test_out_of_scope_record_is_refused_with_the_probe_message(tmp_path, change, what):
    rec = json.loads((EXAMPLES / f"{S1_CURL}.json").read_text())
    for k, v in change.items():
        if k == "environment_session_id":
            rec["environment"]["session_id"] = v
        else:
            rec[k] = v
    path = tmp_path / f"{S1_CURL}.json"
    path.write_text(json.dumps(rec))
    shutil.copy(EXAMPLES / f"{S1_CURL}.pcap", tmp_path / f"{S1_CURL}.pcap")
    p = happylab("replay", str(path))
    assert p.returncode == 1 and p.stdout == ""
    assert what in p.stderr and "not supported in happylab-probe/1" in p.stderr


def test_a_capture_without_its_record_is_refused(tmp_path):
    shutil.copy(EXAMPLES / f"{S1_CURL}.pcap", tmp_path / "lone.pcap")
    p = happylab("replay", str(tmp_path / "lone.pcap"))
    assert p.returncode == 1 and p.stdout == ""
    assert "a capture without its run record" in p.stderr and "not supported in happylab-probe/1" in p.stderr


def test_scheme_option_is_gone():
    assert happylab("replay", "--scheme", "https", f"examples/{S1_CURL}.json").returncode == 2


def test_record_that_differs_from_its_capture_exits_1_but_is_written(tmp_path):
    for ext in (".json", ".pcap"):
        shutil.copy(EXAMPLES / f"{S1_CURL}{ext}", tmp_path / f"{S1_CURL}{ext}")
    rec_path = tmp_path / f"{S1_CURL}.json"
    rec = json.loads(rec_path.read_text())
    rec["packet_observations"]["failed_or_abandoned_attempts"]["value"] = 0
    rec_path.write_text(json.dumps(rec))
    p = happylab("replay", str(rec_path))
    assert p.returncode == 1
    assert "differ from the record" in p.stderr
    assert lines(p.stdout)[0]["record_check"]["differences"] == ["packet_observations.failed_or_abandoned_attempts"]


def test_usage_errors_exit_2():
    assert happylab().returncode == 2
    assert happylab("replay").returncode == 2
    assert happylab("frobnicate").returncode == 2


def test_missing_and_unknown_inputs_are_refused(tmp_path):
    (tmp_path / "notes.txt").write_text("x")
    p = happylab("replay", str(tmp_path / "absent.json"), str(tmp_path / "notes.txt"))
    assert p.returncode == 1 and p.stdout == ""
    assert "no such file" in p.stderr and "give a run record" in p.stderr


def test_parser_in_process(capsys):
    assert cli.main(["replay", f"{EXAMPLES / S1_CURL}.json"]) == 0
    assert json.loads(capsys.readouterr().out)["run_id"] == S1_CURL
