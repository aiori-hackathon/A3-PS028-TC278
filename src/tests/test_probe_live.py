"""happylab run (src/probe/live.py): wraps scripts/demo.sh, emits only demo runs, never touches the lab here.

No sudo, no lab: demo.sh is replaced by a stub script in tmp_path that prints what the real one prints and
leaves a demo record (a copy of a committed example with a demo- session ID). The real demo.sh is only
checked statically, for the lines live.py depends on.
"""

from __future__ import annotations

import ast
import io
import json
import re
import shutil
from pathlib import Path

import pytest

from probe import cli, live
from probe import replay as rp
from probe import schema_lite as sl

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "examples"
S1 = "20261026T193106Z_S1_curl_r08"
SCHEMA = json.loads(rp.SCHEMA_FILE.read_text(encoding="utf-8"))
DEMO_SID = "demo-20261209T100000Z"


def fake_repo(tmp_path: Path, session_id: str = DEMO_SID, rc: int = 0, name_record: bool = True,
              record_rel: str | None = None) -> Path:
    """tmp_path as a repo root: data/demo/{runs,captures} with one demo record, and a stub demo.sh."""
    runs, caps = tmp_path / "data/demo/runs", tmp_path / "data/demo/captures"
    runs.mkdir(parents=True)
    caps.mkdir(parents=True)
    rec = json.loads((EXAMPLES / f"{S1}.json").read_text())
    rec["environment"]["session_id"] = session_id
    rec["evidence"]["pcap_path"] = f"data/demo/captures/{S1}.pcap"
    (runs / f"{S1}.json").write_text(json.dumps(rec))
    shutil.copy(EXAMPLES / f"{S1}.pcap", caps / f"{S1}.pcap")
    rel = record_rel or f"data/demo/runs/{S1}.json"
    script = tmp_path / "demo.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        "echo \"HappyLab live demo: $SCENARIO with $CLIENT\"\n"
        "echo \"env: LINK=$LINK DEMO_OPEN=$DEMO_OPEN NO_COLOR=$NO_COLOR PYTHONPATH=${PYTHONPATH-unset} "
        "LD_LIBRARY_PATH=${LD_LIBRARY_PATH-unset}\"\n"
        + (f"printf '  \\033[1;32mrecord written:\\033[0m {rel}\\n'\n" if name_record else "")
        + "echo '  numbers ...'\n"
        + f"exit {rc}\n")
    script.chmod(0o755)
    return tmp_path


def go(repo: Path, as_json: bool = True, **kw) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    args = {"scenario": "S1", "client": "curl", **kw}
    rc = live.run(args["scenario"], args["client"], as_json, demo_sh=repo / "demo.sh",
                  demo_root=repo / "data/demo", repo=repo, out=out, err=err)
    return rc, out.getvalue(), err.getvalue()


def test_json_mode_prints_only_the_live_object_on_stdout(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "/opt/ros/jazzy/lib/python3/site-packages")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/ros/jazzy/lib")
    rc, out, err = go(fake_repo(tmp_path))
    assert rc == 0, err
    lines = out.splitlines()
    assert len(lines) == 1
    o = json.loads(lines[0])
    assert o["mode"] == "live" and o["provenance"]["kind"] == "demo" and o["provenance"]["certified"] is False
    assert o["session_id"] == DEMO_SID and o["run_id"] == S1
    assert o["record_check"]["status"] == "identical"
    assert sl.validate(o, SCHEMA) == []
    # demo.sh's own output went to stderr, with the environment demo.sh must get
    assert "HappyLab live demo: S1 with curl" in err
    assert "env: LINK=veth DEMO_OPEN=0 NO_COLOR=1 PYTHONPATH=unset LD_LIBRARY_PATH=unset" in err


def test_without_json_demo_output_goes_to_stdout_and_no_object(tmp_path):
    rc, out, err = go(fake_repo(tmp_path), as_json=False)
    assert rc == 0
    assert "HappyLab live demo" in out and '"schema"' not in out
    assert f"{S1}.json" in err and "add --json to print it" in err


def test_flagged_run_still_gives_the_object_and_exit_3(tmp_path):
    rc, out, err = go(fake_repo(tmp_path, rc=3))
    assert rc == 3
    assert json.loads(out)["run_id"] == S1
    assert "do not quote them" in err


@pytest.mark.parametrize("rc", [1, 2, 124, 130])
def test_failed_demo_gives_no_object_and_its_exit_status(tmp_path, rc):
    got, out, err = go(fake_repo(tmp_path, rc=rc))
    assert got == rc and out == ""
    assert f"demo.sh stopped (exit {rc})" in err


def test_demo_that_names_no_record_gives_no_object(tmp_path):
    rc, out, err = go(fake_repo(tmp_path, name_record=False))
    assert rc == 1 and out == ""
    assert "without naming its record" in err


def test_record_outside_data_demo_runs_is_refused(tmp_path):
    repo = fake_repo(tmp_path, record_rel=f"examples/{S1}.json")
    (repo / "examples").mkdir()
    shutil.copy(EXAMPLES / f"{S1}.json", repo / "examples" / f"{S1}.json")
    rc, out, err = go(repo)
    assert rc == 1 and out == ""
    assert "outside" in err


@pytest.mark.parametrize("sid", ["20261209T100000Z", "20261026T192924Z"], ids=["no-dataset", "core-session"])
def test_non_demo_session_is_refused(tmp_path, sid):
    """Even a session of a replayable dataset: a live run must be the demo run demo.sh just made."""
    rc, out, err = go(fake_repo(tmp_path, session_id=sid))
    assert rc == 1 and out == ""
    assert "not a demo session" in err


def test_wifi_demo_record_is_refused(tmp_path):
    """demo.sh is always called with LINK=veth; a wifi-sim (0.7) record left in data/demo/ is still refused."""
    repo = fake_repo(tmp_path)
    path = repo / f"data/demo/runs/{S1}.json"
    rec = json.loads(path.read_text())
    rec.update(schema_version="0.7", link={"type": "wifi-hwsim"})
    path.write_text(json.dumps(rec))
    rc, out, err = go(repo)
    assert rc == 1 and out == ""
    assert "wifi-sim records (schema 0.7, link wifi-hwsim) are not supported in happylab-probe/1" in err


def test_root_is_refused_before_demo_sh_runs(tmp_path, monkeypatch):
    repo = fake_repo(tmp_path)
    monkeypatch.setattr(live.os, "geteuid", lambda: 0)
    rc, out, err = go(repo)
    assert rc == 2 and out == ""
    assert "never with sudo" in err and "HappyLab live demo" not in err


@pytest.mark.parametrize("kw", [{"scenario": "S1; rm -rf /"}, {"scenario": "s1"}, {"client": "Curl"},
                                {"client": "curl he200"}])
def test_malformed_arguments_are_refused_before_demo_sh_runs(tmp_path, kw):
    rc, out, err = go(fake_repo(tmp_path), **kw)
    assert rc == 2 and out == "" and "HappyLab live demo" not in err


def test_cli_run_requires_scenario_and_client():
    with pytest.raises(SystemExit) as e:
        cli.main(["run", "--client", "curl"])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        cli.main(["run", "--scenario", "S1", "--client", "curl", "--link", "wifi"])   # veth only: no --link
    assert e.value.code == 2


def test_cli_run_passes_its_arguments(monkeypatch):
    seen = {}
    monkeypatch.setattr(live, "run", lambda *a: seen.setdefault("args", a) and 0)
    cli.main(["run", "--scenario", "S4", "--client", "chromium", "--json"])
    assert seen["args"] == ("S4", "chromium", True)


def test_demo_sh_is_always_given_the_veth_lab():
    assert live.LINK == "veth"
    assert live.demo_env("S1", "curl", {})["LINK"] == "veth"


# --- the real demo.sh: what live.py depends on (static) ----------------------------------------------

DEMO_TEXT = live.DEMO_SH.read_text()


def test_demo_sh_writes_under_data_demo_and_names_the_record_the_way_live_reads_it():
    assert re.search(r"^DEMO_DIR=data/demo$", DEMO_TEXT, re.M)
    line = re.search(r'^say ".*record written:.*\$DEMO_DIR/runs/\$run_id\.json"$', DEMO_TEXT, re.M)
    assert line, "live.RECORD_LINE depends on this line of scripts/demo.sh"
    sample = "  record written: data/demo/runs/20261209T100000Z_S1_curl_r01.json"
    assert live.RECORD_LINE.search(sample).group(1) == "data/demo/runs/20261209T100000Z_S1_curl_r01.json"


def test_demo_sh_takes_the_variables_live_sets_and_refuses_root():
    for var in ("SCENARIO", "CLIENT", "LINK", "DEMO_OPEN"):
        assert re.search(rf"^{var}=\${{{var}:-", DEMO_TEXT, re.M), var
    assert "EUID -eq 0" in DEMO_TEXT
    assert "orchestrate.py --demo" in DEMO_TEXT
    assert "sudo -E" not in DEMO_TEXT


def test_demo_sh_flagged_exit_status_is_the_one_live_passes_on():
    assert "exit 3: the run finished and the lab was restored" in DEMO_TEXT
    assert live.FLAGGED_RC == 3


def test_live_module_starts_only_demo_sh_and_never_sudo_or_the_orchestrator():
    tree = ast.parse(Path(live.__file__).read_text())
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not any("orchestrate" in m for m in imported)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and isinstance(n.func.value, ast.Name) and n.func.value.id in ("subprocess", "os")
             and n.func.attr in ("Popen", "run", "call", "check_call", "check_output", "system", "execv", "execvp")]
    assert len(calls) == 1 and calls[0].func.attr == "Popen"
    assert ast.unparse(calls[0].args[0]) == "[str(demo_sh)]"
    assert ast.unparse(next(k.value for k in calls[0].keywords if k.arg == "env")).startswith("demo_env(")
