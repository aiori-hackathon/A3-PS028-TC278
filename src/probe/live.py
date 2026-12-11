"""Live mode: one demo run through scripts/demo.sh (the existing lab and orchestrator path), then replayed.

happylab run does not duplicate the orchestrator. It runs scripts/demo.sh with SCENARIO, CLIENT, LINK=veth
and DEMO_OPEN=0, and reads the record path demo.sh prints ("record written: data/demo/runs/<run_id>.json").
That record is then replayed (probe.replay) into one happylab-probe/1 object with mode "live".

demo.sh, unchanged, does all the lab work: it asks for the sudo password once and then uses sudo -n only;
it brings the lab up or verifies it, runs orchestrate.py --demo (one scenario, one repetition), restores the
baseline and verifies it, and on any error restores, converges or removes the lab. Live runs are demo
runs: written only under data/demo/, with a demo- session ID that no dataset manifest can list. This module
emits an object only for such a demo run. A demo record is in no dataset, so `happylab replay` refuses it;
only this path accepts it. happylab-probe/1 covers plain HTTP over veth only, so there is no --link:
demo.sh's wifi variant writes schema 0.7 records, which are refused.

Exit status: demo.sh's own, except that 0 becomes 1 when the replay differs from the record.
  0  the run finished and verified; the object is on stdout
  3  the run finished and the lab is back at baseline, but the client log and the capture disagree or a
     lab verify failed: the object is still on stdout, and its numbers must not be quoted
  other  demo.sh stopped (see its output); nothing on stdout
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import TextIO

from probe import replay as rp
from runner.child_env import child_env

REPO = rp.REPO
DEMO_SH = REPO / "scripts" / "demo.sh"
DEMO_ROOT = REPO / "data" / "demo"
LINK = "veth"   # happylab-probe/1: plain HTTP over veth only
FLAGGED_RC = 3   # demo.sh / demo_report.py: run finished, lab at baseline, numbers flagged
RECORD_LINE = re.compile(r"record written:\s*(\S+\.json)")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SCENARIO_RE = re.compile(r"^[A-Z][A-Za-z0-9]{1,15}$")
CLIENT_RE = re.compile(r"^[a-z]+(@[A-Za-z0-9_.-]+)?$")


class LiveError(Exception):
    pass


def check_args(scenario: str, client: str) -> None:
    """Shape only: demo.sh itself checks the cell (orchestrate.py --demo --dry-run) before touching the lab."""
    if not SCENARIO_RE.match(scenario):
        raise LiveError(f"scenario {scenario!r} is not a scenario ID (e.g. S1)")
    if not CLIENT_RE.match(client):
        raise LiveError(f"client {client!r} is not a client label (e.g. curl, chromium, curl@he200)")


def demo_env(scenario: str, client: str, base: dict | None = None) -> dict[str, str]:
    """demo.sh's environment: without the ROS variables, the veth lab, the page not opened, no colour codes."""
    env = child_env(base)
    env.update(SCENARIO=scenario, CLIENT=client, LINK=LINK, DEMO_OPEN="0", NO_COLOR="1")
    return env


def demo_record(path_text: str, demo_root: Path = DEMO_ROOT, repo: Path = REPO) -> Path:
    """The record demo.sh named; it must be a file under data/demo/runs/."""
    path = (repo / path_text).resolve()
    if not path.is_relative_to((demo_root / "runs").resolve()):
        raise LiveError(f"demo.sh named a record outside {demo_root / 'runs'}: {path_text}; refusing it")
    if not path.is_file():
        raise LiveError(f"demo.sh named a record that does not exist: {path_text}")
    return path


def live_object(record_path: Path, repo: Path = REPO) -> dict:
    """The demo record's probe object. A record whose session is not a demo- session is refused first."""
    try:
        sid = (json.loads(record_path.read_text(encoding="utf-8")).get("environment") or {}).get("session_id")
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        raise LiveError(f"{record_path.name}: could not read the record: {exc}") from exc
    if not isinstance(sid, str) or not sid.startswith(rp.DEMO_SESSION_PREFIX):
        raise LiveError(f"{record_path.name}: session {sid!r} is not a demo session; a live run must be a demo run")
    obj = rp.replay_record(record_path, repo=repo, mode="live", allow_demo=True)
    if obj["provenance"]["kind"] != "demo":
        raise LiveError(f"{record_path.name}: not replayed as a demo run")
    return obj


def run(scenario: str, client: str, as_json: bool = False, *,
        demo_sh: Path = DEMO_SH, demo_root: Path = DEMO_ROOT, repo: Path = REPO,
        out: TextIO | None = None, err: TextIO | None = None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    if os.geteuid() == 0:
        print("happylab run: run as your normal user, never with sudo (demo.sh asks for sudo itself)", file=err)
        return 2
    try:
        check_args(scenario, client)
    except LiveError as exc:
        print(f"happylab run: {exc}", file=err)
        return 2

    # demo.sh's progress goes to stderr in --json mode, so stdout carries only the JSON line.
    shown = err if as_json else out
    named: str | None = None
    proc = subprocess.Popen([str(demo_sh)], cwd=repo, env=demo_env(scenario, client),
                            stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    assert proc.stdout is not None
    for line in proc.stdout:
        shown.write(line)
        shown.flush()
        m = RECORD_LINE.search(ANSI.sub("", line))
        if m:
            named = m.group(1)
    rc = proc.wait()

    if rc not in (0, FLAGGED_RC):
        print(f"happylab run: demo.sh stopped (exit {rc}); no probe object", file=err)
        return rc
    if named is None:
        print("happylab run: demo.sh finished without naming its record; no probe object", file=err)
        return rc or 1
    try:
        obj = live_object(demo_record(named, demo_root, repo), repo)
    except (LiveError, rp.ProbeError) as exc:
        print(f"happylab run: {exc}", file=err)
        return 1
    if as_json:
        out.write(rp.dumps(obj) + "\n")
        out.flush()
    else:
        print(f"happylab run: record {obj['source']['record_path']} (probe object checked; "
              "add --json to print it)", file=err)
    if rc == FLAGGED_RC:
        print(f"happylab run: exit {rc}: the run's numbers are flagged (cross-checks {obj['cross_checks_status']} "
              "or a lab verify failed); do not quote them", file=err)
        return rc
    if obj["record_check"]["status"] == "differs":
        print("happylab run: the replay differs from the record in "
              + ", ".join(obj["record_check"]["differences"]), file=err)
        return 1
    return 0
