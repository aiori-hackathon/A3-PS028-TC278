"""Verify-only pilot for the wifi-hwsim lab: apply each scenario's netem and run verify.sh, nothing else.

    sudo .venv/bin/python src/runner/wifi_pilot.py [--scenario ID ...] [--trials N]   # plain sudo, never -E
    .venv/bin/python src/runner/wifi_pilot.py --dry-run                                # print the commands only

No client, no capture, no DNS server, no nginx, no run records. The wifi-hwsim lab must already be up
(sudo src/lab/setup.sh --link wifi). The netem and verify.sh arguments come from the orchestrator's own
builders (netem_for, cmd_verify), so they are exactly what a run would use.

First, at the baseline, src/lab/wifi_isoref.sh measures the pilot's own C0 reference for the isolation
check. Then, for each scenario (default C0 and S1-S6): apply both families' netem, run `verify.sh up` N times, and
keep what each verify printed for the wifi variant: the RTT lines (with sd_ms), the isolation line
(the unimpaired family stays at its C0 reference while the other family is impaired) and the four
classification lines (each family's pings land only in its own netem band). Between scenarios, and at
the end or on any error or Ctrl-C, both families are restored to the baseline and verified.

Output: data/generated/lab/<UTC>_wifi_pilot.json and .log (owned by the invoking user).
Exit 0 if every verify passed, 3 if any failed (a pilot result to report, never tuned away), 1 on error.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runner import orchestrate as o  # noqa: E402
from runner import wifi_lab  # noqa: E402
from runner.child_env import child_env_with_removed, describe  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCENARIOS = ("C0", "S1", "S2", "S3", "S4", "S5", "S6")
_LINE_RE = re.compile(r"^(PASS|FAIL) (isolation|class) (.*)$")


def wifi_lines(verify_stdout: str) -> dict:
    """The wifi-only verify lines: {"isolation": [(verdict, text)], "class": [(verdict, text)]}."""
    out: dict = {"isolation": [], "class": []}
    for line in verify_stdout.splitlines():
        m = _LINE_RE.match(line.strip())
        if m:
            out[m.group(2)].append({"verdict": m.group(1), "text": m.group(3)})
    return out


def plan(scenarios: dict, sids: list[str], trials: int, label: str = "<pilot>") -> list[tuple[str, str, list[str]]]:
    base = scenarios["_baseline"]
    steps = [("baseline", "isoref", wifi_lab.cmd_isoref(label))]
    for sid in sids:
        sc = scenarios[sid]
        t = sc["verify_target"]
        steps += [(sid, "apply", o.netem_for("v4", sc["v4"])), (sid, "apply", o.netem_for("v6", sc["v6"]))]
        steps += [(sid, f"verify {i}", o.cmd_verify(t["v4"], t["v6"])) for i in range(1, trials + 1)]
        steps += [(sid, "restore", o.cmd_netem(f, base["delay_ms_each_way"], 0)) for f in ("v4", "v6")]
    steps.append(("baseline", "verify", o.cmd_verify(base["rtt_ms"], base["rtt_ms"])))
    return steps


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", nargs="+", default=list(SCENARIOS))
    ap.add_argument("--trials", type=int, default=3, help="verify.sh runs per scenario (default 3)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if a.trials < 1:
        ap.error("--trials must be at least 1")
    try:
        scenarios = o.load_scenarios(a.scenario, client="curl")
        user, uid, gid = o.check_environment(a.dry_run)
    except o.OrchestratorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    steps = plan(scenarios, a.scenario, a.trials)
    lab = o.load_lab_env()
    if a.dry_run:
        print(f"DRY RUN: {len(a.scenario)} scenario(s) x {a.trials} verify each on the wifi-hwsim lab; "
              "nothing is executed.")
        print(f"  {'check':9} {'link':9} {shlex.join(wifi_lab.cmd_link_probe(lab['NS_SERVER'], lab['WIFI_IF_S']))}")
        print(f"  {'session':9} {'state':9} {shlex.join(wifi_lab.cmd_state(static=True))}")
        for sid, step, cmd in steps:
            print(f"  {sid:9} {step:9} {shlex.join(cmd)}")
        return 0

    env, removed = child_env_with_removed()
    if subprocess.run(wifi_lab.cmd_link_probe(lab["NS_SERVER"], lab["WIFI_IF_S"]), capture_output=True,
                      env=env).returncode != 0:
        print("ERROR: the wifi-hwsim lab is not up (sudo src/lab/setup.sh --link wifi)", file=sys.stderr)
        return 2
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lab_dir = REPO / "data" / "generated" / "lab"
    lab_dir.mkdir(parents=True, exist_ok=True)
    log_path, out_path = lab_dir / f"{stamp}_wifi_pilot.log", lab_dir / f"{stamp}_wifi_pilot.json"
    ctx = o.Ctx(user=user, uid=uid, gid=gid, lab=lab, session_id=stamp, env=env, env_removed=removed)
    ctx.created += [log_path, out_path]
    log = o.RunLog(log_path)
    log.write(f"wifi pilot {stamp}, code {o.git_commit()}, child_env: {describe(removed)}")
    base = scenarios["_baseline"]
    print(wifi_lab.OPERATOR_NOTE, flush=True)
    static = wifi_lab.parse_static(o.sh(ctx, wifi_lab.cmd_state(static=True), log).stdout)
    for k, v in static.items():
        print(f"link {k}: {v}")
    result = {"pilot": stamp, "code_version": o.git_commit(), "kernel": o.platform.release(), "trials": a.trials,
              "link_static": static, "isolation_ref": None, "scenarios": {}, "restore": None}
    status = 0
    p = None
    try:
        iso = o.sh(ctx, wifi_lab.cmd_isoref(f"pilot-{stamp}"), log, check=False, timeout=wifi_lab.ISOREF_TIMEOUT_S)
        for ln in iso.stdout.splitlines():
            if ln.startswith("ISOREF"):
                print(ln, flush=True)
        try:
            result["isolation_ref"] = wifi_lab.parse_isoref(iso.stdout)
        except ValueError as exc:
            raise o.OrchestratorError(f"isolation reference: {exc} (exit {iso.returncode})") from exc
        for sid in a.scenario:
            sc = scenarios[sid]
            t = sc["verify_target"]
            o.sh(ctx, o.netem_for("v4", sc["v4"]), log)
            o.sh(ctx, o.netem_for("v6", sc["v6"]), log)
            entry = {"label": sc["label"], "verify_target": t, "trials": []}
            for i in range(1, a.trials + 1):
                p = o.sh(ctx, o.cmd_verify(t["v4"], t["v6"]), log, check=False)
                obs = o.verify_observed(o.parse_verify_rtt(p.stdout), {"v4": t["v4"], "v6": t["v6"]})
                extra = wifi_lines(p.stdout)
                entry["trials"].append({"exit": p.returncode, "verify_observed": obs, **extra})
                fails = [ln for ln in p.stdout.splitlines() if ln.startswith("FAIL ")]
                print(f"{sid} trial {i}: verify exit {p.returncode}; "
                      + "; ".join(f"{f} {obs[f]['verdict']} median {(obs[f]['observed'] or {}).get('median_ms')} "
                                  f"sd {(obs[f]['observed'] or {}).get('sd_ms')} loss {(obs[f]['observed'] or {}).get('loss_pct')}%"
                                  for f in ("v4", "v6")), flush=True)
                for kind in ("isolation", "class"):
                    for e in extra[kind]:
                        print(f"    {e['verdict']} {kind} {e['text']}", flush=True)
                for ln in fails:
                    print(f"    {ln}", flush=True)
            for fam in ("v4", "v6"):
                o.sh(ctx, o.cmd_netem(fam, base["delay_ms_each_way"], 0), log)
            entry["passed"] = sum(1 for tr in entry["trials"] if tr["exit"] == 0)
            result["scenarios"][sid] = entry
            print(f"== {sid}: {entry['passed']}/{a.trials} verify runs passed", flush=True)
    except (o.OrchestratorError, KeyboardInterrupt) as exc:
        print(f"STOPPED: {exc or 'interrupted'}", file=sys.stderr)
        log.write(f"STOPPED: {exc or 'interrupted'}")
        status = 1
    finally:
        for fam in ("v4", "v6"):
            o.sh(ctx, o.cmd_netem(fam, base["delay_ms_each_way"], 0), log, check=False)
        p = o.sh(ctx, o.cmd_verify(base["rtt_ms"], base["rtt_ms"]), log, check=False)
        result["restore"] = {"exit": p.returncode,
                             "verify_observed": o.verify_observed(o.parse_verify_rtt(p.stdout),
                                                                  {"v4": base["rtt_ms"], "v6": base["rtt_ms"]})}
        print(f"RESTORE baseline: verify exit {p.returncode} ({'PASS' if p.returncode == 0 else 'FAIL: check the lab'})")
        out_path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
        for path in ctx.created:
            ctx.chown(path)
        print(f"wrote {out_path.relative_to(REPO)} and {log_path.relative_to(REPO)}")
    if p is None or p.returncode != 0:
        status = 1
    if status == 0 and any(e["passed"] < a.trials for e in result["scenarios"].values()):
        status = 3
    return status


if __name__ == "__main__":
    sys.exit(main())
