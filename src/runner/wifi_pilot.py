"""Verify-only pilot for the wifi-hwsim lab (or, with --link wifi-real, the wifi-real testbed): apply each
scenario's netem and run the verify, nothing else.

    sudo .venv/bin/python src/runner/wifi_pilot.py [--scenario ID ...] [--trials N]   # plain sudo, never -E
    sudo .venv/bin/python src/runner/wifi_pilot.py --link wifi-real                   # the wifi-real testbed
    .venv/bin/python src/runner/wifi_pilot.py --dry-run [--link wifi-real]             # print the commands only

--link wifi-real (docs/findings/wifi_real.md, "Pilot before the campaign"): the testbed must be up (sudo
src/lab/wifi_real_setup.sh) on kernel 7.0.0-43-generic. The pilot first runs the characterisation
(src/lab/wifi_real_char.sh), and stops unless its pre-registered rule passes; the verify targets are then
nominal + E per family (orchestrate.link_targets), checked by src/lab/wifi_real_verify.sh, and the isolation
reference comes from src/lab/wifi_real_isoref.sh. Everything else is as for wifi-hwsim.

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
from runner import wifi_lab, wifi_real_lab  # noqa: E402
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


def plan(scenarios: dict, sids: list[str], trials: int, label: str = "<pilot>", link: str = wifi_lab.WIFI,
         excess: dict | None = None) -> list[tuple[str, str, list[str]]]:
    """The pilot's commands. On wifi-real the verify targets are nominal + E; with excess None (a dry run,
    before the characterisation) they are shown as <nominal>+E."""
    base = scenarios["_baseline"]
    real = link == wifi_lab.WIFI_REAL

    def verify(nominal: tuple) -> list[str]:
        if not real:
            return o.cmd_verify(*nominal)
        if excess is None:
            shown = tuple(t if t == "blackhole" else f"{t}+E" for t in nominal)
            return wifi_real_lab.cmd_verify(shown, nominal, str)
        return o.link_verify_cmd(link, o.link_targets(link, nominal, excess), nominal)

    steps = []
    if real:
        steps.append(("baseline", "char", wifi_real_lab.cmd_char(label)))
    steps.append(("baseline", "isoref", (wifi_real_lab if real else wifi_lab).cmd_isoref(label)))
    for sid in sids:
        sc = scenarios[sid]
        t = sc["verify_target"]
        steps += [(sid, "apply", o.netem_for("v4", sc["v4"])), (sid, "apply", o.netem_for("v6", sc["v6"]))]
        steps += [(sid, f"verify {i}", verify((t["v4"], t["v6"]))) for i in range(1, trials + 1)]
        steps += [(sid, "restore", o.cmd_netem(f, base["delay_ms_each_way"], 0)) for f in ("v4", "v6")]
    steps.append(("baseline", "verify", verify((base["rtt_ms"], base["rtt_ms"]))))
    return steps


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", nargs="+", default=list(SCENARIOS))
    ap.add_argument("--trials", type=int, default=3, help="verify.sh runs per scenario (default 3)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--link", choices=("wifi", "wifi-real"), default="wifi",
                    help="wifi (default: the wifi-hwsim lab) or wifi-real (the real-radio testbed)")
    a = ap.parse_args(argv)
    link = wifi_lab.LINK_CHOICES[a.link]
    real = link == wifi_lab.WIFI_REAL
    mod = wifi_real_lab if real else wifi_lab
    if a.trials < 1:
        ap.error("--trials must be at least 1")
    try:
        scenarios = o.load_scenarios(a.scenario, client="curl")
        user, uid, gid = o.check_environment(a.dry_run)
    except o.OrchestratorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    lab = o.load_lab_env()
    ap_if = lab["WIFIR_IF_S"] if real else lab["WIFI_IF_S"]
    if a.dry_run:
        print(f"DRY RUN: {len(a.scenario)} scenario(s) x {a.trials} verify each on the {link} link; "
              "nothing is executed.")
        print(f"  {'check':9} {'link':9} {shlex.join(mod.cmd_link_probe(lab['NS_SERVER'], ap_if))}")
        if real:
            print(f"  {'check':9} {'kernel':9} must be {wifi_real_lab.KERNEL}")
        print(f"  {'session':9} {'state':9} {shlex.join(mod.cmd_state(static=True))}")
        for sid, step, cmd in plan(scenarios, a.scenario, a.trials, link=link):
            print(f"  {sid:9} {step:9} {shlex.join(cmd)}")
        return 0

    env, removed = child_env_with_removed()
    if subprocess.run(mod.cmd_link_probe(lab["NS_SERVER"], ap_if), capture_output=True, env=env).returncode != 0:
        print(f"ERROR: the {link} link is not up ({o.SETUP_OF_LINK[link]})", file=sys.stderr)
        return 2
    if real and (problem := wifi_real_lab.kernel_problem(o.platform.release())):
        print(f"ERROR: {problem}", file=sys.stderr)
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
    print(mod.OPERATOR_NOTE, flush=True)
    static = wifi_lab.parse_static(o.sh(ctx, mod.cmd_state(static=True), log).stdout)
    for k, v in static.items():
        print(f"link {k}: {v}")
    result = {"pilot": stamp, "code_version": o.git_commit(), "kernel": o.platform.release(), "trials": a.trials,
              "link": link, "link_static": static, "isolation_ref": None, "scenarios": {}, "restore": None}
    excess = None
    status = 0
    p = None
    try:
        if real:
            ch = o.sh(ctx, wifi_real_lab.cmd_char(f"pilot-{stamp}"), log, check=False,
                      timeout=wifi_real_lab.CHAR_TIMEOUT_S)
            for ln in ch.stdout.splitlines():
                if ln.startswith("CHAR"):
                    print(ln, flush=True)
            try:
                char = wifi_real_lab.parse_char(ch.stdout)
            except ValueError as exc:
                raise o.OrchestratorError(f"characterisation: {exc} (exit {ch.returncode})") from exc
            result["characterisation"] = char
            problem = wifi_real_lab.char_problem(char)
            if problem:
                raise o.OrchestratorError(problem)
            excess = result["link_excess_ms"] = wifi_real_lab.excess_ms(char)
        iso = o.sh(ctx, mod.cmd_isoref(f"pilot-{stamp}"), log, check=False, timeout=mod.ISOREF_TIMEOUT_S)
        for ln in iso.stdout.splitlines():
            if ln.startswith("ISOREF"):
                print(ln, flush=True)
        try:
            result["isolation_ref"] = wifi_lab.parse_isoref(iso.stdout)
        except ValueError as exc:
            raise o.OrchestratorError(f"isolation reference: {exc} (exit {iso.returncode})") from exc
        for sid in a.scenario:
            sc = scenarios[sid]
            nominal = (sc["verify_target"]["v4"], sc["verify_target"]["v6"])
            t = dict(zip(("v4", "v6"), o.link_targets(link, nominal, excess)))
            o.sh(ctx, o.netem_for("v4", sc["v4"]), log)
            o.sh(ctx, o.netem_for("v6", sc["v6"]), log)
            entry = {"label": sc["label"], "verify_target": t, "nominal_target": dict(zip(("v4", "v6"), nominal)),
                     "trials": []}
            for i in range(1, a.trials + 1):
                p = o.sh(ctx, o.link_verify_cmd(link, (t["v4"], t["v6"]), nominal), log, check=False)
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
        bn = (base["rtt_ms"], base["rtt_ms"])
        bt = o.link_targets(link, bn, excess) if (excess or not real) else None
        p = o.sh(ctx, o.link_verify_cmd(link, bt, bn) if bt else wifi_real_lab.cmd_verify_reachability(), log,
                 check=False)
        result["restore"] = {"exit": p.returncode,
                             "verify_observed": o.verify_observed(o.parse_verify_rtt(p.stdout),
                                                                  dict(zip(("v4", "v6"), bt or bn)))}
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
