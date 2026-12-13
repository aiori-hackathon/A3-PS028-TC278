"""The wifi-real-v2 campaign and its pilot (docs/findings/wifi_real_v2.md). The testbed must be up.

    .venv/bin/python src/runner/wifi_real_v2.py --dry-run           # the plan and the commands; no sudo
    sudo .venv/bin/python src/runner/wifi_real_v2.py --pilot        # one block (block 0) and two ping-only checks
    sudo .venv/bin/python src/runner/wifi_real_v2.py --campaign     # 20 blocks, then 100 crossover pairs

Plain sudo, never sudo -E. sudo src/lab/wifi_real_setup.sh first, sudo src/lab/wifi_real_teardown.sh afterwards.

What differs from orchestrate.py --link wifi-real (v1): both clients and every scenario in one session, in the
fixed shuffled order; no characterisation, no excess E; netem is checked from captures on the server side; the link's
RTT is recorded with each run and never used to adjust anything. The client command, the client-side capture, the
parser, the metrics and the run record are orchestrate.py's. Records are schema 0.10.

Each run: apply the scenario -> check (20 pings per family, captured on hl-rsta, hl-rap and hl-ifbr) -> client, with
the usual capture in hl-client -> the same check again -> restore the baseline and read the settings back. A run
is invalid only for a lab fault (fault_reasons) and is then repeated at the end of its block or pair, up to
MAX_REPEATS times. The winner and the setup time are written to the record and the log but not printed, so that nobody
can stop or extend the campaign because of them.

--campaign continues after an interruption: a block or pair that did not finish stays on record as incomplete and is
run again from its first run. It refuses to start without a passed pilot on the same runner and lab code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis import link_legs  # noqa: E402
from analysis.parse_pcap import parse  # noqa: E402
from analysis.validate_record import link_problems, validate  # noqa: E402
from analysis.wifi_real_v2_predict import (BLOCKS, CLIENTS, CROSSOVER, PAIRS, SCENARIOS, block_order,  # noqa: E402
                                            pair_order)
from runner import orchestrate as o  # noqa: E402
from runner import wifi_lab, wifi_real_lab  # noqa: E402
from runner.child_env import child_env_with_removed, describe  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
LAB_DIR = REPO / "data" / "generated" / "lab"
CAMPAIGN_LOG = LAB_DIR / "wifi-real-v2_campaign.jsonl"
PILOT_LOG = LAB_DIR / "wifi-real-v2_pilot.jsonl"
DESIGN = "docs/findings/wifi_real_v2.md"
LINK_TYPE = "wifi-real-v2"
LIMITATION = ("Two real radios over the air in one laptop: an isolated lab BSS on one channel, 20 MHz 802.11n, one "
              "position, power save off. The channel is shared with unknown neighbours; the drivers' rate control and "
              "retries are recorded, not controlled. DNS goes over the ctl veth, not the air. netem is checked from "
              "captures; the link's RTT is measured with each run and never compensated. Not lab data: never certified "
              "like it.")
# The rules of the approved design. test_wifi_real_v2_runner.py compares them with the document.
DEADLINE = datetime(2026, 12, 15, 17, 30, tzinfo=timezone.utc)   # 15 Dec 2026, 23:00 IST
PINGS, PING_INTERVAL_S, PING_WAIT_S = 20, 0.1, 2
NETEM_TOL_MS = 1.0
MAX_LOST = 1
MAX_RADIO_MS = 10.0
PRE_CHECK_TRIES = 3          # the first and up to two repeats, all before the client starts
MAX_REPEATS = 2              # an invalid run is repeated up to twice
PILOT_MAX_BLOCK_S = 12 * 60
# Harness details, not rules: wait for a quiet link before each check, so that the client's last packets are not
# counted as the other family's; the whole-testbed verify after every block and every VERIFY_EVERY_PAIRS pairs.
QUIET_S, QUIET_MAX_S, QUIET_POLL_S = 1.0, 8.0, 0.25
VERIFY_EVERY_PAIRS = 10
FLUSH_S = 0.2
LINK_FILTER = "icmp or icmp6 or tcp port 80"
FAMILIES = ("v4", "v6")
CODE_PATHS = ("src/lab", "src/runner", "src/config", "src/dns", "src/analysis/link_legs.py",
              "src/analysis/parse_pcap.py", "src/analysis/metrics.py", "src/analysis/validate_record.py",
              "src/analysis/wifi_real_v2_predict.py")


class Stop(Exception):
    """The session ends here (a fault that repeats, or the deadline)."""


class Deadline(Stop):
    pass


# --- text parsing (pure) -----------------------------------------------------------------------------

def parse_ping(text: str) -> dict:
    """ping output -> the fields verify.sh's RTT lines carry (median_ms ... errors), or {} without a summary."""
    times = [float(x) for x in re.findall(r"time=([\d.]+)", text)]
    m = re.search(r"(\d+) packets transmitted, (\d+) received", text)
    if not m:
        return {}
    sent, received = int(m[1]), int(m[2])
    err = re.search(r"\+(\d+) errors", text)
    return {"median_ms": round(statistics.median(times), 2) if times else None, "min_ms": min(times, default=None),
            "max_ms": max(times, default=None), "sd_ms": round(statistics.pstdev(times), 2) if len(times) > 1 else None,
            "loss_pct": round(100 * (sent - received) / sent, 2) if sent else None, "sent": sent,
            "received": received, "errors": int(err[1]) if err else 0}


def band_counts(text: str) -> dict[str, int]:
    """`tc -s qdisc show dev DEV` -> packets each band has taken in (sent + dropped + backlog), as hl_fam_counts."""
    out: dict[str, int] = {}
    band = None
    for line in text.splitlines():
        if line.startswith("qdisc "):
            band = {"10:": "default", "20:": "v4", "30:": "v6"}.get(line.split()[2])
        elif band and (m := re.match(r"\s*Sent \d+ bytes (\d+) pkt \(dropped (\d+)", line)):
            out[band] = int(m[1]) + int(m[2])
        elif band and (m := re.match(r"\s*backlog \S+ (\d+)p", line)):
            out[band] = out.get(band, 0) + int(m[1])
    if set(out) != {"default", "v4", "v6"}:
        raise ValueError("the per-family bands are missing")
    return out


_UNIT = {"us": 0.001, "ms": 1.0, "s": 1000.0}


def netem_settings(text: str) -> dict[str, dict]:
    """`tc qdisc show dev DEV` -> {"v4": {"delay_ms": 10.0, "loss_pct": 0.0}, "v6": ...}."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"qdisc netem (20|30): ", line)
        if m:
            d = re.search(r"\bdelay ([\d.]+)(us|ms|s)\b", line)
            loss = re.search(r"\bloss ([\d.]+)%", line)
            out["v4" if m[1] == "20" else "v6"] = {"delay_ms": round(float(d[1]) * _UNIT[d[2]], 3) if d else 0.0,
                                                   "loss_pct": float(loss[1]) if loss else 0.0}
    return out


# --- the check (pure) --------------------------------------------------------------------------------

def check_family(family: str, want: dict, ping: dict, legs: list[dict], growth: dict[str, dict[str, int]]) -> dict:
    """One family's part of a check. want: {delay_ms_each_way, loss_pct}; legs: link_legs.echo_legs of its pings;
    growth: per device ("ap", "ifb") how many packets each band took in during its pings."""
    other = "v6" if family == "v4" else "v4"
    blackhole, delay = want["loss_pct"] == 100, want["delay_ms_each_way"]
    problems = []
    if not ping or ping["sent"] != PINGS or len(legs) != PINGS:
        problems.append(f"{family}: expected {PINGS} pings, ping reports {ping.get('sent')}, hl-rsta sent {len(legs)}")
    answered = [x for x in legs if x["total_ms"] is not None]
    med = {k: link_legs.median(x[k] for x in (legs if k in ("uplink_ms", "netem_up_ms") else answered))
           for k in ("uplink_ms", "netem_up_ms", "netem_down_ms", "downlink_ms", "radio_ms")}
    for dev in ("ap", "ifb"):
        for band in (other, "default"):
            if growth[dev][band]:
                problems.append(f"{family}: {growth[dev][band]} packets in the {band} band of {dev} during its pings")
    if growth["ifb"][family] < sum(1 for x in legs if x["uplink_ms"] is not None):
        problems.append(f"{family}: fewer packets in its ifb band than requests that arrived")
    if blackhole:
        arrived = sum(1 for x in legs if x["uplink_ms"] is not None)
        through = sum(1 for x in legs if x["netem_up_ms"] is not None)
        if arrived != PINGS:
            problems.append(f"{family}: blackhole, but only {arrived} of {PINGS} requests reached hl-rap")
        if through or answered:
            problems.append(f"{family}: blackhole, but {through} requests left hl-ifbr and {len(answered)} were answered")
        if ping.get("errors"):
            problems.append(f"{family}: blackhole with {ping['errors']} ICMP errors")
    else:
        lost = PINGS - len(answered)
        if lost > MAX_LOST:
            problems.append(f"{family}: {lost} of {PINGS} pings lost (limit {MAX_LOST})")
        for k, name in (("netem_up_ms", "client to server"), ("netem_down_ms", "server to client")):
            if med[k] is None or abs(med[k] - delay) > NETEM_TOL_MS:
                problems.append(f"{family}: netem {name} took {med[k]} ms (median), configured {delay:g} "
                                f"(limit {NETEM_TOL_MS:g} ms)")
        if med["radio_ms"] is not None and med["radio_ms"] > MAX_RADIO_MS:
            problems.append(f"{family}: median radio time {med['radio_ms']} ms (limit {MAX_RADIO_MS:g} ms)")
    return {"configured": {"delay_ms_each_way": delay, "loss_pct": want["loss_pct"]}, "ping": ping,
            "median_ms": med, "answered": len(answered), "rtt_ms": [x["total_ms"] for x in answered],
            "link_radio_ms": [x["radio_ms"] for x in answered], "band_growth": growth, "problems": problems}


def check_summary(when: str, check: dict) -> dict:
    """What the progress file keeps of one check, so that a run without a record still counts in the analysis."""
    return {"when": when, "problems": check["problems"], "families": {
        f: {"loss_pct": v["configured"]["loss_pct"], "radio_ms": v["median_ms"]["radio_ms"],
            "sent": v["ping"].get("sent"), "received": v["ping"].get("received")} for f, v in check["families"].items()}}


def settings_problems(sc: dict, settings: dict[str, dict]) -> list[str]:
    """netem as tc reports it, on both devices, against the scenario (the only check of a blackhole's reply side)."""
    out = []
    for dev, got in settings.items():
        for fam in FAMILIES:
            want = {"delay_ms": float(sc[fam]["delay_ms_each_way"]), "loss_pct": float(sc[fam]["loss_pct"])}
            if got.get(fam) != want:
                out.append(f"{dev} {fam}: tc shows {got.get(fam)}, configured {want}")
    return out


def fault_reasons(record: dict, post: dict, captures: dict[str, dict]) -> list[str]:
    """Why a finished run is invalid: lab faults only, never anything about the client's result."""
    out = [f"check after the run: {p}" for p in post["problems"]]
    out += [p for p in link_problems(record)]
    out += [f"capture {i}: {c['problem']}" for i, c in captures.items() if c["problem"]]
    out += [c["note"] for c in record["cross_checks"]["conflicts"] if c["field"] == "capture"]
    return out


def winning_handshake(record: dict, attempts: list[dict]) -> dict:
    """The legs of the winning attempt, with the two new metrics (None where a packet was not seen)."""
    won = [a for a in (record["packet_observations"]["attempts"].get("value") or []) if a.get("result") == "won"]
    legs = next((x for x in attempts if won and x["src_port"] == won[0]["src_port"]
                 and x["family"] == won[0]["family"]), None)
    return {"family": won[0]["family"] if won else None,
            "server_side_handshake_ms": legs["server_side_ms"] if legs else None,
            "radio_handshake_ms": legs["radio_ms"] if legs else None}


# --- progress file (pure) ----------------------------------------------------------------------------

def read_log(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []


def tries(events: list[dict], kind: str, number: int) -> int:
    return sum(1 for e in events if e["event"] == "unit_start" and (e["kind"], e["number"]) == (kind, number))


def todo(events: list[dict]) -> list[tuple[str, int]]:
    """Blocks, then pairs, without those already complete."""
    done = {(e["kind"], e["number"]) for e in events if e["event"] == "unit_end" and e["complete"]}
    return [u for u in [("block", b) for b in range(1, BLOCKS + 1)] + [("pair", p) for p in range(1, PAIRS + 1)]
            if u not in done]


def unit_runs(kind: str, number: int) -> list[tuple[str, str]]:
    return block_order(number) if kind == "block" else [(c, CROSSOVER[c][0]) for c in pair_order(number)]


def pilot_verdict(runs: list[dict], crossover_checks: list[dict], block_s: float) -> list[tuple[str, bool, str]]:
    """Criteria 2-5 of the design's pilot (criterion 1 is setup's and teardown's own output)."""
    valid = [r for r in runs if r["valid"]]
    first = [c["problems"] for r in runs for c in r["checks"]] + [c["problems"] for c in crossover_checks]
    bad = sorted({p for ps in first for p in ps})
    link = sorted({p for r in runs for p in r["reasons"] if p.startswith(("link check", "capture"))})
    return [("2. 14 valid runs, no repeat, complete captures", len(runs) == 14 == len(valid),
             f"{len(valid)} valid of {len(runs)} attempts"),
            ("3. every netem and isolation check passed, crossover settings included",
             not bad and len(crossover_checks) == 2, "; ".join(bad) or f"{len(first)} checks"),
            ("4. link state and limits", not link and not bad, "; ".join(link) or "no fault"),
            ("5. the block took at most 12 minutes", block_s <= PILOT_MAX_BLOCK_S, f"{block_s / 60:.1f} min")]


# --- execution ---------------------------------------------------------------------------------------

def cmd_ping(lab: dict, family: str) -> list[str]:
    dst = lab["V4_ADDR_S"] if family == "v4" else lab["V6_ADDR_S"]
    return ["ip", "netns", "exec", lab["NS_CLIENT"], "ping", f"-{family[1]}", "-n", "-c", str(PINGS), "-i",
            str(PING_INTERVAL_S), "-W", str(PING_WAIT_S), dst]


def cmd_link_tcpdump(lab: dict, iface: str, pcap: Path, user: str) -> list[str]:
    ns = lab["NS_CLIENT"] if iface == link_legs.STA else lab["NS_SERVER"]
    return ["ip", "netns", "exec", ns, "tcpdump", "-i", iface, "--immediate-mode", "-n", "-s", "128", "-B", "8192",
            "-U", "-Z", user, "-w", str(pcap), LINK_FILTER]


class Runner:
    def __init__(self, ctx: o.Ctx, dirs: dict, log: o.RunLog, progress: Path, pilot: bool):
        self.ctx, self.dirs, self.log, self.progress, self.pilot = ctx, dirs, log, progress, pilot
        self.services = o.Services(ctx, dirs["nginx"], dirs["lab"])
        self.clients: dict[str, tuple] = {}
        self.environment: dict = {}
        self.scenarios = {c: o.load_scenarios([*SCENARIOS, CROSSOVER[c][0]], client=c) for c in CLIENTS}

    def event(self, **kv) -> None:
        kv = {"utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "session": self.ctx.session_id, **kv}
        with self.progress.open("a", encoding="utf-8") as f:
            f.write(json.dumps(kv) + "\n")
        self.ctx.chown(self.progress)

    def say(self, text: str) -> None:
        self.log.write(text)
        print(text, flush=True)

    # session --------------------------------------------------------------------------------------
    def start(self) -> None:
        ctx = self.ctx
        ctx.link_static = wifi_lab.parse_static(o.sh(ctx, wifi_real_lab.cmd_state(static=True), self.log).stdout)
        if problem := wifi_real_lab.driver_problem(ctx.link_static):
            raise o.OrchestratorError(problem)
        self.verify_testbed()
        for name in CLIENTS:
            spec = o.get_client(name, "http")
            out = o.sh(ctx, o.in_ns_as_user(ctx.lab["NS_CLIENT"], ctx.user, spec.version_argv()), self.log,
                       timeout=spec.timeout_s).stdout
            self.clients[name] = (spec, *spec.parse_version(out))
        nginx = o.sh(ctx, ["nginx", "-v"], self.log).stderr.strip()
        self.environment = {
            "kernel": platform.release(), "python": platform.python_version(), "git_commit": o.git_commit(),
            "session_id": ctx.session_id,
            "network": ("HappyLab namespaces hl-client/hl-server over one dual-stack 802.11 link "
                        f"({wifi_real_lab.LINK_LABEL}); impairment server-side only (per-family netem bands on the AP "
                        f"interface + ifb), checked from captures; DNS on the ctl veth; design {DESIGN}"),
            "resolver": f"{ctx.lab['DNS_ADDR']} (src/dns/hl_dns.py, TTL 0)",
            "gai_conf": "lab default (/etc/netns/hl-client/gai.conf)",
            "server": f"{nginx}, src/config/nginx.conf (HTTP/1.1, keep-alive off)",
            "child_env": describe(ctx.env_removed), **({"purpose": o.PILOT_PURPOSE} if self.pilot else {})}

    def verify_testbed(self) -> None:
        """wifi_real_verify.sh up at the baseline: radios, BSS, bands, reachability. Stops on any FAIL."""
        o.sh(self.ctx, wifi_real_lab.cmd_verify_reachability(), self.log)

    def apply(self, sc: dict, log: o.RunLog) -> None:
        for fam in FAMILIES:
            o.sh(self.ctx, o.netem_for(fam, sc[fam]), log)

    def restore(self, log: o.RunLog) -> None:
        base = self.scenarios["curl"]["_baseline"]["delay_ms_each_way"]
        o.restore_baseline(self.ctx, base, log)
        flat = {f: {"delay_ms_each_way": base, "loss_pct": 0} for f in FAMILIES}
        if bad := settings_problems(flat, self.settings(log)):
            raise o.OrchestratorError(f"the baseline is not restored: {'; '.join(bad)}")

    # link ------------------------------------------------------------------------------------------
    def _tc(self, dev: str, log: o.RunLog | None, stats: bool) -> str:
        return o.sh(self.ctx, ["tc", *(["-s"] if stats else []), "-n", self.ctx.lab["NS_SERVER"], "qdisc", "show",
                               "dev", dev], log).stdout

    def settings(self, log: o.RunLog) -> dict[str, dict]:
        return {d: netem_settings(self._tc(d, log, False)) for d in (link_legs.AP, link_legs.IFB)}

    def counts(self) -> dict[str, dict[str, int]]:
        return {"ap": band_counts(self._tc(link_legs.AP, None, True)),
                "ifb": band_counts(self._tc(link_legs.IFB, None, True))}

    def wait_quiet(self, log: o.RunLog) -> None:
        t0 = since = time.monotonic()
        last = self.counts()
        while time.monotonic() - since < QUIET_S and time.monotonic() - t0 < QUIET_MAX_S:
            time.sleep(QUIET_POLL_S)
            now = self.counts()
            if now != last:
                last, since = now, time.monotonic()
        log.write(f"    link quiet after {time.monotonic() - t0:.2f} s")

    def check(self, sc: dict, pcaps: dict[str, Path], log: o.RunLog) -> dict:
        """The check of the design: pings per family, judged from the captures that are running."""
        self.wait_quiet(log)
        problems = settings_problems(sc, self.settings(log))
        raw = {}
        started = time.time_ns()
        for fam in FAMILIES:
            before, t0 = self.counts(), time.time_ns()
            out = o.sh(self.ctx, cmd_ping(self.ctx.lab, fam), log, check=False).stdout
            after = self.counts()
            raw[fam] = (parse_ping(out), (t0, time.time_ns()),
                        {d: {b: after[d][b] - before[d][b] for b in before[d]} for d in before})
        time.sleep(FLUSH_S)
        events = {i: link_legs.read_events(p) for i, p in pcaps.items()}
        families = {}
        for fam, (ping, window, growth) in raw.items():
            families[fam] = check_family(fam, sc[fam], ping, link_legs.echo_legs(events, fam, window), growth)
            problems += families[fam]["problems"]
        res = {"start_epoch_ns": started, "pass": not problems, "problems": problems, "families": families}
        log.write("    check " + ("PASS" if not problems else "FAIL: " + "; ".join(problems)) + " medians "
                  + json.dumps({f: v["median_ms"] for f, v in families.items()}))
        return res

    def captures_start(self, stem: str, log: o.RunLog) -> tuple[dict, dict]:
        pcaps = {i: self.dirs["captures"] / f"{stem}.{i}.pcap" for i in link_legs.IFACES}
        procs = {}
        try:
            for i, p in pcaps.items():
                self.ctx.created.append(p)
                procs[i] = o.start_capture(self.ctx, p, log, argv=cmd_link_tcpdump(self.ctx.lab, i, p, self.ctx.user))
        except BaseException:
            self.captures_stop(procs, pcaps, log)
            raise
        return pcaps, procs

    def captures_stop(self, procs: dict, pcaps: dict, log: o.RunLog) -> dict[str, dict]:
        out = {}
        for i in list(procs):
            stats = o.parse_tcpdump_stats(o.stop_capture(procs.pop(i), log))
            self.ctx.chown(pcaps[i])
            out[i] = {"pcap_path": str(pcaps[i].relative_to(REPO)), "stats": stats, "problem": o.capture_problem(stats)}
            if pcaps[i].exists():
                out[i]["pcap_sha256"] = hashlib.sha256(pcaps[i].read_bytes()).hexdigest()
        return out

    # one run ---------------------------------------------------------------------------------------
    def run(self, kind: str, number: int, position: int, client: str, sid: str, attempt: int) -> dict:
        """One attempt at one run. Returns what the progress file keeps (no winner, no client times)."""
        ctx, t0 = self.ctx, time.monotonic()
        sc = self.scenarios[client][sid]
        spec, version, info = self.clients[client]
        rep = max(number, 1)                       # the pilot's block 0 is repetition 1
        while True:
            start = datetime.now(timezone.utc)
            run_id = o.make_run_id(start, sid, rep, client)
            log_path = self.dirs["logs"] / f"{run_id}.log"
            if not log_path.exists():
                break
            time.sleep(1)
        record_path, pcap = self.dirs["runs"] / f"{run_id}.json", self.dirs["captures"] / f"{run_id}.pcap"
        netlog = spec.netlog_path(self.dirs["logs"], run_id)
        log = o.RunLog(log_path)
        ctx.created += [log_path, pcap] + ([netlog] if netlog else [])
        log.write(f"run_id: {run_id}\nscenario: {sid} {json.dumps(sc)}\nsession: {ctx.session_id}\n"
                  f"{kind} {number} position {position} attempt {attempt}")
        result = {"run_id": run_id, "kind": kind, "number": number, "position": position, "client": client,
                  "scenario": sid, "attempt": attempt, "valid": False, "reasons": [], "record": None, "checks": []}
        capture, procs, pcaps = None, {}, {}
        try:
            self.services.ensure_dns(sc["dns"]["delay_ms"], log)
            self.services.ensure_server(log)
            self.apply(sc, log)
            pcaps, procs = self.captures_start(run_id, log)
            pre_all: list[dict] = []
            while len(pre_all) < PRE_CHECK_TRIES and not (pre_all and pre_all[-1]["pass"]):
                pre_all.append(self.check(sc, pcaps, log))
                result["checks"].append(check_summary("pre", pre_all[-1]))
            pre = pre_all[-1]
            if not pre["pass"]:
                result["reasons"] = [f"check before the run: {p}" for p in pre["problems"]]
                return result                      # no client ran
            if any(p is None or p.poll() is not None for p in (self.services.dns, self.services.nginx)):
                raise o.OrchestratorError("the lab DNS server or nginx is not running")

            ifmap = o.parse_ifindex_map(o.sh(ctx, ["ip", "-n", ctx.lab["NS_CLIENT"], "-o", "link", "show"], log).stdout)
            state_pre = o.sh(ctx, wifi_real_lab.cmd_state(), log).stdout
            capture = o.start_capture(ctx, pcap, log)
            capture_start = time.time_ns()
            argv = spec.argv(netlog)
            full = o.in_ns_as_user(ctx.lab["NS_CLIENT"], ctx.user, argv)
            log.write(f"+ {' '.join(full)}")
            client_start = time.time_ns()
            proc, rss = o.run_client(full, ctx.env, spec.timeout_s)
            client_end = time.time_ns()
            log.write(f"    exit {proc.returncode} stdout {proc.stdout!r} stderr {proc.stderr!r}\n"
                      f"    client_start_epoch_ns {client_start} client_end_epoch_ns {client_end}")
            time.sleep(o.TAIL_WAIT_S)
            tcpdump_err = o.stop_capture(capture, log)
            capture = None
            capture_end = time.time_ns()
            state_post = o.sh(ctx, wifi_real_lab.cmd_state(), log).stdout
            post = self.check(sc, pcaps, log)
            result["checks"].append(check_summary("post", post))
            caps = self.captures_stop(procs, pcaps, log)

            events = {i: link_legs.read_events(p) for i, p in pcaps.items()}
            attempts = link_legs.handshake_legs(events, (client_start, capture_end))
            record = o.build_record(
                run_id=run_id, scenario_id=sid, sc=sc, repetition=rep, run_start=start, client_version=version,
                argv=argv, user=ctx.user, environment=dict(self.environment, capture_interfaces=ifmap), client=client,
                client_info=info, client_start_ns=client_start, client_end_ns=client_end,
                capture_start_ns=capture_start, capture_end_ns=capture_end, returncode=proc.returncode,
                stdout=proc.stdout, stderr=proc.stderr, pre_rtt=observed_rtt(pre), pre_ok=True, post_ok=post["pass"],
                pcap_rel=str(pcap.relative_to(REPO)), pcap_sha256=hashlib.sha256(pcap.read_bytes()).hexdigest(),
                log_rel=str(log_path.relative_to(REPO)), timeline=parse(pcap, (client_start, capture_end)),
                capture_stats=o.parse_tcpdump_stats(tcpdump_err),
                link=link_block(ctx.link_static or {}, state_pre, state_post, pre_all, post, caps, attempts,
                                {"kind": kind, "number": number, "position": position, "attempt": attempt}))
            finish_record(record, post, caps)
            if netlog is not None:
                record["outcome"]["client_report"]["netlog_path"] = (
                    str(netlog.relative_to(REPO)) if netlog.exists() else None)
            record["profile"] = o.profile_block(time.monotonic() - t0, pcap.stat().st_size, rss)
            if problems := validate(record):
                result["reasons"] = [f"invalid record: {p}" for p in problems]
                record_path = record_path.with_suffix(".invalid")
            else:
                result["reasons"] = record["link"]["validity"]["reasons"]
            result["valid"] = not result["reasons"]
            record_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            result["record"] = str(record_path.relative_to(REPO))
            log.write(o.summary_line(record, time.monotonic() - t0))
            log.write(f"record: {result['record']} valid={result['valid']} reasons={result['reasons']}")
            return result
        finally:
            try:
                if capture is not None:
                    o.stop_capture(capture, log)
                self.captures_stop(procs, pcaps, log)
            finally:
                try:
                    self.restore(log)
                finally:
                    result["wall_s"] = round(time.monotonic() - t0, 1)
                    log.close()
                    for p in (record_path, log_path, pcap, netlog):
                        if p:
                            ctx.chown(p)

    # one block or pair -----------------------------------------------------------------------------
    def unit(self, kind: str, number: int, now=lambda: datetime.now(timezone.utc)) -> tuple[list[dict], float]:
        """Every run of one block or pair, invalid ones repeated at its end. Raises Stop if it cannot complete."""
        n_try = tries(read_log(self.progress), kind, number) + 1
        self.event(event="unit_start", kind=kind, number=number, unit_try=n_try)
        queue = [(pos, c, s, 1) for pos, (c, s) in enumerate(unit_runs(kind, number), 1)]
        total, done, t0, complete, why = len(queue), [], time.monotonic(), False, "interrupted"
        try:
            while queue:
                if not self.pilot and now() >= DEADLINE:
                    raise Deadline(f"the deadline ({DEADLINE:%Y-%m-%d %H:%M} UTC) has passed")
                pos, client, sid, attempt = queue.pop(0)
                r = self.run(kind, number, pos, client, sid, attempt)
                done.append(r)
                self.event(event="run", unit_try=n_try, **r)
                self.say(f"{kind} {number} run {pos}/{total} {sid} {client} attempt {attempt}: "
                         + ("valid" if r["valid"] else "INVALID: " + "; ".join(r["reasons"])) + f"  ({r['wall_s']} s)")
                if not r["valid"]:
                    if attempt > MAX_REPEATS:
                        raise Stop(f"{kind} {number}: {sid} {client} was invalid {attempt} times; stopping for review")
                    queue.append((pos, client, sid, attempt + 1))
            complete, why = True, "complete"
        except Exception as exc:
            why = str(exc) or type(exc).__name__
            raise
        finally:
            self.event(event="unit_end", kind=kind, number=number, unit_try=n_try, complete=complete, reason=why,
                       wall_s=round(time.monotonic() - t0, 1))
        return done, time.monotonic() - t0

    def ping_only(self, sid: str, client: str) -> dict:
        """The pilot's check at a crossover setting: no client runs."""
        sc, stem = self.scenarios[client][sid], f"{self.ctx.session_id}_pilot_{sid}_pings"
        procs: dict = {}
        pcaps: dict = {}
        try:
            self.apply(sc, self.log)
            pcaps, procs = self.captures_start(stem, self.log)
            res = self.check(sc, pcaps, self.log)
            caps = self.captures_stop(procs, pcaps, self.log)
            res["problems"] += [f"capture {i}: {c['problem']}" for i, c in caps.items() if c["problem"]]
            return {"scenario": sid, "problems": res["problems"],
                    "median_ms": {f: v["median_ms"] for f, v in res["families"].items()}}
        finally:
            self.captures_stop(procs, pcaps, self.log)
            self.restore(self.log)


def observed_rtt(check: dict) -> dict[str, dict]:
    """The pre-run check's pings in the form build_record takes (verify.sh's RTT fields)."""
    return {f: {**v["ping"], "verdict": "FAIL" if v["problems"] else "PASS"} for f, v in check["families"].items()}


def link_block(static: dict, pre_text: str, post_text: str, pre_checks: list[dict], post_check: dict,
               captures: dict, attempts: list[dict], unit: dict) -> dict:
    pre, post = wifi_real_lab.snapshot(pre_text), wifi_real_lab.snapshot(post_text)
    return {"type": LINK_TYPE, "label": wifi_real_lab.LINK_LABEL, "limitation": LIMITATION, "static": static,
            "pre_capture": pre, "post_capture": post, "band_deltas": wifi_lab.band_deltas(pre, post),
            "checks": wifi_real_lab.checks(pre, post), "air": wifi_real_lab.air_deltas(pre["air"], post["air"]),
            "unit": unit, "netem_checks": {"pre": pre_checks, "post": post_check}, "captures": captures,
            "attempt_legs": attempts, "winning_handshake": {}, "validity": {}}


def finish_record(record: dict, post: dict, captures: dict) -> None:
    """The parts of the link block that need the finished record, and notes that name the right check."""
    record["link"]["winning_handshake"] = winning_handshake(record, record["link"]["attempt_legs"])
    reasons = fault_reasons(record, post, captures)
    record["link"]["validity"] = {"valid": not reasons, "reasons": reasons}
    for f in record["scenario"]["measured_rtt_ms"].values():
        if isinstance(f.get("note"), str):
            f["note"] = f["note"].replace("verify.sh", "wifi_real_v2.py check")


# --- command line ------------------------------------------------------------------------------------

def pilot_problem(events: list[dict], changed) -> str | None:
    """Why the campaign must not start. changed(commit): which runner or lab files differ from that commit."""
    verdicts = [e for e in events if e["event"] == "pilot_verdict"]
    if not verdicts:
        return "no v2 pilot on record: run --pilot first"
    if not verdicts[-1]["pass"]:
        return f"the last v2 pilot ({verdicts[-1]['session']}) did not pass"
    commit = verdicts[-1]["git_commit"]
    if commit.endswith("-dirty") or commit == "unknown":
        return f"the last v2 pilot ran on {commit} code"
    if diff := changed(commit):
        return f"runner or lab code changed since the pilot ({commit}): {diff}; run the pilot again"
    return None


def code_changed_since(commit: str) -> str:
    r = subprocess.run(["git", "-C", str(REPO), "diff", "--name-only", commit, "--", *CODE_PATHS],
                       capture_output=True, text=True)
    return "git diff failed" if r.returncode else ", ".join(r.stdout.split())


def dry_run(user: str, lab: dict) -> None:
    print(f"design: {DESIGN}; records: schema 0.10, link type {LINK_TYPE}; deadline {DEADLINE:%Y-%m-%d %H:%M} UTC")
    print("pilot block 0: " + ", ".join(f"{s} {c}" for c, s in block_order(0)))
    print("pilot ping-only checks: " + ", ".join(CROSSOVER[c][0] for c in CROSSOVER))
    print(f"campaign: {BLOCKS} blocks of 14 runs, then {PAIRS} pairs ({', '.join(f'{c} {CROSSOVER[c][0]}' for c in CROSSOVER)})")
    sc = o.load_scenarios(["S2"])["S2"]
    print("\ncommands of one run (S2, curl):")
    stem = REPO / "captures" / "<run_id>"
    cmds = [o.netem_for(f, sc[f]) for f in FAMILIES]
    cmds += [cmd_link_tcpdump(lab, i, Path(f"{stem}.{i}.pcap"), user) for i in link_legs.IFACES]
    cmds += [cmd_ping(lab, f) for f in FAMILIES] + [wifi_real_lab.cmd_state()]
    cmds += [o.cmd_tcpdump(lab["NS_CLIENT"], Path(f"{stem}.pcap"), user)]
    cmds += [o.in_ns_as_user(lab["NS_CLIENT"], user, o.get_client("curl", "http").argv(None)), wifi_real_lab.cmd_state()]
    cmds += [cmd_ping(lab, f) for f in FAMILIES] + [o.cmd_netem(f, 10, 0) for f in FAMILIES]
    for c in cmds:
        print("  " + " ".join(c))
    print("after each block: " + " ".join(wifi_real_lab.cmd_verify_reachability()))


def session(pilot: bool) -> int:
    user, uid, gid = o.check_environment(False)
    lab = o.load_lab_env()
    env, removed = child_env_with_removed()
    if not Path(f"/run/netns/{lab['NS_CLIENT']}").exists():
        raise o.OrchestratorError("the testbed is not up: run sudo src/lab/wifi_real_setup.sh first")
    if problem := o.lab_link_mismatch(wifi_lab.WIFI_REAL, o.lab_link_up(lab, env)):
        raise o.OrchestratorError(problem)
    if problem := wifi_real_lab.kernel_problem(platform.release()):
        raise o.OrchestratorError(problem)
    commit = o.git_commit()
    if commit == "unknown" or commit.endswith("-dirty"):
        raise o.OrchestratorError(f"code version is {commit}: commit first, so that no record is -dirty")
    if not pilot:
        if problem := pilot_problem(read_log(PILOT_LOG), code_changed_since):
            raise o.OrchestratorError(problem)
        if datetime.now(timezone.utc) >= DEADLINE:
            raise o.OrchestratorError(f"the deadline ({DEADLINE:%Y-%m-%d %H:%M} UTC) has passed")
    progress = PILOT_LOG if pilot else CAMPAIGN_LOG
    units = [("block", 0)] if pilot else todo(read_log(progress))
    if not units:
        print("the campaign is complete: 20 blocks and 100 pairs")
        return 0

    session_id = o.new_session_id(datetime.now(timezone.utc))
    ctx = o.Ctx(user=user, uid=uid, gid=gid, lab=lab, session_id=session_id, env=env, env_removed=removed,
                link=wifi_lab.WIFI_REAL)
    dirs = o.session_dirs()
    for d in [*dirs.values(), dirs["nginx"] / "logs", dirs["nginx"] / "tmp"]:
        d.mkdir(parents=True, exist_ok=True)
        ctx.chown(d)
    log = o.RunLog(dirs["lab"] / f"{session_id}_session.log")
    ctx.created.append(log.path)
    r = Runner(ctx, dirs, log, progress, pilot)
    print(wifi_real_lab.OPERATOR_NOTE)
    r.event(event="session_start", git_commit=commit, kernel=platform.release(), units_left=len(units))
    status, why, judged = 1, "interrupted", False
    try:
        r.start()
        for i, (kind, number) in enumerate(units):
            runs, wall = r.unit(kind, number)
            if kind == "block" or number % VERIFY_EVERY_PAIRS == 0 or i == len(units) - 1:
                r.verify_testbed()
            r.say(f"{kind} {number} complete in {wall / 60:.1f} min")
            if pilot:
                checks = [r.ping_only(CROSSOVER[c][0], c) for c in CROSSOVER]
                rows = pilot_verdict(runs, checks, wall)
                ok = all(x[1] for x in rows)
                for name, good, note in rows:
                    r.say(f"{'PASS' if good else 'FAIL'} {name} ({note})")
                r.event(event="pilot_verdict", git_commit=commit, criteria=rows, crossover_checks=checks,
                        **{"pass": ok})
                r.say(f"V2 PILOT: {'PASS' if ok else 'FAIL'} on criteria 2-5; criterion 1 needs RESTORE: PASS from the "
                      "teardown")
                status, why, judged = (0 if ok else 1), "pilot finished", True
        if not pilot:
            status, why = 0, "campaign complete"
    except Deadline as exc:
        status, why = 0, str(exc)
    except KeyboardInterrupt:
        why = "interrupted by the operator"
    except (Stop, o.OrchestratorError, subprocess.SubprocessError, ValueError, OSError) as exc:
        why = str(exc)
    finally:
        r.services.stop()
        try:
            r.restore(log)
        except Exception as exc:  # noqa: BLE001
            status, why = 1, f"{why}; final restore failed: {exc}"
        if pilot and not judged:      # an aborted pilot must not leave an earlier PASS standing
            r.event(event="pilot_verdict", git_commit=commit, criteria=[], crossover_checks=[], **{"pass": False})
            r.say(f"V2 PILOT: FAIL (did not finish: {why})")
        r.event(event="session_end", reason=why, status=status)
        r.say(f"SESSION {session_id} ended: {why}")
        log.close()
        for p in ctx.created:
            ctx.chown(p)
        for d in (dirs["nginx"] / "logs", dirs["nginx"] / "tmp"):
            for f in [d, *d.rglob("*")]:
                ctx.chown(f)
    print(f"progress file: {progress.relative_to(REPO)}; session log: {log.path.relative_to(REPO)}")
    return status


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--dry-run", action="store_true")
    g.add_argument("--pilot", action="store_true")
    g.add_argument("--campaign", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.dry_run:
            dry_run(o.check_environment(True)[0], o.load_lab_env())
            return 0
        return session(a.pilot)
    except o.OrchestratorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
