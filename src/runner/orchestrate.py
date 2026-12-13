"""HappyLab orchestrator: the per-run measurement loop.

Scope: curl and Chromium (Playwright) on C0 and S1-S6; no X1.

Usage (lab already up via `sudo src/lab/setup.sh`; run with plain sudo, never sudo -E):
    .venv/bin/python src/runner/orchestrate.py --scenario S1 --reps 1 --dry-run   # review, no sudo
    sudo .venv/bin/python src/runner/orchestrate.py --scenario C0 --reps 1
    sudo .venv/bin/python src/runner/orchestrate.py --scenario C0 S1 --reps 3
    sudo .venv/bin/python src/runner/orchestrate.py --scenario S2 S3 S4 S5 S6 --reps 3   # pilot
    sudo .venv/bin/python src/runner/orchestrate.py --client chromium --scenario C0 S1 --reps 3
    sudo .venv/bin/python src/runner/orchestrate.py --scenario S3 --reps-adaptive 5 20 --ci-width-ms 1

Adaptive repetitions (--reps-adaptive MIN MAX --ci-width-ms W), per scenario: run MIN reps, then
keep adding one at a time until the 95% bootstrap CI on the median TCP setup time is no wider
than W ms, or MAX runs are done (analysis.metrics.adaptive_decision). The rule never looks at the
median's value. Every record carries the rule's state after that run ("adaptive" block); the
final stopping reason and CI per scenario go to the session log and to
data/generated/lab/<session>_adaptive.json.

Every record also carries a "profile" block (measurement cost): wall time, pcap size and the
client's peak resident memory (kernel rusage, so nothing is sampled during the timed run).

Session: start the DNS server and nginx inside hl-server (as the invoking user), then for
each scenario and repetition run one measurement:
    apply scenario -> verify (real RTT) -> start capture -> curl -> stop capture
    -> restore baseline -> verify -> parse capture -> write record -> chown to the user
The lab is restored to baseline after every run, and again on any error or Ctrl-C.

--scheme https: the same session over HTTPS (TLS 1.3 over TCP, port 443). Needs the lab TLS material
(src/lab/tls.sh setup, as the user, no sudo), which is verified at session start. nginx serves the
same content from src/config/nginx_https.conf; curl trusts the lab CA with --cacert, Chromium through
the NSS store of the HOME the runner gives its browser process. Records are schema 0.6, with a tls
block and metrics.time_to_secure_connection_ms. The default, http, is exactly the plain-HTTP session.

--scheme quic: Chromium (chromium or chromium@hev3) fetching the HTTPS page over HTTP/3, with QUIC forced
for www.hl.test:443 by --origin-to-force-quic-on (a test flag). Veth lab only; scenarios C0, S1, S2, S3, S6.
Needs src/lab/tls.sh setup and src/lab/quic_server.sh install (both as the user, no sudo); both are
verified at session start. Caddy (src/config/caddy_quic.json, h3 only, no TCP listener) replaces nginx
in hl-server. Every verify adds the UDP 443 probe (verify.sh --quic). Records are schema 0.8 with a quic
block and the metrics quic_setup_time_ms and quic_inter_family_attempt_delay_ms; a load that fails is
recorded like any other run. --pilot marks the records as pilot runs (environment.purpose), which no
dataset uses; --qlog (pilot only) also writes the server's qlog files.

--link wifi: the same plain-HTTP session over the wifi-hwsim lab variant (sudo src/lab/setup.sh --link
wifi): one dual-stack 802.11 link from mac80211_hwsim radios instead of the v4 and v6 veths. The session
refuses to start if the lab that is up is not the link asked for (either way round). Around each capture
src/lab/wifi_state.sh is read (per-band netem counters, client qdisc counters, association, power save);
records are schema 0.7 with a link block, and a failed link check stops the session. The default, veth,
is exactly the session as before (no link block).

--link wifi-real: the same plain-HTTP session over the wifi-real testbed (two real radios, sudo
src/lab/wifi_real_setup.sh; docs/findings/wifi_real.md), on kernel 7.0.0-43-generic only. Each session
starts with src/lab/wifi_real_char.sh (both families at 0 ms netem; it stops the session unless the
pre-registered rule passes) and takes each family's characterised excess E from it; every point verify
target is then nominal + E (src/lab/wifi_real_verify.sh, which also runs the isolation and classification
checks; the reference comes from src/lab/wifi_real_isoref.sh). netem is never compensated. Around each
capture src/lab/wifi_real_state.sh is read; records are schema 0.9 with a link block that also holds
link_excess_ms and the AP's per-run station counter deltas (air_retries, air_failed). A failed link check
stops the session. Not with --demo (scripts/demo.sh drives the veth and wifi-hwsim labs only).

--demo (used by `make demo`, scripts/demo.sh): exactly one scenario and one repetition, step-by-step
progress on stdout, and everything written under data/demo/ instead of data/generated/ and captures/.
The session ID is "demo-<UTC time>", which no dataset manifest can list (a manifest row takes a bare
YYYYMMDDTHHMMSSZ session ID), and the record's environment.purpose says it is a demo run.
Any failed verify stops the session. A log-versus-pcap disagreement is written to the
record's cross_checks block and printed; it is never resolved silently.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import pwd
import re
import select
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


from analysis import metrics, quic_metrics  # noqa: E402
from analysis.metrics import FAILED_EXCLUDED, FAILED_RANKED, FAILURE_RATE_CAVEAT, adaptive_decision  # noqa: E402
from analysis.names import InvalidName, file_token, parse_client  # noqa: E402
from analysis.scenario_config import AUTO, SCENARIOS_FILE, load_config  # noqa: E402
from analysis.parse_pcap import parse  # noqa: E402
from analysis.validate_record import (HTTPS_SCHEMA_VERSION, LINK_REAL_SCHEMA_VERSION,  # noqa: E402
                                      LINK_SCHEMA_VERSION, LINK_V2_SCHEMA_VERSION, QUIC_SCHEMA_VERSION,
                                      SCHEMA_VERSION, TLS_METRIC,
                                      link_problems, validate)
from runner import client_chromium, quic_lab, tls_lab, wifi_lab, wifi_real_lab  # noqa: E402
from runner.child_env import STRIPPED_VARS, child_env_with_removed, describe  # noqa: E402
from runner.clients import (CLIENTS, CURL_FORMAT, CURL_URL, QUIC_SCHEME, SCHEMES, curl_argv,  # noqa: E402,F401
                            get_client, parse_curl_report)

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "src" / "lab"
NGINX_CONF = REPO / "src" / "config" / "nginx.conf"
DNS_SERVER = REPO / "src" / "dns" / "hl_dns.py"
VENV_PYTHON = REPO / ".venv" / "bin" / "python"

SUPPORTED = {name: c.scenarios for name, c in CLIENTS.items()}
ALL_SUPPORTED = tuple(dict.fromkeys(s for scns in SUPPORTED.values() for s in scns))
URL = CURL_URL
# Port 443 (TCP and UDP) is captured so an HTTPS upgrade or QUIC attempt is seen, not missed.
CAPTURE_FILTER = "tcp port 80 or tcp port 443 or udp port 443 or udp port 53 or icmp or icmp6 or arp"
TAIL_WAIT_S = 0.5  # keep capturing briefly after the client exits, for the closing FIN/ACKs
# QUIC runs only (from 7 Dec 2026; the quic and quic-hev3 datasets used the fixed TAIL_WAIT_S): after the
# client exits, keep capturing until the link has been quiet (the pcap has not grown) for
# QUIC_TAIL_QUIET_RTTS x the winning family's RTT, at least TAIL_WAIT_S and at most QUIC_TAIL_CAP_S.
# Over a 620 ms path the server's packets on a finished connection still arrive ~0.5 s after the client
# exits, and a fixed 0.5 s stop could cut one off (quic-hev3, S2 r02).
QUIC_TAIL_QUIET_RTTS = 1.5
QUIC_TAIL_CAP_S = 3.0
TAIL_POLL_S = 0.01
QUIC_TAIL_RULE = (f"quiet link: stop the capture once no packet has been written for {QUIC_TAIL_QUIET_RTTS:g} x the "
                  f"RTT of the winning family (pre-run ping median), at least {TAIL_WAIT_S:g} s and at most "
                  f"{QUIC_TAIL_CAP_S:g} s after the client exits; with no winner yet, the largest measured RTT")
WALL_TIME_SCOPE = ("from the start of the run (before the DNS and nginx checks) to the end of parsing the "
                   "capture, before the record is written: netem apply, both lab verifies, capture, client, "
                   "restore and parsing")
RSS_SCOPE = ("ru_maxrss from wait4 on the client command (ip netns exec ... runuser ... client): peak "
             "resident memory of the largest single process among it and its reaped descendants, in KiB; "
             "not a sum over processes")


# Demo runs: a separate tree that no dataset, summary or batch check reads, and a session ID that no
# manifest row can name (summarise._row_re accepts only a bare YYYYMMDDTHHMMSSZ session ID).
DEMO_ROOT = REPO / "data" / "demo"
DEMO_SESSION_PREFIX = "demo-"
DEMO_PURPOSE = "live demo (make demo): not part of any dataset"
# QUIC sessions: the pre-registered scenarios (docs/findings/quic.md) and the pilot marker.
QUIC_SCENARIOS = ("C0", "S1", "S2", "S3", "S6")
PILOT_PURPOSE = "pilot (--pilot): checks the harness; not part of any dataset"


class OrchestratorError(Exception):
    pass


# --- configuration --------------------------------------------------------------------

def load_lab_env(path: Path = LAB / "lab.env") -> dict[str, str]:
    env = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            env[key] = value
    return env


LAB_VERIFY_TARGET_RE = re.compile(r"blackhole|\d+(\.\d+)?")   # point targets src/lab/verify.sh accepts
BAND_KEYS = {"loss": {"band", "expect_loss_pct", "tolerance_pct", "rtt_ms", "pings"},
             "jitter": {"band", "median_ms", "sd_ms", "pings"}}


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0


def _g(x) -> str:
    return f"{x:g}"


def verify_arg(target) -> str:
    """The verify.sh argument for one family's verify target.

    A number or "blackhole" is the point check, passed through unchanged (as str() always did).
    A band mapping (generated loss and jitter scenarios, src/runner/scenario_grid.py) becomes
    band:loss:EXPECT:TOL:RTT:N or band:jitter:MED_LO:MED_HI:SD_LO:SD_HI:N (src/lab/lib.sh).
    Anything else raises OrchestratorError.
    """
    if not isinstance(target, dict):
        if not LAB_VERIFY_TARGET_RE.fullmatch(str(target)):
            raise OrchestratorError(f"verify target {target!r} cannot be checked by src/lab/verify.sh")
        return str(target)
    kind = target.get("band")
    if kind not in BAND_KEYS or set(target) != BAND_KEYS[kind]:
        raise OrchestratorError(f"band verify target {target!r}: needs exactly {sorted(BAND_KEYS.get(kind, {'band'}))}")
    n = target["pings"]
    if not (isinstance(n, int) and not isinstance(n, bool) and n >= 20):
        raise OrchestratorError(f"band verify target {target!r}: pings must be a whole number >= 20")
    if kind == "loss":
        vals = [target["expect_loss_pct"], target["tolerance_pct"], target["rtt_ms"]]
        if not all(_num(v) for v in vals):
            raise OrchestratorError(f"band verify target {target!r}: values must be non-negative numbers")
        return "band:loss:" + ":".join(_g(v) for v in vals) + f":{n}"
    bands = [target["median_ms"], target["sd_ms"]]
    if not all(isinstance(b, list) and len(b) == 2 and all(_num(v) for v in b) and b[0] <= b[1] for b in bands):
        raise OrchestratorError(f"band verify target {target!r}: median_ms and sd_ms must be [low, high]")
    return "band:jitter:" + ":".join(_g(v) for b in bands for v in b) + f":{n}"


def load_scenarios(ids: list[str], path: Path = SCENARIOS_FILE, client: str = "curl",
                   generated=AUTO) -> dict[str, dict]:
    """Definitions of the given scenarios (scenarios.yaml plus the generated extensions).

    A scenario whose verify target the lab's verify.sh cannot check is refused here, before
    anything in the lab is changed (verify_arg).
    """
    cfg = load_config(path, generated)
    out = {}
    supported = SUPPORTED[parse_client(client).implementation]
    for sid in ids:
        if sid not in supported:
            raise OrchestratorError(f"scenario {sid} is out of scope for {client} for now "
                                    f"(supported: {', '.join(supported)})")
        if sid not in cfg["scenarios"]:
            raise OrchestratorError(f"scenario {sid} missing from {path}")
        sc = cfg["scenarios"][sid]
        for fam, target in sc["verify_target"].items():
            try:
                verify_arg(target)
            except OrchestratorError as exc:
                raise OrchestratorError(f"scenario {sid}, {fam}: {exc}") from exc
        out[sid] = sc
    out["_baseline"] = cfg["baseline"]
    return out


# --- command builders (pure, tested) ----------------------------------------------------

def in_ns_as_user(ns: str, user: str, argv: list[str]) -> list[str]:
    """Run argv inside a namespace, dropped from root to the user (no password prompt)."""
    return ["ip", "netns", "exec", ns, "runuser", "-u", user, "--", *argv]


def delay_arg(delay_ms) -> str:
    """netem.sh's delay argument: whole ms as before ("110"), or a half ms ("72.5") for an odd
    "+N ms RTT". Anything finer is refused here, before any command runs (lib.sh refuses it too)."""
    if isinstance(delay_ms, bool) or not isinstance(delay_ms, (int, float)) or delay_ms < 0 \
            or (delay_ms * 2) != int(delay_ms * 2):
        raise OrchestratorError(f"netem delay must be whole ms or a half ms, got {delay_ms!r}")
    return str(int(delay_ms)) if float(delay_ms).is_integer() else f"{delay_ms:.1f}"


def cmd_netem(family: str, delay_ms, loss_pct: int, jitter_ms: int = 0) -> list[str]:
    """netem.sh arguments; the jitter argument is added only when there is jitter, so every
    scenario without it (C0, S1-S6 among them) gets exactly the three arguments it always had."""
    return [str(LAB / "netem.sh"), family, delay_arg(delay_ms), str(loss_pct)] + ([str(jitter_ms)] if jitter_ms else [])


def netem_for(family: str, link: dict) -> list[str]:
    """cmd_netem for one family's scenario definition."""
    return cmd_netem(family, link["delay_ms_each_way"], link["loss_pct"], link.get("jitter_ms_each_way", 0))


def cmd_verify(v4_target, v6_target, quic: bool = False) -> list[str]:
    """verify.sh up; quic adds the UDP 443 probe (--quic), for QUIC sessions only."""
    return [str(LAB / "verify.sh"), "up", verify_arg(v4_target), verify_arg(v6_target)] + (["--quic"] if quic else [])


def cmd_tcpdump(ns: str, pcap: Path, user: str) -> list[str]:
    # --immediate-mode: hand each packet to tcpdump as it arrives. Without it, Linux delivers
    # packets in blocks (up to ~1 s), and a capture stopped sooner than that writes nothing:
    # the first orchestrated runs logged "0 packets captured, 15 packets received by filter".
    # -s 65535 -B 65536: in immediate mode each ring slot is sized for the snapshot length, so with
    # -s 0 (262144) and the default 2 MiB buffer only a handful of packets fit; Chromium's startup
    # DNS burst overflowed it ("4 packets dropped by kernel"). 64 MiB / 64 KiB slots = 1024 packets.
    return ["ip", "netns", "exec", ns, "tcpdump", "-i", "any", "--immediate-mode", "-n", "-s", "65535",
            "-B", "65536", "-U", "-Z", user, "-w", str(pcap), CAPTURE_FILTER]


def cmd_dns(lab: dict, user: str, delays: dict[str, int]) -> list[str]:
    argv = [str(VENV_PYTHON), str(DNS_SERVER), "--listen", lab["DNS_ADDR"], "--port", "53"]
    for qtype, ms in sorted(delays.items()):
        if ms:
            argv += ["--delay", f"{qtype}={ms}"]
    return in_ns_as_user(lab["NS_SERVER"], user, argv)


def cmd_nginx(lab: dict, user: str, prefix: Path, conf: Path = NGINX_CONF) -> list[str]:
    return in_ns_as_user(lab["NS_SERVER"], user, [
        "nginx", "-p", str(prefix), "-c", str(conf), "-e", str(prefix / "logs" / "error.log")])


def cmd_caddy(lab: dict, user: str, config: Path, qlog_dir: Path | None = None) -> list[str]:
    """The QUIC server inside hl-server as the user (it binds UDP 443: ip_unprivileged_port_start is 0 there)."""
    return in_ns_as_user(lab["NS_SERVER"], user, quic_lab.server_argv(config, qlog_dir=qlog_dir))


def cmd_quic_server_verify(user: str) -> list[str]:
    """src/lab/quic_server.sh verify as the user (it refuses root), in the host namespace; no network."""
    return ["runuser", "-u", user, "--", str(LAB / "quic_server.sh"), "verify"]


def nginx_conf_for(scheme: str, prefix: Path) -> Path:
    """The config nginx runs with: nginx.conf for http; the rendered HTTPS template for https."""
    return NGINX_CONF if scheme == "http" else prefix / "nginx_https.conf"


def cmd_tls_verify(user: str) -> list[str]:
    """src/lab/tls.sh verify as the user (it refuses root), in the host namespace; it touches no network."""
    return ["runuser", "-u", user, "--", str(LAB / "tls.sh"), "verify"]


def server_port(scheme: str) -> int:
    return tls_lab.TLS_PORT if scheme in ("https", QUIC_SCHEME) else 80


def make_run_id(start: datetime, scenario: str, repetition: int, client: str = "curl") -> str:
    """The client part uses the file-name form of the label ('@' -> '-', analysis.names.file_token);
    pcaps, records, logs and NetLogs are all named after the run ID."""
    return f"{start:%Y%m%dT%H%M%SZ}_{scenario}_{file_token(client)}_r{repetition:02d}"


def verify_targets(sc: dict) -> tuple:
    t = sc["verify_target"]
    return t["v4"], t["v6"]


def link_targets(link: str, nominal: tuple, excess: dict | None) -> tuple:
    """The targets a run's verify checks: the nominal ones, except on wifi-real, where a point target is
    nominal + the session's characterised excess E (wifi_real_lab.effective_targets; netem is unchanged)."""
    if link == wifi_lab.WIFI_REAL:
        if not excess:
            raise OrchestratorError("wifi-real: no characterised excess for this session")
        return wifi_real_lab.effective_targets(nominal, excess)
    return nominal


def link_verify_cmd(link: str, targets: tuple, nominal: tuple, quic: bool = False) -> list[str]:
    """verify.sh up, or on wifi-real wifi_real_verify.sh up with the targets and the nominal targets."""
    if link == wifi_lab.WIFI_REAL:
        return wifi_real_lab.cmd_verify(targets, nominal, verify_arg)
    return cmd_verify(*targets, quic)


def link_state_cmd(link: str) -> list[str] | None:
    """The per-run link state read around each capture (None on veth)."""
    return {wifi_lab.WIFI: wifi_lab.cmd_state(), wifi_lab.WIFI_REAL: wifi_real_lab.cmd_state()}.get(link)


# --- parsing tool output (pure, tested) ------------------------------------------------------

_RTT_RE = re.compile(r"^(PASS|FAIL) RTT (v4|v6|ctl) (.*)$")


def parse_verify_rtt(output: str) -> dict[str, dict]:
    """Pull the RTT lines out of verify.sh output: {"v4": {"verdict": "PASS", "median_ms": "20.50", ...}}."""
    out = {}
    for line in output.splitlines():
        m = _RTT_RE.match(line.strip())
        if m:
            fields = dict(kv.split("=", 1) for kv in m.group(3).split() if "=" in kv)
            out[m.group(2)] = {"verdict": m.group(1), **fields}
    return out


_QUICVN_RE = re.compile(r"^(PASS|FAIL) QUICVN (v4|v6) (.*)$")


def parse_verify_quic(output: str) -> dict[str, dict]:
    """The QUICVN lines of verify.sh --quic: {"v4": {"verdict": "PASS", "median_ms": "20.61", ...}}."""
    out = {}
    for line in output.splitlines():
        m = _QUICVN_RE.match(line.strip())
        if m:
            fields = dict(kv.split("=", 1) for kv in m.group(3).split() if "=" in kv)
            out[m.group(2)] = {"verdict": m.group(1), **fields}
    return out


def quic_probe_problem(parsed: dict) -> str | None:
    """A QUIC run's verify must have probed UDP 443 on both families. verify.sh --quic prints a SKIP line
    instead when no QUIC server listens (useful before a session, never acceptable during one)."""
    missing = [f for f in ("v4", "v6") if f not in parsed]
    if missing:
        return (f"verify.sh --quic gave no QUICVN line for {', '.join(missing)}: the UDP 443 probe was not run "
                "(is the QUIC server running?)")
    return None


def verify_udp_block(pre_quic: dict, targets: dict) -> dict:
    """quic.verify_udp: the pre-run UDP 443 probe per family (packet-level: QUIC Version Negotiation)."""
    return {"method": ("src/lab/quic_vn_probe.py from hl-client: 1200-byte QUIC packets with a reserved version "
                       "to the server's UDP 443, timed to the Version Negotiation reply; checked against the "
                       "scenario's verify target"),
            "observed": verify_observed(pre_quic, targets)}


def measured_rtt_field(rtt: dict | None, target) -> dict:
    """Record field for one family's RTT measured by verify.sh before the run (packet-level: ping)."""
    if not rtt:
        return {"value": None, "status": "not_yet_computed", "note": "no RTT line from verify.sh"}
    if target == "blackhole":
        return {"value": None, "status": "not_observed",
                "note": f"blackhole: loss {rtt.get('loss_pct')}%, ICMP errors {rtt.get('errors')} (verify.sh {rtt['verdict']})"}
    try:
        return {"value": float(rtt["median_ms"]), "status": "computed",
                "note": f"median of {rtt.get('sent')} pings, loss {rtt.get('loss_pct')}% (verify.sh {rtt['verdict']})"}
    except (KeyError, ValueError):
        return {"value": None, "status": "not_observed", "note": f"no replies: {rtt}"}


_OBS_FLOAT = ("median_ms", "min_ms", "max_ms", "sd_ms", "loss_pct")
_OBS_INT = ("sent", "received", "errors")


def _as(conv, v):
    try:
        return conv(v)
    except (TypeError, ValueError):
        return None


def verify_observed(pre_rtt: dict, targets: dict) -> dict:
    """What the pre-run verify measured per family, with the target it was checked against.

    mode is "point" (an RTT or 'blackhole', the default check) or "band" (a declared loss or jitter
    band). The observed values come from the ping summary (packet-level: ICMP), so a band verify
    records what it saw, not only whether it passed. sd_ms is measured in band mode only."""
    out = {}
    for fam, target in targets.items():
        r = pre_rtt.get(fam)
        obs = None if not r else {**{k: _as(float, r.get(k)) for k in _OBS_FLOAT},
                                  **{k: _as(int, r.get(k)) for k in _OBS_INT}}
        out[fam] = {"mode": "band" if isinstance(target, dict) else "point", "target": target,
                    "verify_arg": verify_arg(target), "verdict": r["verdict"] if r else None, "observed": obs}
    return out


def parse_ifindex_map(ip_link_output: str) -> dict[str, str]:
    """`ip -o link show` -> {"2": "hl-v4c", ...}. Needed because -i any pcaps store interface numbers only."""
    out = {}
    for line in ip_link_output.splitlines():
        m = re.match(r"^(\d+):\s+([^:@\s]+)", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def parse_tcpdump_stats(stderr: str) -> dict[str, int]:
    """tcpdump's exit summary: {"captured": N, "received": N, "dropped": N} (keys missing if not printed)."""
    stats = {}
    for key, pattern in (("captured", r"(\d+) packets? captured"),
                         ("received", r"(\d+) packets? received by filter"),
                         ("dropped", r"(\d+) packets? dropped by kernel")):
        m = re.search(pattern, stderr)
        if m:
            stats[key] = int(m.group(1))
    return stats


def capture_problem(stats: dict[str, int]) -> str | None:
    """Why a capture cannot be trusted as complete, or None."""
    if not {"captured", "received", "dropped"} <= stats.keys():
        return f"tcpdump printed no complete exit summary ({stats})"
    if stats["dropped"]:
        return f"{stats['dropped']} packets dropped by kernel"
    if stats["captured"] < stats["received"]:
        return (f"only {stats['captured']} of {stats['received']} packets matched by the filter "
                "were written; capture stopped before they were processed")
    return None


# --- record ------------------------------------------------------------------------------

def build_record(*, run_id: str, scenario_id: str, sc: dict, repetition: int, run_start: datetime,
                 client_version: str, argv: list[str], user: str, environment: dict,
                 client_start_ns: int, client_end_ns: int, capture_start_ns: int, capture_end_ns: int,
                 returncode: int, stdout: str, stderr: str, pre_rtt: dict, pre_ok: bool, post_ok: bool,
                 pcap_rel: str, pcap_sha256: str, log_rel: str, timeline, capture_stats: dict,
                 client: str = "curl", client_info: dict | None = None, scheme: str = "http",
                 tls_context: dict | None = None, link: dict | None = None, quic_context: dict | None = None,
                 pre_quic: dict | None = None, seen_dcids: set[str] | None = None,
                 targets: tuple | None = None) -> dict:
    """tls_context (https only): {"trust": tls_lab.trust_block(...), "server_config": {...}}.
    link (wifi-hwsim): wifi_lab.link_block(...); the record is then schema 0.7. link (wifi-real):
    wifi_real_lab.link_block(...); schema 0.9. link (wifi-real-v2): wifi_real_v2.link_block(...); schema 0.10.
    A veth run has none.
    targets: the (v4, v6) targets the pre-run verify checked; default the scenario's nominal ones (on
    wifi-real they are nominal + E, link_targets).
    quic_context (quic only): {"server": quic_lab.server_block(...), "server_addrs": (v4, v6)}; pre_quic is
    the pre-run verify's QUICVN lines and seen_dcids the session's earlier original DCIDs. Schema 0.8."""
    spec = get_client(client, scheme)
    outcome = spec.outcome(returncode, stdout, stderr)
    report = outcome["client_report"]

    https = scheme == "https"
    quic = scheme == QUIC_SCHEME
    tls_block = quic_block = None
    if quic:
        qctx = quic_context or {}
        m = quic_metrics.compute(timeline, tuple(qctx.get("server_addrs", ())))
        obs, met = quic_metrics.record_fields(m)
        cc = quic_metrics.cross_check(outcome, report, m)
        settings = quic_client_settings(spec, report)
        quic_block = quic_metrics.quic_block(m, seen_dcids, context={
            "framing": quic_lab.FRAMING, "limitation": quic_lab.LIMITATION,
            "server": qctx.get("server") or {},
            "client_settings": settings,
            "verify_udp": verify_udp_block(pre_quic or {}, dict(zip(("v4", "v6"), verify_targets(sc))))})
        fs = settings["happy_eyeballs_v3_netlog"]
        if not fs["consistent"]:
            cc["conflicts"].append({"field": "happy_eyeballs_v3_state", "log_value": fs["http_stream_pool_events"],
                                    "pcap_value": None, "note": fs["note"]})
            cc["status"] = "conflict"
    else:
        m = metrics.compute(timeline, metrics.TLS_PORT, tls=True) if https else metrics.compute(timeline)
        obs, met = metrics.record_fields(m, timeline)
        if https:
            met[TLS_METRIC], packet_tls = metrics.tls_fields(m)
            tls_block = {"scheme": "https", "port": metrics.TLS_PORT, **packet_tls, **(tls_context or {})}
        cc = metrics.cross_check(outcome, report, m)
    problem = capture_problem(capture_stats)
    if problem:
        cc["conflicts"].append({"field": "capture", "log_value": capture_stats,
                                "pcap_value": timeline.packet_count,
                                "note": f"capture incomplete: {problem}"})
        cc["status"] = "conflict"

    v4_t, v6_t = targets or verify_targets(sc)
    record = {
        "schema_version": (QUIC_SCHEMA_VERSION if quic else HTTPS_SCHEMA_VERSION if https
                           else LINK_REAL_SCHEMA_VERSION if link and link.get("type") == wifi_lab.WIFI_REAL
                           else LINK_V2_SCHEMA_VERSION if link and link.get("type") == "wifi-real-v2"
                           else LINK_SCHEMA_VERSION if link else SCHEMA_VERSION),
        "run_id": run_id,
        "scenario": {
            "id": scenario_id, "label": sc["label"], "repetition": repetition,
            "netem": {"v4": sc["v4"], "v6": sc["v6"]},
            "dns": sc["dns"],
            "measured_rtt_ms": {"v4": measured_rtt_field(pre_rtt.get("v4"), v4_t),
                                "v6": measured_rtt_field(pre_rtt.get("v6"), v6_t)},
            "verify_observed": verify_observed(pre_rtt, {"v4": v4_t, "v6": v6_t}),
        },
        "client": {
            "name": spec.name, **({"variant": spec.variant} if spec.variant else {}),
            "version": client_version, "argv": argv,
            "config": spec.config(in_ns_as_user("hl-client", user, []), client_info or {}),
        },
        "environment": environment,
        "timestamps": {
            "run_start_utc": run_start.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "client_start_epoch_ns": client_start_ns, "client_end_epoch_ns": client_end_ns,
            "capture_start_epoch_ns": capture_start_ns, "capture_end_epoch_ns": capture_end_ns,
        },
        "outcome": outcome,
        "evidence": {"pcap_path": pcap_rel, "pcap_sha256": pcap_sha256, "client_log_path": log_rel,
                     "pre_verify_ok": pre_ok, "post_restore_verify_ok": post_ok},
        "packet_observations": obs,
        "metrics": met,
        "cross_checks": cc,
    }
    if tls_block is not None:
        record["tls"] = tls_block
    if quic_block is not None:
        record["quic"] = quic_block
    if link is not None:
        record["link"] = link
    return record


def hev3_netlog_state(hev3: bool, netlog: dict | None) -> dict:
    """The HappyEyeballsV3 state as the run's NetLog shows it (Client log), checked against the setting.

    Observed (Client log), not a statement about Chromium's internals: in the pilot of 6 Dec 2026 the five
    chromium@hev3 NetLogs had 76-112 HTTP_STREAM_POOL_* events each and the five plain chromium NetLogs
    none; none of the 908 earlier Chromium NetLogs under data/generated/logs has any. Present with hev3 and
    absent without is consistent; anything else, or no readable NetLog, is a cross-check conflict."""
    if not netlog or netlog.get("event_counts") is None:
        return {"http_stream_pool_events": None, "expected": "present" if hev3 else "absent", "consistent": False,
                "note": "no readable NetLog: the HappyEyeballsV3 state is not confirmed"}
    n = sum(v for k, v in netlog["event_counts"].items() if k.startswith("HTTP_STREAM_POOL"))
    ok = n > 0 if hev3 else n == 0
    return {"http_stream_pool_events": n, "expected": "present" if hev3 else "absent", "consistent": ok,
            "note": None if ok else (f"{'chromium@hev3' if hev3 else 'plain chromium'}: {n} HTTP_STREAM_POOL_* "
                                     f"events in the NetLog, expected {'some' if hev3 else 'none'}")}


def quic_client_settings(spec, report: dict) -> dict:
    """quic.client_settings: what the runner asked Chromium for, and what its NetLog recorded (client log)."""
    q = report.get("quic") or {}
    netlog = q.get("netlog") or {}
    hev3 = getattr(spec, "hev3", False)
    return {
        "forced_origin": client_chromium.QUIC_ORIGIN, "switch": client_chromium.FORCE_QUIC_SWITCH,
        "enable_features_switch": client_chromium.enable_switch(hev3),
        "happy_eyeballs_v3": ("enabled (HappyEyeballsV3 in the one merged --enable-features switch)" if hev3
                              else "default (not set by the runner)"),
        "happy_eyeballs_v3_netlog": hev3_netlog_state(hev3, netlog),
        "playwright_args_removed": q.get("playwright_args_removed"),
        "playwright_injected_args": q.get("playwright_injected_args"),
        "nav_timeout_ms": client_chromium.NAV_TIMEOUT_QUIC_MS,
        "netlog_command_line": netlog.get("command_line"),
        "netlog_active_field_trials": netlog.get("active_field_trials"),
        "source": ("Client log (the run's NetLog) for happy_eyeballs_v3_netlog, playwright_injected_args and the "
                   "netlog_* values; the rest is runner configuration"),
    }


# --- execution ------------------------------------------------------------------------------

@dataclass
class Ctx:
    user: str
    uid: int
    gid: int
    lab: dict
    session_id: str
    env: dict
    env_removed: list[str]
    created: list[Path] = field(default_factory=list)  # files/dirs to chown at the end
    say: Callable[[str], None] = field(default=lambda msg: None)  # step-by-step progress (--demo only)
    scheme: str = "http"
    tls_context: dict | None = None   # https: the record's tls.trust and tls.server_config
    link: str = "veth"                # the lab link the session runs over (wifi_lab.LINK_CHOICES values)
    link_static: dict | None = None   # wifi-hwsim / wifi-real: the state script's static, read once per session
    link_excess: dict | None = None   # wifi-real: the session's characterised excess E per family (ms)
    quic_context: dict | None = None  # quic: quic_lab.server_block and the lab server addresses
    quic_config: Path | None = None   # quic: the rendered Caddy config
    qlog_dir: Path | None = None      # quic pilot with --qlog: where the server writes qlog files
    seen_dcids: set = field(default_factory=set)  # quic: original DCIDs of this session's earlier runs

    def chown(self, path: Path) -> None:
        try:
            os.chown(path, self.uid, self.gid)
        except FileNotFoundError:
            pass


class RunLog:
    def __init__(self, path: Path):
        self.path = path
        self.f = path.open("x", encoding="utf-8")

    def write(self, text: str) -> None:
        self.f.write(text if text.endswith("\n") else text + "\n")
        self.f.flush()

    def close(self) -> None:
        self.f.close()


def sh(ctx: Ctx, argv: list[str], log: RunLog | None, check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess:
    """Run a command with the clean environment; log command, exit code and output."""
    t = time.time_ns()
    proc = subprocess.run(argv, capture_output=True, text=True, env=ctx.env, timeout=timeout)
    if log:
        log.write(f"[{t}] + {shlex.join(argv)}  (exit {proc.returncode})")
        for stream in (proc.stdout, proc.stderr):
            if stream.strip():
                log.write("".join(f"    {line}\n" for line in stream.splitlines()))
    if check and proc.returncode != 0:
        raise OrchestratorError(f"command failed (exit {proc.returncode}): {shlex.join(argv)}\n{proc.stdout}{proc.stderr}")
    return proc


def run_client(argv: list[str], env: dict, timeout_s: float) -> tuple[subprocess.CompletedProcess, int | None]:
    """Like subprocess.run(capture_output=True, text=True), plus the kernel's peak RSS for the child.

    The child is reaped with os.wait4, which returns its resource usage; ru_maxrss (KiB on Linux) is
    the peak resident memory of the largest single process among the child and its reaped
    descendants. Nothing polls the process while it runs, so the timed connection is not disturbed.

    env must come from child_env(): if any of STRIPPED_VARS is in it, nothing is started and
    OrchestratorError is raised, which stops the session.
    """
    leaked = [k for k in STRIPPED_VARS if k in env]
    if leaked:
        raise OrchestratorError(f"run_client: {', '.join(leaked)} in the client environment; "
                                "build it with child_env()")
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    out: list[str] = []
    err: list[str] = []
    readers = [threading.Thread(target=lambda f, buf: buf.append(f.read()), args=(stream, buf), daemon=True)
               for stream, buf in ((proc.stdout, out), (proc.stderr, err))]
    for t in readers:
        t.start()
    timed_out = threading.Event()

    def kill() -> None:
        timed_out.set()
        proc.kill()
    timer = threading.Timer(timeout_s, kill)
    timer.start()
    try:
        _, status, usage = os.wait4(proc.pid, 0)
    finally:
        timer.cancel()
    proc.returncode = os.waitstatus_to_exitcode(status)  # reaped here: Popen must not wait again
    for t in readers:
        t.join()
    proc.stdout.close()
    proc.stderr.close()
    stdout, stderr = "".join(out), "".join(err)
    if timed_out.is_set():
        raise subprocess.TimeoutExpired(argv, timeout_s, stdout, stderr)
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr), int(usage.ru_maxrss)


def profile_block(wall_time_s: float, pcap_bytes: int, peak_rss_kib: int | None) -> dict:
    return {"wall_time_s": round(wall_time_s, 3), "wall_time_scope": WALL_TIME_SCOPE,
            "pcap_bytes": pcap_bytes, "client_peak_rss_kib": peak_rss_kib, "client_peak_rss_scope": RSS_SCOPE}


def setup_value(record: dict) -> float | None:
    f = record["metrics"]["tcp_setup_time_ms"]
    return f["value"] if f["status"] == "computed" else None


def winner_value(record: dict) -> str | None:
    f = record["packet_observations"]["winning_family"]
    return f["value"] if f["status"] == "computed" else None


def adaptive_settings(adaptive: tuple) -> tuple[int, int, float, float | None]:
    """(min, max, ci_width_ms, win_ci_width): a 3-tuple means no win-fraction criterion."""
    lo, hi, w, *rest = adaptive
    return lo, hi, w, (rest[0] if rest else None)


def adaptive_block(previous: list[float | None], record: dict, min_reps: int, max_reps: int,
                   ci_width_ms: float, win_ci_width: float | None = None,
                   previous_winners: list[str | None] | None = None) -> dict:
    """The stopping rule's state after this run (this run's setup time added to the earlier ones).

    With previous_winners (the orchestrator always passes them) the state also carries the IPv6
    win fraction and its Wilson interval; win_ci_width makes that interval part of the rule."""
    winners = None if previous_winners is None else [*previous_winners, winner_value(record)]
    block = {"min_reps": min_reps, "max_reps": max_reps, "ci_width_ms": ci_width_ms}
    if win_ci_width is not None:
        block["win_ci_width"] = win_ci_width
    block["metric"] = "tcp_setup_time_ms"
    if winners is not None:   # 0.5 sessions: runs without a setup time stay in the median (ranked highest)
        block["failed_runs"] = FAILED_RANKED
    block["after_this_run"] = adaptive_decision([*previous, setup_value(record)], min_reps, max_reps, ci_width_ms,
                                                winners=winners, win_ci_width=win_ci_width,
                                                failed_runs=block.get("failed_runs", FAILED_EXCLUDED))
    return block


def win_note(state: dict, win_ci_width: float | None) -> str | None:
    """Say so when the stop leaves the win fraction poorly determined (never stop quietly on it)."""
    win = state.get("win")
    if not win or not win["ci"]:
        return None
    width = win["ci"]["width"]
    if win_ci_width is None and 0 < win["wins"] < win["n"]:
        return (f"NOTE: the rule decided on the median CI alone; the IPv6 win fraction is not determined by it "
                f"(95% CI width {width})")
    if win_ci_width is not None and width > win_ci_width:
        return (f"NOTE: stopped at the maximum with the IPv6 win fraction's 95% CI {width} wide, above the "
                f"requested {win_ci_width}: the fraction is still poorly determined")
    return None


def adaptive_summary_line(sid: str, state: dict, win_ci_width: float | None = None) -> str:
    ci = state["ci"]
    if ci and ci.get("unbounded"):
        ci_txt = f"CI [{ci['lo']}, {ci['hi']}] unbounded (reaches runs with no setup time)"
    else:
        ci_txt = f"CI [{ci['lo']}, {ci['hi']}] width {ci['width']} ms" if ci else "no CI"
    n_missing = state["n_runs"] - state["n_values"]
    median_txt = ("above every observed setup time" if state["median_ms"] is None and n_missing
                  else f"{state['median_ms']} ms")
    line = (f"ADAPTIVE {sid}: stopped after {state['n_runs']} run(s), reason {state['reason']}; "
            f"median {median_txt}, {ci_txt} ({state['n_values']} setup times"
            + (f", {n_missing} run(s) without one, {'ranked highest' if state.get('failed_runs') else 'excluded'}"
               if n_missing else "") + ")")
    win = state.get("win")
    if win:
        wci = win["ci"]
        oc = win.get("outcomes", {})
        line += (f"; IPv6 won {win['wins']}/{win['n']}"
                 + (f", 95% CI [{wci['lo']}, {wci['hi']}] width {wci['width']}" if wci else "")
                 + (f"; IPv4 won {oc['v4']['n']}, no winner {oc['none']['n']}" if oc else ""))
        if oc and oc["none"]["n"]:
            line += f"\n  CAVEAT: {FAILURE_RATE_CAVEAT}"
    note = win_note(state, win_ci_width)
    return line + (f"\n  {note}" if note else "")


def check_environment(dry_run: bool) -> tuple[str, int, int]:
    leaked = [k for k in STRIPPED_VARS if k in os.environ]
    if leaked and not dry_run:
        raise OrchestratorError(f"{', '.join(leaked)} set in the environment: run with plain sudo, never sudo -E")
    if dry_run:
        user = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    else:
        if os.geteuid() != 0:
            raise OrchestratorError("run with sudo (it changes lab qdiscs and captures packets)")
        user = os.environ.get("SUDO_USER", "")
        if not user or user == "root":
            raise OrchestratorError("SUDO_USER is not set: start this with sudo from your normal account")
    pw = pwd.getpwnam(user)
    return user, pw.pw_uid, pw.pw_gid


def git_commit() -> str:
    try:
        rev = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, check=True).stdout.strip()
        return rev + ("-dirty" if dirty else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


class Services:
    """DNS server and nginx inside hl-server, as the user, in their own process groups."""

    def __init__(self, ctx: Ctx, nginx_prefix: Path, lab_logs: Path):
        self.ctx, self.prefix, self.logs = ctx, nginx_prefix, lab_logs
        self.dns: subprocess.Popen | None = None
        self.nginx: subprocess.Popen | None = None
        self.dns_delays: dict | None = None

    def ensure_dns(self, delays: dict[str, int], log: RunLog) -> None:
        if self.dns is not None and self.dns.poll() is None and self.dns_delays == delays:
            return
        self._stop(self.dns)
        path = self.logs / f"{self.ctx.session_id}_dns.log"
        out = path.open("a", encoding="utf-8")
        self.ctx.created.append(path)
        argv = cmd_dns(self.ctx.lab, self.ctx.user, delays)
        log.write(f"+ {shlex.join(argv)} > {path}")
        self.dns = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT, env=self.ctx.env,
                                    start_new_session=True)
        self.dns_delays = dict(delays)
        _wait_for(lambda: '"event": "listening"' in path.read_text(encoding="utf-8"), 5,
                  f"DNS server did not start (see {path})", self.dns)

    def ensure_server(self, log: RunLog) -> None:
        """nginx for http and https; Caddy (HTTP/3 only) for quic."""
        if self.ctx.scheme == QUIC_SCHEME:
            self.ensure_caddy(log)
        else:
            self.ensure_nginx(log)

    def ensure_caddy(self, log: RunLog) -> None:
        if self.nginx is not None and self.nginx.poll() is None:
            return
        argv = cmd_caddy(self.ctx.lab, self.ctx.user, self.ctx.quic_config, self.ctx.qlog_dir)
        path = self.logs / f"{self.ctx.session_id}_caddy_stdout.log"
        out = path.open("a", encoding="utf-8")
        self.ctx.created.append(path)
        log.write(f"+ {shlex.join(argv)} > {path}")
        self.nginx = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT, env=self.ctx.env,
                                      start_new_session=True)
        lab = self.ctx.lab

        def listening() -> bool:
            ss = subprocess.run(["ip", "netns", "exec", lab["NS_SERVER"], "ss", "-Hlun"],
                                capture_output=True, text=True, env=self.ctx.env).stdout
            return quic_lab.udp_listening(ss, (lab["V4_ADDR_S"], lab["V6_ADDR_S"]))
        _wait_for(listening, 10, f"Caddy did not start (see {path})", self.nginx)
        tcp = subprocess.run(["ip", "netns", "exec", lab["NS_SERVER"], "ss", "-Hltn"],
                             capture_output=True, text=True, env=self.ctx.env).stdout
        if any(f":{p} " in line for line in tcp.splitlines() for p in (80, 443)):
            raise OrchestratorError(f"a TCP listener on port 80 or 443 in hl-server during a QUIC session: {tcp!r}")

    def ensure_nginx(self, log: RunLog) -> None:
        if self.nginx is not None and self.nginx.poll() is None:
            return
        argv = cmd_nginx(self.ctx.lab, self.ctx.user, self.prefix, nginx_conf_for(self.ctx.scheme, self.prefix))
        port = server_port(self.ctx.scheme)
        log.write(f"+ {shlex.join(argv)}")
        self.nginx = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      env=self.ctx.env, start_new_session=True)
        lab = self.ctx.lab

        def listening() -> bool:
            out = subprocess.run(["ip", "netns", "exec", lab["NS_SERVER"], "ss", "-Hltn"],
                                 capture_output=True, text=True, env=self.ctx.env).stdout
            return f"{lab['V4_ADDR_S']}:{port}" in out and f"[{lab['V6_ADDR_S']}]:{port}" in out
        _wait_for(listening, 5, f"nginx did not start (see {self.prefix / 'logs' / 'error.log'})", self.nginx)

    @staticmethod
    def _stop(proc: subprocess.Popen | None) -> None:
        if proc is None or proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=5)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def stop(self) -> None:
        self._stop(self.nginx)
        self._stop(self.dns)


def _wait_for(cond, timeout_s: float, message: str, proc: subprocess.Popen | None = None) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise OrchestratorError(f"{message} (process exited {proc.returncode})")
        try:
            if cond():
                return
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    raise OrchestratorError(message)


def start_capture(ctx: Ctx, pcap: Path, log: RunLog, argv: list[str] | None = None) -> subprocess.Popen:
    """argv: the tcpdump command, by default the client-side capture of every run (cmd_tcpdump)."""
    argv = argv or cmd_tcpdump(ctx.lab["NS_CLIENT"], pcap, ctx.user)
    log.write(f"+ {shlex.join(argv)}")
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=ctx.env)
    deadline = time.monotonic() + 5
    seen = ""
    while time.monotonic() < deadline:
        ready, _, _ = select.select([proc.stderr], [], [], 0.2)
        if ready:
            line = proc.stderr.readline()
            seen += line
            if "listening on" in line:
                log.write(f"    {line.strip()}")
                return proc
        if proc.poll() is not None:
            break
    proc.kill()
    raise OrchestratorError(f"tcpdump did not start: {seen.strip()}")


def stop_capture(proc: subprocess.Popen, log: RunLog) -> str:
    proc.send_signal(signal.SIGINT)  # ip netns exec execs tcpdump, so this pid is tcpdump
    try:
        _, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate()
    log.write("".join(f"    {line}\n" for line in (err or "").splitlines()) or "    (tcpdump: no summary)")
    return err or ""


def provisional_winner(pcap: Path) -> str | None:
    """The family of the one attempt with client 1-RTT packets in the capture so far, or None (none, more
    than one, or a capture that cannot be read yet). Only used to choose the RTT for the tail wait."""
    try:
        from analysis.quic_packets import analyse as quic_analyse
        fams = {a.family for a in quic_analyse(parse(pcap).other_udp).attempts if a.first_client_1rtt_ns is not None}
    except Exception:  # noqa: BLE001 (a capture still being written may end mid-record)
        return None
    return fams.pop() if len(fams) == 1 else None


def tail_rtt(winner: str | None, pre_rtt: dict) -> tuple[str | None, float | None, str]:
    """(family, RTT in ms, why) for the quiet-link tail wait: the winning family's pre-run ping median, else
    the largest measured one (a blackholed family has none), else nothing."""
    def rtt(fam):
        try:
            return float((pre_rtt.get(fam) or {})["median_ms"])
        except (KeyError, TypeError, ValueError):
            return None
    if winner and rtt(winner) is not None:
        return winner, rtt(winner), "winning family"
    known = sorted(((rtt(f), f) for f in ("v4", "v6") if rtt(f) is not None), reverse=True)
    if known:
        return known[0][1], known[0][0], "no winner in the capture yet: largest measured RTT"
    return None, None, "no RTT measured: the minimum wait only"


def quiet_tail(size_of, now, sleep, *, min_s: float, quiet_s: float, cap_s: float,
               poll_s: float = TAIL_POLL_S) -> dict:
    """Wait from now until the capture file has not grown for quiet_s, but at least min_s and at most cap_s.
    size_of, now and sleep are injected so the rule can be tested without a capture."""
    t0 = now()
    last_size, last_change = size_of(), t0
    while True:
        t = now()
        size = size_of()
        if size != last_size:
            last_size, last_change = size, t
        elapsed, quiet = t - t0, t - last_change
        if elapsed >= cap_s or (elapsed >= min_s and quiet >= quiet_s):
            return {"ended_by": "quiet" if quiet >= quiet_s and elapsed >= min_s else "cap",
                    "waited_s": round(elapsed, 3), "quiet_at_stop_s": round(quiet, 3)}
        sleep(poll_s)


def quic_tail_wait(pcap: Path, pre_rtt: dict, log: RunLog) -> dict:
    """The quiet-link tail wait of a QUIC run; returns the record's quic.capture_stop block."""
    fam, rtt_ms, why = tail_rtt(provisional_winner(pcap), pre_rtt)
    quiet_s = QUIC_TAIL_QUIET_RTTS * rtt_ms / 1000 if rtt_ms is not None else 0.0
    res = quiet_tail(lambda: pcap.stat().st_size if pcap.exists() else 0, time.monotonic, time.sleep,
                     min_s=TAIL_WAIT_S, quiet_s=quiet_s, cap_s=QUIC_TAIL_CAP_S)
    block = {"rule": QUIC_TAIL_RULE, "min_s": TAIL_WAIT_S, "cap_s": QUIC_TAIL_CAP_S,
             "quiet_rtts": QUIC_TAIL_QUIET_RTTS, "rtt_family": fam, "rtt_ms": rtt_ms, "rtt_basis": why,
             "quiet_s": round(quiet_s, 3), **res}
    log.write(f"    tail wait: {json.dumps(block)}")
    return block


def restore_baseline(ctx: Ctx, base_delay: int, log: RunLog | None) -> None:
    for fam in ("v4", "v6"):
        sh(ctx, cmd_netem(fam, base_delay, 0), log)


def rtt_said(pre_rtt: dict, targets: dict) -> str:
    """One line for the audience: what the pre-run ping check measured on each link (packet-level: ICMP)."""
    parts = []
    for fam in ("v4", "v6"):
        r = pre_rtt.get(fam) or {}
        if targets.get(fam) == "blackhole":
            parts.append(f"IPv{fam[1]} blackhole ({r.get('loss_pct', '?')}% loss, {r.get('errors', '?')} ICMP errors)")
        else:
            parts.append(f"IPv{fam[1]} {r.get('median_ms', '?')} ms")
    return "measured RTT: " + ", ".join(parts)


def run_one(ctx: Ctx, client: str, sid: str, sc: dict, rep: int, base: dict, client_version: str,
            client_info: dict, environment: dict, dirs: dict[str, Path], t0: float | None = None,
            annotate=None) -> dict:
    """One measurement. t0 (time.monotonic()) is when the run started, for the profile's wall time;
    annotate(record) may add blocks (e.g. adaptive) before the record is validated and written."""
    t0 = time.monotonic() if t0 is None else t0
    spec = get_client(client, ctx.scheme)
    run_start = datetime.now(timezone.utc)
    run_id = make_run_id(run_start, sid, rep, client)
    record_path = dirs["runs"] / f"{run_id}.json"
    while record_path.exists():  # two runs in the same second: wait for a fresh ID
        time.sleep(1)
        run_start = datetime.now(timezone.utc)
        run_id = make_run_id(run_start, sid, rep, client)
        record_path = dirs["runs"] / f"{run_id}.json"
    pcap = dirs["captures"] / f"{run_id}.pcap"
    log_path = dirs["logs"] / f"{run_id}.log"
    netlog = spec.netlog_path(dirs["logs"], run_id)
    log = RunLog(log_path)
    ctx.created += [log_path, pcap] + ([netlog] if netlog else [])
    log.write(f"run_id: {run_id}\nscenario: {sid} {json.dumps(sc)}\nsession: {ctx.session_id}")
    nominal = verify_targets(sc)
    v4_t, v6_t = link_targets(ctx.link, nominal, ctx.link_excess)
    base_nominal = (base["rtt_ms"], base["rtt_ms"])
    state_cmd = link_state_cmd(ctx.link)
    capture = None
    applied = False
    try:
        # 1-2. apply scenario, verify against its targets
        applied = True
        ctx.say(f"applying {sid} ({sc['label']}) with netem on the server side of the links")
        sh(ctx, netem_for("v4", sc["v4"]), log)
        sh(ctx, netem_for("v6", sc["v6"]), log)
        ctx.say(f"verifying {sid} with real pings (targets: IPv4 {v4_t}, IPv6 {v6_t})")
        quic = ctx.scheme == QUIC_SCHEME
        pre = sh(ctx, link_verify_cmd(ctx.link, (v4_t, v6_t), nominal, quic), log, check=False)
        pre_ok, pre_rtt = pre.returncode == 0, parse_verify_rtt(pre.stdout)
        pre_quic = parse_verify_quic(pre.stdout) if quic else None
        if quic and (problem := quic_probe_problem(pre_quic)):
            log.write(f"    {problem}")
            pre_ok = False
        ctx.say(f"{'PASS' if pre_ok else 'FAIL'} {rtt_said(pre_rtt, {'v4': v4_t, 'v6': v6_t})}")
        if not pre_ok:
            raise OrchestratorError(f"pre-run verify failed for {run_id}; see {log_path}")

        # 3. capture (record the interface map: -i any pcaps store interface numbers only)
        ifmap = parse_ifindex_map(sh(ctx, ["ip", "-n", ctx.lab["NS_CLIENT"], "-o", "link", "show"], log).stdout)
        wifi_pre = sh(ctx, state_cmd, log).stdout if state_cmd else None
        capture = start_capture(ctx, pcap, log)
        capture_start_ns = time.time_ns()
        ctx.say(f"tcpdump capturing in hl-client: {pcap.relative_to(REPO)}")

        # 4. client
        argv = spec.argv(netlog)
        full = in_ns_as_user(ctx.lab["NS_CLIENT"], ctx.user, argv)
        log.write(f"+ {shlex.join(full)}")
        ctx.say(f"running {client} in hl-client against {spec.url} (time limit {spec.timeout_s} s)")
        client_start_ns = time.time_ns()
        proc, peak_rss_kib = run_client(full, ctx.env, spec.timeout_s)
        client_end_ns = time.time_ns()
        ctx.say(f"{client} exited {proc.returncode} after {(client_end_ns - client_start_ns) / 1e9:.2f} s")
        log.write(f"    exit {proc.returncode} stdout {proc.stdout!r} stderr {proc.stderr!r}")
        log.write(f"    client_start_epoch_ns {client_start_ns} client_end_epoch_ns {client_end_ns}")

        # 5. stop capture (QUIC: after a quiet link, see QUIC_TAIL_RULE; otherwise the fixed tail wait)
        if quic:
            capture_stop = quic_tail_wait(pcap, pre_rtt, log)
        else:
            time.sleep(TAIL_WAIT_S)
        tcpdump_err = stop_capture(capture, log)
        capture = None
        capture_end_ns = time.time_ns()
        cs = parse_tcpdump_stats(tcpdump_err)
        ctx.say(f"capture stopped: {cs.get('captured', '?')} packets captured, {cs.get('dropped', '?')} dropped by kernel")
        wifi_post = sh(ctx, state_cmd, log).stdout if state_cmd else None

        # 6-7. restore baseline, verify baseline
        ctx.say(f"restoring the baseline ({base['rtt_ms']} ms RTT on both links) and verifying it")
        restore_baseline(ctx, base["delay_ms_each_way"], log)
        applied = False
        post = sh(ctx, link_verify_cmd(ctx.link, link_targets(ctx.link, base_nominal, ctx.link_excess), base_nominal,
                                       quic), log, check=False)
        post_ok = post.returncode == 0
        if quic and (problem := quic_probe_problem(parse_verify_quic(post.stdout))):
            log.write(f"    {problem}")
            post_ok = False
        post_rtt = parse_verify_rtt(post.stdout)
        ctx.say(f"{'PASS' if post_ok else 'FAIL'} baseline {rtt_said(post_rtt, {})}")
    except BaseException:
        if capture is not None:
            stop_capture(capture, log)
        if applied:
            try:
                restore_baseline(ctx, base["delay_ms_each_way"], log)
                log.write("restored baseline after error")
            except Exception as exc:  # noqa: BLE001
                log.write(f"RESTORE FAILED: {exc}")
        log.close()
        for p in (log_path, pcap, netlog):
            if p:
                ctx.chown(p)
        raise

    # 8. parse the capture for this run's window only, write the record
    ctx.say("parsing the capture and writing the run record")
    timeline = parse(pcap, (client_start_ns, capture_end_ns))
    sha = hashlib.sha256(pcap.read_bytes()).hexdigest()
    env = dict(environment, capture_interfaces=ifmap)
    record = build_record(
        run_id=run_id, scenario_id=sid, sc=sc, repetition=rep, run_start=run_start,
        client_version=client_version, argv=argv, user=ctx.user, environment=env,
        client=client, client_info=client_info,
        client_start_ns=client_start_ns, client_end_ns=client_end_ns,
        capture_start_ns=capture_start_ns, capture_end_ns=capture_end_ns,
        returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
        pre_rtt=pre_rtt, pre_ok=pre_ok, post_ok=post_ok,
        pcap_rel=str(pcap.relative_to(REPO)), pcap_sha256=sha, log_rel=str(log_path.relative_to(REPO)),
        timeline=timeline, capture_stats=parse_tcpdump_stats(tcpdump_err),
        scheme=ctx.scheme, tls_context=ctx.tls_context,
        link=(wifi_lab.link_block(ctx.link_static or {}, wifi_pre, wifi_post) if ctx.link == wifi_lab.WIFI
              else wifi_real_lab.link_block(ctx.link_static or {}, ctx.link_excess or {}, wifi_pre, wifi_post)
              if ctx.link == wifi_lab.WIFI_REAL else None),
        targets=(v4_t, v6_t),
        quic_context=ctx.quic_context, pre_quic=pre_quic, seen_dcids=ctx.seen_dcids if quic else None)
    if quic:
        record["quic"]["capture_stop"] = capture_stop
        for a in (record["quic"]["attempts_detail"].get("value") or []):
            ctx.seen_dcids.add(a["original_dcid"])
    if netlog is not None:
        record["outcome"]["client_report"]["netlog_path"] = (
            str(netlog.relative_to(REPO)) if netlog.exists() else None)
    record["profile"] = profile_block(time.monotonic() - t0, pcap.stat().st_size, peak_rss_kib)
    if annotate is not None:
        annotate(record)
    problems = validate(record)
    if problems:
        log.write("RECORD INVALID:\n  " + "\n  ".join(problems))
        log.close()
        raise OrchestratorError(f"record for {run_id} failed validation; see {log_path}")
    with record_path.open("x", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
        f.write("\n")
    log.write(f"record: {record_path.relative_to(REPO)}  cross_checks: {record['cross_checks']['status']}")
    log.close()
    for p in (record_path, log_path, pcap, netlog):
        if p:
            ctx.chown(p)
    if not post_ok:
        raise OrchestratorError(f"post-restore verify failed after {run_id}; lab may not be at baseline")
    if any(c["field"] == "capture" for c in record["cross_checks"]["conflicts"]):
        raise OrchestratorError(f"capture for {run_id} is incomplete; stopping so later runs are not wasted "
                                f"(record kept with cross_checks=conflict; see {log_path})")
    failed = [p.removeprefix("link check failed: ") for p in link_problems(record)]
    if failed:
        raise OrchestratorError(f"wifi link check(s) failed for {run_id}: {', '.join(failed)}; stopping "
                                f"(record kept; the batch check flags it; see {log_path})")
    return record


def write_adaptive_file(path: Path, entries: list[dict]) -> None:
    """Session-level summary of each adaptive scenario: settings, run IDs, final stopping state."""
    path.write_text(json.dumps({"session": entries[0]["session"], "scenarios": entries}, indent=2) + "\n",
                    encoding="utf-8")


def summary_line(r: dict, wall_s: float | None = None) -> str:
    met, obs = r["metrics"], r["packet_observations"]

    def v(f):
        return f["value"] if f["status"] == "computed" else f["status"]
    secure = f"  secure_ms={v(met[TLS_METRIC])}" if TLS_METRIC in met else ""
    if "quic" in r:
        q = r["quic"]
        return (f"{r['run_id']}  http={r['outcome']['http_status']}  win={v(obs['winning_family'])}  "
                f"quic_setup_ms={v(met[quic_metrics.QUIC_SETUP])}  "
                f"quic_inter_family_ms={v(met[quic_metrics.QUIC_INTER])}  "
                f"failed/abandoned={v(obs['failed_or_abandoned_attempts'])}  retry={q['retry_packets']}  "
                f"error={r['outcome']['error'] if not r['outcome']['success'] else None}  "
                f"cross_checks={r['cross_checks']['status']}" + (f"  wall_s={wall_s:.2f}" if wall_s is not None else ""))
    return (f"{r['run_id']}  http={r['outcome']['http_status']}  win={v(obs['winning_family'])}  "
            f"setup_ms={v(met['tcp_setup_time_ms'])}{secure}  "
            f"inter_family_ms={v(met['inter_family_attempt_delay_ms'])}  "
            f"failed/abandoned={v(obs['failed_or_abandoned_attempts'])}  cross_checks={r['cross_checks']['status']}"
            + (f"  wall_s={wall_s:.2f}" if wall_s is not None else ""))


def dry_run(scenarios: dict, reps: int, user: str, lab: dict, client: str = "curl",
            adaptive: tuple | None = None, demo: bool = False, scheme: str = "http", link: str = "veth") -> None:
    spec = get_client(client, scheme)
    dirs = session_dirs(demo)
    base = scenarios["_baseline"]
    print(f"DRY RUN (nothing is executed). Client {client}"
          + (f", scheme {scheme} ({spec.url})" if scheme != "http" else "") + ". "
          f"Session would run as root and drop to '{user}' for clients and services.")
    if scheme == "https":
        gone = tls_lab.missing()
        print("TLS material: " + ("complete" if not gone else
                                  f"MISSING {', '.join(gone)}: run src/lab/tls.sh setup (as {user}, no sudo)"))
        print(f"session start: {shlex.join(cmd_tls_verify(user))}")
        print(f"session start: render {tls_lab.NGINX_HTTPS_TEMPLATE.relative_to(REPO)} -> "
              f"{(dirs['nginx'] / 'nginx_https.conf').relative_to(REPO)}")
    quic = scheme == QUIC_SCHEME
    if quic:
        print(f"Framing: results are {quic_lab.FRAMING}.")
        gone = tls_lab.missing() + quic_lab.missing()
        print("TLS material and QUIC server: " + ("complete" if not gone else
              f"MISSING {', '.join(gone)}: run src/lab/tls.sh setup and src/lab/quic_server.sh install "
              f"(as {user}, no sudo)"))
        print(f"session start: {shlex.join(cmd_tls_verify(user))}")
        print(f"session start: {shlex.join(cmd_quic_server_verify(user))}")
        print(f"session start: render {quic_lab.TEMPLATE.relative_to(REPO)} -> "
              f"{(dirs['nginx'] / 'caddy_quic.json').relative_to(REPO)}")
    if adaptive:
        lo, hi, w, f = adaptive_settings(adaptive)
        print(f"Adaptive repetitions per scenario: at least {lo}, at most {hi}; stop once the 95% bootstrap CI "
              f"on the median TCP setup time is no wider than {w} ms"
              + (f" and the 95% Wilson CI on the IPv6 win fraction is no wider than {f:g}." if f else "."))
        reps = hi
    real = link == wifi_lab.WIFI_REAL
    if link == wifi_lab.WIFI:
        print(f"Lab link: {link} ({wifi_lab.LINK_LABEL}); records are schema {LINK_SCHEMA_VERSION} with a link block.")
        print(f"session start: {shlex.join(wifi_lab.cmd_link_probe(lab['NS_SERVER'], lab['WIFI_IF_S']))}  "
              "(the wifi lab must be up)")
        print(f"session start: {shlex.join(wifi_lab.cmd_state(static=True))}")
        print(f"session start: {shlex.join(wifi_lab.cmd_isoref('<session_id>'))}  "
              "(C0 reference for the isolation check)")
    if real:
        print(f"Lab link: {link} ({wifi_real_lab.LINK_LABEL}); records are schema {LINK_REAL_SCHEMA_VERSION} with a "
              "link block. Not lab data: never certified like it.")
        print(f"session start: {shlex.join(wifi_real_lab.cmd_link_probe(lab['NS_SERVER'], lab['WIFIR_IF_S']))}  "
              "(the wifi-real testbed must be up)")
        print(f"session start: kernel must be {wifi_real_lab.KERNEL} (running: {platform.release()})")
        print(f"session start: {shlex.join(wifi_real_lab.cmd_state(static=True))}")
        print(f"session start: {shlex.join(wifi_real_lab.cmd_char('<session_id>'))}  "
              "(characterisation: the session stops unless the rule passes; E per family)")
        print(f"session start: {shlex.join(wifi_real_lab.cmd_isoref('<session_id>'))}  "
              "(C0 reference for the isolation check, targets 20 + E)")
        print("verify targets below are nominal + E, shown as <nominal>+E; netem is never compensated")
    state = link_state_cmd(link)
    def vcmd(targets: tuple) -> list[str]:
        if real:
            return wifi_real_lab.cmd_verify(tuple(t if t == "blackhole" else f"{t}+E" for t in targets), targets,
                                            lambda t: str(t))
        return cmd_verify(*targets, quic)
    print(f"session start: {shlex.join(in_ns_as_user(lab['NS_CLIENT'], user, spec.version_argv()))}")
    print(f"session start: {shlex.join(cmd_dns(lab, user, {}))}")
    if quic:
        print(f"session start: {shlex.join(cmd_caddy(lab, user, dirs['nginx'] / 'caddy_quic.json'))}")
    else:
        print(f"session start: {shlex.join(cmd_nginx(lab, user, dirs['nginx'], nginx_conf_for(scheme, dirs['nginx'])))}")
    if demo:
        print(f"demo session: ID {new_session_id(datetime.now(timezone.utc), True)}, "
              f"everything under {DEMO_ROOT.relative_to(REPO)}/")
    for sid, sc in scenarios.items():
        if sid.startswith("_"):
            continue
        rid = make_run_id(datetime.now(timezone.utc), sid, 1, client)
        pcap = dirs["captures"] / f"{rid}.pcap"
        print(f"\n# {sid} ({sc['label']}), repetition 1 of {'up to ' if adaptive else ''}{reps}, run_id like {rid}")
        steps = [
            ("dns", cmd_dns(lab, user, sc["dns"]["delay_ms"])),
            ("apply", netem_for("v4", sc["v4"])),
            ("apply", netem_for("v6", sc["v6"])),
            ("verify", vcmd(verify_targets(sc))),
            ("ifmap", ["ip", "-n", lab["NS_CLIENT"], "-o", "link", "show"]),
            *([("linkstat", state)] if state else []),
            ("capture", cmd_tcpdump(lab["NS_CLIENT"], pcap, user)),
            ("client", in_ns_as_user(lab["NS_CLIENT"], user,
                                     spec.argv(spec.netlog_path(dirs["logs"], rid)))),
            *([("tail", ["<wait>", QUIC_TAIL_RULE])] if quic else []),
            ("stop", ["kill", "-INT", "<tcpdump pid>"]),
            *([("linkstat", state)] if state else []),
            ("restore", cmd_netem("v4", base["delay_ms_each_way"], 0)),
            ("restore", cmd_netem("v6", base["delay_ms_each_way"], 0)),
            ("verify", vcmd((base["rtt_ms"], base["rtt_ms"]))),
        ]
        for label, argv in steps:
            print(f"  {label:8} {shlex.join(argv)}")
        print(f"  {'parse':8} window [client start, capture end] of {pcap.relative_to(REPO)}")
        print(f"  {'record':8} {(dirs['runs'] / f'{rid}.json').relative_to(REPO)} (validated), chown {user}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--client", default="curl",
                   help="curl, chromium, or a curl variant curl@he<N> (--happy-eyeballs-timeout-ms N)")
    p.add_argument("--scenario", nargs="+", required=True, choices=ALL_SUPPORTED)
    p.add_argument("--reps", type=int, default=None, help="fixed number of repetitions (default 1)")
    p.add_argument("--reps-adaptive", type=int, nargs=2, metavar=("MIN", "MAX"),
                   help="adaptive repetitions per scenario: at least MIN, at most MAX (needs --ci-width-ms)")
    p.add_argument("--ci-width-ms", type=float,
                   help="stop once the 95%% bootstrap CI on the median TCP setup time is no wider than this")
    p.add_argument("--win-ci-width", type=float,
                   help="with --reps-adaptive: also require the 95%% Wilson CI on the fraction of runs IPv6 won "
                        "to be no wider than this (0-1)")
    p.add_argument("--first-rep", type=int, default=1,
                   help="number of the first repetition (to complete a batch that stopped early)")
    p.add_argument("--dry-run", action="store_true", help="print the commands, execute nothing (no sudo needed)")
    p.add_argument("--scheme", choices=SCHEMES + (QUIC_SCHEME,), default="http",
                   help="http (default, the plain-HTTP session as always), https (TLS 1.3 on port 443; "
                        "needs src/lab/tls.sh setup) or quic (Chromium only, HTTP/3 with QUIC forced by a test "
                        "flag; also needs src/lab/quic_server.sh install)")
    p.add_argument("--pilot", action="store_true",
                   help="mark the records as pilot runs (environment.purpose); no dataset uses them")
    p.add_argument("--qlog", action="store_true", help="with --scheme quic --pilot: the server also writes qlog files")
    p.add_argument("--link", choices=tuple(wifi_lab.LINK_CHOICES), default="veth",
                   help="veth (default, the lab as always), wifi (the wifi-hwsim variant: sudo src/lab/setup.sh "
                        "--link wifi first) or wifi-real (two real radios: sudo src/lab/wifi_real_setup.sh first; "
                        f"kernel {wifi_real_lab.KERNEL} only). wifi and wifi-real are plain HTTP only")
    p.add_argument("--demo", action="store_true",
                   help="live demo: one scenario, one repetition, progress on stdout, written under data/demo/ "
                        "with a demo- session ID that no dataset can list")
    args = p.parse_args(argv)
    try:
        parse_client(args.client)
    except InvalidName as exc:
        p.error(str(exc))
    adaptive = None
    if args.reps_adaptive:
        lo, hi = args.reps_adaptive
        if args.reps is not None:
            p.error("use either --reps or --reps-adaptive, not both")
        if not 1 <= lo <= hi:
            p.error("--reps-adaptive needs 1 <= MIN <= MAX")
        if args.ci_width_ms is None or args.ci_width_ms <= 0:
            p.error("--reps-adaptive needs a positive --ci-width-ms")
        if args.first_rep != 1:
            p.error("--first-rep cannot be used with --reps-adaptive (an adaptive batch is never resumed; re-run it)")
        if args.win_ci_width is not None and not 0 < args.win_ci_width < 1:
            p.error("--win-ci-width must be between 0 and 1")
        adaptive = ((lo, hi, args.ci_width_ms) if args.win_ci_width is None
                    else (lo, hi, args.ci_width_ms, args.win_ci_width))
    elif args.ci_width_ms is not None or args.win_ci_width is not None:
        p.error("--ci-width-ms and --win-ci-width only apply with --reps-adaptive")
    if args.reps is None:
        args.reps = 1
    if args.reps < 1:
        p.error("--reps must be >= 1")
    if args.first_rep < 1:
        p.error("--first-rep must be >= 1")
    if args.demo and (len(args.scenario) != 1 or args.reps != 1 or adaptive or args.first_rep != 1):
        p.error("--demo runs exactly one scenario once (no --reps above 1, --reps-adaptive or --first-rep)")
    if args.scheme == "https" and parse_client(args.client).variant is not None:
        p.error("--scheme https is for curl and chromium; curl variants are measured over plain HTTP only")
    if args.scheme == "https" and args.link != "veth":
        p.error(f"--link {args.link} is measured over plain HTTP only")
    cn = parse_client(args.client)
    if args.scheme == QUIC_SCHEME:
        if cn.implementation != "chromium":
            p.error("--scheme quic is Chromium only (chromium or chromium@hev3): Ubuntu's curl 8.5.0 has no HTTP/3")
        if args.link != "veth":
            p.error(f"--scheme quic runs on the veth lab only (--link {args.link} is refused)")
        if adaptive:
            p.error("--reps-adaptive is not defined for QUIC runs (its rule reads the TCP setup time)")
        out_of_scope = [s for s in args.scenario if s not in QUIC_SCENARIOS]
        if out_of_scope:
            p.error(f"--scheme quic: scenarios {', '.join(out_of_scope)} are not pre-registered "
                    f"(QUIC scenarios: {', '.join(QUIC_SCENARIOS)})")
    elif cn.implementation == "chromium" and cn.variant is not None:
        p.error(f"{args.client} is measured over QUIC only (--scheme quic)")
    if args.qlog and not (args.pilot and args.scheme == QUIC_SCHEME):
        p.error("--qlog is for QUIC pilot runs only (--scheme quic --pilot)")
    if args.pilot and args.demo:
        p.error("--pilot and --demo are different purposes; use one")
    if args.demo and args.link == "wifi-real":
        p.error("--demo is not for --link wifi-real (scripts/demo.sh drives the veth and wifi-hwsim labs only); "
                "use --pilot --reps 1 for a single run")
    link = wifi_lab.LINK_CHOICES[args.link]

    try:
        user, uid, gid = check_environment(args.dry_run)
        lab = load_lab_env()
        scenarios = load_scenarios(args.scenario, client=args.client)
        if args.dry_run:
            dry_run(scenarios, args.reps, user, lab, args.client, adaptive, demo=args.demo, scheme=args.scheme,
                    link=link)
            if args.pilot:
                print(f"\nenvironment.purpose: {PILOT_PURPOSE}" + ("; server qlog on" if args.qlog else ""))
            return 0
        return run_session(args.scenario, args.reps, scenarios, lab, user, uid, gid, args.client,
                           first_rep=args.first_rep, adaptive=adaptive, demo=args.demo, scheme=args.scheme,
                           link=link, pilot=args.pilot, qlog=args.qlog)
    except OrchestratorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def session_dirs(demo: bool = False) -> dict[str, Path]:
    """Where a session writes. A demo session shares no directory with the measurement tree."""
    if demo:
        return {"runs": DEMO_ROOT / "runs", "logs": DEMO_ROOT / "logs", "lab": DEMO_ROOT / "lab",
                "nginx": DEMO_ROOT / "nginx", "captures": DEMO_ROOT / "captures"}
    gen = REPO / "data" / "generated"
    return {"runs": gen / "runs", "logs": gen / "logs", "lab": gen / "lab",
            "nginx": gen / "nginx", "captures": REPO / "captures"}


def new_session_id(now: datetime, demo: bool = False) -> str:
    return (DEMO_SESSION_PREFIX if demo else "") + now.strftime("%Y%m%dT%H%M%SZ")


def _demo_say(msg: str) -> None:
    """Progress line for the audience. A closed stdout (the terminal reader killed by Ctrl-C) must never stop
    the session's clean-up, which also calls this, so a write error is ignored."""
    try:
        print(f"  [orchestrator] {msg}", flush=True)
    except OSError:
        pass


SETUP_OF_LINK = {"veth": "sudo src/lab/setup.sh", wifi_lab.WIFI: "sudo src/lab/setup.sh --link wifi",
                 wifi_lab.WIFI_REAL: "sudo src/lab/wifi_real_setup.sh"}
TEARDOWN_OF_LINK = {"veth": "sudo src/lab/teardown.sh", wifi_lab.WIFI: "sudo src/lab/teardown.sh",
                    wifi_lab.WIFI_REAL: "sudo src/lab/wifi_real_teardown.sh"}


def lab_link_mismatch(requested: str, wifi_up) -> str | None:
    """Why the session must not start: the lab that is up is not the link that was asked for.
    wifi_up: the link that is up ('veth', 'wifi-hwsim', 'wifi-real'), or a bool for the wifi-hwsim probe alone."""
    actual = wifi_up if isinstance(wifi_up, str) else (wifi_lab.WIFI if wifi_up else "veth")
    if actual == requested:
        return None
    flag = next(k for k, v in wifi_lab.LINK_CHOICES.items() if v == requested)
    return (f"the {actual} lab is up but --link {flag} was asked for: run {TEARDOWN_OF_LINK[actual]}, then "
            f"{SETUP_OF_LINK[requested]}")


def lab_link_up(lab: dict, env: dict) -> str:
    """Which lab link is up, by the interfaces in hl-server (as lib.sh hl_link_type decides)."""
    def has(dev: str) -> bool:
        return subprocess.run(["ip", "-n", lab["NS_SERVER"], "link", "show", "dev", dev], capture_output=True,
                              env=env).returncode == 0
    if has(lab["WIFI_IF_S"]):
        return wifi_lab.WIFI
    if has(lab["WIFIR_IF_S"]):
        return wifi_lab.WIFI_REAL
    return "veth"


def run_session(ids, reps, scenarios, lab, user, uid, gid, client: str = "curl", first_rep: int = 1,
                adaptive: tuple | None = None, demo: bool = False, scheme: str = "http", link: str = "veth",
                pilot: bool = False, qlog: bool = False) -> int:
    if not Path(f"/run/netns/{lab['NS_CLIENT']}").exists():
        raise OrchestratorError(f"lab is not up: run {SETUP_OF_LINK[link]} first")
    problem = lab_link_mismatch(link, lab_link_up(lab, child_env_with_removed()[0]))
    if problem:
        raise OrchestratorError(problem)
    if link == wifi_lab.WIFI_REAL and (problem := wifi_real_lab.kernel_problem(platform.release())):
        raise OrchestratorError(problem)
    if scheme in ("https", QUIC_SCHEME) and tls_lab.missing():
        raise OrchestratorError(f"TLS material missing ({', '.join(tls_lab.missing())}): "
                                f"run src/lab/tls.sh setup as {user} (no sudo) first")
    if scheme == QUIC_SCHEME and quic_lab.missing():
        raise OrchestratorError(f"QUIC server missing ({', '.join(quic_lab.missing())}): "
                                f"run src/lab/quic_server.sh install as {user} (no sudo) first")
    env, removed = child_env_with_removed()
    session_id = new_session_id(datetime.now(timezone.utc), demo)
    ctx = Ctx(user=user, uid=uid, gid=gid, lab=lab, session_id=session_id, env=env, env_removed=removed,
              say=_demo_say if demo else (lambda msg: None), scheme=scheme, link=link)
    dirs = session_dirs(demo)
    if demo:
        DEMO_ROOT.mkdir(parents=True, exist_ok=True)
        ctx.chown(DEMO_ROOT)
    for d in [*dirs.values(), dirs["nginx"] / "logs", dirs["nginx"] / "tmp"]:
        d.mkdir(parents=True, exist_ok=True)
        ctx.chown(d)

    base = scenarios["_baseline"]
    session_log = RunLog(dirs["lab"] / f"{session_id}_session.log")
    ctx.created.append(session_log.path)
    services = Services(ctx, dirs["nginx"], dirs["lab"])
    records = []
    walls: list[float] = []  # whole-run wall time incl. DNS restart, verifies and restore
    adaptive_path = dirs["lab"] / f"{session_id}_adaptive.json"
    adaptive_out: list[dict] = []
    status = 0
    try:
        spec = get_client(client, scheme)
        if scheme == "https":
            sh(ctx, cmd_tls_verify(user), session_log)   # stops the session on any FAIL
            conf, conf_sha = tls_lab.render_nginx_conf(dirs["nginx"])
            ctx.created.append(conf)
            session_log.write(f"rendered {conf.relative_to(REPO)} sha256 {conf_sha}")
            ctx.tls_context = {
                "trust": tls_lab.trust_block(spec.name),
                "server_config": {"template": str(tls_lab.NGINX_HTTPS_TEMPLATE.relative_to(REPO)),
                                  "rendered": str(conf.relative_to(REPO)), "rendered_sha256": conf_sha}}
        if scheme == QUIC_SCHEME:
            sh(ctx, cmd_tls_verify(user), session_log)            # stops the session on any FAIL
            sh(ctx, cmd_quic_server_verify(user), session_log)    # binary, version, quic-go, config
            conf, conf_sha = quic_lab.render_caddy_config(dirs["nginx"])
            ctx.created += [conf, dirs["nginx"] / "logs"]
            ctx.quic_config = conf
            session_log.write(f"rendered {conf.relative_to(REPO)} sha256 {conf_sha}")
            if qlog:
                ctx.qlog_dir = dirs["lab"] / f"{session_id}_qlog"
                ctx.qlog_dir.mkdir(parents=True, exist_ok=True)
                ctx.chown(ctx.qlog_dir)
                ctx.created.append(ctx.qlog_dir)
            ctx.quic_context = {"server": {**quic_lab.server_block(conf_sha),
                                           "rendered": str(conf.relative_to(REPO)),
                                           "qlog": str(ctx.qlog_dir.relative_to(REPO)) if ctx.qlog_dir else None},
                                "server_addrs": (lab["V4_ADDR_S"], lab["V6_ADDR_S"])}
        ctx.say(f"session {session_id}: reading the {client} version inside hl-client")
        out = sh(ctx, in_ns_as_user(lab["NS_CLIENT"], user, spec.version_argv()), session_log,
                 timeout=spec.timeout_s).stdout
        try:
            client_version, client_info = spec.parse_version(out)
        except (ValueError, IndexError) as exc:
            raise OrchestratorError(f"could not read {client} version: {exc}") from exc
        nginx_version = sh(ctx, ["nginx", "-v"], session_log).stderr.strip()
        environment = {
            "kernel": platform.release(), "python": platform.python_version(), "git_commit": git_commit(),
            "session_id": session_id,
            "network": "HappyLab namespaces hl-client/hl-server; impairment server-side only (netem + ifb)",
            "resolver": f"{lab['DNS_ADDR']} (src/dns/hl_dns.py, TTL 0)",
            "gai_conf": "lab default (/etc/netns/hl-client/gai.conf)",
            "server": f"{nginx_version}, src/config/nginx.conf (HTTP/1.1, keep-alive off)",
            "child_env": describe(removed),
        }
        if link == wifi_lab.WIFI:
            ctx.link_static = wifi_lab.parse_static(sh(ctx, wifi_lab.cmd_state(static=True), session_log).stdout)
            problem = wifi_lab.driver_problem(ctx.link_static)
            if problem:
                raise OrchestratorError(problem)
            # the session's own C0 reference for the isolation check (the lab is at the baseline here)
            try:
                ctx.link_static.update(wifi_lab.parse_isoref(
                    sh(ctx, wifi_lab.cmd_isoref(session_id), session_log, timeout=wifi_lab.ISOREF_TIMEOUT_S).stdout))
            except ValueError as exc:
                raise OrchestratorError(str(exc)) from exc
            environment["network"] = ("HappyLab namespaces hl-client/hl-server over one dual-stack 802.11 link "
                                      f"({wifi_lab.LINK_LABEL}); impairment server-side only (per-family netem "
                                      "bands on the AP interface + ifb); DNS on the ctl veth")
        if link == wifi_lab.WIFI_REAL:
            ctx.link_static = wifi_lab.parse_static(
                sh(ctx, wifi_real_lab.cmd_state(static=True), session_log).stdout)
            problem = wifi_real_lab.driver_problem(ctx.link_static)
            if problem:
                raise OrchestratorError(problem)
            # the session's characterisation (the lab is at the baseline here): E per family, or stop
            ctx.say("characterising the radio link (both families at 0 ms netem, about 4 minutes)")
            out = sh(ctx, wifi_real_lab.cmd_char(session_id), session_log, check=False,
                     timeout=wifi_real_lab.CHAR_TIMEOUT_S)
            try:
                char = wifi_real_lab.parse_char(out.stdout)
            except ValueError as exc:
                raise OrchestratorError(f"{exc} (exit {out.returncode})") from exc
            problem = wifi_real_lab.char_problem(char) or (
                f"wifi_real_char.sh exited {out.returncode}" if out.returncode != 0 else None)
            if problem:
                raise OrchestratorError(problem)
            ctx.link_excess = wifi_real_lab.excess_ms(char)
            ctx.link_static.update(wifi_real_lab.char_static(char))
            try:
                ctx.link_static.update(wifi_lab.parse_isoref(
                    sh(ctx, wifi_real_lab.cmd_isoref(session_id), session_log,
                       timeout=wifi_real_lab.ISOREF_TIMEOUT_S).stdout))
            except ValueError as exc:
                raise OrchestratorError(str(exc)) from exc
            environment["network"] = ("HappyLab namespaces hl-client/hl-server over one dual-stack 802.11 link "
                                      f"({wifi_real_lab.LINK_LABEL}); impairment server-side only (per-family "
                                      "netem bands on the AP interface + ifb); DNS on the ctl veth; verify "
                                      "targets nominal + the session's characterised excess E")
        if scheme == "https":
            environment["server"] = (f"{nginx_version}, src/config/nginx_https.conf rendered per session "
                                     "(HTTP/1.1 over TLS 1.3 on port 443, keep-alive off, no session resumption)")
            environment["scheme"] = "https"
        if scheme == QUIC_SCHEME:
            server = ctx.quic_context["server"]
            environment["server"] = (f"Caddy v{quic_lab.CADDY_VERSION} (quic-go {server['build_info'].get('quic_go')}), "
                                     "src/config/caddy_quic.json rendered per session (HTTP/3 only on UDP 443, "
                                     "TLS 1.3, no session tickets, no 0-RTT)")
            environment["scheme"] = QUIC_SCHEME
            environment["framing"] = quic_lab.FRAMING
            environment["python_packages"] = {"cryptography": _package_version("cryptography")}
        if demo:
            environment["purpose"] = DEMO_PURPOSE
        if pilot:
            environment["purpose"] = PILOT_PURPOSE
        ctx.say(f"{client_version}; starting the server and the lab DNS server in hl-server")
        services.ensure_server(session_log)
        for sid in ids:
            sc = scenarios[sid]
            setups: list[float | None] = []
            winners: list[str | None] = []
            entry = None
            if adaptive:
                lo, hi, width, win_w = adaptive_settings(adaptive)
                entry = {"client": client, "scenario": sid, "session": session_id, "min_reps": lo,
                         "max_reps": hi, "ci_width_ms": width,
                         **({"win_ci_width": win_w} if win_w is not None else {}),
                         "metric": "tcp_setup_time_ms", "status": "running", "run_ids": [], "final": None}
                adaptive_out.append(entry)
            rep = first_rep
            while True:
                if not adaptive and rep >= first_rep + reps:
                    break
                t0 = time.monotonic()
                services.ensure_dns(sc["dns"]["delay_ms"], session_log)
                services.ensure_server(session_log)
                annotate = None
                if adaptive:
                    def annotate(rec, prev=list(setups), prev_w=list(winners)):
                        rec["adaptive"] = adaptive_block(prev, rec, lo, hi, width, win_w, prev_w)
                record = run_one(ctx, client, sid, sc, rep, base, client_version, client_info,
                                 environment, dirs, t0=t0, annotate=annotate)
                walls.append(time.monotonic() - t0)
                rep += 1
                records.append(record)
                line = summary_line(record, walls[-1])
                session_log.write(line)
                print(line, flush=True)
                if demo:   # scripts/demo.sh reads this line to find the record
                    print(f"DEMO_RUN_ID={record['run_id']}", flush=True)
                if record["cross_checks"]["status"] == "conflict":
                    status = 3
                    for c in record["cross_checks"]["conflicts"]:
                        print(f"  CONFLICT {c['field']}: log={c['log_value']!r} pcap={c['pcap_value']!r}  {c['note']}")
                if adaptive:
                    setups.append(setup_value(record))
                    winners.append(winner_value(record))
                    entry["run_ids"].append(record["run_id"])
                    state = record["adaptive"]["after_this_run"]
                    if state["decision"] == "stop":
                        entry["status"], entry["final"] = "stopped_by_rule", state
                        note = win_note(state, win_w)
                        if note:
                            entry["note"] = note
                        line = adaptive_summary_line(sid, state, win_w)
                        session_log.write(line)
                        print(line, flush=True)
                        write_adaptive_file(adaptive_path, adaptive_out)
                        break
    except (OrchestratorError, KeyboardInterrupt) as exc:
        print(f"STOPPED: {exc or 'interrupted'}", file=sys.stderr)
        session_log.write(f"STOPPED: {exc or 'interrupted'}")
        status = 1
    finally:
        for e in adaptive_out:
            if e["status"] == "running":
                e["status"] = "session_stopped_before_a_decision"
        if adaptive_out:
            write_adaptive_file(adaptive_path, adaptive_out)
            ctx.created.append(adaptive_path)
        ctx.say("stopping nginx and the DNS server; restoring the baseline once more")
        services.stop()
        try:
            restore_baseline(ctx, base["delay_ms_each_way"], session_log)
        except Exception as exc:  # noqa: BLE001
            print(f"WARNING: final restore failed: {exc}", file=sys.stderr)
            status = 1
        session_log.close()
        for path in ctx.created:
            ctx.chown(path)
        for d in (dirs["nginx"] / "logs", dirs["nginx"] / "tmp", *([ctx.qlog_dir] if ctx.qlog_dir else [])):
            for f in [d, *d.rglob("*")]:
                ctx.chown(f)
    print(f"\n{len(records)} record(s) written; session log {session_log.path.relative_to(REPO)}")
    if walls:
        print(f"wall time per run: mean {sum(walls) / len(walls):.2f} s, min {min(walls):.2f} s, "
              f"max {max(walls):.2f} s over {len(walls)} run(s)")
    if status == 3:
        print("Some runs have log/pcap conflicts: review them before using the data.")
    return status


def _package_version(name: str) -> str | None:
    from importlib import metadata
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


if __name__ == "__main__":
    sys.exit(main())
