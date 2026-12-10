"""A2 runner: a small real-network observation, deliberately uncontrolled. Label "Real network, uncontrolled".

Not a lab run. No hl-* namespaces, no netem, no lab DNS: the clients use the host's real network
on the Wi-Fi interface (wlp1s0) with the system resolver. Design and pre-registered expectation:
docs/findings/realnet.md. Analysis: src/analysis/realnet.py.

The one deliberate change for every client run and reference probe: a private mount namespace
(unshare -m) in which an empty run-local gai.conf is bind-mounted over /etc/gai.conf, so glibc's
RFC 6724 defaults apply to getaddrinfo in that process only. The host file is never edited.

The capture on wlp1s0 is an A2-only, read-only exception to the lab rule "never touch the host's
Wi-Fi interface": tcpdump -p (no promiscuous mode), filtered to TCP/UDP port 443 of the target's
addresses only. Nothing else on the interface, its routes or the firewall is changed.

    sudo .venv/bin/python src/runner/realnet_run.py preflight
    sudo systemd-inhibit --what=sleep:idle:handle-lid-switch --who=happylab-a2 --why="A2 runs" \\
        .venv/bin/python src/runner/realnet_run.py run --rounds 10
    .venv/bin/python src/runner/realnet_run.py rebuild --session realnet-<UTC>   # as the user, no sudo
    .venv/bin/python src/runner/realnet_run.py purge --session realnet-<UTC>     # as the user: delete the pcaps

Never with sudo -E (it would pass the ROS variables through). Clients run as the user (runuser)
with env=child_env(). Raw pcaps, client logs and NetLogs stay in data/generated/realnet/ (gitignored);
only records (data/realnet/runs/) and the summary are committed. `purge` deletes the pcaps after the
records are checked, verifying each one's sha256 against its record first.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import pwd
import select
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis import realnet as ra  # noqa: E402
from analysis.parse_pcap import PcapError, parse  # noqa: E402
from runner import client_chromium  # noqa: E402
from runner.child_env import STRIPPED_VARS, child_env_with_removed, describe  # noqa: E402
from runner.clients import CHROMIUM_RUNNER, CURL_FORMAT_HTTPS, VENV_PYTHON, parse_curl_report  # noqa: E402
from runner.orchestrate import capture_problem, parse_tcpdump_stats  # noqa: E402

REPO = ra.REPO
WORK = REPO / "data" / "generated" / "realnet"
GAI_LOCAL = WORK / "gai.conf"            # empty: glibc's RFC 6724 defaults
HOST_GAI = Path("/etc/gai.conf")
CURL_MAX_TIME_S = 10
CLIENT_TIMEOUT_S = {"curl": 30, "chromium": 60, "curl-4": 30, "curl-6": 30}
EXPECT_CURL = "curl 8.5.0"
EXPECT_CHROMIUM = "156.0.8078.4"
# The run-local gai.conf goes in with a bind mount in a fresh private mount namespace, then the
# command runs as the user. Arguments: gai file, user, command...
WRAP_SCRIPT = 'gai="$1"; user="$2"; shift 2; mount --bind "$gai" /etc/gai.conf && exec runuser -u "$user" -- "$@"'


class RealnetError(Exception):
    pass


# --- commands -----------------------------------------------------------------------------------

def wrap(user: str, argv: list[str], gai: Path = GAI_LOCAL) -> list[str]:
    return ["unshare", "--mount", "--propagation", "private", "--", "/bin/sh", "-c", WRAP_SCRIPT,
            "realnet-wrap", str(gai), user, *argv]


def curl_argv(target: str, client: str) -> list[str]:
    """The lab's curl settings (-q first, no proxy, 10 s limit), HTTPS with the system CA store, plus
    -v for the client log. Reference probes force one family with -4 or -6."""
    fam = {"curl-4": ["-4"], "curl-6": ["-6"]}.get(client, [])
    return ["curl", "-q", "-v", "-sS", "--noproxy", "*", "--max-time", str(CURL_MAX_TIME_S), *fam,
            "-o", "/dev/null", "-w", CURL_FORMAT_HTTPS, f"https://{target}/"]


def client_command(argv: list[str]) -> list[str]:
    """The client command as recorded: repository paths relative, the run's NetLog path generic.
    The wrapper around it is wrap(): unshare -m, bind-mount the run-local gai.conf, runuser."""
    out = []
    for a in argv:
        if a.endswith("_netlog.json"):
            out.append("<run netlog>")
        elif a.startswith(str(REPO)):
            out.append(str(Path(a).relative_to(REPO)))
        else:
            out.append(a)
    return out


def chromium_argv(target: str, netlog: Path) -> list[str]:
    """The lab's Chromium client unchanged (--disable-quic, DoH and HTTPS-Upgrades off, fresh profile),
    with no trust home: the browser verifies certificates against its normal roots."""
    return [str(VENV_PYTHON), str(CHROMIUM_RUNNER), "--url", f"https://{target}/", "--netlog", str(netlog)]


def tcpdump_argv(pcap: Path, user: str, flt: str) -> list[str]:
    # -p: no promiscuous mode. --immediate-mode, -s/-B as in the lab (orchestrate.cmd_tcpdump).
    return ["tcpdump", "-i", ra.INTERFACE, "-p", "--immediate-mode", "-n", "-s", "65535", "-B", "65536",
            "-U", "-Z", user, "-w", str(pcap), flt]


# --- host facts ---------------------------------------------------------------------------------

def host_addresses(env: dict) -> tuple[list[str], str | None]:
    out = subprocess.run(["ip", "-j", "addr", "show", "dev", ra.INTERFACE], capture_output=True, text=True,
                         env=env, check=True).stdout
    data = json.loads(out)[0]
    return [a["local"] for a in data.get("addr_info", [])], data.get("address")


def identifiers(env: dict) -> list[str]:
    addrs, mac = host_addresses(env)
    return ra.host_identifiers(addrs) + ([mac] if mac else [])


def host_gai_lines() -> list[str]:
    return [ln.strip() for ln in HOST_GAI.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def getent(user: str, target: str, env: dict, local_gai: bool = True) -> list[str]:
    argv = ["getent", "ahosts", target]
    argv = wrap(user, argv) if local_gai else ["runuser", "-u", user, "--", *argv]
    proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=20)
    return ra.parse_getent(proc.stdout)


def ensure_gai_local(uid: int, gid: int) -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    os.chown(WORK, uid, gid)
    if not GAI_LOCAL.exists():
        GAI_LOCAL.write_bytes(b"")
    if GAI_LOCAL.read_bytes() != b"":
        raise RealnetError(f"{GAI_LOCAL} is not empty")


def git_version(user: str, env: dict) -> str:
    """Short commit, with -dirty if tracked files changed. Run as the user: git refuses a repository
    owned by someone else when run as root ("dubious ownership")."""
    def g(*args: str) -> str:
        return subprocess.run(["runuser", "-u", user, "--", "git", "-C", str(REPO), *args], capture_output=True,
                              text=True, env=env, check=True).stdout.strip()
    try:
        rev = g("rev-parse", "--short", "HEAD")
        dirty = g("status", "--porcelain", "--untracked-files=no")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return rev + ("-dirty" if dirty else "")


def check_root() -> tuple[str, int, int]:
    leaked = [k for k in STRIPPED_VARS if k in os.environ]
    if leaked:
        raise RealnetError(f"{', '.join(leaked)} set: run with plain sudo, never sudo -E")
    if os.geteuid() != 0:
        raise RealnetError("run with sudo (tcpdump and the private mount namespace need root)")
    user = os.environ.get("SUDO_USER", "")
    if not user or user == "root":
        raise RealnetError("SUDO_USER is not set: start this with sudo from your normal account")
    pw = pwd.getpwnam(user)
    return user, pw.pw_uid, pw.pw_gid


def global_v6(env: dict) -> bool:
    addrs, _ = host_addresses(env)
    return any(ipaddress.ip_address(a).version == 6 and ipaddress.ip_address(a).is_global for a in addrs)


# --- capture ------------------------------------------------------------------------------------

def start_capture(argv: list[str], env: dict) -> subprocess.Popen:
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env)
    deadline, seen = time.monotonic() + 5, ""
    while time.monotonic() < deadline:
        ready, _, _ = select.select([proc.stderr], [], [], 0.2)
        if ready:
            line = proc.stderr.readline()
            seen += line
            if "listening on" in line:
                return proc
        if proc.poll() is not None:
            break
    proc.kill()
    raise RealnetError(f"tcpdump did not start: {seen.strip()}")


def stop_capture(proc: subprocess.Popen) -> str:
    proc.send_signal(signal.SIGINT)
    try:
        _, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate()
    return err or ""


# --- preflight ----------------------------------------------------------------------------------

def preflight(targets: tuple[str, ...]) -> int:
    user, uid, gid = check_root()
    env, removed = child_env_with_removed()
    fails = 0

    def line(ok: bool, what: str) -> None:
        nonlocal fails
        fails += 0 if ok else 1
        print(f"{'PASS' if ok else 'FAIL'}  {what}")

    rev = git_version(user, env)
    line(not rev.endswith("-dirty") and rev != "unknown", f"code version {rev} (tracked files clean)")
    line(global_v6(env), f"{ra.INTERFACE} has a global IPv6 address (not printed)")
    print(f"INFO  host /etc/gai.conf active lines: {host_gai_lines()} (never edited)")
    ensure_gai_local(uid, gid)
    line(GAI_LOCAL.read_bytes() == b"", f"run-local gai.conf {GAI_LOCAL.relative_to(REPO)} is empty")
    cv = subprocess.run(["curl", "--version"], capture_output=True, text=True, env=env).stdout.splitlines()[0]
    line(cv.startswith(EXPECT_CURL), f"curl: {cv}")
    for t in targets:
        local = getent(user, t, env)
        host = getent(user, t, env, local_gai=False)
        fams = [ra.family_of(a) for a in local]
        line("v4" in fams and "v6" in fams, f"{t}: A and AAAA ({fams.count('v4')} / {fams.count('v6')})")
        line(bool(fams) and fams[0] == "v6",
             f"{t}: run-local gai.conf in effect (getent ahosts in the namespace lists AAAA first: "
             f"{'v6' if fams and fams[0] == 'v6' else 'v4'} first; host namespace: "
             f"{ra.family_of(host[0]) if host else 'none'} first)")
        for c in ra.REFERENCES:
            p = subprocess.run(wrap(user, curl_argv(t, c)), capture_output=True, text=True, env=env, timeout=40)
            rep = parse_curl_report(p.stdout)
            line(p.returncode == 0 and rep["http_code"] is not None and 200 <= rep["http_code"] < 400
                 and ra.family_of(rep["remote_ip"]) == ra.REFERENCE_FAMILY[c],
                 f"{t}: {c} HTTPS on 443 -> {rep['http_code']} over {ra.family_of(rep['remote_ip'])}")
    p = subprocess.run(wrap(user, [str(VENV_PYTHON), str(CHROMIUM_RUNNER), "--version"]),
                       capture_output=True, text=True, env=env, timeout=90)
    rep = client_chromium.parse_report(p.stdout)
    line(rep["ok"] and rep["browser_version"] == EXPECT_CHROMIUM
         and rep["playwright_version"] == client_chromium.PINNED_PLAYWRIGHT,
         f"Chromium {rep['browser_version']} via Playwright {rep['playwright_version']}")
    flt = ra.capture_filter(getent(user, targets[0], env))
    pcap = WORK / "preflight.pcap"
    pcap.unlink(missing_ok=True)
    try:
        cap = start_capture(tcpdump_argv(pcap, user, flt), env)
        time.sleep(1)
        stats = parse_tcpdump_stats(stop_capture(cap))
        line("captured" in stats, f"tcpdump -p on {ra.INTERFACE} starts and stops cleanly ({stats})")
    except RealnetError as exc:
        line(False, str(exc))
    pcap.unlink(missing_ok=True)
    print(f"INFO  child env: {describe(removed)}")
    print(f"{'PREFLIGHT PASS' if not fails else f'PREFLIGHT FAIL ({fails})'}")
    return 0 if not fails else 1


# --- one run ------------------------------------------------------------------------------------

def now() -> tuple[datetime, datetime]:
    t = datetime.now(timezone.utc)
    return t, t.astimezone()


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds")


def run_one(item: dict, session: str, user: str, uid: int, gid: int, env: dict, removed: list[str],
            seen: dict[str, set], static: dict, dirs: dict[str, Path]) -> dict:
    rid = f"{session}_r{item['round']:02d}_{item['seq']:03d}_{ra.slug(item['target'])}_{item['client']}"
    target, client = item["target"], item["client"]
    order = getent(user, target, env)
    seen[target].update(order)
    addrs = sorted(seen[target])
    flt = ra.capture_filter(addrs)
    pcap = dirs["pcap"] / f"{rid}.pcap"
    netlog = dirs["netlog"] / f"{rid}_netlog.json"
    argv = curl_argv(target, client) if client != "chromium" else chromium_argv(target, netlog)
    cap = start_capture(tcpdump_argv(pcap, user, flt), env)
    t_start, l_start = now()
    try:
        p = subprocess.run(wrap(user, argv), capture_output=True, text=True, env=env,
                           timeout=CLIENT_TIMEOUT_S[client])
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        code, out, err = None, exc.stdout or "", (exc.stderr or "") + "\n[runner: client timed out]"
        out = out.decode() if isinstance(out, bytes) else out
        err = err.decode() if isinstance(err, bytes) else err
    t_end, l_end = now()
    time.sleep(0.5)  # let late packets of the run (FIN/RST) reach the capture
    tcpdump_err = stop_capture(cap)
    (dirs["logs"] / f"{rid}.stdout").write_text(out or "", encoding="utf-8")
    (dirs["logs"] / f"{rid}.stderr").write_text(err or "", encoding="utf-8")
    meta = {
        "session": session, "run_id": rid, "kind": item["kind"], "client": client, "target": target,
        "url": f"https://{target}/", "round": item["round"], "seq": item["seq"],
        "time": {"start_utc": iso(t_start), "end_utc": iso(t_end), "start_local": iso(l_start),
                 "end_local": iso(l_end)},
        "code_version": static["code_version"],
        "environment": {**static["environment"], "child_env": describe(removed)},
        "client_info": static["client_info"],
        "client_command": client_command(argv),
        "exit_code": code,
        "system_resolver_order": order,
        "filter_addresses": addrs, "filter": flt,
        "tcpdump_stderr": tcpdump_err,
        "pcap": str(pcap.relative_to(REPO)), "netlog": str(netlog.relative_to(REPO)) if client == "chromium" else None,
    }
    mpath = dirs["meta"] / f"{rid}.json"
    mpath.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    for f in (mpath, dirs["logs"] / f"{rid}.stdout", dirs["logs"] / f"{rid}.stderr"):
        os.chown(f, uid, gid)
    return meta


def build_from_artefacts(meta: dict, ids: list[str]) -> dict:
    """Record from a run's saved meta, logs, NetLog and pcap. Runs again later with `rebuild`."""
    rid, target, client = meta["run_id"], meta["target"], meta["client"]
    logs = WORK / meta["session"] / "logs"
    out = (logs / f"{rid}.stdout").read_text(encoding="utf-8")
    err = (logs / f"{rid}.stderr").read_text(encoding="utf-8")
    order = meta["system_resolver_order"]
    system = {"source": ("runner: getent ahosts in the same private mount namespace with the run-local "
                         "gai.conf, just before the run"),
              "addresses": order, "families": [ra.family_of(a) for a in order]}
    if client == "chromium":
        rep = client_chromium.parse_report(out)
        nl = client_chromium.load_netlog(str(REPO / meta["netlog"])) if meta["netlog"] else None
        client_log = {
            "ok": bool(rep["ok"]), "exit_code": meta["exit_code"], "http_status": rep["http_status"],
            "remote_ip": ra.canon(rep["remote_ip"]), "error": rep["error"],
            "browser_version": rep["browser_version"], "playwright_version": rep["playwright_version"],
            "launch_check": rep["launch_check"], "timing_ms": rep["timing_ms"],
            "connect_jobs": [{k: j.get(k) for k in ("t_ms", "address", "connector", "backup_job")}
                             for j in (rep["connect_jobs"] or [])],
            "resolver": ra.netlog_resolver(nl, target),
            "system_resolver": system,
        }
    else:
        rep = parse_curl_report(out)
        client_log = {
            "ok": meta["exit_code"] == 0 and rep["http_code"] is not None, "exit_code": meta["exit_code"],
            "http_status": rep["http_code"], "remote_ip": ra.canon(rep["remote_ip"]),
            "curl_w": {k: rep.get(k) for k in ("time_namelookup_s", "time_connect_s", "time_appconnect_s",
                                               "time_total_s", "num_connects", "ssl_verify_result")},
            "curl_verbose": ra.parse_curl_verbose(err),
            "error": next((ln for ln in err.splitlines() if ln.startswith("curl:")), None),
            "system_resolver": system,
        }
    stats = parse_tcpdump_stats(meta["tcpdump_stderr"])
    problem = capture_problem(stats)
    pcap = REPO / meta["pcap"]
    capture = {"interface": ra.INTERFACE, "promiscuous": False, "filter": meta["filter"],
               "filter_addresses": meta["filter_addresses"], "tcpdump": stats, "problem": problem,
               "pcap_bytes": None, "pcap_sha256": None, "pcap_deleted": False}
    packet = None
    if pcap.exists():
        data = pcap.read_bytes()
        capture.update(pcap_bytes=len(data), pcap_sha256=hashlib.sha256(data).hexdigest())
        try:
            packet = ra.packet_metrics(parse(pcap), target, meta["filter_addresses"])
        except PcapError as exc:
            capture["problem"] = (problem + "; " if problem else "") + f"unreadable pcap: {exc}"
    else:
        capture["problem"] = (problem + "; " if problem else "") + "pcap missing"
    outside = client_log["remote_ip"] is not None and client_log["remote_ip"] not in {
        ra.canon(a) for a in meta["filter_addresses"]}
    capture["client_address_outside_filter"] = outside
    capture["complete"] = capture["problem"] is None and not outside and packet is not None
    rec = ra.build_record(meta=meta, packet=packet, client_log=client_log, capture=capture)
    rec["client_command"] = meta["client_command"]
    rec["client_wrapper"] = ("unshare --mount --propagation private; mount --bind <run-local empty gai.conf> "
                             "/etc/gai.conf; runuser -u <user>; env=child_env()")
    rec["environment"]["system_resolver_note"] = (
        "DNS goes through the host's systemd-resolved stub (127.0.0.53) with its cache; no DNS time is measured")
    text = json.dumps(rec, indent=2, sort_keys=True)
    bad = ra.leaks(text, ids)
    if bad:
        raise RealnetError(f"{rid}: record would contain a host identifier ({len(bad)} found); not written")
    problems = ra.validate(rec)
    if problems:
        raise RealnetError(f"{rid}: invalid record: {'; '.join(problems)}")
    return rec


def write_record(rec: dict, uid: int | None = None, gid: int | None = None) -> Path:
    d = ra.RECORDS_DIR / rec["session"]
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{rec['run_id']}.json"
    path.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if uid is not None:
        for p in (ra.RECORDS_DIR.parent, ra.RECORDS_DIR, d, path):
            os.chown(p, uid, gid)
    return path


def status_line(rec: dict) -> str:
    pk = rec["packet"]
    setup = ra._val(pk.get("tcp_setup_time_ms")) if isinstance(pk, dict) else None
    return (f"{rec['run_id']}: winner {pk.get('winning_family')}, first {pk.get('first_family')}, "
            f"setup {setup} ms, udp443 {pk.get('udp_443', {}).get('packets')}, "
            f"capture {'complete' if rec['capture']['complete'] else 'INCOMPLETE: ' + str(rec['capture']['problem'])}, "
            f"cross-check {rec['cross_check']}")


def run_session(rounds: int, gap_s: float, targets: tuple[str, ...]) -> int:
    user, uid, gid = check_root()
    env, removed = child_env_with_removed()
    rev = git_version(user, env)
    if rev.endswith("-dirty") or rev == "unknown":
        raise RealnetError(f"code version {rev}: commit first, so no record is -dirty")
    if not global_v6(env):
        raise RealnetError(f"{ra.INTERFACE} has no global IPv6 address")
    ensure_gai_local(uid, gid)
    for t in targets:
        fams = [ra.family_of(a) for a in getent(user, t, env)]
        if not fams or fams[0] != "v6" or "v4" not in fams:
            raise RealnetError(f"{t}: run-local gai.conf not in effect or not dual-stack (getent order {fams})")
    session = f"realnet-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    dirs = {k: WORK / session / k for k in ("pcap", "logs", "netlog", "meta")}
    for d in [WORK / session, *dirs.values()]:
        d.mkdir(parents=True, exist_ok=True)
        os.chown(d, uid, gid)
    cv = subprocess.run(["curl", "--version"], capture_output=True, text=True, env=env).stdout.splitlines()[0]
    static = {
        "code_version": rev,
        "environment": {
            "kernel": platform.release(), "interface": ra.INTERFACE,
            "namespace": "host root namespace (no hl-* namespaces, no netem, no lab DNS)",
            "resolver": "system resolver (/etc/resolv.conf -> systemd-resolved stub)",
            "gai_conf": {"used": ra.GAI_CONF_USED, "sha256": ra.EMPTY_SHA256,
                         "host_file_active_lines": host_gai_lines(), "host_file_edited": False},
        },
        "client_info": {"curl": cv, "chromium_expected": EXPECT_CHROMIUM,
                        "playwright": client_chromium.PINNED_PLAYWRIGHT,
                        "chromium_settings": "lab settings: --disable-quic; DnsOverHttps and HttpsUpgrades disabled; "
                                             "fresh browser and profile per run; no trust home (normal roots)"},
    }
    ids = identifiers(env)
    seen: dict[str, set] = {t: set() for t in targets}
    items = ra.schedule(rounds, targets)
    print(f"session {session}: {len(items)} items ({rounds} rounds x {len(targets)} targets x 4), code {rev}")
    written = 0
    try:
        for it in items:
            ids = sorted(set(ids) | set(identifiers(env)))   # temporary IPv6 addresses can change
            meta = run_one(it, session, user, uid, gid, env, removed, seen, static, dirs)
            pcap = REPO / meta["pcap"]
            if pcap.exists():
                os.chown(pcap, uid, gid)
            netlog = REPO / meta["netlog"] if meta["netlog"] else None
            if netlog and netlog.exists():
                os.chown(netlog, uid, gid)
            (WORK / session / "identifiers.json").write_text(json.dumps(ids) + "\n", encoding="utf-8")
            os.chown(WORK / session / "identifiers.json", uid, gid)
            rec = build_from_artefacts(meta, ids)
            write_record(rec, uid, gid)
            written += 1
            print(f"[{it['seq']:3d}/{len(items)}] {status_line(rec)}", flush=True)
            time.sleep(gap_s)
    except KeyboardInterrupt:
        print("interrupted: the session is incomplete and is reported as such")
        return 130
    print(f"session {session} done: {written} records in {(ra.RECORDS_DIR / session).relative_to(REPO)}; "
          f"pcaps kept in {(WORK / session / 'pcap').relative_to(REPO)} until `purge`")
    return 0


# --- rebuild and purge (as the user, no sudo) ---------------------------------------------------

def analysis_version() -> str:
    """The commit the records are rebuilt with (as the user, no sudo); refuses a dirty tree."""
    def g(*args: str) -> str:
        return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True,
                              check=True).stdout.strip()
    rev = g("rev-parse", "--short", "HEAD")
    if g("status", "--porcelain", "--untracked-files=no"):
        raise RealnetError("tracked files changed: commit before rebuilding records")
    return rev


def rebuild(session: str) -> int:
    """Rebuild every record from the saved artefacts with the current analysis code. The record keeps
    the code_version it was run with and gains analysis_code_version, the commit that parsed it."""
    ids = json.loads((WORK / session / "identifiers.json").read_text(encoding="utf-8"))
    rev = analysis_version()
    n = 0
    for m in sorted((WORK / session / "meta").glob("*.json")):
        meta = json.loads(m.read_text(encoding="utf-8"))
        if not (REPO / meta["pcap"]).exists():
            raise RealnetError(f"{meta['run_id']}: pcap already purged; the record cannot be rebuilt")
        rec = build_from_artefacts(meta, ids)
        rec["analysis_code_version"] = rev
        write_record(rec)
        n += 1
    print(f"rebuilt {n} records for {session}")
    return 0


def purge(session: str) -> int:
    """Delete the session's pcaps after checking each against its record's sha256."""
    d = ra.RECORDS_DIR / session
    n = 0
    for f in sorted(d.glob("*.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        pcap = WORK / session / "pcap" / f"{rec['run_id']}.pcap"
        if not pcap.exists():
            continue
        digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
        if digest != rec["capture"]["pcap_sha256"]:
            raise RealnetError(f"{pcap.name}: sha256 differs from its record; nothing more deleted")
        pcap.unlink()
        rec["capture"]["pcap_deleted"] = True
        rec["capture"]["pcap_deleted_utc"] = iso(datetime.now(timezone.utc))
        f.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        n += 1
    left = list((WORK / session / "pcap").glob("*.pcap")) if (WORK / session / "pcap").exists() else []
    print(f"deleted {n} pcaps for {session}; {len(left)} left")
    return 0 if not left else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight", help="checks only; no runs (sudo)")
    r = sub.add_parser("run", help="one session (sudo, inside systemd-inhibit)")
    r.add_argument("--rounds", type=int, default=10)
    r.add_argument("--gap-s", type=float, default=3.0)
    for name in ("rebuild", "purge"):
        s = sub.add_parser(name)
        s.add_argument("--session", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "preflight":
            return preflight(ra.TARGETS)
        if a.cmd == "run":
            return run_session(a.rounds, a.gap_s, ra.TARGETS)
        if not a.session.startswith("realnet-"):
            raise RealnetError("session must start with realnet-")
        return rebuild(a.session) if a.cmd == "rebuild" else purge(a.session)
    except RealnetError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
