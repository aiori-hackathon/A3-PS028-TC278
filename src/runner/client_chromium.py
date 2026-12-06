"""HappyLab Chromium client: one fresh browser, one navigation, one JSON report on stdout.

Run by the orchestrator inside hl-client as the normal user, one process per run:
    ip netns exec hl-client runuser -u sr -- .venv/bin/python src/runner/client_chromium.py \
        --url http://www.hl.test/chromium.html --netlog data/generated/logs/<run_id>_netlog.json

Smoke test (launches and closes the browser, navigates nowhere):
    .venv/bin/python src/runner/client_chromium.py --version

Everything this prints is client-reported (Playwright / DevTools), not packet-level evidence.
Settings (decided in the project plan, recorded in every run record):
  - fresh browser process and fresh temporary profile per run
  - full Chromium in new headless mode (channel "chromium"), not the headless shell
  - QUIC off, Secure DNS (DoH) off, HTTPS-Upgrades off
  - no Happy Eyeballs or resolver overrides: Chromium's own defaults are what we measure
  - NetLog written per run as raw evidence; only its recorded command line is read here
  - QUIC runs (--quic, with --trust-home): QUIC stays on and --origin-to-force-quic-on=www.hl.test:443
    forces it for the lab origin only (a test flag; recorded as such in every record). Playwright
    1.64.1 also passes its own --enable-features=CDPScreenshotNewSurface, and Chromium honours only one
    --enable-features switch (first pilot, 6 Dec 2026: the hev3 runs had two). chromium@hev3 (--hev3)
    therefore removes Playwright's switch and passes one merged switch,
    --enable-features=CDPScreenshotNewSurface,HappyEyeballsV3. Plain chromium keeps Playwright's own
    switch and passes none: exactly what every earlier Chromium run had. (Playwright filters
    ignore_default_args out of a list that already holds the caller's args, so a switch of ours equal to
    an ignored default is dropped too; second pilot, 6 Dec 2026. launch_settings refuses that case.) The
    feature state is read from the NetLog (HTTP_STREAM_POOL_* events), not from argv. The navigation limit is NAV_TIMEOUT_QUIC_MS, so a load that never connects ends as a
    client error, which the record keeps as a valid outcome.
  - HTTPS runs (--trust-home DIR): the browser process gets HOME=DIR, whose .pki/nssdb (made by
    src/lab/tls.sh) trusts the lab CA. Chromium on Linux reads user-trusted roots from that NSS
    database, so certificates are verified normally. No certificate-error override is ever used:
    no --ignore-certificate-errors switch and no ignore_https_errors context option.

Chromium honours only one --disable-features switch. Playwright passes its own list, so a second
switch from us silently replaced it in the first pilot (its startup-traffic blockers stopped
working). We now replace Playwright's switch with one merged switch, and after every run read the
command line Chromium actually received from the NetLog and fail the run if it is not exactly that.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from importlib import metadata

CHANNEL = "chromium"          # full Chromium, new headless mode
HEADLESS_MODE = "new headless (channel=chromium)"
SANDBOX = False               # Playwright's default (chromiumSandbox=False); recorded, not hidden
NAV_TIMEOUT_MS = 15_000
NAV_TIMEOUT_QUIC_MS = 60_000  # QUIC runs: long enough for Chromium to give up on its own (pre-registered)
QUIC_ORIGIN = "www.hl.test:443"
FORCE_QUIC_SWITCH = f"--origin-to-force-quic-on={QUIC_ORIGIN}"
HEV3_FEATURE = "HappyEyeballsV3"
# Playwright 1.64.1's own --enable-features list, verbatim (driver coreBundle.js:36229; left out only when
# PLAYWRIGHT_LEGACY_SCREENSHOT is set, which the runner never sets).
PLAYWRIGHT_ENABLED_FEATURES = ("CDPScreenshotNewSurface",)
PLAYWRIGHT_ENABLE_SWITCH = "--enable-features=" + ",".join(PLAYWRIGHT_ENABLED_FEATURES)


def enable_switch(hev3: bool) -> str:
    """The one --enable-features switch Chromium should receive in a QUIC run: Playwright's list, plus
    HappyEyeballsV3 for hev3. For plain chromium it is Playwright's own switch, which the runner keeps."""
    return "--enable-features=" + ",".join(PLAYWRIGHT_ENABLED_FEATURES + ((HEV3_FEATURE,) if hev3 else ()))


def ignored_default_args(quic: bool = False, hev3: bool = False) -> list[str]:
    """Playwright defaults the runner removes: always its --disable-features (merged into ours); its
    --enable-features only for chromium@hev3, which passes the merged switch instead."""
    return [PLAYWRIGHT_DISABLE_SWITCH] + ([PLAYWRIGHT_ENABLE_SWITCH] if quic and hev3 else [])


def playwright_args(defaults: list[str], args: list[str], ignored: list[str]) -> list[str]:
    """What Playwright 1.64.1 hands Chromium: its defaults with the caller's args appended
    (_innerDefaultArgs), then every entry equal to an ignore_default_args item removed, the caller's
    included (coreBundle.js:41191-41192). Used by the tests and by launch_settings' guard."""
    return [a for a in defaults + args if a not in ignored]


def launch_settings(netlog: str | None, quic: bool = False, hev3: bool = False) -> tuple[list[str], list[str]]:
    """(args, ignore_default_args) for p.chromium.launch. Refuses an arg equal to an ignored default,
    which Playwright would silently drop."""
    args, ignored = launch_args(netlog, quic, hev3), ignored_default_args(quic, hev3)
    clash = [a for a in args if a in ignored]
    if clash:
        raise ValueError(f"Playwright would drop these switches with its own defaults: {clash}")
    return args, ignored


HEV3_SWITCH = enable_switch(True)
# NetLog event-type prefixes counted for QUIC runs (client log): the QUIC session events and the
# HTTP_STREAM_POOL_* events (observed with HappyEyeballsV3 enabled and never without it; see
# orchestrate.hev3_netlog_state).
NETLOG_COUNT_PREFIXES = ("QUIC_SESSION", "HTTP_STREAM_POOL", "QUIC_CONNECTION", "HTTP_STREAM_JOB")
PINNED_PLAYWRIGHT = "1.64.1"
# Playwright 1.64.1's own --disable-features list, verbatim (driver coreBundle.js, chromiumSwitches).
PLAYWRIGHT_DISABLED_FEATURES = (
    "AvoidUnnecessaryBeforeUnloadCheckSync", "DestroyProfileOnBrowserClose", "DialMediaRouteProvider",
    "GlobalMediaControls", "HttpsUpgrades", "LensOverlay", "MediaRouter", "PaintHolding",
    "ThirdPartyStoragePartitioning", "BlockOriginHeaderModificationOnRedirect",
    "AvoidCorsURLLoaderRestartOnRedirect", "Translate", "AutoDeElevate", "OptimizationHints",
    "NetworkTimeServiceQuerying", "AimEnabled", "msForceBrowserSignIn",
    "msEdgeUpdateLaunchServicesPreferredVersion")
PLAYWRIGHT_DISABLE_SWITCH = "--disable-features=" + ",".join(PLAYWRIGHT_DISABLED_FEATURES)
REQUIRED_DISABLED = ("DnsOverHttps", "HttpsUpgrades")  # ours: Secure DNS off, HTTPS-Upgrades off
DISABLED_FEATURES = PLAYWRIGHT_DISABLED_FEATURES + tuple(
    f for f in REQUIRED_DISABLED if f not in PLAYWRIGHT_DISABLED_FEATURES)
TIMING_KEYS = ("domainLookupStart", "domainLookupEnd", "connectStart", "connectEnd",
               "requestStart", "responseStart", "responseEnd", "loadEventEnd")


def launch_args(netlog: str | None, quic: bool = False, hev3: bool = False) -> list[str]:
    """Chromium switches. Without quic (HTTP and HTTPS runs) exactly as before: QUIC off."""
    if hev3 and not quic:
        raise ValueError("--hev3 is a QUIC-run variant only")
    if quic:
        args = [FORCE_QUIC_SWITCH, f"--disable-features={','.join(DISABLED_FEATURES)}"]
        if hev3:
            args.append(enable_switch(True))   # plain chromium: Playwright's own switch stays (ignored_default_args)
    else:
        args = ["--disable-quic", f"--disable-features={','.join(DISABLED_FEATURES)}"]
    if netlog:
        args += [f"--log-net-log={netlog}", "--net-log-capture-mode=Default"]
    return args


def check_command_line(command_line: str, quic: bool = False, hev3: bool = False) -> list[str]:
    """Problems with the command line Chromium actually received (from its NetLog). [] = as intended."""
    args = command_line.split()
    if quic:
        return _check_quic_command_line(args, hev3)
    feature_switches = [a for a in args if a.startswith("--disable-features=")]
    problems = []
    if len(feature_switches) != 1:
        problems.append(f"{len(feature_switches)} --disable-features switches (Chromium uses only one)")
    elif set(feature_switches[0].split("=", 1)[1].split(",")) != set(DISABLED_FEATURES):
        problems.append(f"--disable-features is not the merged list: {feature_switches[0]}")
    if "--disable-quic" not in args:
        problems.append("--disable-quic missing")
    return problems


def _check_quic_command_line(args: list[str], hev3: bool) -> list[str]:
    problems = []
    feature_switches = [a for a in args if a.startswith("--disable-features=")]
    if len(feature_switches) != 1:
        problems.append(f"{len(feature_switches)} --disable-features switches (Chromium uses only one)")
    elif set(feature_switches[0].split("=", 1)[1].split(",")) != set(DISABLED_FEATURES):
        problems.append(f"--disable-features is not the merged list: {feature_switches[0]}")
    if "--disable-quic" in args:
        problems.append("--disable-quic present in a QUIC run")
    force = [a for a in args if a.startswith("--origin-to-force-quic-on")]
    if force != [FORCE_QUIC_SWITCH]:
        problems.append(f"expected exactly {FORCE_QUIC_SWITCH}, got {force or 'none'}")
    enable = [a for a in args if a.startswith("--enable-features")]
    want = enable_switch(hev3)
    if len(enable) != 1:
        problems.append(f"{len(enable)} --enable-features switches (Chromium uses only one): {enable}")
    elif set(enable[0].split("=", 1)[1].split(",")) != set(want.split("=", 1)[1].split(",")):
        problems.append(f"{'chromium@hev3' if hev3 else 'plain chromium'}: expected {want}, got {enable[0]}")
    if any("ignore-certificate" in a for a in args):
        problems.append("a certificate-error override is present")
    return problems


def injected_args(command_line: str | None, ours: list[str]) -> list[str] | None:
    """Switches on Chromium's recorded command line that the runner did not pass: Playwright's (and the
    per-run profile directory). The executable path is left out. None if the command line is unknown."""
    if not command_line:
        return None
    return [a for a in command_line.split()[1:] if a not in ours]


def netlog_quic(netlog: dict) -> dict | None:
    """Client-log facts about a QUIC run from its NetLog (not packet-level evidence).

    command_line            verbatim, as Chromium recorded it
    active_field_trials     constants.activeFieldTrialGroups (expected [] with --disable-field-trial-config)
    event_counts            events whose type starts with one of NETLOG_COUNT_PREFIXES, by type
    quic_sessions           params of each QUIC_SESSION event (host, port, version, ...)
    quic_session_closes     params of each QUIC_SESSION_CLOSED / QUIC_SESSION_CLOSE_ON_ERROR event
    """
    try:
        c = netlog["constants"]
        types = {v: k for k, v in c["logEventTypes"].items()}
        events = netlog["events"]
    except (KeyError, TypeError, AttributeError):
        return None
    counts: dict[str, int] = {}
    sessions, closes = [], []
    for e in events:
        t = types.get(e.get("type"))
        if not t:
            continue
        if t.startswith(NETLOG_COUNT_PREFIXES):
            counts[t] = counts.get(t, 0) + 1
        if t == "QUIC_SESSION" and e.get("params"):
            sessions.append(e["params"])
        elif t in ("QUIC_SESSION_CLOSED", "QUIC_SESSION_CLOSE_ON_ERROR") and e.get("params"):
            closes.append({"event": t, **e["params"]})
    return {"command_line": (c.get("clientInfo") or {}).get("command_line"),
            "active_field_trials": c.get("activeFieldTrialGroups"),
            "event_counts": dict(sorted(counts.items())), "quic_sessions": sessions[:8],
            "quic_session_closes": closes[:8]}


def load_netlog(path: str) -> dict | None:
    """A NetLog file as a dict (None if missing or unreadable)."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return None
    for candidate in (text, text.rstrip().rstrip(",") + "]}"):  # a NetLog may lack its closing brackets
        try:
            data = json.loads(candidate)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            continue
    return None


def netlog_command_line(path: str) -> str | None:
    """The command line Chromium recorded in a NetLog's constants (None if unreadable)."""
    try:
        return load_netlog(path)["constants"]["clientInfo"]["command_line"]
    except (TypeError, KeyError):
        return None


def resolved(netlog: dict, host: str) -> dict | None:
    """Address order Chromium's resolver produced for `host` (client log, not packets).

    From the first HOST_RESOLVER_DNS_TASK result (Chromium's built-in DNS client) for the host:
    {"addresses": [...in Chromium's order...], "families": ["v6", "v4"], "resolver": "built-in DNS task"}.
    If the host was resolved some other way (e.g. the system resolver), returns
    {"addresses": None, ..., "resolver": "not the built-in DNS task (see NetLog)"}; None if unreadable.
    """
    try:
        types = {v: k for k, v in netlog["constants"]["logEventTypes"].items()}
        events = netlog["events"]
    except (KeyError, TypeError, AttributeError):
        return None
    for e in events:
        if types.get(e.get("type")) != "HOST_RESOLVER_DNS_TASK":
            continue
        for r in (e.get("params") or {}).get("results") or []:
            if r.get("domain_name") == host and r.get("query_type") == "UNSPECIFIED" and r.get("endpoints"):
                addrs = [x.get("address") for x in r["endpoints"]]
                return {"addresses": addrs, "families": [ip_family(a) for a in addrs],
                        "resolver": "built-in DNS task"}
    return {"addresses": None, "families": None, "resolver": "not the built-in DNS task (see NetLog)"}


def connect_jobs(netlog: dict, host: str) -> list[dict]:
    """Every TCP connection start Chromium logged for `host`, in order (client log, not packets).

    One entry per TCP_CONNECT_JOB_CONNECTOR_CONNECT_START in a socket-pool connect job for the host:
      t_ms        ms after the first entry (NetLog clock)
      epoch_ms    wall-clock ms (NetLog time + timeTickOffset), to line up with the pcap
      job         NetLog source id of the connect job
      backup_job  true if the socket pool created this job as a backup for a slow one
      connector   "first" or "second" connector of that job (Chromium's own labels)
      address     address the connector started connecting to
    """
    try:
        c = netlog["constants"]
        types = {v: k for k, v in c["logEventTypes"].items()}
        offset = int(c.get("timeTickOffset", 0))
        events = netlog["events"]
    except (KeyError, TypeError, AttributeError):
        return []
    jobs: dict[int, bool] = {}
    out = []
    for e in events:
        t, params, src = types.get(e.get("type")), e.get("params") or {}, (e.get("source") or {}).get("id")
        if t == "SOCKET_POOL_CONNECT_JOB_CREATED" and host in str(params.get("group_id", "")):
            jobs[src] = bool(params.get("backup_job"))
        elif t == "TCP_CONNECT_JOB_CONNECTOR_CONNECT_START" and src in jobs:
            out.append({"epoch_ms": int(e["time"]) + offset, "job": src, "backup_job": jobs[src],
                        "connector": params.get("connector"), "address": params.get("address")})
    for j in out:
        j["t_ms"] = j["epoch_ms"] - out[0]["epoch_ms"]
    return out


def normalise_ip(addr: str | None) -> str | None:
    """'[2001:db8:28:6::2]' or '2001:DB8:28:6:0::2' -> '2001:db8:28:6::2'. None/'' -> None."""
    if not addr:
        return None
    addr = addr.strip()
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    try:
        return str(ipaddress.ip_address(addr))
    except ValueError:
        return addr


def ip_family(addr: str | None) -> str | None:
    addr = normalise_ip(addr)
    if addr is None:
        return None
    try:
        return "v6" if ipaddress.ip_address(addr).version == 6 else "v4"
    except ValueError:
        return None


REPORT_KEYS = ("ok", "error", "http_status", "remote_ip", "remote_port", "timing_ms",
               "browser_version", "playwright_version", "launch_args", "headless_mode",
               "sandbox", "netlog_path", "url", "launch_check", "connect_jobs", "resolved")


def parse_report(stdout: str) -> dict:
    """The client's JSON line -> report dict with every key present (missing ones None)."""
    report: dict = {k: None for k in REPORT_KEYS}
    lines = [ln for ln in stdout.strip().splitlines() if ln.strip()]
    if not lines:
        report.update(ok=False, error="no report printed by client_chromium.py")
        return report
    try:
        data = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        report.update(ok=False, error=f"unreadable report: {exc}")
        return report
    report.update({k: data.get(k) for k in REPORT_KEYS})
    if "quic" in data:   # QUIC runs only; HTTP and HTTPS reports keep exactly REPORT_KEYS
        report["quic"] = data["quic"]
    report["ok"] = bool(report["ok"])
    status = report["http_status"]
    report["http_status"] = status if isinstance(status, int) and status > 0 else None
    report["remote_ip"] = normalise_ip(report["remote_ip"])
    return report


def _playwright_version() -> str:
    try:
        return metadata.version("playwright")
    except metadata.PackageNotFoundError:
        return "unknown"


def browser_env(trust_home: str | None) -> dict | None:
    """Environment for the browser process: None (inherit, as always) for HTTP; for HTTPS the same
    with HOME pointing at the lab trust home, so Chromium's NSS store is the lab one, not the user's."""
    if trust_home is None:
        return None
    return {**os.environ, "HOME": trust_home}


def run(url: str | None, netlog: str | None, trust_home: str | None = None, quic: bool = False,
        hev3: bool = False) -> dict:
    from playwright.sync_api import Error, sync_playwright

    report: dict = {k: None for k in REPORT_KEYS}
    args, ignored = launch_settings(netlog, quic, hev3)
    if quic:
        report["quic"] = {"forced_origin": QUIC_ORIGIN, "happy_eyeballs_v3_switch": hev3,
                          "nav_timeout_ms": NAV_TIMEOUT_QUIC_MS}
    report.update(ok=False, playwright_version=_playwright_version(), launch_args=args,
                  headless_mode=HEADLESS_MODE, sandbox=SANDBOX, netlog_path=netlog, url=url)
    if report["playwright_version"] != PINNED_PLAYWRIGHT:
        report["error"] = (f"Playwright {report['playwright_version']} is not the pinned {PINNED_PLAYWRIGHT}; "
                           "its default --disable-features list must be re-checked first")
        return report
    with sync_playwright() as p:
        env = browser_env(trust_home)
        browser = p.chromium.launch(channel=CHANNEL, headless=True, chromium_sandbox=SANDBOX, args=args,
                                    ignore_default_args=ignored,
                                    **({"env": env} if env is not None else {}))
        try:
            report["browser_version"] = browser.version
            if url is None:
                report["ok"] = True
                return report
            context = browser.new_context()  # fresh, empty context in a fresh browser
            page = context.new_page()
            try:
                response = page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_QUIC_MS if quic else NAV_TIMEOUT_MS)
                if response is None:
                    report["error"] = "navigation returned no response"
                    return report
                report["http_status"] = response.status
                addr = response.server_addr()
                if addr:
                    report["remote_ip"] = normalise_ip(addr.get("ipAddress"))
                    report["remote_port"] = addr.get("port")
                timing = page.evaluate("() => { const e = performance.getEntriesByType('navigation')[0];"
                                       " return e ? e.toJSON() : null; }")
                if timing:
                    report["timing_ms"] = {k: timing.get(k) for k in TIMING_KEYS}
                report["ok"] = True
            except Error as exc:
                report["error"] = str(exc).splitlines()[0]
            finally:
                context.close()
        finally:
            browser.close()
    if netlog:  # the NetLog is complete once the browser has closed
        cmdline = netlog_command_line(netlog)
        log = load_netlog(netlog)
        if url and log is not None:
            from urllib.parse import urlsplit
            report["connect_jobs"] = connect_jobs(log, urlsplit(url).hostname or "")
            report["resolved"] = resolved(log, urlsplit(url).hostname or "")
        if quic:
            report["quic"]["playwright_args_removed"] = ignored
            report["quic"]["playwright_injected_args"] = injected_args(cmdline, args)
            if log is not None:
                report["quic"]["netlog"] = netlog_quic(log)
        problems = (["NetLog unreadable: launch settings not confirmed"] if cmdline is None
                    else check_command_line(cmdline, quic, hev3))
        report["launch_check"] = "ok" if not problems else "; ".join(problems)
        if problems:
            nav_error = report["error"]   # keep the navigation's own error (Client log) next to the launch problem
            report["ok"] = False
            report["error"] = (f"launch settings not as intended: {report['launch_check']}"
                               + (f"; navigation error: {nav_error}" if nav_error else ""))
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url")
    ap.add_argument("--netlog", help="write a Chromium NetLog to this path")
    ap.add_argument("--version", action="store_true", help="launch, report the browser version, close")
    ap.add_argument("--trust-home", help="HTTPS: HOME for the browser process (its .pki/nssdb trusts the lab CA)")
    ap.add_argument("--quic", action="store_true",
                    help=f"QUIC run: keep QUIC on and force it for {QUIC_ORIGIN} (needs --trust-home)")
    ap.add_argument("--hev3", action="store_true", help=f"with --quic: pass {HEV3_SWITCH} (chromium@hev3)")
    a = ap.parse_args(argv)
    if not a.version and not a.url:
        ap.error("--url is required (or use --version)")
    if a.hev3 and not a.quic:
        ap.error("--hev3 needs --quic")
    if a.quic and not a.trust_home:
        ap.error("--quic needs --trust-home (QUIC is always TLS 1.3 and the lab CA must be trusted)")
    if a.trust_home and not os.path.isfile(os.path.join(a.trust_home, ".pki", "nssdb", "cert9.db")):
        ap.error(f"--trust-home {a.trust_home}: no .pki/nssdb/cert9.db (run src/lab/tls.sh setup)")
    report = run(None if a.version else a.url, a.netlog, a.trust_home, a.quic, a.hev3)
    print(json.dumps(report), flush=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
