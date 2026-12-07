"""Client definitions for the orchestrator: how to start each client and read what it reports.

Everything a client reports about itself (curl -w, Playwright/DevTools) is client-reported,
not packet-level evidence. The capture is checked against it in metrics.cross_check().
"""

from __future__ import annotations

import shlex
from pathlib import Path

from analysis.names import ClientName, parse_client
from analysis.scenario_config import scenario_ids
from runner import client_chromium, tls_lab

REPO = Path(__file__).resolve().parents[2]
VENV_PYTHON = REPO / ".venv" / "bin" / "python"
CHROMIUM_RUNNER = REPO / "src" / "runner" / "client_chromium.py"

CURL_URL = "http://www.hl.test/"
CHROMIUM_URL = "http://www.hl.test/chromium.html"  # HTML page with a data: icon (no favicon request)
CURL_FORMAT = "%{http_code}|%{remote_ip}|%{time_namelookup}|%{time_connect}|%{time_total}|%{num_connects}"
# HTTPS runs (--scheme https): same page over TLS. curl also reports when it considered TLS done
# (time_appconnect) and its certificate verify result (0 = verified); both are client-reported.
SCHEMES = ("http", "https")
HTTPS_URLS = {"curl": "https://www.hl.test/", "chromium": "https://www.hl.test/chromium.html"}
# QUIC runs (--scheme quic, schema 0.8): Chromium only (Ubuntu's curl 8.5.0 has no HTTP/3), same page
# as HTTPS, fetched with QUIC forced for the lab origin by a test flag.
QUIC_SCHEME = "quic"
CHROMIUM_SCHEMES = SCHEMES + (QUIC_SCHEME,)
QUIC_TIMEOUT_S = 90    # runner kill limit: above the 60 s navigation limit plus browser start and close
HEV3_DEFAULT = ("default: HappyEyeballsV3 not enabled or disabled by the runner. Interpretation (source reading, "
                "Chromium 156.0.8078.4 net/base/features.cc:126): FEATURE_DISABLED_BY_DEFAULT; no field trial "
                "applies (Playwright passes --disable-field-trial-config; client_report.quic.netlog."
                "active_field_trials is the per-run client log)")
HEV3_ENABLED = ("enabled by the runner (HappyEyeballsV3 in the one merged switch "
                "--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3; chromium@hev3)")
CURL_FORMAT_HTTPS = CURL_FORMAT + "|%{time_appconnect}|%{ssl_verify_result}"

# Every scenario defined in src/config/scenarios.yaml and scenarios_generated.yaml (analysis.scenario_config).
ALL_SCENARIOS = scenario_ids()


# --- curl -------------------------------------------------------------------------------

CURL_MAX_TIME_S = 10   # the whole transfer, connection attempts included


def curl_argv(url: str = CURL_URL, he_timeout_ms: int | None = None, cacert: str | None = None) -> list[str]:
    """-q must stay first (it stops curl reading ~/.curlrc). A variant adds its Happy Eyeballs timeout.
    cacert (HTTPS only): trust exactly this CA file; certificate verification stays on."""
    he = [] if he_timeout_ms is None else ["--happy-eyeballs-timeout-ms", str(he_timeout_ms)]
    tls = [] if cacert is None else ["--cacert", cacert]
    fmt = CURL_FORMAT if cacert is None else CURL_FORMAT_HTTPS
    return ["curl", "-q", "-sS", "--noproxy", "*", "--max-time", str(CURL_MAX_TIME_S), *he, *tls,
            "-o", "/dev/null", "-w", fmt, url]


def parse_curl_report(stdout: str) -> dict:
    """curl -w output (client-reported, not packet-level)."""
    parts = stdout.strip().split("|")
    keys = ["http_code", "remote_ip", "time_namelookup_s", "time_connect_s", "time_total_s", "num_connects"]
    report = dict(zip(keys, parts))
    if len(parts) == len(keys) + 2:   # CURL_FORMAT_HTTPS
        try:
            report["time_appconnect_s"] = float(parts[6])
        except ValueError:
            report["time_appconnect_s"] = None
        report["ssl_verify_result"] = int(parts[7]) if parts[7].lstrip("-").isdigit() else None
    code = report.get("http_code", "")
    report["http_code"] = int(code) if code.isdigit() and int(code) > 0 else None
    for k in ("time_namelookup_s", "time_connect_s", "time_total_s"):
        try:
            report[k] = float(report[k])
        except (KeyError, ValueError):
            report[k] = None
    try:
        report["num_connects"] = int(report["num_connects"])
    except (KeyError, ValueError):
        report["num_connects"] = None
    report["remote_ip"] = report.get("remote_ip") or None
    return report


class CurlClient:
    """curl, or a curl variant (a configuration of curl, not another client implementation)."""
    name = "curl"
    url = CURL_URL
    timeout_s = 30
    scenarios = ALL_SCENARIOS

    def __init__(self, client: ClientName = ClientName("curl"), scheme: str = "http"):
        if client.implementation != "curl":
            raise ValueError(f"not a curl label: {client.label}")
        if scheme == QUIC_SCHEME:
            raise ValueError("curl has no HTTP/3 in this lab (Ubuntu curl 8.5.0); QUIC runs are Chromium only")
        if scheme not in SCHEMES:
            raise ValueError(f"scheme must be one of {SCHEMES}, got {scheme!r}")
        self.client = client
        self.variant = client.variant
        self.label = client.label
        self.scheme = scheme
        if scheme == "https":
            self.url = HTTPS_URLS["curl"]

    def argv(self, netlog: Path | None = None) -> list[str]:
        cacert = str(tls_lab.CA_PEM) if self.scheme == "https" else None
        return curl_argv(self.url, self.client.he_timeout_ms, cacert)

    def netlog_path(self, logs: Path, run_id: str) -> Path | None:
        return None

    def version_argv(self) -> list[str]:
        return ["curl", "--version"]

    def parse_version(self, stdout: str) -> tuple[str, dict]:
        return stdout.splitlines()[0].strip(), {}

    def outcome(self, returncode: int, stdout: str, stderr: str) -> dict:
        report = parse_curl_report(stdout)
        http_status = report["http_code"]
        success = returncode == 0 and http_status is not None
        error = stderr.strip() or (None if success else f"curl exit code {returncode}")
        return {"success": success, "exit_code": returncode, "http_status": http_status,
                "error": error, "source": "client/runner log", "client_report": report}

    def config(self, launcher: list[str], info: dict) -> dict:
        he = self.client.he_timeout_ms
        return {"happy_eyeballs_timeout_ms": "default (not set)" if he is None else he,
                **({"variant": f"{self.variant} (--happy-eyeballs-timeout-ms {he})"} if self.variant else {}),
                "curlrc": "ignored (-q)",
                "run_time_limit": f"curl --max-time {CURL_MAX_TIME_S} s (set by the runner; a run that reaches it "
                                  "fails with exit 28)",
                "proxy": "disabled (--noproxy '*')", "url": self.url,
                "launcher": shlex.join(launcher),
                **({"tls_trust": tls_lab.CURL_TRUST,
                    "tls_settings": "curl defaults (TLS version, ciphers and groups not set by the runner)"}
                   if self.scheme == "https" else {})}


# --- Chromium via Playwright ------------------------------------------------------------------

class ChromiumClient:
    name = "chromium"
    variant = None
    label = "chromium"
    url = CHROMIUM_URL
    timeout_s = 60
    scheme = "http"
    # Widened from C0/S1 to all seven scenarios by deliberate decision (2026-10-26), after the clean
    # C0/S1 pilot. Caveat kept: Chromium resolves with its own DNS client (NetLog), so it may not
    # follow the netns gai.conf like curl; S4/S5 get their own pilot before any full runs.
    scenarios = ALL_SCENARIOS

    def __init__(self, scheme: str = "http", client: ClientName = ClientName("chromium")):
        if scheme not in CHROMIUM_SCHEMES:
            raise ValueError(f"scheme must be one of {CHROMIUM_SCHEMES}, got {scheme!r}")
        if client.implementation != "chromium":
            raise ValueError(f"not a chromium label: {client.label}")
        if client.variant is not None and scheme != QUIC_SCHEME:
            raise ValueError(f"{client.label} is a QUIC-run variant only (--scheme quic)")
        self.scheme = scheme
        if client.variant is not None:
            self.variant, self.label = client.variant, client.label
        if scheme in ("https", QUIC_SCHEME):
            self.url = HTTPS_URLS["chromium"]
        if scheme == QUIC_SCHEME:
            self.timeout_s = QUIC_TIMEOUT_S

    @property
    def hev3(self) -> bool:
        return self.variant == "hev3"

    def argv(self, netlog: Path | None = None) -> list[str]:
        argv = [str(VENV_PYTHON), str(CHROMIUM_RUNNER), "--url", self.url]
        if netlog is not None:
            argv += ["--netlog", str(netlog)]
        if self.scheme in ("https", QUIC_SCHEME):
            argv += ["--trust-home", str(tls_lab.CHROMIUM_HOME)]
        if self.scheme == QUIC_SCHEME:
            argv += ["--quic"] + (["--hev3"] if self.hev3 else [])
        return argv

    def netlog_path(self, logs: Path, run_id: str) -> Path | None:
        return logs / f"{run_id}_netlog.json"

    def version_argv(self) -> list[str]:
        return [str(VENV_PYTHON), str(CHROMIUM_RUNNER), "--version"]

    def parse_version(self, stdout: str) -> tuple[str, dict]:
        report = client_chromium.parse_report(stdout)
        if not report["browser_version"]:
            raise ValueError(f"no browser version in {stdout!r}")
        return f"Chromium {report['browser_version']}", {
            "playwright_version": report["playwright_version"],
            "launch_args": report["launch_args"], "headless_mode": report["headless_mode"],
            "sandbox": report["sandbox"]}

    def outcome(self, returncode: int, stdout: str, stderr: str) -> dict:
        report = client_chromium.parse_report(stdout)
        http_status = report["http_status"]
        success = returncode == 0 and report["ok"] and http_status is not None
        error = report["error"]
        if not success and not error:
            tail = " | ".join(stderr.strip().splitlines()[-3:])
            error = tail or f"client exit code {returncode}"
        return {"success": success, "exit_code": returncode, "http_status": http_status,
                "error": error, "source": "client/runner log (Playwright)", "client_report": report}

    def config(self, launcher: list[str], info: dict) -> dict:
        if self.scheme == QUIC_SCHEME:
            return self._quic_config(launcher, info)
        return {
            "url": self.url,
            "browser_per_run": "fresh browser process and fresh temporary profile per run",
            "launch_args_extra": client_chromium.launch_args("<run netlog path>"),
            "launch_args_reported": info.get("launch_args"),
            "headless_mode": client_chromium.HEADLESS_MODE,
            "sandbox": "off (Playwright default chromiumSandbox=False)",
            "quic": "disabled (--disable-quic)",
            "secure_dns": "disabled (DnsOverHttps in the merged --disable-features)",
            "https_upgrades": "disabled (HttpsUpgrades in the merged --disable-features)",
            "feature_switch": ("one merged --disable-features: Playwright's default list plus ours; "
                               "Playwright's own switch removed with ignore_default_args; "
                               "checked per run against the NetLog command line (client_report.launch_check)"),
            "happy_eyeballs": "Chromium default (not overridden)",
            "run_time_limit": (f"Playwright page.goto timeout {client_chromium.NAV_TIMEOUT_MS} ms (set by the "
                               "runner); Chromium's own connection timeouts are not overridden"),
            "resolver": "Chromium default, not overridden (see the run's NetLog)",
            "navigation": f"page.goto wait_until=load timeout={client_chromium.NAV_TIMEOUT_MS} ms",
            "playwright_version": info.get("playwright_version"),
            "launcher": shlex.join(launcher),
            **({"tls_trust": tls_lab.CHROMIUM_TRUST,
                "tls_settings": "Chromium defaults (TLS version, ciphers and groups not overridden)"}
               if self.scheme == "https" else {}),
        }


    def _quic_config(self, launcher: list[str], info: dict) -> dict:
        nav = client_chromium.NAV_TIMEOUT_QUIC_MS
        return {
            "url": self.url,
            "framing": client_chromium_framing(),
            "browser_per_run": "fresh browser process and fresh temporary profile per run",
            "launch_args_extra": client_chromium.launch_args("<run netlog path>", quic=True, hev3=self.hev3),
            "launch_args_reported": info.get("launch_args"),
            "headless_mode": client_chromium.HEADLESS_MODE,
            "sandbox": "off (Playwright default chromiumSandbox=False)",
            "quic": (f"forced for {client_chromium.QUIC_ORIGIN} by {client_chromium.FORCE_QUIC_SWITCH} (a test "
                     "flag); --disable-quic not passed; the lab server has no TCP listener"),
            "happy_eyeballs_v3": {"setting": HEV3_ENABLED if self.hev3 else HEV3_DEFAULT,
                                  "switch": client_chromium.enable_switch(self.hev3),
                                  "evidence": ("Client log: HTTP_STREAM_POOL_* events in the run's NetLog "
                                               "(quic.client_settings.happy_eyeballs_v3_netlog)")},
            "playwright_enable_features": (
                f"Playwright's {client_chromium.PLAYWRIGHT_ENABLE_SWITCH} removed (ignore_default_args) and "
                "merged into the runner's one switch" if self.hev3 else
                f"Playwright's {client_chromium.PLAYWRIGHT_ENABLE_SWITCH} kept as the only --enable-features "
                "switch (as in every earlier Chromium run); the runner passes none"),
            **({"variant": f"{self.variant} (HappyEyeballsV3 added to the merged --enable-features switch; "
                           "everything else identical to chromium)"} if self.variant else {}),
            "command_line": "verbatim in client_report.quic.netlog.command_line (from the run's NetLog)",
            "secure_dns": "disabled (DnsOverHttps in the merged --disable-features)",
            "https_upgrades": "disabled (HttpsUpgrades in the merged --disable-features)",
            "feature_switch": ("one merged --disable-features: Playwright's default list plus ours; "
                               "Playwright's own switch removed with ignore_default_args; "
                               "checked per run against the NetLog command line (client_report.launch_check)"),
            "run_time_limit": (f"Playwright page.goto timeout {nav} ms (set by the runner); runner kill limit "
                               f"{QUIC_TIMEOUT_S} s; Chromium's own QUIC timeouts are not overridden"),
            "resolver": "Chromium default, not overridden (see the run's NetLog)",
            "navigation": f"page.goto wait_until=load timeout={nav} ms",
            "playwright_version": info.get("playwright_version"),
            "launcher": shlex.join(launcher),
            "tls_trust": tls_lab.CHROMIUM_TRUST,
            "tls_settings": "Chromium defaults (TLS version, ciphers and groups not overridden)",
        }


def client_chromium_framing() -> str:
    from runner.quic_lab import FRAMING
    return FRAMING


CLIENTS = {"curl": CurlClient(), "chromium": ChromiumClient()}   # the two implementations


def get_client(label: str, scheme: str = "http"):
    """The client for a label: 'curl', 'curl@he<N>' or 'chromium' (analysis.names.parse_client).
    scheme "https" gives the same client fetching the same page over TLS, trusting the lab CA."""
    c = parse_client(label)
    if scheme == QUIC_SCHEME:
        if c.implementation != "chromium":
            raise ValueError(f"{label}: QUIC runs are Chromium only (Ubuntu curl 8.5.0 has no HTTP/3)")
        return ChromiumClient(QUIC_SCHEME, c)
    if c.implementation == "chromium" and c.variant is not None:
        raise ValueError(f"{label} is a QUIC-run variant only (--scheme quic)")
    if scheme == "https":
        return ChromiumClient("https") if c.implementation == "chromium" else CurlClient(c, "https")
    if c.variant is None:
        return CLIENTS[c.implementation]
    return CurlClient(c)

