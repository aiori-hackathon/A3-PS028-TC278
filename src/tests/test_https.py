"""HTTPS runs (--scheme https): records, clients, schema 0.6, manifests, batch checks, lab TLS material.

No sudo, no lab, no network. The TLS bytes come from the real curl/nginx relay recording
(fixtures/tls13_curl_relay_chunks.json); the timing is synthetic (tests/pcapgen.tls_exchange).
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from analysis import check_batch as cb
from analysis import summarise as sm
from analysis.parse_pcap import parse
from analysis.validate_record import HTTPS_SCHEMA_VERSION, SCHEMA_VERSION, record_scheme, validate
from runner import client_chromium, run_matrix, tls_lab
from runner import orchestrate as o
from runner.clients import CURL_FORMAT, get_client, parse_curl_report
from tests import pcapgen as g
from tests.pcapgen import C4, C6, MS, S4, S6
from tests.test_tls_records import real_chunks

REPO = Path(__file__).resolve().parents[2]
T0 = 1_792_989_112_000_000_000
VERIFY_C0 = """\
PASS RTT v4 median_ms=20.40 min_ms=20.10 max_ms=21.00 loss_pct=0 sent=10 received=10 errors=0 target_ms=20 tol_ms=2.0 PASS
PASS RTT v6 median_ms=20.50 min_ms=20.20 max_ms=21.10 loss_pct=0 sent=10 received=10 errors=0 target_ms=20 tol_ms=2.0 PASS
VERIFY up: PASS (50 checks)
"""
GOOD = "40 packets captured\n40 packets received by filter\n0 packets dropped by kernel\n"
TLS_CONTEXT = {"trust": {"ca_sha256": "a" * 64, "server_cert_sha256": "b" * 64, "client_trust": "lab CA (test)"},
               "server_config": {"template": "src/config/nginx_https.conf", "rendered_sha256": "c" * 64}}


def _pcap(tmp_path, family="v6"):
    c, s = (C6, S6) if family == "v6" else (C4, S4)
    path = tmp_path / "https.pcap"
    path.write_bytes(g.pcap(g.tls_exchange(T0, c, s, 40000, real_chunks()), nanosecond=True))
    return parse(path)


def _record(tmp_path, client="curl", stdout=None, family="v6", scheme="https", tls_context=TLS_CONTEXT):
    sc = o.load_scenarios(["C0"], client=client)
    start = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
    spec = get_client(client, scheme)
    remote = S6 if family == "v6" else S4
    if stdout is None:
        stdout = (f"200|{remote}|0.0012|0.0213|0.0632|1|0.0414|0" if client == "curl" else json.dumps(
            {"ok": True, "error": None, "http_status": 200, "remote_ip": f"[{remote}]" if family == "v6" else remote,
             "remote_port": 443, "browser_version": "156.0.8078.4", "playwright_version": "1.64.1",
             "launch_args": ["--disable-quic"], "headless_mode": "new headless (channel=chromium)",
             "sandbox": False, "netlog_path": "/x/n.json", "url": spec.url}))
    return o.build_record(
        run_id=o.make_run_id(start, "C0", 1, client), scenario_id="C0", sc=sc["C0"], repetition=1,
        run_start=start, client_version="curl 8.5.0" if client == "curl" else "Chromium 156.0.8078.4",
        argv=spec.argv(Path("/x/n.json") if client == "chromium" else None), user="sr", environment={},
        client_start_ns=T0 - 5 * MS, client_end_ns=T0 + 200 * MS, capture_start_ns=T0 - 10 * MS,
        capture_end_ns=T0 + 300 * MS, returncode=0, stdout=stdout, stderr="",
        pre_rtt=o.parse_verify_rtt(VERIFY_C0), pre_ok=True, post_ok=True, pcap_rel="captures/x.pcap",
        pcap_sha256="d" * 64, log_rel="data/generated/logs/x.log", timeline=_pcap(tmp_path, family),
        capture_stats=o.parse_tcpdump_stats(GOOD), client=client, client_info={"playwright_version": "1.64.1"},
        scheme=scheme, tls_context=tls_context if scheme == "https" else None)


# --- records ------------------------------------------------------------------------------------

def test_curl_https_record_is_schema_06_with_secure_time_and_tls_block(tmp_path):
    r = _record(tmp_path)
    assert validate(r) == [] and r["schema_version"] == HTTPS_SCHEMA_VERSION == "0.6"
    assert record_scheme(r) == "https"
    assert r["metrics"]["tcp_setup_time_ms"]["value"] == 20.03          # the fixed definition, unchanged
    assert r["metrics"]["time_to_secure_connection_ms"] == {"value": 40.11, "status": "computed"}
    assert r["packet_observations"]["winning_family"]["value"] == "v6"
    t = r["tls"]
    assert (t["scheme"], t["port"], t["version"]["value"]) == ("https", 443, "TLS 1.3")
    assert t["hello_retry_request"]["value"] is False
    assert t["trust"] == TLS_CONTEXT["trust"] and "encrypt" in t["hidden_by_encryption"]
    assert r["cross_checks"] == {"status": "agree", "conflicts": []}
    assert r["outcome"]["client_report"]["time_appconnect_s"] == 0.0414
    assert r["outcome"]["client_report"]["ssl_verify_result"] == 0
    cfg = r["client"]["config"]
    assert cfg["url"] == "https://www.hl.test/" and "--cacert" in cfg["tls_trust"]


def test_chromium_https_record_agrees(tmp_path):
    r = _record(tmp_path, client="chromium", family="v4")
    assert validate(r) == []
    assert r["cross_checks"]["status"] == "agree"
    assert r["client"]["config"]["url"] == "https://www.hl.test/chromium.html"
    assert "NSS" in r["client"]["config"]["tls_trust"]
    assert r["client"]["argv"][-2:] == ["--trust-home", str(tls_lab.CHROMIUM_HOME)]


def test_https_client_failure_with_secured_capture_is_a_conflict(tmp_path):
    r = _record(tmp_path, stdout="000|||||0||60")
    assert {c["field"] for c in r["cross_checks"]["conflicts"]} == {"success"}


def test_http_clients_are_exactly_what_they_were():
    """The default scheme: same argv, URL and config keys as before HTTPS existed."""
    curl = get_client("curl")
    assert curl.argv() == ["curl", "-q", "-sS", "--noproxy", "*", "--max-time", "10", "-o", "/dev/null",
                           "-w", CURL_FORMAT, "http://www.hl.test/"]
    assert get_client("curl", "http") is curl
    cfg = curl.config(["x"], {})
    assert "tls_trust" not in cfg and cfg["url"] == "http://www.hl.test/"
    chromium = get_client("chromium")
    assert chromium.argv(Path("/n.json"))[2:] == ["--url", "http://www.hl.test/chromium.html", "--netlog", "/n.json"]
    assert "tls_trust" not in chromium.config(["x"], {})
    assert get_client("curl@he200").argv()[-1] == "http://www.hl.test/"


def test_http_record_stays_schema_05_without_tls(tmp_path):
    from tests.test_orchestrate import _s1_record
    r = _s1_record()
    assert r["schema_version"] == SCHEMA_VERSION == "0.5"
    assert "tls" not in r and "time_to_secure_connection_ms" not in r["metrics"]
    assert record_scheme(r) == "http"


def test_parse_curl_report_https_extras_and_plain_unchanged():
    plain = parse_curl_report("200|192.0.2.2|0.001|0.02|0.06|1")
    assert "time_appconnect_s" not in plain and "ssl_verify_result" not in plain
    tls = parse_curl_report("200|192.0.2.2|0.001|0.02|0.06|1|0.041|0")
    assert tls["time_appconnect_s"] == 0.041 and tls["ssl_verify_result"] == 0


# --- schema 0.6 -------------------------------------------------------------------------------

def test_schema_rules_for_tls(tmp_path):
    r = _record(tmp_path)
    no_tls = copy.deepcopy(r)
    del no_tls["tls"]
    assert any("time_to_secure_connection_ms only with a tls block" in e for e in validate(no_tls))
    no_tls["metrics"].pop("time_to_secure_connection_ms")
    assert any("tls: required for an https:// run" in e for e in validate(no_tls))
    old = copy.deepcopy(r)
    old["schema_version"] = "0.5"
    assert any("unexpected keys ['tls']" in e for e in validate(old))
    bad = copy.deepcopy(r)
    bad["tls"]["version"]["value"] = 13
    bad["tls"]["trust"]["ca_sha256"] = "XYZ"
    errs = validate(bad)
    assert any("tls.version.value" in e for e in errs) and any("tls.trust.ca_sha256" in e for e in errs)
    neg = copy.deepcopy(r)
    neg["metrics"]["time_to_secure_connection_ms"]["value"] = -1.0
    assert any("must be >= 0" in e for e in validate(neg))


def test_https_url_in_a_05_record_is_refused(tmp_path):
    r = _record(tmp_path)
    r["schema_version"] = "0.5"
    del r["tls"]
    r["metrics"].pop("time_to_secure_connection_ms")
    assert any("needs schema 0.6" in e for e in validate(r))


def test_every_existing_example_record_still_validates():
    for p in sorted((REPO / "examples").glob("*.json")) + [REPO / "docs" / "examples" / "run_record_example.json"]:
        assert validate(json.loads(p.read_text())) == [], p


# --- manifests, batch checks, matrix ------------------------------------------------------------

HEADER = "---\nclients: [curl, chromium]\nscenarios: [C0]\nreps: 1\n{extra}---\n# t\n\n## Sessions in the dataset\n\n" \
         "| # | Client | Scenario | Session | Note |\n|---|---|---|---|---|\n" \
         "| 1 | curl | C0 | `20261205T100000Z` | |\n| 2 | chromium | C0 | `20261205T100100Z` | |\n"


@pytest.mark.parametrize("extra,scheme", [("", "http"), ("scheme: https\n", "https"), ("scheme: http\n", "http")])
def test_manifest_scheme(tmp_path, extra, scheme):
    doc = tmp_path / "m.md"
    doc.write_text(HEADER.format(extra=extra))
    assert sm.load_manifest(doc, require_header=True).shape.scheme == scheme


def test_manifest_scheme_refusals(tmp_path):
    doc = tmp_path / "m.md"
    doc.write_text(HEADER.format(extra="scheme: quic\n"))
    with pytest.raises(sm.DatasetError, match="scheme must be one of"):
        sm.load_manifest(doc)
    doc.write_text(HEADER.format(extra="scheme: https\n").replace("[curl, chromium]", "[curl, curl@he200]")
                   .replace("| chromium |", "| curl@he200 |"))
    with pytest.raises(sm.DatasetError, match="plain HTTP only"):
        sm.load_manifest(doc)


def _write_session(runs: Path, rec: dict, session: str) -> None:
    rec = copy.deepcopy(rec)
    rec["environment"] = {"session_id": session, "git_commit": "abc1234"}
    (runs / f"{rec['run_id']}.json").write_text(json.dumps(rec))


def test_load_runs_refuses_a_scheme_mismatch(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    _write_session(runs, _record(tmp_path), "S")
    assert len(sm.load_runs([("curl", "C0", "S")], runs, expected=1, repo=None, scheme="https")) == 1
    with pytest.raises(sm.DatasetError, match="is https, the dataset is http"):
        sm.load_runs([("curl", "C0", "S")], runs, expected=1, repo=None)


def test_check_batch_flags_a_scheme_mismatch_and_reruns_with_scheme(tmp_path):
    rec = _record(tmp_path)
    gen = tmp_path / "data" / "generated"
    for d in ("runs", "logs"):
        (gen / d).mkdir(parents=True)
    (tmp_path / "captures").mkdir()
    pcap = tmp_path / "captures" / f"{rec['run_id']}.pcap"
    pcap.write_bytes(b"x")
    import hashlib
    rec["evidence"]["pcap_sha256"] = hashlib.sha256(b"x").hexdigest()
    rec["evidence"]["pcap_path"] = f"captures/{rec['run_id']}.pcap"
    _write_session(gen / "runs", rec, "S")
    (gen / "logs" / f"{rec['run_id']}.log").write_text(f"run_id: {rec['run_id']}\nscenario: C0\nsession: S\n")
    ok = cb.check_batch("curl", "C0", 1, ["S"], repo=tmp_path, scheme="https")
    assert ok.ok, cb.report(ok)
    wrong = cb.check_batch("curl", "C0", 1, ["S"], repo=tmp_path)
    assert not wrong.ok and "record is https, the batch is http" in cb.report(wrong)
    missing = cb.check_batch("curl", "C0", 2, ["S"], repo=tmp_path, scheme="https")
    assert cb.rerun_commands(missing)[0].endswith("--scheme https")


def test_matrix_passes_and_keeps_the_scheme(capsys):
    assert "--scheme" not in run_matrix.orchestrator_cmd("S1", "curl")
    cmd = run_matrix.orchestrator_cmd("S1", "curl", scheme="https")
    assert cmd[cmd.index("--scheme") + 1] == "https"
    plan = [(1, "C0", "curl"), (2, "C0", "chromium")]
    assert run_matrix.resume_command(plan, 1, False, ["--scheme", "https"]).endswith("--from 2 --scheme https")
    assert run_matrix.resume_command(plan, 1, False, []).endswith("--from 2")
    assert run_matrix.main(["--dry-run", "--scheme", "https"]) == 0
    out = capsys.readouterr().out
    assert "over https" in out and out.count("--scheme https") == 14


def test_orchestrator_dry_run_https(capsys):
    assert o.main(["--client", "chromium", "--scenario", "S1", "--dry-run", "--scheme", "https"]) == 0
    out = capsys.readouterr().out
    assert "scheme https (https://www.hl.test/chromium.html)" in out
    assert "tls.sh verify" in out and "nginx_https.conf" in out
    assert "--trust-home" in out and "tcp port 443" in out


def test_orchestrator_refuses_https_for_a_curl_variant():
    with pytest.raises(SystemExit):
        o.main(["--client", "curl@he200", "--scenario", "S1", "--dry-run", "--scheme", "https"])


def test_orchestrator_http_dry_run_mentions_no_tls(capsys):
    assert o.main(["--scenario", "C0", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "tls" not in out.lower().replace("tcp port 443", "") and "nginx.conf" in out


# --- trust: no certificate-error override, ever -------------------------------------------------

def test_no_certificate_error_override_anywhere_in_the_runner():
    for p in (REPO / "src" / "runner").glob("*.py"):
        text = p.read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for bad in ("ignore_https_errors=True", "ignoreHTTPSErrors: true", "'--ignore-certificate-errors'",
                    '"--ignore-certificate-errors"', "--insecure", '"-k"', "'-k'"):
            assert bad not in code, f"{p.name}: {bad}"
    assert not any("ignore-certificate" in a for a in client_chromium.launch_args("/n.json"))
    https = get_client("curl", "https").argv()
    assert "-k" not in https and "--insecure" not in https
    assert https[https.index("--cacert") + 1] == str(tls_lab.CA_PEM)


def test_browser_env_only_changes_home_and_only_for_https(monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    assert client_chromium.browser_env(None) is None
    env = client_chromium.browser_env("/lab/home")
    assert env["HOME"] == "/lab/home" and {k: v for k, v in env.items() if k != "HOME"} == \
        {k: v for k, v in os.environ.items() if k != "HOME"}


# --- server config and lab TLS material ---------------------------------------------------------

def test_nginx_https_conf_serves_the_same_content_on_443_with_tls13_only():
    http = (REPO / "src" / "config" / "nginx.conf").read_text()
    https = (REPO / "src" / "config" / "nginx_https.conf").read_text()
    returns = re.compile(r"^\s*return 200 .*$", re.M)
    assert returns.findall(http) == returns.findall(https)
    assert re.findall(r"^\s*listen (.*);", https, re.M) == ["192.0.2.2:443 ssl", "[2001:db8:28:6::2]:443 ssl"]
    assert re.search(r"^\s*ssl_protocols TLSv1\.3;", https, re.M)
    assert "keepalive_timeout 0;" in https and "http2" not in re.sub(r"#.*", "", https)
    for d in ("ssl_session_tickets off;", "ssl_session_cache   off;", "ssl_early_data      off;", "NumTickets 0;"):
        assert d in https


def test_render_nginx_conf(tmp_path):
    path, sha = tls_lab.render_nginx_conf(tmp_path, tls_dir=Path("/lab/tls"))
    text = path.read_text()
    assert "@TLS_DIR@" not in text and "ssl_certificate     /lab/tls/server.pem;" in text
    import hashlib
    assert hashlib.sha256(text.encode()).hexdigest() == sha


needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


@needs_openssl
def test_tls_script_setup_verify_teardown(tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "LD_LIBRARY_PATH")}
    env.update(HL_TLS_DIR=str(tmp_path / "tls"), HL_TLS_NSS="0")
    script = str(REPO / "src" / "lab" / "tls.sh")
    out = subprocess.run([script, "setup"], capture_output=True, text=True, env=env)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "TLS verify: PASS" in out.stdout and "FAIL" not in out.stdout
    d = tmp_path / "tls"
    assert oct((d / "ca.key").stat().st_mode & 0o777) == "0o600"
    fp = re.search(r"ca\.pem sha256 ([0-9a-f]{64})", out.stdout).group(1)
    assert tls_lab.cert_sha256(d / "ca.pem") == fp
    again = subprocess.run([script, "setup"], capture_output=True, text=True, env=env)
    assert "exists: CA" in again.stdout and tls_lab.cert_sha256(d / "ca.pem") == fp   # idempotent: kept
    (d / "server.pem").write_text((d / "ca.pem").read_text())                          # wrong leaf
    bad = subprocess.run([script, "verify"], capture_output=True, text=True, env=env)
    assert bad.returncode == 1 and "FAIL" in bad.stdout
    down = subprocess.run([script, "teardown"], capture_output=True, text=True, env=env)
    assert down.returncode == 0 and not d.exists()


def test_tls_missing_lists_what_an_https_session_needs(tmp_path):
    assert len(tls_lab.missing(tmp_path)) == 4
