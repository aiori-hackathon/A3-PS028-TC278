"""QUIC runs (--scheme quic): records (schema 0.8), Chromium options, Caddy config, UDP 443 verify probe.

No sudo, no lab, no network (the probe test uses a fake Version Negotiation server on localhost).
"""

from __future__ import annotations

import copy
import io
import json
import socket
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

from analysis.parse_pcap import parse
from analysis.validate_record import QUIC_SCHEMA_VERSION, record_scheme, validate
from lab import quic_vn_probe as vn
from runner import client_chromium as cc
from runner import orchestrate as o
from runner import quic_lab
from runner.clients import QUIC_TIMEOUT_S, get_client
from tests import pcapgen as g
from tests.pcapgen import C4, C6, MS, S4, S6

REPO = Path(__file__).resolve().parents[2]
T0 = 1_792_989_112_000_000_000
VERIFY_C0 = """\
PASS RTT v4 median_ms=20.40 min_ms=20.10 max_ms=21.00 loss_pct=0 sent=10 received=10 errors=0 target_ms=20 tol_ms=2.0 PASS
PASS RTT v6 median_ms=20.50 min_ms=20.20 max_ms=21.10 loss_pct=0 sent=10 received=10 errors=0 target_ms=20 tol_ms=2.0 PASS
PASS QUICVN v4 median_ms=20.61 min_ms=20.30 max_ms=21.20 loss_pct=0 sent=10 received=10 errors=0 target_ms=20 tol_ms=2.0 PASS
PASS QUICVN v6 median_ms=20.70 min_ms=20.40 max_ms=21.30 loss_pct=0 sent=10 received=10 errors=0 target_ms=20 tol_ms=2.0 PASS
VERIFY up: PASS (52 checks)
"""
GOOD = "40 packets captured\n40 packets received by filter\n0 packets dropped by kernel\n"
BUILD_INFO = ("go\tgo1.26.0\npath\tgithub.com/caddyserver/caddy/v2/cmd/caddy\n"
              "mod\tgithub.com/caddyserver/caddy/v2\tv2.11.9\th1:x\n"
              "dep\tgithub.com/quic-go/quic-go\tv0.63.0\th1:y\n")
SERVER = {"software": "Caddy v2.11.9 (test)", "build_info": quic_lab.parse_build_info(BUILD_INFO),
          "retry": quic_lab.RETRY_STATEMENT, "config_sha256": "c" * 64}


# Playwright 1.64.1's defaults that matter here, in its order (a reduced copy of coreBundle.js defaultArgs).
PW_DEFAULTS = ["--disable-field-trial-config", cc.PLAYWRIGHT_DISABLE_SWITCH, cc.PLAYWRIGHT_ENABLE_SWITCH, "--headless"]


def _chromium_argv(hev3: bool, netlog: str | None = "/x/n.json") -> list[str]:
    """The switches Chromium receives, built the way Playwright builds them."""
    args, ignored = cc.launch_settings(netlog, quic=True, hev3=hev3)
    return cc.playwright_args(PW_DEFAULTS, args, ignored)


def _report(ok=True, error=None, family="v6", hev3=False, pool_events=None, netlog=True):
    remote = S6 if family == "v6" else S4
    args = cc.launch_args("/x/n.json", quic=True, hev3=hev3)
    argv = _chromium_argv(hev3)
    pool = (76 if hev3 else 0) if pool_events is None else pool_events
    counts = {"QUIC_SESSION": 1, **({"HTTP_STREAM_POOL_JOB_CONTROLLER_CREATED": pool} if pool else {})}
    return json.dumps({
        "ok": ok, "error": error, "http_status": 200 if ok else None,
        "remote_ip": (f"[{remote}]" if family == "v6" else remote) if ok else None, "remote_port": 443 if ok else None,
        "browser_version": "156.0.8078.4", "playwright_version": "1.64.1", "launch_args": args,
        "headless_mode": cc.HEADLESS_MODE, "sandbox": False, "netlog_path": "/x/n.json",
        "url": "https://www.hl.test/chromium.html", "launch_check": "ok",
        "quic": {"forced_origin": cc.QUIC_ORIGIN, "happy_eyeballs_v3_switch": hev3, "nav_timeout_ms": 60000,
                 "playwright_args_removed": cc.ignored_default_args(True, hev3),
                 "playwright_injected_args": cc.injected_args("chromium " + " ".join(argv), args),
                 "netlog": ({"command_line": "chromium " + " ".join(argv), "active_field_trials": [],
                             "event_counts": counts, "quic_sessions": [], "quic_session_closes": []}
                            if netlog else None)}})


def _record(tmp_path, frames, client="chromium", ok=True, error=None, family="v6", seen=None, scenario="C0",
            **report):
    p = tmp_path / "q.pcap"
    p.write_bytes(g.pcap(sorted(frames, key=lambda f: f[0]), nanosecond=True))
    sc = o.load_scenarios([scenario], client=client)
    start = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
    spec = get_client(client, "quic")
    return o.build_record(
        run_id=o.make_run_id(start, scenario, 1, client), scenario_id=scenario, sc=sc[scenario], repetition=1,
        run_start=start, client_version="Chromium 156.0.8078.4", argv=spec.argv(Path("/x/n.json")), user="sr",
        environment={}, client_start_ns=T0 - 5 * MS, client_end_ns=T0 + 200 * MS, capture_start_ns=T0 - 10 * MS,
        capture_end_ns=T0 + 300 * MS, returncode=0 if ok else 1,
        stdout=_report(ok, error, family, hev3=client.endswith("hev3"), **report), stderr="",
        pre_rtt=o.parse_verify_rtt(VERIFY_C0), pre_ok=True, post_ok=True, pcap_rel="captures/x.pcap",
        pcap_sha256="d" * 64, log_rel="data/generated/logs/x.log", timeline=parse(p),
        capture_stats=o.parse_tcpdump_stats(GOOD), client=client, client_info={"playwright_version": "1.64.1"},
        scheme="quic", quic_context={"server": SERVER, "server_addrs": (S4, S6)},
        pre_quic=o.parse_verify_quic(VERIFY_C0), seen_dcids=seen if seen is not None else set())


def _dns(t0):
    qa, q6 = g.dns_query(1, "www.hl.test", "A"), g.dns_query(2, "www.hl.test", "AAAA")
    return [(t0, g.ip_udp(C4, "198.51.100.53", 33000, 53, qa)), (t0 + 10_000, g.ip_udp(C4, "198.51.100.53", 33001, 53, q6)),
            (t0 + MS, g.ip_udp("198.51.100.53", C4, 53, 33000, g.dns_reply(qa, S4))),
            (t0 + MS + 10_000, g.ip_udp("198.51.100.53", C4, 53, 33001, g.dns_reply(q6, S6)))]


# --- records ------------------------------------------------------------------------------------

@pytest.mark.parametrize("client", ["chromium", "chromium@hev3"])
def test_successful_quic_run_is_a_valid_schema_08_record(tmp_path, client):
    r = _record(tmp_path, _dns(T0) + g.quic_handshake(C6, S6, 40000, T0 + 2 * MS), client=client)
    assert validate(r) == [], validate(r)
    assert r["schema_version"] == QUIC_SCHEMA_VERSION == "0.8" and record_scheme(r) == "quic"
    assert "tls" not in r
    assert r["metrics"]["quic_setup_time_ms"] == {"value": 26.0, "status": "computed"}
    assert r["metrics"]["tcp_setup_time_ms"]["status"] == "not_applicable"
    assert r["packet_observations"]["winning_family"]["value"] == "v6"
    assert r["cross_checks"]["status"] == "agree", r["cross_checks"]
    q = r["quic"]
    assert q["framing"] == "with QUIC forced by --origin-to-force-quic-on (a test flag)"
    assert q["retry_packets"] == 0 and q["server"]["retry"].startswith("Interpretation")
    assert q["verify_udp"]["observed"]["v6"]["observed"]["median_ms"] == 20.7
    assert q["resumption_checks"]["original_dcids_new_in_session"]["value"] is True
    hev3 = r["client"]["config"]["happy_eyeballs_v3"]["setting"]
    assert hev3.startswith("enabled" if client.endswith("hev3") else "default")
    assert q["client_settings"]["netlog_active_field_trials"] == []
    assert ("variant" in r["client"]) == client.endswith("hev3")
    json.dumps(r)


def test_failed_load_writes_a_full_valid_record(tmp_path):
    """Hypothesis B, S1: only IPv6 Initials, never answered; Chromium reports an error. Valid outcome."""
    frames = _dns(T0) + g.quic_handshake(C6, S6, 40000, T0 + 2 * MS, server_answers=False,
                                         initial_retx_ms=(300, 900, 2100))
    r = _record(tmp_path, frames, ok=False, error="net::ERR_QUIC_PROTOCOL_ERROR at https://www.hl.test/chromium.html",
                scenario="S1")
    assert validate(r) == [], validate(r)
    assert r["outcome"]["success"] is False
    assert r["metrics"]["quic_setup_time_ms"]["status"] == "not_observed"
    assert r["packet_observations"]["attempts"]["value"][0]["initial_retransmits"] == 3
    assert r["cross_checks"]["status"] == "agree"
    assert "ERR_QUIC_PROTOCOL_ERROR" in o.summary_line(r)


def test_validator_rejects_broken_quic_records(tmp_path):
    good = _record(tmp_path, g.quic_handshake(C6, S6, 40000, T0))
    r = copy.deepcopy(good)
    del r["quic"]
    assert any("quic: required" in e for e in validate(r))
    r = copy.deepcopy(good)
    r["metrics"]["tcp_setup_time_ms"] = {"value": 1.0, "status": "computed"}
    assert any("not_applicable" in e for e in validate(r))
    r = copy.deepcopy(good)
    r["quic"]["framing"] = "Chromium over QUIC"
    assert any("quic.framing" in e for e in validate(r))
    r = copy.deepcopy(good)
    r["schema_version"] = "0.6"
    assert validate(r)                                   # a quic block is not allowed outside 0.8
    r = copy.deepcopy(good)
    r["client"]["variant"] = "hev3"
    assert any("--hev3" in e or "enabled" in e for e in validate(r))


# --- clients and Chromium options ------------------------------------------------------------------

def test_default_launch_args_unchanged_and_quic_args():
    assert cc.launch_args(None) == ["--disable-quic", f"--disable-features={','.join(cc.DISABLED_FEATURES)}"]
    q = cc.launch_args(None, quic=True)
    assert "--disable-quic" not in q and q[0] == "--origin-to-force-quic-on=www.hl.test:443"
    assert cc.HEV3_SWITCH not in q
    with pytest.raises(ValueError):
        cc.launch_args(None, hev3=True)


DISABLE = "--disable-features=" + ",".join(cc.DISABLED_FEATURES)


def test_exact_launch_settings_for_both_settings():
    """What the runner passes, what it removes, and what Chromium receives: one --enable-features switch
    with exactly Playwright's feature for chromium and Playwright's plus HappyEyeballsV3 for chromium@hev3."""
    assert cc.launch_settings(None, quic=True) == (
        ["--origin-to-force-quic-on=www.hl.test:443", DISABLE], [cc.PLAYWRIGHT_DISABLE_SWITCH])
    assert cc.launch_settings(None, quic=True, hev3=True) == (
        ["--origin-to-force-quic-on=www.hl.test:443", DISABLE,
         "--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3"],
        [cc.PLAYWRIGHT_DISABLE_SWITCH, "--enable-features=CDPScreenshotNewSurface"])
    for hev3, want in ((False, ["--enable-features=CDPScreenshotNewSurface"]),
                       (True, ["--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3"])):
        argv = _chromium_argv(hev3, netlog=None)
        assert [a for a in argv if a.startswith("--enable-features")] == want
        assert [a for a in argv if a.startswith("--disable-features")] == [DISABLE]
        assert cc.check_command_line("chrome " + " ".join(argv), quic=True, hev3=hev3) == []
        assert cc.check_command_line("chrome " + " ".join(argv), quic=True, hev3=not hev3)
    # HTTP/HTTPS runs: unchanged, Playwright's --enable-features stays
    args, ignored = cc.launch_settings(None)
    assert [a for a in cc.playwright_args(PW_DEFAULTS, args, ignored) if a.startswith("--enable-features")] == [
        cc.PLAYWRIGHT_ENABLE_SWITCH]


def test_second_pilot_bug_a_switch_equal_to_an_ignored_default_is_dropped_and_refused(monkeypatch):
    # Pilot 2: plain chromium passed --enable-features=CDPScreenshotNewSurface and also ignored Playwright's
    # identical default; Playwright's filter dropped both, so Chromium got no --enable-features switch.
    pilot2_args = [cc.FORCE_QUIC_SWITCH, DISABLE, cc.PLAYWRIGHT_ENABLE_SWITCH]
    pilot2_ignored = [cc.PLAYWRIGHT_DISABLE_SWITCH, cc.PLAYWRIGHT_ENABLE_SWITCH]
    argv = cc.playwright_args(PW_DEFAULTS, pilot2_args, pilot2_ignored)
    assert not [a for a in argv if a.startswith("--enable-features")]
    assert any("0 --enable-features" in p for p in cc.check_command_line("chrome " + " ".join(argv), quic=True))
    monkeypatch.setattr(cc, "ignored_default_args", lambda quic=False, hev3=False: pilot2_ignored)
    monkeypatch.setattr(cc, "launch_args", lambda netlog, quic=False, hev3=False: pilot2_args)
    with pytest.raises(ValueError, match="drop"):
        cc.launch_settings(None, quic=True)


# The command line Chromium recorded in the first pilot (6 Dec 2026), reduced to the switches that matter:
# Playwright's own --enable-features stayed in and the hev3 run had a second one.
PILOT_PREFIX = "chrome --disable-field-trial-config --enable-features=CDPScreenshotNewSurface --headless "


def test_first_pilot_command_lines_fail_and_the_fixed_ones_pass():
    old_plain = PILOT_PREFIX + " ".join([cc.FORCE_QUIC_SWITCH, f"--disable-features={','.join(cc.DISABLED_FEATURES)}"])
    old_hev3 = old_plain + " --enable-features=HappyEyeballsV3"
    assert cc.check_command_line(old_hev3, quic=True, hev3=True)            # two --enable-features switches
    assert any("2 --enable-features" in p for p in cc.check_command_line(old_hev3, quic=True, hev3=True))
    for hev3 in (False, True):
        line = "chrome " + " ".join(_chromium_argv(hev3))
        assert cc.check_command_line(line, quic=True, hev3=hev3) == []
        assert cc.check_command_line(line, quic=True, hev3=not hev3)       # the other setting is refused
    assert cc.check_command_line(old_plain, quic=True) == []                # plain pilot 1 already had one switch


def test_injected_args_are_what_the_runner_did_not_pass():
    ours = cc.launch_args("/n.json", quic=True)
    line = "/x/chrome --disable-field-trial-config --headless " + " ".join(ours) + " --user-data-dir=/tmp/p"
    assert cc.injected_args(line, ours) == ["--disable-field-trial-config", "--headless", "--user-data-dir=/tmp/p"]
    assert cc.injected_args(None, ours) is None


@pytest.mark.parametrize("client, pool, consistent", [
    ("chromium", 0, True), ("chromium", 5, False), ("chromium@hev3", 76, True), ("chromium@hev3", 0, False)])
def test_hev3_state_is_read_from_the_netlog(tmp_path, client, pool, consistent):
    r = _record(tmp_path, g.quic_handshake(C6, S6, 40000, T0), client=client, pool_events=pool)
    assert validate(r) == [], validate(r)
    fs = r["quic"]["client_settings"]["happy_eyeballs_v3_netlog"]
    assert fs["consistent"] is consistent and fs["http_stream_pool_events"] == pool
    fields = [c["field"] for c in r["cross_checks"]["conflicts"]]
    assert ("happy_eyeballs_v3_state" in fields) is (not consistent)
    injected = ["--disable-field-trial-config"] + ([] if client.endswith("hev3") else [cc.PLAYWRIGHT_ENABLE_SWITCH])
    assert r["quic"]["client_settings"]["playwright_injected_args"] == injected + ["--headless"]


def test_no_netlog_means_the_feature_state_is_unconfirmed(tmp_path):
    r = _record(tmp_path, g.quic_handshake(C6, S6, 40000, T0), netlog=False)
    assert r["quic"]["client_settings"]["happy_eyeballs_v3_netlog"]["consistent"] is False
    assert r["cross_checks"]["status"] == "conflict"


def test_quic_command_line_checks():
    base = "chromium " + " ".join(_chromium_argv(False))
    assert cc.check_command_line(base, quic=True) == []
    assert cc.check_command_line(base + " --disable-quic", quic=True)
    assert cc.check_command_line(base, quic=True, hev3=True)                     # HappyEyeballsV3 missing
    hev3 = "chromium " + " ".join(_chromium_argv(True))
    assert cc.check_command_line(hev3, quic=True, hev3=True) == []
    assert cc.check_command_line(hev3, quic=True)                                # plain: wrong feature set
    assert cc.check_command_line(base + " --ignore-certificate-errors", quic=True)
    assert cc.check_command_line("chromium " + " ".join(cc.launch_args("/n.json"))) == []   # http unchanged


@pytest.mark.parametrize("client", ["chromium", "chromium@hev3"])
def test_check_batch_accepts_quic_records_and_refuses_pilot_runs(tmp_path, client):
    import hashlib

    from analysis import check_batch as cb
    rec = _record(tmp_path, g.quic_handshake(C6, S6, 40000, T0), client=client)
    gen = tmp_path / "data" / "generated"
    for d in ("runs", "logs"):
        (gen / d).mkdir(parents=True)
    (tmp_path / "captures").mkdir()
    (tmp_path / "captures" / f"{rec['run_id']}.pcap").write_bytes(b"x")
    rec["evidence"]["pcap_sha256"] = hashlib.sha256(b"x").hexdigest()
    rec["evidence"]["pcap_path"] = f"captures/{rec['run_id']}.pcap"
    (gen / "logs" / f"{rec['run_id']}.log").write_text(f"run_id: {rec['run_id']}\nscenario: C0\nsession: S\n")

    def write(purpose=None):
        r = copy.deepcopy(rec)
        r["environment"] = {"session_id": "S", "git_commit": "abc1234", **({"purpose": purpose} if purpose else {})}
        (gen / "runs" / f"{rec['run_id']}.json").write_text(json.dumps(r))

    write()
    ok = cb.check_batch(client, "C0", 1, ["S"], repo=tmp_path, scheme="quic")
    assert ok.ok, cb.report(ok)
    https = cb.check_batch(client, "C0", 1, ["S"], repo=tmp_path, scheme="https")
    assert "record is quic, the batch is https" in cb.report(https)
    write(o.PILOT_PURPOSE)
    pilot = cb.check_batch(client, "C0", 1, ["S"], repo=tmp_path, scheme="quic")
    assert not pilot.ok and "pilot run" in cb.report(pilot)
    assert cb.rerun_commands(pilot)[0].endswith("--scheme quic")


def test_clients_for_quic():
    plain, hev3 = get_client("chromium", "quic"), get_client("chromium@hev3", "quic")
    assert plain.url == hev3.url == "https://www.hl.test/chromium.html"
    assert plain.timeout_s == hev3.timeout_s == QUIC_TIMEOUT_S
    assert plain.argv()[-1] == "--quic" and hev3.argv()[-2:] == ["--quic", "--hev3"]
    assert "--trust-home" in plain.argv()
    with pytest.raises(ValueError):
        get_client("curl", "quic")
    with pytest.raises(ValueError):
        get_client("chromium@hev3", "https")
    assert get_client("chromium").timeout_s == 60 and get_client("chromium").variant is None


@pytest.mark.parametrize("argv, msg", [
    (["--client", "curl", "--scheme", "quic", "--scenario", "C0"], "Chromium only"),
    (["--client", "chromium", "--scheme", "quic", "--scenario", "C0", "--link", "wifi"], "veth lab only"),
    (["--client", "chromium", "--scheme", "quic", "--scenario", "S4"], "not pre-registered"),
    (["--client", "chromium@hev3", "--scenario", "C0"], "QUIC only"),
    (["--client", "chromium", "--scenario", "C0", "--qlog"], "--qlog"),
])
def test_main_refuses(argv, msg, capsys):
    with pytest.raises(SystemExit):
        o.main([*argv, "--dry-run"])
    assert msg in capsys.readouterr().err


def test_verify_commands_and_quicvn_parsing():
    assert o.cmd_verify(20, "blackhole") == [str(o.LAB / "verify.sh"), "up", "20", "blackhole"]
    assert o.cmd_verify(20, 20, quic=True)[-1] == "--quic"
    q = o.parse_verify_quic(VERIFY_C0)
    assert set(q) == {"v4", "v6"} and q["v4"]["median_ms"] == "20.61"
    assert set(o.parse_verify_rtt(VERIFY_C0)) == {"v4", "v6"}       # the QUICVN lines are not RTT lines


# --- server ------------------------------------------------------------------------------------------

def test_caddy_config_renders_and_keeps_its_settings(tmp_path):
    path, sha = quic_lab.render_caddy_config(tmp_path, tls_dir=Path("/t"), state_dir=Path("/s"))
    cfg = json.loads(path.read_text())
    srv = cfg["apps"]["http"]["servers"]["hl"]
    assert srv["protocols"] == ["h3"] and srv["allow_0rtt"] is False
    assert srv["listen"] == ["192.0.2.2:443", "[2001:db8:28:6::2]:443"]
    pol = srv["tls_connection_policies"][0]
    assert pol["protocol_min"] == pol["protocol_max"] == "tls1.3"
    assert cfg["apps"]["tls"]["session_tickets"] == {"disabled": True}
    assert cfg["admin"]["disabled"] is True
    assert "@" not in path.read_text().replace("@context", "") and len(sha) == 64
    assert cfg["apps"]["tls"]["certificates"]["load_files"][0]["key"] == "/t/server.key"


def test_lab_addresses_match_caddy_listen():
    env = o.load_lab_env()
    srv = json.loads(quic_lab.TEMPLATE.read_text())["apps"]["http"]["servers"]["hl"]
    assert srv["listen"] == [f"{env['V4_ADDR_S']}:443", f"[{env['V6_ADDR_S']}]:443"]


def test_server_argv_and_build_info():
    argv = quic_lab.server_argv(Path("/c.json"), state_dir=Path("/s"), caddy=Path("/b/caddy"))
    assert argv[0] == "env" and "QUIC_GO_DISABLE_GSO=true" in argv and argv[-4:] == ["/b/caddy", "run", "--config", "/c.json"]
    assert not any(a.startswith("QLOGDIR") for a in argv)
    assert "QLOGDIR=/q" in quic_lab.server_argv(Path("/c.json"), qlog_dir=Path("/q"))
    assert quic_lab.parse_build_info(BUILD_INFO) == {"go": "go1.26.0", "caddy": "v2.11.9", "quic_go": "v0.63.0"}


def test_udp_listening():
    ss = ("UNCONN 0 0 192.0.2.2:443 0.0.0.0:*\n"
          "UNCONN 0 0 [2001:db8:28:6::2]:443 [::]:*\n")
    assert quic_lab.udp_listening(ss, ("192.0.2.2", "2001:db8:28:6::2"))
    assert not quic_lab.udp_listening(ss.splitlines()[0], ("192.0.2.2", "2001:db8:28:6::2"))


def test_install_script_pins_the_same_release():
    text = (REPO / "src" / "lab" / "quic_server.sh").read_text()
    assert f"SHA512={quic_lab.CADDY_ARCHIVE_SHA512}" in text
    assert f"VERSION={quic_lab.CADDY_VERSION}" in text and f"QUIC_GO={quic_lab.QUIC_GO_VERSION}" in text
    assert "sudo" not in text.split("set -euo pipefail", 1)[1].replace("not with sudo", "")


# --- UDP 443 verify probe ----------------------------------------------------------------------------

def test_probe_packet_and_vn_matching():
    d, s = b"D" * 8, b"S" * 8
    pkt = vn.probe_packet(d, s)
    assert len(pkt) == 1200 and pkt[1:5] == bytes.fromhex("1a2a3a4a")
    reply = b"\x80" + bytes(4) + b"\x08" + s + b"\x08" + d + (1).to_bytes(4, "big")
    assert vn.is_vn_reply(reply, d, s)
    assert not vn.is_vn_reply(reply, s, d)
    assert not vn.is_vn_reply(b"\xc0" + (1).to_bytes(4, "big") + reply[5:], d, s)


def _fake_vn_server(sock: socket.socket, n: int) -> None:
    for _ in range(n):
        data, addr = sock.recvfrom(2048)
        dl = data[5]
        dcid = data[6:6 + dl]
        sl = data[6 + dl]
        scid = data[7 + dl:7 + dl + sl]
        sock.sendto(b"\x80" + bytes(4) + bytes([len(scid)]) + scid + bytes([len(dcid)]) + dcid
                    + (1).to_bytes(4, "big"), addr)


def test_probe_output_reads_like_ping(tmp_path):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    t = threading.Thread(target=_fake_vn_server, args=(srv, 3), daemon=True)
    t.start()
    out = io.StringIO()
    assert vn.run(4, "127.0.0.1", 3, 0.0, 1.0, out=out, port=srv.getsockname()[1]) == 0
    srv.close()
    text = out.getvalue()
    assert text.count(" time=") == 3
    assert "3 packets transmitted, 3 received, 0% packet loss" in text


def test_probe_with_no_listener_counts_errors():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                           # nothing listens: ICMP port unreachable
    out = io.StringIO()
    assert vn.run(4, "127.0.0.1", 2, 0.0, 0.5, out=out, port=port) == 1
    assert "+" in out.getvalue().splitlines()[-1] and "errors" in out.getvalue()


def test_a_skipped_udp_probe_never_passes_a_quic_run():
    assert o.quic_probe_problem(o.parse_verify_quic(VERIFY_C0)) is None
    skipped = "\n".join(VERIFY_C0.splitlines()[:2]) + (
        "\nSKIP QUICVN v4 v6: no QUIC server listening on UDP 443 in hl-server, so the UDP probe was not run (...)\n"
        "VERIFY up: PASS (50 checks)\n")
    assert o.parse_verify_quic(skipped) == {}
    assert "no QUICVN line for v4, v6" in o.quic_probe_problem(o.parse_verify_quic(skipped))
    one = VERIFY_C0.replace("PASS QUICVN v6", "INFO QUICVN-v6")
    assert "no QUICVN line for v6" in o.quic_probe_problem(o.parse_verify_quic(one))


def test_verify_skips_the_udp_probe_only_when_no_server_listens():
    text = (REPO / "src" / "lab" / "verify.sh").read_text()
    body = text.split("quic_server_listening() {", 1)[1].split("\n}\n", 1)[0]
    assert "ss -Hlun 'sport = :443'" in body and "$NS_SERVER" in body and "grep -q" not in body
    block = text.split("if [[ $QUIC_PROBE == 1 ]]; then\n        if quic_server_listening; then", 1)[1].split("    fi\n}", 1)[0]
    assert block.count("quicvn v") == 2 and 'skip "QUICVN v4 v6: no QUIC server listening' in block
    assert "skip() { printf 'SKIP %s\\n'" in text and "checks=$((checks" not in text.split("skip() {", 1)[1].split("\n", 1)[0]
    assert subprocess.run(["bash", "-n", str(REPO / "src" / "lab" / "verify.sh")]).returncode == 0


def test_verify_reads_probe_output_with_the_ping_parser():
    """verify.sh --quic feeds the probe's output to hl_rtt_stats and hl_rtt_check, unchanged."""
    from tests.test_lab_lib import check, stats
    ok = ("QUIC-VN 192.0.2.2:443 1200 bytes, version 0x1a2a3a4a\n"
          + "".join(f"1208 bytes from 192.0.2.2: vn_seq={i} time=20.{i}00 ms\n" for i in range(1, 11))
          + "10 packets transmitted, 10 received, 0% packet loss\n")
    line = stats(ok).stdout.strip()
    assert line.startswith("median_ms=20.45 ") and "loss_pct=0 sent=10 received=10 errors=0" in line
    assert check("20", line).returncode == 0
    hole = "QUIC-VN x\n10 packets transmitted, 0 received, 100% packet loss\n"
    assert check("blackhole", stats(hole).stdout.strip()).returncode == 0
    loud = "QUIC-VN x\n10 packets transmitted, 0 received, +10 errors, 100% packet loss\n"
    assert check("blackhole", stats(loud).stdout.strip()).returncode == 1


def test_lab_scripts_strict_mode():
    for name in ("quic_server.sh",):
        text = (REPO / "src" / "lab" / name).read_text()
        assert "set -euo pipefail" in text
