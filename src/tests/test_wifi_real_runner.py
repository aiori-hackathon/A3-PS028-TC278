"""The orchestrator side of the wifi-real testbed (--link wifi-real), without sudo, radios or network:
the characterisation's text helpers and rule, the verify targets (nominal + E), the per-run air counters,
the record's link block (schema 0.9) and its validation, the batch check, the matrix, the pilot, the
dry runs, and happylab replay's refusal. Nothing here moves a radio or runs a lab script.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from analysis import check_batch as cb
from analysis import summarise as sm
from analysis.parse_pcap import parse
from analysis.validate_record import LINK_REAL_SCHEMA_VERSION, link_problems, record_link, validate
from probe import replay as rp
from runner import orchestrate as o
from runner import run_matrix, wifi_lab, wifi_pilot, wifi_real_lab
from tests.test_orchestrate import FIX, GOOD_SUMMARY, _s1_record
from tests.test_wifi_real_lab import call, lab_env

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "src" / "lab"


# --- lab.env and the module agree --------------------------------------------------------------------

def test_module_constants_match_lab_env():
    env = lab_env()
    assert wifi_real_lab.AP_DRIVER == env["WIFIR_AP_DRIVER"] and wifi_real_lab.STA_DRIVER == env["WIFIR_STA_DRIVER"]
    assert wifi_real_lab.KERNEL == env["WIFIR_KERNEL"]
    assert wifi_real_lab.PHYS == (env["WIFIR_PHY_S"], env["WIFIR_PHY_C"])
    # the pre-registered characterisation rule (docs/findings/wifi_real.md)
    assert (env["WIFIR_CHAR_PINGS"], env["WIFIR_CHAR_INTERVAL_S"], env["WIFIR_CHAR_IDLE_N"], env["WIFIR_CHAR_IDLE_S"]) \
        == ("500", "0.02", "10", "10")
    assert (env["WIFIR_CHAR_MAX_EXCESS_MS"], env["WIFIR_CHAR_MAX_LOSS_PCT"], env["WIFIR_CHAR_MAX_P95_EXCESS_MS"]) \
        == ("5", "1", "20")


def test_the_rule_in_lab_env_is_the_one_in_the_findings():
    doc = (REPO / "docs" / "findings" / "wifi_real.md").read_text(encoding="utf-8")
    assert "500 pings per family every 0.02 s" in doc and "10 pings each after 10 s idle" in doc
    assert "median excess over the ctl veth is ≤ 5 ms, ping loss ≤ 1 % and the\n  95th percentile excess ≤ 20 ms" in doc


# --- characterisation helpers (bash, pure text) -----------------------------------------------------

def ping_out(times: list[float], sent: int | None = None) -> str:
    sent = len(times) if sent is None else sent
    lines = [f"64 bytes from 192.0.2.2: icmp_seq={i} ttl=64 time={t} ms" for i, t in enumerate(times, 1)]
    return "\n".join(lines + [f"{sent} packets transmitted, {len(times)} received, "
                              f"{100 * (sent - len(times)) / sent:g}% packet loss, time 999ms"]) + "\n"


def summary(times, sent=None) -> dict:
    out = call("hlr_ping_summary", stdin=ping_out(times, sent))
    assert out.returncode == 0, out.stderr
    return dict(kv.split("=") for kv in out.stdout.split())


def test_ping_summary_percentiles_and_loss():
    s = summary([float(i) for i in range(1, 101)], sent=200)       # 1..100 ms, half lost
    assert s["n"] == "100" and s["sent"] == "200" and s["loss_pct"] == "50"
    assert s["median_ms"] == "50.500" and s["p95_ms"] == "95.000" and s["p99_ms"] == "99.000"
    assert s["max_ms"] == "100.000"


def test_ping_summary_adds_up_several_runs_and_has_na_without_replies():
    one = ping_out([2.0]) + ping_out([4.0]) + ping_out([], sent=1)    # three single pings, one lost
    s = dict(kv.split("=") for kv in call("hlr_ping_summary", stdin=one).stdout.split())
    assert s["n"] == "2" and s["sent"] == "3" and s["median_ms"] == "3.000"
    none = dict(kv.split("=") for kv in call("hlr_ping_summary", stdin=ping_out([], sent=5)).stdout.split())
    assert none["median_ms"] == "NA" and none["loss_pct"] == "100"


RADIO = "n=500 sent=500 median_ms=2.400 p95_ms=6.000 p99_ms=11.000 max_ms=20.000 sd_ms=1.000 loss_pct=0"
CTL = "n=500 sent=500 median_ms=0.050 p95_ms=0.080 p99_ms=0.090 max_ms=0.100 sd_ms=0.010 loss_pct=0"
IDLE = "n=10 sent=10 median_ms=3.900 p95_ms=5.000 p99_ms=5.000 max_ms=5.000 sd_ms=0.500 loss_pct=0"


def rule(radio=RADIO, ctl=CTL, idle=IDLE):
    return call("hlr_char_rule", "v4", radio, ctl, idle, "5", "1", "20")


def test_char_rule_pass_and_its_fields():
    out = rule()
    assert out.returncode == 0
    assert out.stdout.strip() == ("CHAR v4 RULE PASS excess_ms=2.350 p95_excess_ms=5.950 p99_excess_ms=10.950 "
                                  "loss_pct=0 idle_median_ms=3.900 idle_minus_steady_ms=1.500")


@pytest.mark.parametrize("radio,why", [
    (RADIO.replace("median_ms=2.400", "median_ms=5.100"), "median excess above 5 ms"),
    (RADIO.replace("loss_pct=0", "loss_pct=1.2"), "loss above 1%"),
    (RADIO.replace("p95_ms=6.000", "p95_ms=20.100"), "p95 excess above 20 ms"),
])
def test_char_rule_fails_on_each_limit(radio, why):
    out = rule(radio)
    assert out.returncode == 1 and " RULE FAIL " in out.stdout and why in out.stdout


def test_char_rule_at_the_limits_passes():
    edge = RADIO.replace("median_ms=2.400", "median_ms=5.050").replace("p95_ms=6.000", "p95_ms=20.050") \
                .replace("loss_pct=0", "loss_pct=1")
    assert rule(edge).returncode == 0


def test_char_rule_without_replies_fails():
    out = rule(radio="n=0 sent=500 median_ms=NA p95_ms=NA p99_ms=NA max_ms=NA sd_ms=NA loss_pct=100")
    assert out.returncode == 1 and "(no replies)" in out.stdout


@pytest.mark.parametrize("nominal", [20, 170, 220, 320, 620])
@pytest.mark.parametrize("excess", [0.0, 0.05, 0.849, 1.25, 2.35, 4.999, -0.3])
def test_target_plus_agrees_with_the_orchestrator(nominal, excess):
    sh = call("hlr_target_plus", str(nominal), f"{excess:.3f}").stdout.strip()
    assert float(sh) == wifi_real_lab.effective_target(nominal, round(excess, 3))


def test_target_plus_keeps_blackhole():
    assert call("hlr_target_plus", "blackhole", "2.3").stdout.strip() == "blackhole"
    assert wifi_real_lab.effective_target("blackhole", 2.3) == "blackhole"


def test_effective_target_refuses_bands():
    with pytest.raises(ValueError):
        wifi_real_lab.effective_target({"band": "loss"}, 1.0)


# --- characterisation output -------------------------------------------------------------------------

CHAR_OUT = f"""== HappyLab wifi-real characterisation (20261214T100000Z): 2026-12-14T10:00:00Z ==
CHAR v4 radio {RADIO}
CHAR v4 ctl {CTL}
CHAR v4 idle {IDLE}
CHAR v4 RULE PASS excess_ms=2.350 p95_excess_ms=5.950 p99_excess_ms=10.950 loss_pct=0 idle_median_ms=3.900 idle_minus_steady_ms=1.500
CHAR v6 radio {RADIO.replace("median_ms=2.400", "median_ms=2.600")}
CHAR v6 ctl {CTL}
CHAR v6 idle {IDLE}
CHAR v6 RULE PASS excess_ms=2.550 p95_excess_ms=5.950 p99_excess_ms=10.950 loss_pct=0 idle_median_ms=3.900 idle_minus_steady_ms=1.300
CHAR VERDICT PASS label=20261214T100000Z measured_utc=2026-12-14T10:00:00Z (verify targets on this link: nominal + E per family)
"""


def test_parse_char_and_excess():
    ch = wifi_real_lab.parse_char(CHAR_OUT)
    assert ch["verdict"] == "PASS" and ch["label"] == "20261214T100000Z"
    assert wifi_real_lab.char_problem(ch) is None
    assert wifi_real_lab.excess_ms(ch) == {"v4": 2.35, "v6": 2.55}
    st = wifi_real_lab.char_static(ch)
    assert st["char_v4_rule_excess_ms"] == "2.350" and st["char_v6_radio_median_ms"] == "2.600"
    assert st["char_v4_idle_median_ms"] == "3.900" and st["char_measured_utc"] == "2026-12-14T10:00:00Z"


def test_a_failed_characterisation_stops_the_session():
    bad = CHAR_OUT.replace("CHAR v6 RULE PASS", "CHAR v6 RULE FAIL").replace("VERDICT PASS", "VERDICT FAIL")
    problem = wifi_real_lab.char_problem(wifi_real_lab.parse_char(bad))
    assert problem and "characterisation FAIL" in problem and "v6: FAIL" in problem


@pytest.mark.parametrize("cut", ["CHAR VERDICT", "CHAR v6 RULE"])
def test_incomplete_characterisation_output_is_refused(cut):
    text = "\n".join(ln for ln in CHAR_OUT.splitlines() if not ln.startswith(cut))
    with pytest.raises(ValueError):
        wifi_real_lab.parse_char(text)


def test_char_script_writes_e_only_on_pass_and_restores_the_baseline():
    text = (LAB / "wifi_real_char.sh").read_text()
    assert text.index('rm -f "$HLR_EXCESS_FILE"') < text.index("hl_set_link v4 0 0")   # no stale E survives
    assert text.index("trap restore EXIT") < text.index("hl_set_link v4 0 0")
    restore = text[text.index("restore() {"):text.index("trap restore EXIT")]
    assert 'hl_set_link v4 "$BASELINE_DELAY_MS" 0' in restore and 'hl_set_link v6 "$BASELINE_DELAY_MS" 0' in restore
    assert "wifi_real_verify.sh\" up" in restore
    passed = text[text.index('if [[ $verdict == PASS ]]'):]
    assert passed.index('write_file "$HLR_EXCESS_FILE"') < passed.index("else")
    assert 'hlr_kernel_check "$(uname -r)" "$WIFIR_KERNEL" || exit 1' in text


def test_new_files_are_removed_by_teardown():
    out = call("printf '%s\\n' \"${HLR_FILES[@]}\"; :")
    assert "/run/hl-wifi-real/link_excess" in out.stdout and "/run/hl-wifi-real/isolation_ref" in out.stdout


def test_state_script_prints_no_hardware_address():
    text = (LAB / "wifi_real_state.sh").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert "hlr_permaddr" not in code and "macaddress" not in code and "bus-info" not in code
    assert "nm_ap_managed" not in code and "ap_phy_before" not in code   # setup state keys are whitelisted


def test_verify_point_mode_needs_the_nominal_targets():
    text = (LAB / "wifi_real_verify.sh").read_text()
    assert 'point targets need --nominal N4 N6' in text
    assert "band targets are not used on this link" in text
    # isolation runs only while exactly one family is impaired, judged on the nominal targets
    assert '$N4 == "$BASELINE_RTT_MS" && $N6 != "$BASELINE_RTT_MS"' in text


# --- the record ----------------------------------------------------------------------------------------

SNAP_PRE = """ap_counts default=0 v4=100 v6=50
ifb_counts default=0 v4=110 v6=60
client_qdisc kinds=noqueue
client_qdisc_stats drops=0 requeues=0 overlimits=0 backlog_pkts=0
station mac=02:68:6c:0b:00:01 connected_time_s=40 authorized=yes associated=yes
air tx_retries=12 tx_failed=0 rx_drop_misc=3 beacon_loss=NA signal_dbm=-31
power_save state=off
rfkill phy=hl-phyrap rfkill=rfkill7 name=hl-phyrap soft=unblocked hard=unblocked
rfkill phy=hl-phyrsta rfkill=rfkill8 name=hl-phyrsta soft=unblocked hard=unblocked
"""
SNAP_POST = (SNAP_PRE.replace("v4=100", "v4=106").replace("v6=60", "v6=63")
             .replace("connected_time_s=40", "connected_time_s=42").replace("tx_retries=12", "tx_retries=15"))
STATIC = {"link": "wifi-real", "phy_ap_driver": "rtw88_8821au", "phy_sta_driver": "rtw89_8852bte",
          "setup_channel": "36", "freq_mhz": "5180"}
E = {"v4": 2.35, "v6": 2.55}


def test_air_counters_and_deltas():
    pre, post = wifi_real_lab.parse_air(SNAP_PRE), wifi_real_lab.parse_air(SNAP_POST)
    assert pre == {"tx_retries": 12, "tx_failed": 0, "rx_drop_misc": 3, "beacon_loss": None, "signal_dbm": -31.0}
    assert wifi_real_lab.air_deltas(pre, post) == {"air_retries": 3, "air_failed": 0, "rx_drop_misc": 0,
                                                   "beacon_loss": None}
    reset = dict(post, tx_retries=1)
    assert wifi_real_lab.air_deltas(pre, reset)["air_retries"] is None     # went down: not a delta


def test_link_block_checks_use_the_wifi_real_phys():
    b = wifi_real_lab.link_block(STATIC, E, SNAP_PRE, SNAP_POST)
    assert b["type"] == "wifi-real" and b["label"] == "Real 802.11 radios (isolated lab BSS)"
    assert b["link_excess_ms"] == E and b["air"]["air_retries"] == 3
    assert all(b["checks"].values()), b["checks"]
    hwsim_names = SNAP_PRE.replace("hl-phyrap", "hl-phyap").replace("hl-phyrsta", "hl-physta")
    assert not wifi_real_lab.link_block(STATIC, E, hwsim_names, hwsim_names)["checks"]["rfkill_unblocked"]


def _record(post: str = SNAP_POST, sc_id: str = "S1") -> dict:
    sc = o.load_scenarios([sc_id])
    start = datetime(2026, 12, 14, 10, 21, 56, tzinfo=timezone.utc)
    targets = wifi_real_lab.effective_targets(o.verify_targets(sc[sc_id]), E)
    verify = ("PASS RTT v4 median_ms=22.40 min_ms=21.10 max_ms=25.60 loss_pct=0 sent=10 received=10 errors=0 "
              "sd_ms=1.10 target_ms=22.4 tol_ms=2.0 PASS\n"
              "PASS RTT v6 median_ms=NA min_ms=NA max_ms=NA loss_pct=100 sent=10 received=0 errors=0 target=blackhole PASS\n")
    return o.build_record(
        run_id=o.make_run_id(start, sc_id, 1), scenario_id=sc_id, sc=sc[sc_id], repetition=1,
        run_start=start, client_version="curl 8.5.0", argv=o.curl_argv(), user="sr",
        environment={"kernel": "7.0.0-43-generic"}, client_start_ns=1792989112200000000,
        client_end_ns=1792989112480000000, capture_start_ns=1792989112100000000,
        capture_end_ns=1792989113000000000, returncode=0, stdout="200|192.0.2.2|0.001807|0.222482|0.242880|2",
        stderr="", pre_rtt=o.parse_verify_rtt(verify), pre_ok=True, post_ok=True,
        pcap_rel="captures/x.pcap", pcap_sha256="a" * 64, log_rel="data/generated/logs/x.log",
        timeline=parse(FIX / "s1_manual_curl.pcap"), capture_stats=o.parse_tcpdump_stats(GOOD_SUMMARY),
        link=wifi_real_lab.link_block(STATIC, E, SNAP_PRE, post), targets=targets)


def test_wifi_real_record_is_schema_09_and_valid():
    r = _record()
    assert r["schema_version"] == LINK_REAL_SCHEMA_VERSION == "0.9"
    assert validate(r) == [] and record_link(r) == "wifi-real" and link_problems(r) == []
    assert "tls" not in r
    # the verify target recorded is the raised one (S1: v4 20 + 2.35), not the nominal 20
    assert r["scenario"]["verify_observed"]["v4"]["target"] == 22.4
    assert r["scenario"]["verify_observed"]["v6"]["target"] == "blackhole"


@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r["link"].pop("link_excess_ms"), "link: missing"),
    (lambda r: r["link"]["link_excess_ms"].update(v6="2.5"), "link.link_excess_ms"),
    (lambda r: r["link"]["air"].update(air_retries=-1), "link.air"),
    (lambda r: r["link"]["air"].pop("air_failed"), "link.air"),
    (lambda r: r["link"].update(type="wifi-hwsim"), "link.type: must be 'wifi-real'"),
    (lambda r: r["link"]["static"].update(phy_ap_driver="mac80211_hwsim"), "link.static.phy_ap_driver: must be 'rtw88_8821au'"),
    (lambda r: r.pop("link"), "link: required in schema 0.9"),
    (lambda r: r.update(schema_version="0.7"), "link: unexpected keys"),
    (lambda r: r.update(schema_version="0.5"), "unexpected keys ['link']"),
])
def test_link_block_rules_for_09(mutate, needle):
    r = copy.deepcopy(_record())
    mutate(r)
    assert any(needle in e for e in validate(r)), validate(r)


def test_a_wifi_hwsim_link_block_is_not_valid_in_09():
    from tests.test_wifi_records import _wifi_record
    r = _wifi_record()
    r["schema_version"] = "0.9"
    assert any("link.type: must be 'wifi-real'" in e for e in validate(r))
    assert validate(_wifi_record()) == []          # and 0.7 records are unchanged


def test_failed_link_check_names_the_wifi_real_radio():
    blocked = SNAP_POST.replace("name=hl-phyrsta soft=unblocked", "name=hl-phyrsta soft=blocked")
    r = _record(blocked)
    assert validate(r) == []
    assert link_problems(r) == ["link check failed: rfkill_unblocked (blocked: hl-phyrsta)"]


# --- orchestrator helpers --------------------------------------------------------------------------

def test_link_targets_and_verify_command():
    assert o.link_targets("veth", (20, "blackhole"), None) == (20, "blackhole")
    assert o.link_targets("wifi-real", (20, 620), E) == (22.4, 622.5)
    with pytest.raises(o.OrchestratorError):
        o.link_targets("wifi-real", (20, 20), None)
    cmd = o.link_verify_cmd("wifi-real", (22.4, "blackhole"), (20, "blackhole"))
    assert cmd == [str(LAB / "wifi_real_verify.sh"), "up", "22.4", "blackhole", "--nominal", "20", "blackhole"]
    assert o.link_verify_cmd("veth", (20, 20), (20, 20)) == o.cmd_verify(20, 20)
    assert o.link_state_cmd("veth") is None and o.link_state_cmd("wifi-real") == [str(LAB / "wifi_real_state.sh")]


@pytest.mark.parametrize("requested,actual,ok,needle", [
    ("wifi-real", "wifi-real", True, None),
    ("wifi-real", "veth", False, "then sudo src/lab/wifi_real_setup.sh"),
    ("veth", "wifi-real", False, "run sudo src/lab/wifi_real_teardown.sh"),
    ("wifi-hwsim", "wifi-real", False, "run sudo src/lab/wifi_real_teardown.sh"),
])
def test_lab_link_mismatch_with_wifi_real(requested, actual, ok, needle):
    msg = o.lab_link_mismatch(requested, actual)
    assert (msg is None) == ok
    if needle:
        assert needle in msg


def test_kernel_problem():
    assert wifi_real_lab.kernel_problem("7.0.0-43-generic") is None
    assert "boot it from GRUB" in wifi_real_lab.kernel_problem("7.0.0-44-generic")


def test_driver_problem():
    assert wifi_real_lab.driver_problem(STATIC) is None
    assert wifi_real_lab.driver_problem(dict(STATIC, phy_sta_driver="rtw89_8852be"))


def test_orchestrator_dry_run_wifi_real(capsys):
    assert o.main(["--scenario", "S2", "--dry-run", "--link", "wifi-real"]) == 0
    out = capsys.readouterr().out
    assert "schema 0.9" in out and "Not lab data" in out
    assert out.count("wifi_real_state.sh") == 3          # session static + before and after the capture
    assert out.count("wifi_real_char.sh") == 1 and out.count("wifi_real_isoref.sh") == 1
    assert "wifi_real_verify.sh up 20+E 620+E --nominal 20 620" in out
    assert "wifi_real_verify.sh up 20+E 20+E --nominal 20 20" in out
    assert "verify.sh up 20 620" not in out.replace("wifi_real_verify.sh", "")
    assert out.index("wifi_real_char.sh") < out.index("wifi_real_isoref.sh")


@pytest.mark.parametrize("args", [["--demo"], ["--scheme", "https"], ["--scheme", "quic", "--client", "chromium"]])
def test_orchestrator_refuses_wifi_real_with(args):
    with pytest.raises(SystemExit):
        o.main(["--scenario", "S1", "--dry-run", "--link", "wifi-real", *args])


def test_matrix_wifi_real(capsys):
    assert run_matrix.main(["--dry-run", "--link", "wifi-real"]) == 0
    out = capsys.readouterr().out
    assert out.count("--link wifi-real") == 14 and "do not move the dongle" in out
    assert run_matrix.main(["--dry-run", "--link", "wifi-real", "--only", "Gv6d200:curl", "--reps", "100"]) == 0
    out = capsys.readouterr().out
    assert "--scenario Gv6d200 --link wifi-real --reps 100" in out
    with pytest.raises(SystemExit):
        run_matrix.main(["--dry-run", "--link", "wifi-real", "--scheme", "https"])


def test_pilot_wifi_real_plan():
    sc = o.load_scenarios(["C0", "S1"], client="curl")
    steps = wifi_pilot.plan(sc, ["C0", "S1"], 2, label="L", link="wifi-real")
    assert steps[0] == ("baseline", "char", wifi_real_lab.cmd_char("L"))
    assert steps[1] == ("baseline", "isoref", wifi_real_lab.cmd_isoref("L"))
    shown = [cmd for _, step, cmd in steps if step.startswith("verify")]
    assert shown[0][1:] == ["up", "20+E", "20+E", "--nominal", "20", "20"]
    real = wifi_pilot.plan(sc, ["S1"], 1, link="wifi-real", excess=E)
    v = [cmd for sid, step, cmd in real if sid == "S1" and step.startswith("verify")][0]
    assert v[1:] == ["up", "22.4", "blackhole", "--nominal", "20", "blackhole"]
    hw = wifi_pilot.plan(sc, ["C0"], 1)
    assert hw[0] == ("baseline", "isoref", wifi_lab.cmd_isoref("<pilot>"))     # wifi-hwsim plan unchanged


def test_pilot_dry_run_wifi_real(capsys):
    assert wifi_pilot.main(["--dry-run", "--link", "wifi-real", "--scenario", "C0"]) == 0
    out = capsys.readouterr().out
    assert "wifi_real_char.sh" in out and "must be 7.0.0-43-generic" in out and "wifi_state.sh" not in out


# --- batch check ---------------------------------------------------------------------------------------

def _batch_tree(tmp_path, rec):
    gen = tmp_path / "data" / "generated"
    for d in ("runs", "logs"):
        (gen / d).mkdir(parents=True)
    (tmp_path / "captures").mkdir()
    (tmp_path / "captures" / f"{rec['run_id']}.pcap").write_bytes(b"x")
    rec["evidence"]["pcap_sha256"] = hashlib.sha256(b"x").hexdigest()
    rec["evidence"]["pcap_path"] = f"captures/{rec['run_id']}.pcap"
    rec["environment"]["git_commit"] = "abc1234"
    (gen / "runs" / f"{rec['run_id']}.json").write_text(json.dumps(rec), encoding="utf-8")
    (gen / "logs" / f"{rec['run_id']}.log").write_text(f"run_id: {rec['run_id']}\nscenario: S1\nsession: S\n")


def test_check_batch_wifi_real(tmp_path):
    _batch_tree(tmp_path, _record())
    ok = cb.check_batch("curl", "S1", 1, ["S"], repo=tmp_path, link="wifi-real")
    assert ok.ok, cb.report(ok)
    assert "(wifi-real)" in cb.report(ok)
    for other in ("veth", "wifi-hwsim"):
        wrong = cb.check_batch("curl", "S1", 1, ["S"], repo=tmp_path, link=other)
        assert not wrong.ok and f"record is over wifi-real, the batch is {other}" in cb.report(wrong)
    missing = cb.check_batch("curl", "S1", 2, ["S"], repo=tmp_path, link="wifi-real")
    assert cb.rerun_commands(missing)[0].endswith("--link wifi-real")
    assert cb.LINK_OF_FLAG["wifi-real"] == "wifi-real"


def test_check_batch_cli_accepts_wifi_real(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cb, "REPO", tmp_path)
    assert cb.main(["--client", "curl", "--scenario", "S1", "--expect", "1", "--session", "S",
                    "--link", "wifi-real"]) == 1                # no runs here: FAIL, but the flag is accepted


# --- replay ----------------------------------------------------------------------------------------------

def test_replay_refuses_wifi_real_records():
    r = _record()
    with pytest.raises(rp.ProbeError, match="wifi-real records"):
        rp.check_scope(r, "x.json")
    only_version = copy.deepcopy(_s1_record())
    only_version["schema_version"] = "0.9"
    with pytest.raises(rp.ProbeError, match="wifi-real records"):
        rp.check_scope(only_version, "x.json")
    assert "not supported in happylab-probe/1" in rp.WIFI_REAL_REFUSAL


# --- dataset loader ---------------------------------------------------------------------------------------

MANIFEST = ("---\nclients: [curl]\nscenarios: [S1]\nreps: 1\n{extra}---\n# t\n\n## Sessions in the dataset\n\n"
            "| # | Client | Scenario | Session | Note |\n|---|---|---|---|---|\n| 1 | curl | S1 | `20261214T100000Z` | |\n")


def _runs_dir(tmp_path, rec, session="20261214T100000Z"):
    runs = tmp_path / "runs"
    runs.mkdir()
    rec = copy.deepcopy(rec)
    rec["environment"] = {"session_id": session, "git_commit": "abc1234", "kernel": "7.0.0-43-generic"}
    (runs / f"{rec['run_id']}.json").write_text(json.dumps(rec))
    return runs


def test_loader_accepts_wifi_real_records_like_wifi_sim(tmp_path):
    runs = _runs_dir(tmp_path, _record())
    got = sm.load_runs([("curl", "S1", "20261214T100000Z")], runs, expected=1, repo=None, link="wifi-real")
    assert len(got) == 1
    with pytest.raises(sm.DatasetError, match="is over wifi-real, the dataset is wifi-hwsim"):
        sm.load_runs([("curl", "S1", "20261214T100000Z")], runs, expected=1, repo=None, link="wifi-hwsim")
    with pytest.raises(sm.DatasetError, match="is over wifi-real, the dataset is veth"):
        sm.load_runs([("curl", "S1", "20261214T100000Z")], runs, expected=1, repo=None)


def test_loader_refuses_a_wifi_real_run_with_a_failed_link_check(tmp_path):
    runs = _runs_dir(tmp_path, _record(SNAP_POST.replace("drops=0 requeues", "drops=2 requeues")))
    with pytest.raises(sm.DatasetError, match="client_qdisc_clean"):
        sm.load_runs([("curl", "S1", "20261214T100000Z")], runs, expected=1, repo=None, link="wifi-real")


@pytest.mark.parametrize("name,link,ok", [("wifi-real", "wifi-real", True), ("wifi-real-crossover", "wifi-real", True),
                                          ("wifi-real", "wifi-hwsim", False), ("other", "wifi-real", False)])
def test_only_the_real_radio_datasets_declare_link_wifi_real(tmp_path, monkeypatch, name, link, ok):
    monkeypatch.setattr(sm, "DATASETS_DIR", tmp_path)
    (tmp_path / f"{name}.md").write_text(MANIFEST.format(extra=f"link: {link}\n"))
    if ok:
        assert sm.load_dataset(name).shape.link == "wifi-real"
    else:
        with pytest.raises(sm.DatasetError, match="real-radio datasets"):
            sm.load_dataset(name)


def test_wifi_real_summary_is_labelled_uncertified_and_out_of_totals(tmp_path):
    runs = _runs_dir(tmp_path, _record())
    doc = tmp_path / "wifi-real.md"
    doc.write_text(MANIFEST.format(extra="link: wifi-real\n"))
    _, got, summary = sm.build(manifest=sm.load_manifest(doc, require_header=True), runs_dir=runs, repo=None)
    d = summary["dataset"]
    assert len(got) == 1 and d["label"] == "Real 802.11 radios (isolated lab BSS)"
    assert d["certified"] is False and d["counted_in_totals"] is False and d["link"] == "wifi-real"
    assert sm.REAL_RADIO_DATASETS == ("wifi-real", "wifi-real-crossover")


def test_other_summaries_carry_no_real_radio_keys():
    from tests.test_wifi_records import _wifi_record
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        runs = tmp / "runs"
        runs.mkdir()
        rec = copy.deepcopy(_wifi_record())
        rec["environment"] = {"session_id": "20261214T100000Z", "git_commit": "abc1234"}
        (runs / f"{rec['run_id']}.json").write_text(json.dumps(rec))
        doc = tmp / "m.md"
        doc.write_text(MANIFEST.format(extra="link: wifi-hwsim\n"))
        _, _, summary = sm.build(manifest=sm.load_manifest(doc, require_header=True), runs_dir=runs, repo=None)
    assert not {"certified", "counted_in_totals", "label", "link"} & summary["dataset"].keys()
