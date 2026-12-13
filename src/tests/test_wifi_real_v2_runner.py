"""The wifi-real-v2 runner without sudo, radios or network: its rules against the design document, the text parsers,
the check judged from captures, record schema 0.10, whole runs against a fake lab that writes real pcap files,
the block loop (repeats, deadline, resuming) and the start conditions."""

from __future__ import annotations

import copy
import json
import re
import struct
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from analysis import link_legs as ll
from analysis.validate_record import link_problems, record_link, validate
from probe import replay as rp
from runner import orchestrate as o
from runner import wifi_real_lab
from runner import wifi_real_v2 as v2
from tests import pcapgen as pg
from tests.test_orchestrate import GOOD_SUMMARY
from tests.test_wifi_real_lab import call
from tests.test_wifi_real_runner import SNAP_POST, SNAP_PRE, STATIC

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "findings" / "wifi_real_v2.md").read_text(encoding="utf-8")
C4, S4, C6, S6 = "192.0.2.1", "192.0.2.2", "2001:db8:28:6::1", "2001:db8:28:6::2"
MS = 1_000_000


# --- pcap files --------------------------------------------------------------------------------------

def eth(ip: bytes) -> bytes:
    return bytes(12) + (b"\x08\x00" if ip[0] >> 4 == 4 else b"\x86\xdd") + ip


def echo(family: str, kind: str, ident: int, seq: int) -> bytes:
    t = {("v4", "request"): 8, ("v4", "reply"): 0, ("v6", "request"): 128, ("v6", "reply"): 129}[family, kind]
    a, b = (C4, S4) if family == "v4" else (C6, S6)
    body = struct.pack(">BBHHH", t, 0, 0, ident, seq) + bytes(56)
    return pg._ip(*((a, b) if kind == "request" else (b, a)), 1 if family == "v4" else 58, body)


def write_pcap(path: Path, frames: list[tuple[int, bytes]], linktype: int = 1) -> None:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
    for ts, f in sorted(frames, key=lambda x: x[0]):
        out += struct.pack("<IIII", ts // 10**9, ts % 10**9 // 1000, len(f), len(f)) + f
    path.write_bytes(out)


def echo_frames(family, t, seq, up=0.6, netem=10.1, down=0.8, through=True, ident=7):
    """{iface: [(ts, frame)]} for one ping; through=False: netem drops the request."""
    req, rep = eth(echo(family, "request", ident, seq)), eth(echo(family, "reply", ident, seq))
    t1, t2, t3, t4 = (t + round(x * MS) for x in (up, up + netem, up + 2 * netem, up + 2 * netem + down))
    out = {ll.STA: [(t, req)], ll.AP: [(t1, req)], ll.IFB: []}
    if through:
        out[ll.IFB].append((t2, req))
        out[ll.AP].append((t3, rep))
        out[ll.STA].append((t4, rep))
    return out


def legs_of(tmp_path, family="v4", n=20, **kw):
    frames = {i: [] for i in ll.IFACES}
    for s in range(n):
        for i, f in echo_frames(family, 10**18 + s * 100 * MS, s + 1, **kw).items():
            frames[i] += f
    for i in ll.IFACES:
        write_pcap(tmp_path / i, frames[i])
    ev = {i: ll.read_events(tmp_path / i) for i in ll.IFACES}
    return ll.echo_legs(ev, family, (0, 2 * 10**18))


def test_legs_split_one_ping_and_a_running_capture_can_be_read(tmp_path):
    one = legs_of(tmp_path, "v6", 1)[0]
    assert one == {"uplink_ms": 0.6, "netem_up_ms": 10.1, "netem_down_ms": 10.1, "downlink_ms": 0.8,
                   "server_side_ms": 20.2, "radio_ms": 1.4, "total_ms": 21.6}
    p = tmp_path / ll.STA
    whole = len(ll.read_events(p))
    p.write_bytes(p.read_bytes()[:-10])          # tcpdump is still writing the last record
    assert len(ll.read_events(p)) == whole - 1
    (tmp_path / "empty").write_bytes(b"")
    assert ll.read_events(tmp_path / "empty") == []


# --- the document's rules ----------------------------------------------------------------------------

def test_rules_are_the_ones_in_the_design():
    for text in ("20 pings per family,\n0.1 s apart", "within 1.0 ms of the configured one-way delay",
                 "at most 1 of 20 pings lost", "radio time (below) of at most 10 ms", "it is repeated up to twice",
                 "repeated at the end of its block, up to twice", "15 Dec 2026, 23:00 IST (17:30 UTC)",
                 "at most 12 minutes", "(block 0)"):
        assert text in DOC, text
    assert (v2.PINGS, v2.PING_INTERVAL_S, v2.NETEM_TOL_MS, v2.MAX_LOST, v2.MAX_RADIO_MS) == (20, 0.1, 1.0, 1, 10.0)
    assert (v2.PRE_CHECK_TRIES, v2.MAX_REPEATS, v2.PILOT_MAX_BLOCK_S) == (3, 2, 720)
    assert v2.DEADLINE == datetime(2026, 12, 15, 17, 30, tzinfo=timezone.utc)
    assert len(v2.unit_runs("block", 0)) == 14
    assert sorted(v2.unit_runs("pair", 1)) == [("chromium", "Gv6d300"), ("curl", "Gv6d200")]


# --- parsers -----------------------------------------------------------------------------------------

TC = """qdisc prio 1: root refcnt 2 bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
 Sent 900 bytes 99 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc netem 30: parent 1:3 limit 1000 delay 10ms loss 100%
 Sent 100 bytes 3 pkt (dropped 20, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc pfifo 10: parent 1:1 limit 1000p
 Sent 80 bytes 2 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc netem 20: parent 1:2 limit 1000 delay 310ms
 Sent 500 bytes 7 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 196b 2p requeues 0
"""


def test_band_counts_agree_with_the_lab_script_and_settings_are_read():
    assert v2.band_counts(TC) == {"default": 2, "v4": 9, "v6": 23}
    assert call("hl_fam_counts", stdin=TC).stdout.strip() == "default=2 v4=9 v6=23"
    assert v2.netem_settings(TC) == {"v4": {"delay_ms": 310.0, "loss_pct": 0.0}, "v6": {"delay_ms": 10.0, "loss_pct": 100.0}}
    with pytest.raises(ValueError):
        v2.band_counts("qdisc noqueue 0: root refcnt 2\n")


def ping_text(times, sent=20, errors=0):
    err = f"+{errors} errors, " if errors else ""
    return ("".join(f"64 bytes from x: icmp_seq={i} ttl=64 time={t} ms\n" for i, t in enumerate(times, 1))
            + f"\n{sent} packets transmitted, {len(times)} received, {err}5% packet loss, time 1999ms\n")


def test_parse_ping():
    p = v2.parse_ping(ping_text([21.0, 23.0, 22.0], errors=2))
    assert (p["median_ms"], p["min_ms"], p["max_ms"], p["sent"], p["received"], p["errors"]) == (22.0, 21.0, 23.0, 20, 3, 2)
    none = v2.parse_ping(ping_text([]))
    assert none["median_ms"] is None and none["loss_pct"] == 100 and v2.parse_ping("ping: broken") == {}


# --- the check ---------------------------------------------------------------------------------------

BASE = {"delay_ms_each_way": 10, "loss_pct": 0}
DEAD = {"delay_ms_each_way": 10, "loss_pct": 100}


def growth(family="v4", own_ap=20, own_ifb=20, other=0, default=0):
    o_ = "v6" if family == "v4" else "v4"
    return {"ap": {family: own_ap, o_: other, "default": default}, "ifb": {family: own_ifb, o_: 0, "default": 0}}


def judge(legs, want=BASE, times=None, g=None, errors=0):
    times = [21.6] * sum(x["total_ms"] is not None for x in legs) if times is None else times
    return v2.check_family("v4", want, v2.parse_ping(ping_text(times, errors=errors)), legs, g or growth())


def test_check_passes_on_netem_whatever_the_radio_adds(tmp_path):
    assert judge(legs_of(tmp_path))["problems"] == []
    slow = judge(legs_of(tmp_path, up=4.0, down=5.5))          # 9.5 ms on the air: measured, not a fault
    assert slow["problems"] == [] and slow["median_ms"]["radio_ms"] == 9.5 and len(slow["link_radio_ms"]) == 20
    assert judge(legs_of(tmp_path, netem=10.99))["problems"] == []


def test_check_fails_on_each_fault(tmp_path):
    late = judge(legs_of(tmp_path, netem=11.2))["problems"]
    assert len(late) == 2 and "client to server took 11.2 ms" in late[0] and "server to client" in late[1]
    assert "limit 10 ms" in judge(legs_of(tmp_path, up=6, down=6))["problems"][0]
    two_lost = legs_of(tmp_path)
    for x in two_lost[:2]:
        x.update(total_ms=None, netem_down_ms=None, downlink_ms=None, radio_ms=None)
    assert any("2 of 20 pings lost" in p for p in judge(two_lost)["problems"])
    assert judge(two_lost[1:] + two_lost[-1:])["problems"] == []          # one lost ping is allowed
    assert any("in the v6 band of ap" in p for p in judge(legs_of(tmp_path), g=growth(other=1))["problems"])
    assert any("in the default band of ap" in p for p in judge(legs_of(tmp_path), g=growth(default=1))["problems"])
    assert any("expected 20 pings" in p for p in judge(legs_of(tmp_path, n=19))["problems"])


def test_blackhole_check(tmp_path):
    dead = legs_of(tmp_path, through=False)
    assert judge(dead, DEAD, g=growth(own_ap=0))["problems"] == []
    assert any("requests left hl-ifbr" in p for p in judge(legs_of(tmp_path), DEAD)["problems"])
    assert any("ICMP errors" in p for p in judge(dead, DEAD, errors=3)["problems"])
    dead[0]["uplink_ms"] = None
    assert any("only 19 of 20" in p for p in judge(dead, DEAD)["problems"])


def test_settings_problems():
    good = {"v4": {"delay_ms": 10.0, "loss_pct": 0.0}, "v6": {"delay_ms": 10.0, "loss_pct": 100.0}}
    sc = {"v4": BASE, "v6": DEAD}
    assert v2.settings_problems(sc, {"hl-rap": good, "hl-ifbr": good}) == []
    bad = copy.deepcopy(good)
    bad["v6"]["loss_pct"] = 0.0
    assert "hl-rap v6" in v2.settings_problems(sc, {"hl-rap": bad, "hl-ifbr": good})[0]


# --- whole runs against a fake lab -------------------------------------------------------------------

class FakeLab:
    """Answers the runner's commands and appends what each interface would have captured."""

    def __init__(self, monkeypatch, winner="v6"):
        self.netem = {f: dict(BASE) for f in ("v4", "v6")}
        self.count = {d: {"default": 0, "v4": 0, "v6": 0} for d in (ll.AP, ll.IFB)}
        self.frames: dict[str, list] = {}
        self.paths: dict[str, Path] = {}
        self.late_checks, self.pings, self.dropped, self.snap_post, self.clients = set(), 0, 0, SNAP_POST, 0
        self.states = 0
        monkeypatch.setattr(o, "sh", self.sh)
        monkeypatch.setattr(o, "start_capture", self.start_capture)
        monkeypatch.setattr(o, "stop_capture", self.stop_capture)
        monkeypatch.setattr(o, "run_client", self.run_client)
        monkeypatch.setattr(o, "TAIL_WAIT_S", 0.3)
        monkeypatch.setattr(v2, "QUIET_S", 0)
        monkeypatch.setattr(v2, "FLUSH_S", 0)

    def flush(self):
        for name, p in self.paths.items():
            write_pcap(p, self.frames[name], 101 if name == "any" else 1)

    def start_capture(self, ctx, pcap, log, argv=None):
        name = argv[argv.index("-i") + 1] if argv else "any"
        self.paths[name], self.frames[name] = pcap, []
        self.flush()
        return name

    def stop_capture(self, name, log):
        self.flush()
        self.paths.pop(name)
        return GOOD_SUMMARY.replace("0 packets dropped", f"{self.dropped if name == ll.AP else 0} packets dropped")

    def tc(self, dev):
        out = ""
        for band, h in (("default", "10:"), ("v4", "20:"), ("v6", "30:")):
            spec = "pfifo 10: parent 1:1" if band == "default" else (
                f"netem {h} parent 1:{h[0]} limit 1000 delay {self.netem[band]['delay_ms_each_way']}ms"
                + (" loss 100%" if self.netem[band]["loss_pct"] else ""))
            out += f"qdisc {spec}\n Sent 0 bytes {self.count[dev][band]} pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n"
        return out

    def sh(self, ctx, argv, log, check=True, timeout=120):
        line, out = " ".join(argv), ""
        if "netem.sh" in line:
            fam, delay, loss = argv[-3], float(argv[-2]), float(argv[-1])
            self.netem[fam] = {"delay_ms_each_way": int(delay), "loss_pct": int(loss)}
        elif argv[0] == "tc":
            out = self.tc(argv[-1])
        elif "ping" in argv:
            out = self.ping("v4" if "-4" in argv else "v6")
        elif "wifi_real_state.sh" in line:
            out = SNAP_PRE if self.states % 2 == 0 else self.snap_post
            self.states += 1
        elif "link show" in line:
            out = "2: hl-rsta: <UP>\n3: hl-ctlc@if2: <UP>\n"
        else:
            raise AssertionError(line)
        return subprocess.CompletedProcess(argv, 0, out, "")

    def ping(self, fam):
        self.pings += 1
        n, through = self.netem[fam], self.netem[fam]["loss_pct"] == 0
        extra = 1.5 if (self.pings + 1) // 2 in self.late_checks else 0.1
        t0, times = time.time_ns(), []
        for s in range(20):
            for i, f in echo_frames(fam, t0 + s * 1000, s + 1, netem=n["delay_ms_each_way"] + extra, through=through,
                                    ident=self.pings).items():
                self.frames[i] += f
            times += [2 * (n["delay_ms_each_way"] + extra) + 1.4] if through else []
        self.count[ll.IFB][fam] += 20
        self.count[ll.AP][fam] += 20 if through else 0
        # the replies' timestamps lie in the future, so let the ping take as long as the real one's last reply
        time.sleep((2 * n["delay_ms_each_way"] + 5) / 1000 if through else 0.005)
        self.flush()
        return ping_text(times)

    def run_client(self, argv, env, timeout_s):
        """curl against S1: an IPv6 SYN that vanishes, then IPv4 200 ms later, which wins."""
        self.clients += 1
        t = time.time_ns()
        t4 = t + 200 * MS

        def syn(a, b, sp):
            return pg.ip_tcp(a, b, sp, 80, pg.SYN, seq=100)
        sa = pg.ip_tcp(S4, C4, 80, 40004, pg.SYN | pg.ACK, seq=500, ack=101)
        self.frames["any"] += [(t, syn(C6, S6, 40006)), (t4, syn(C4, S4, 40004)), (t4 + 22 * MS, sa),
                               (t4 + 22 * MS + 50_000, pg.ip_tcp(C4, S4, 40004, 80, pg.ACK, seq=101, ack=501))]
        self.frames[ll.STA] += [(t, eth(syn(C6, S6, 40006))), (t4, eth(syn(C4, S4, 40004))), (t4 + 22 * MS, eth(sa))]
        self.frames[ll.AP] += [(t + MS, eth(syn(C6, S6, 40006))), (t4 + MS, eth(syn(C4, S4, 40004))), (t4 + 21 * MS, eth(sa))]
        self.frames[ll.IFB] += [(t4 + 11 * MS, eth(syn(C4, S4, 40004)))]
        return subprocess.CompletedProcess(argv, 0, "200|192.0.2.2|0.001807|0.222482|0.242880|2", ""), 9000


class Alive:
    def poll(self):
        return None


@pytest.fixture
def runner(tmp_path, monkeypatch):
    monkeypatch.setattr(v2, "REPO", tmp_path)
    dirs = {k: tmp_path / k for k in ("runs", "logs", "lab", "nginx", "captures")}
    for d in dirs.values():
        d.mkdir()
    ctx = o.Ctx(user="sr", uid=-1, gid=-1, lab=o.load_lab_env(), session_id="20261214T100000Z", env={}, env_removed=[],
                link="wifi-real", link_static=dict(STATIC))
    r = v2.Runner(ctx, dirs, o.RunLog(dirs["lab"] / "s.log"), dirs["lab"] / "progress.jsonl", pilot=False)
    r.environment = {"kernel": "7.0.0-43-generic"}
    r.clients = {"curl": (o.get_client("curl", "http"), "curl 8.5.0", {})}
    r.services.dns = r.services.nginx = Alive()
    monkeypatch.setattr(r.services, "ensure_dns", lambda delays, log: None)
    monkeypatch.setattr(r.services, "ensure_server", lambda log: None)
    monkeypatch.setattr(o.Ctx, "chown", lambda self, p: None)
    return r


def record_of(tmp_path, result):
    return json.loads((tmp_path / result["record"]).read_text())


def test_a_whole_run_gives_a_valid_schema_010_record(runner, tmp_path, monkeypatch):
    lab = FakeLab(monkeypatch)
    res = runner.run("block", 3, 2, "curl", "S1", 1)
    assert res["valid"] and res["reasons"] == [] and [c["when"] for c in res["checks"]] == ["pre", "post"]
    rec = record_of(tmp_path, res)
    assert rec["schema_version"] == "0.10" and validate(rec) == [] and record_link(rec) == "wifi-real-v2"
    assert link_problems(rec) == [] and rp.is_wifi_real(rec)
    assert rec["scenario"]["repetition"] == 3 and rec["link"]["unit"] == {"kind": "block", "number": 3, "position": 2, "attempt": 1}
    # targets stay nominal: nothing is raised by the link's own RTT
    assert rec["scenario"]["verify_observed"]["v4"]["target"] == 20
    assert rec["scenario"]["measured_rtt_ms"]["v4"]["value"] == pytest.approx(21.6)
    assert "wifi_real_v2.py check PASS" in rec["scenario"]["measured_rtt_ms"]["v4"]["note"]
    assert rec["packet_observations"]["winning_family"]["value"] == "v4"
    assert rec["metrics"]["inter_family_attempt_delay_ms"]["value"] == pytest.approx(200, abs=0.01)
    assert rec["metrics"]["tcp_setup_time_ms"]["value"] == pytest.approx(222.05, abs=0.01)
    assert rec["link"]["winning_handshake"] == {"family": "v4", "server_side_handshake_ms": 20.0, "radio_handshake_ms": 2.0}
    assert [a["family"] for a in rec["link"]["attempt_legs"]] == ["v6", "v4"]
    assert set(rec["link"]["captures"]) == set(ll.IFACES)
    assert lab.netem == {"v4": BASE, "v6": BASE} and not lab.paths      # baseline restored, no capture left running


def test_what_is_printed_never_shows_the_result(runner, monkeypatch, capsys):
    FakeLab(monkeypatch)
    monkeypatch.setattr(v2, "unit_runs", lambda kind, n: [("curl", "S1")])
    runner.unit("block", 1, now=lambda: v2.DEADLINE - timedelta(hours=1))
    out = capsys.readouterr().out
    assert "block 1 run 1/1 S1 curl attempt 1: valid" in out and not re.search(r"v4|v6|222|setup|win", out)
    events = v2.read_log(runner.progress)
    assert [e["event"] for e in events] == ["unit_start", "run", "unit_end"] and events[-1]["complete"]


def test_a_failed_check_before_the_client_is_repeated_and_no_client_runs_until_it_passes(runner, monkeypatch):
    lab = FakeLab(monkeypatch)
    lab.late_checks = {1, 2}
    res = runner.run("block", 1, 1, "curl", "S1", 1)
    assert res["valid"] and len(res["checks"]) == 4 and lab.clients == 1
    lab = FakeLab(monkeypatch)
    lab.late_checks = {1, 2, 3}
    res = runner.run("block", 1, 1, "curl", "C0", 1)
    assert not res["valid"] and res["record"] is None and lab.clients == 0 and len(res["checks"]) == 3
    assert "check before the run" in res["reasons"][0] and lab.netem == {"v4": BASE, "v6": BASE}


@pytest.mark.parametrize("fault,needle", [
    (lambda lab: lab.late_checks.add(2), "check after the run"),
    (lambda lab: setattr(lab, "dropped", 4), "capture hl-rap: 4 packets dropped"),
    (lambda lab: setattr(lab, "snap_post", SNAP_POST.replace("state=off", "state=on")), "link check failed: power_save_off"),
])
def test_lab_faults_make_a_run_invalid_but_its_record_is_kept(runner, tmp_path, monkeypatch, fault, needle):
    fault(FakeLab(monkeypatch))
    res = runner.run("block", 1, 1, "curl", "S1", 1)
    assert not res["valid"] and any(needle in r for r in res["reasons"]), res["reasons"]
    rec = record_of(tmp_path, res)
    assert validate(rec) == [] and rec["link"]["validity"]["reasons"] == res["reasons"]


def test_a_client_error_is_a_result_not_a_fault(runner, tmp_path, monkeypatch):
    lab = FakeLab(monkeypatch)
    ok = lab.run_client

    def failing(argv, env, timeout_s):
        return subprocess.CompletedProcess(argv, 28, "000||0.0|0.0|10.0|0", "curl: (28) timeout"), ok(argv, env, timeout_s)[1]
    monkeypatch.setattr(o, "run_client", failing)
    res = runner.run("block", 1, 1, "curl", "S1", 1)
    assert res["valid"], res["reasons"]
    assert record_of(tmp_path, res)["outcome"]["success"] is False


def test_an_exception_restores_the_baseline_and_stops_the_captures(runner, monkeypatch):
    lab = FakeLab(monkeypatch)

    def boom(*a):
        raise KeyboardInterrupt
    monkeypatch.setattr(o, "run_client", boom)
    with pytest.raises(KeyboardInterrupt):
        runner.run("block", 1, 1, "curl", "S1", 1)
    assert lab.netem == {"v4": BASE, "v6": BASE} and not lab.paths


def test_ping_only_check_runs_no_client(runner, monkeypatch):
    lab = FakeLab(monkeypatch)
    res = runner.ping_only("Gv6d200", "curl")
    assert res["problems"] == [] and res["median_ms"]["v6"]["netem_up_ms"] == pytest.approx(110.1) and lab.clients == 0
    assert lab.netem == {"v4": BASE, "v6": BASE}


# --- schema 0.10 -------------------------------------------------------------------------------------

@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r["link"].pop("netem_checks"), "link: missing"),
    (lambda r: r["link"].update(link_excess_ms={"v4": 1, "v6": 1}), "link: unexpected keys"),
    (lambda r: r["link"].update(type="wifi-real"), "link.type: must be 'wifi-real-v2'"),
    (lambda r: r["link"]["unit"].update(kind="session"), "link.unit"),
    (lambda r: r["link"]["netem_checks"]["pre"][-1].update(problems=["x"], **{"pass": False}), "must have passed"),
    (lambda r: r["link"]["netem_checks"].update(pre=[]), "link.netem_checks"),
    (lambda r: r["link"]["captures"].pop("hl-rap"), "link.captures"),
    (lambda r: r["link"]["validity"].update(valid=False), "link.validity"),
    (lambda r: r["link"]["static"].update(phy_ap_driver="mac80211_hwsim"), "link.static.phy_ap_driver"),
    (lambda r: r.update(schema_version="0.9"), "link: missing"),
    (lambda r: r.update(schema_version="0.1"), "unexpected keys"),
])
def test_schema_010_rules(runner, tmp_path, monkeypatch, mutate, needle):
    FakeLab(monkeypatch)
    rec = record_of(tmp_path, runner.run("block", 1, 1, "curl", "S1", 1))
    mutate(rec)
    assert any(needle in e for e in validate(rec)), validate(rec)


# --- blocks, resuming and start conditions -----------------------------------------------------------

def scripted(runner, monkeypatch, bad: dict):
    """Replace run(): {(client, scenario): how many attempts are invalid}."""
    seen = []

    def run(kind, number, pos, client, sid, attempt):
        seen.append((client, sid, attempt))
        valid = attempt > bad.get((client, sid), 0)
        return {"run_id": f"r{len(seen)}", "kind": kind, "number": number, "position": pos, "client": client, "scenario": sid,
                "attempt": attempt, "valid": valid, "reasons": [] if valid else ["x"], "record": None, "checks": [], "wall_s": 1}
    monkeypatch.setattr(runner, "run", run)
    return seen


def before():
    return v2.DEADLINE - timedelta(hours=1)


def test_invalid_runs_are_repeated_at_the_end_of_the_block(runner, monkeypatch):
    order = v2.unit_runs("block", 1)
    seen = scripted(runner, monkeypatch, {order[0]: 2, order[3]: 1})
    runs, _ = runner.unit("block", 1, now=before)
    assert [x[:2] for x in seen[:14]] == order
    assert seen[14:] == [(*order[0], 2), (*order[3], 2), (*order[0], 3)] and sum(r["valid"] for r in runs) == 14
    assert v2.todo(v2.read_log(runner.progress))[0] == ("block", 2)


def test_three_invalid_attempts_stop_the_campaign_and_the_block_is_run_again_later(runner, monkeypatch):
    cell = v2.unit_runs("block", 1)[5]
    scripted(runner, monkeypatch, {cell: 3})
    with pytest.raises(v2.Stop, match="invalid 3 times"):
        runner.unit("block", 1, now=before)
    events = v2.read_log(runner.progress)
    assert events[-1]["event"] == "unit_end" and not events[-1]["complete"]
    assert v2.todo(events)[0] == ("block", 1) and v2.tries(events, "block", 1) == 1


def test_no_run_starts_after_the_deadline(runner, monkeypatch):
    times = iter([before()] * 5 + [v2.DEADLINE] * 20)
    seen = scripted(runner, monkeypatch, {})
    with pytest.raises(v2.Deadline):
        runner.unit("block", 2, now=lambda: next(times))
    assert len(seen) == 5 and not v2.read_log(runner.progress)[-1]["complete"]


def test_pairs_come_after_the_blocks():
    units = v2.todo([])
    assert units[:20] == [("block", b) for b in range(1, 21)] and units[20:] == [("pair", p) for p in range(1, 101)]


def verdict(ok=True, commit="abc1234"):
    return {"event": "pilot_verdict", "session": "S", "pass": ok, "git_commit": commit}


@pytest.mark.parametrize("events,changed,needle", [
    ([], "", "no v2 pilot"), ([verdict(False)], "", "did not pass"), ([verdict(), verdict(False)], "", "did not pass"),
    ([verdict(commit="abc1234-dirty")], "", "-dirty code"), ([verdict()], "src/lab/lib.sh", "run the pilot again"),
])
def test_campaign_needs_a_passed_pilot_on_the_same_code(events, changed, needle):
    assert needle in v2.pilot_problem(events, lambda commit: changed)


def test_campaign_starts_after_a_passed_pilot():
    assert v2.pilot_problem([verdict(False), verdict()], lambda commit: "") is None


def test_pilot_verdict():
    good = [{"valid": True, "reasons": [], "checks": [{"when": "pre", "problems": []}, {"when": "post", "problems": []}]}] * 14
    cross = [{"problems": []}, {"problems": []}]
    assert all(x[1] for x in v2.pilot_verdict(good, cross, 400))
    assert [x[1] for x in v2.pilot_verdict(good, cross, 721)] == [True, True, True, False]
    late = {"valid": False, "reasons": ["check after the run: late"], "checks": [{"when": "post", "problems": ["late"]}]}
    assert [x[1] for x in v2.pilot_verdict(good + [late], cross, 400)] == [False, False, False, True]
    assert not v2.pilot_verdict(good, [{"problems": ["v6: netem"]}, {"problems": []}], 400)[1][1]


def test_dry_run_needs_no_root_and_touches_only_the_lab(capsys):
    assert v2.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "deadline 2026-12-15 17:30 UTC" in out and "netem.sh v6 310 0" in out
    for line in out.splitlines():
        if line.startswith("  ip netns exec"):
            assert line.split()[3] in ("hl-client", "hl-server")


def test_the_runner_uses_the_lab_scripts_and_never_the_host():
    text = (REPO / "src" / "runner" / "wifi_real_v2.py").read_text()
    assert not re.search(r"\b(nmcli|modprobe|rfkill block|iw reg set)\b", text)
    assert wifi_real_lab.cmd_verify_reachability()[-1] == "up"
