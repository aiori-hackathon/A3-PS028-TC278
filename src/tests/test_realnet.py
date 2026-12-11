"""A2 real-network observation: schedule, filters, client-log parsing, packet metrics, privacy guard,
record validation, summary and its separation from the lab datasets. Synthetic data only."""

from __future__ import annotations

import copy
import json
from collections import Counter
from pathlib import Path

import pytest

from analysis import realnet as ra
from analysis import summarise as sm
from analysis.parse_pcap import parse
from runner import realnet_run as rr
from tests.pcapgen import ACK, MS, SYN, client_hello, ip_tcp, ip_udp, pcap, tls_exchange, tls_record

T = "www.cloudflare.com"
S4, S6 = "203.0.113.10", "2001:db8:5::10"
C4, C6 = "192.0.2.50", "2001:db8:aa:bb:1:2:3:4"
OTHER = "www.gstatic.example"


# --- schedule and filter -----------------------------------------------------------------------

def test_schedule_is_round_robin_and_balanced():
    items = ra.schedule(10)
    assert len(items) == 10 * len(ra.TARGETS) * 4
    assert [i["seq"] for i in items] == list(range(1, len(items) + 1))
    counts = Counter((i["target"], i["client"]) for i in items)
    assert set(counts.values()) == {10} and len(counts) == len(ra.TARGETS) * 4
    for r in range(1, 11):
        rnd = [i for i in items if i["round"] == r]
        firsts = list(dict.fromkeys(i["target"] for i in rnd))
        assert sorted(firsts) == sorted(ra.TARGETS)               # every target every round
        assert firsts[0] == ra.TARGETS[(r - 1) % len(ra.TARGETS)]  # starting target rotates
        per_target = [i["client"] for i in rnd if i["target"] == firsts[0]]
        assert per_target == (["curl", "chromium", "curl-4", "curl-6"] if r % 2
                              else ["chromium", "curl", "curl-6", "curl-4"])
    assert {i["kind"] for i in items if i["client"].startswith("curl-")} == {"reference"}


def test_capture_filter_targets_only():
    f = ra.capture_filter([S6, S4, "2001:DB8:5:0::10"])
    assert f == f"(tcp port 443 or udp port 443) and (host {S6} or host {S4})"  # sorted as text
    with pytest.raises(ValueError):
        ra.capture_filter([])


def test_runner_commands():
    c = rr.curl_argv(T, "curl-6")
    assert c[:2] == ["curl", "-q"] and "-6" in c and "-4" not in c and "-v" in c and c[-1] == f"https://{T}/"
    assert "-k" not in c and "--insecure" not in c
    assert "-4" not in rr.curl_argv(T, "curl") and "-6" not in rr.curl_argv(T, "curl")
    td = rr.tcpdump_argv(Path("/x.pcap"), "sr", "tcp port 443")
    assert td[:4] == ["tcpdump", "-i", "wlp1s0", "-p"] and "--immediate-mode" in td
    w = rr.wrap("sr", ["getent", "ahosts", T], Path("/g.conf"))
    assert w[:5] == ["unshare", "--mount", "--propagation", "private", "--"]
    assert w[-5:] == ["/g.conf", "sr", "getent", "ahosts", T]
    assert "mount --bind \"$gai\" /etc/gai.conf" in rr.WRAP_SCRIPT and "runuser -u" in rr.WRAP_SCRIPT
    assert rr.client_command([str(rr.VENV_PYTHON), str(rr.CHROMIUM_RUNNER), "--netlog", "/w/x_netlog.json"]) == [
        ".venv/bin/python", "src/runner/client_chromium.py", "--netlog", "<run netlog>"]
    ch = rr.chromium_argv(T, Path("/n.json"))
    assert "--trust-home" not in ch and ch[-4:] == ["--url", f"https://{T}/", "--netlog", "/n.json"]


# --- client logs --------------------------------------------------------------------------------

def test_parse_getent_order():
    out = (f"{S6}  STREAM {T}\n{S6}  DGRAM  \n{S6}  RAW    \n{S4}  STREAM \n{S4}  DGRAM \n")
    assert ra.parse_getent(out) == [S6, S4]


def test_parse_curl_verbose():
    err = (f"* Host {T}:443 was resolved.\n* IPv6: 2001:db8:5::10, 2001:db8:5::11\n* IPv4: {S4}\n"
           f"*   Trying [2001:db8:5::10]:443...\n*   Trying {S4}:443...\n"
           f"* Connected to {T} (2001:db8:5::10) port 443\n< set-cookie: x=y\n")
    v = ra.parse_curl_verbose(err)
    assert v == {"ipv6": [S6, "2001:db8:5::11"], "ipv4": [S4], "tried": [S6, S4], "connected": S6}
    assert ra.parse_curl_verbose("* IPv6: (none)\n")["ipv6"] == []


def _netlog(events: list[tuple[str, int, int, dict | None]]) -> dict:
    names = sorted({e[0] for e in events} | {"HOST_RESOLVER_MANAGER_JOB"})
    types = {n: i for i, n in enumerate(names)}
    return {"constants": {"logEventTypes": types},
            "events": [{"type": types[n], "phase": ph, "source": {"id": src}, "params": p} for n, src, ph, p in events]}


def test_netlog_resolver_dns_task_only():
    nl = _netlog([("HOST_RESOLVER_MANAGER_JOB", 7, 1, {"host": f"https://{T}"}),
                  ("HOST_RESOLVER_DNS_TASK", 7, 1, {"secure": False}),
                  ("HOST_RESOLVER_DNS_TASK_EXTRACTION_RESULTS", 7, 0,
                   {"results": [{"query_type": "HTTPS", "type": "metadata", "domain_name": T,
                                 "metadatas": [{"metadata_value": {"supported_protocol_alpns": ["h3", "h2"]}}]}]}),
                  ("HOST_RESOLVER_DNS_TASK", 7, 2, {"results": [{"domain_name": T, "query_type": "UNSPECIFIED",
                                                                "endpoints": [{"address": S6}, {"address": S4}]}]}),
                  ("HOST_RESOLVER_SYSTEM_TASK", 9, 2, {})])   # another job's task: ignored
    r = ra.netlog_resolver(nl, T)
    assert r["jobs"] == 1 and r["dns_task"] == "succeeded" and r["system_task"] == "absent"
    assert r["dns_task_order"] == [S6, S4] and r["https_record_data"] is True
    assert "not shown to apply" in r["gai_conf_sorting"] and "[Interpretation]" in r["gai_conf_sorting"]


def test_netlog_resolver_system_task_after_dns_failure():
    nl = _netlog([("HOST_RESOLVER_MANAGER_JOB", 3, 1, {"host": f"https://{T}"}),
                  ("HOST_RESOLVER_DNS_TASK", 3, 1, {}),
                  ("HOST_RESOLVER_DNS_TASK", 3, 2, {"failure_result": {"error": -819}}),
                  ("HOST_RESOLVER_SYSTEM_TASK", 3, 1, None),
                  ("HOST_RESOLVER_SYSTEM_TASK", 3, 2, {})])
    r = ra.netlog_resolver(nl, T)
    assert r["dns_task"] == "failed" and r["system_task"] == "succeeded"
    assert "can apply" in r["gai_conf_sorting"] and r["https_record_data"] is False
    assert "not known" in ra.netlog_resolver(None, T)["gai_conf_sorting"]
    assert "not known" in ra.netlog_resolver(_netlog([]), T)["gai_conf_sorting"]


# --- packets ------------------------------------------------------------------------------------

def _hello(sni: str) -> list[tuple[str, bytes]]:
    return [("c", tls_record(22, client_hello(sni=sni)))]


def _race_pcap(tmp_path: Path) -> Path:
    """IPv6 first (RTT 40 ms, wins, SNI target), IPv4 20 ms later (RTT 30 ms, completes, no data:
    abandoned), a connection to the same IPv4 address naming another server (set aside), a later
    subresource connection to the target, and two UDP/443 packets."""
    frames = tls_exchange(0, C6, S6, 50001, _hello(T), rtt_ms=40)
    frames += [(20 * MS, ip_tcp(C4, S4, 50002, 443, SYN, seq=7000)),
               (50 * MS, ip_tcp(S4, C4, 443, 50002, SYN | ACK, seq=9000, ack=7001)),
               (50 * MS + 30_000, ip_tcp(C4, S4, 50002, 443, ACK, seq=7001, ack=9001))]
    frames += tls_exchange(10 * MS, C4, S4, 50003, _hello(OTHER), rtt_ms=30)
    frames += tls_exchange(900 * MS, C6, S6, 50004, _hello(T), rtt_ms=40)
    frames += [(500 * MS, ip_udp(C6, S6, 50005, 443, b"q")), (540 * MS, ip_udp(S6, C6, 443, 50005, b"r"))]
    p = tmp_path / "race.pcap"
    p.write_bytes(pcap(sorted(frames, key=lambda f: f[0]), nanosecond=True))
    return p


def test_packet_metrics_race(tmp_path):
    m = ra.packet_metrics(parse(_race_pcap(tmp_path)), T, [S4, S6])
    assert m["winning_family"] == "v6" and m["success"] and m["first_family"] == "v6"
    assert m["tcp_setup_time_ms"] == {"value": 40.03, "status": "computed"}
    assert m["inter_family_attempt_delay_ms"]["value"] == 20.0
    assert m["per_family"]["v6"]["syn_to_synack_ms"]["value"] == 40.0
    assert m["per_family"]["v4"]["syn_to_synack_ms"]["value"] == 30.0
    assert m["per_family"]["v4"]["first_syn_ms"]["value"] == 20.0
    assert [(r["family"], r["result"]) for r in m["attempts"]] == [("v6", "won"), ("v4", "abandoned")]
    assert m["failed_or_abandoned"] == 1
    assert m["later_connections"] == 1 and m["other_server_name_connections"] == 1
    assert m["udp_443"] == {"packets": 2, "v4": 0, "v6": 2}
    assert all("src" not in r and "sport" not in r for r in m["attempts"])


def test_packet_metrics_v4_raced_and_abandoned(tmp_path):
    """IPv6 slow (RTT 400 ms), IPv4 starts 200 ms later and wins; the IPv6 attempt is abandoned."""
    frames = [(0, ip_tcp(C6, S6, 50010, 443, SYN, seq=100)),
              (400 * MS, ip_tcp(S6, C6, 443, 50010, SYN | ACK, seq=300, ack=101)),
              (400 * MS + 30_000, ip_tcp(C6, S6, 50010, 443, ACK, seq=101, ack=301))]
    frames += tls_exchange(200 * MS, C4, S4, 50011, _hello(T), rtt_ms=30)
    p = tmp_path / "v4.pcap"
    p.write_bytes(pcap(sorted(frames, key=lambda f: f[0]), nanosecond=True))
    m = ra.packet_metrics(parse(p), T, [S4, S6])
    assert m["winning_family"] == "v4" and m["first_family"] == "v6"
    assert m["tcp_setup_time_ms"]["value"] == 230.03
    assert m["inter_family_attempt_delay_ms"]["value"] == 200.0
    assert [(r["family"], r["result"]) for r in m["attempts"]] == [("v6", "abandoned"), ("v4", "won")]
    assert m["failed_or_abandoned"] == 1 and m["later_connections"] == 0
    assert m["per_family"]["v6"]["syn_to_synack_ms"]["status"] == "computed"   # it is in the race
    assert m["per_family"]["v6"]["syn_to_synack_ms"]["value"] == 400.0


def test_packet_metrics_no_winner(tmp_path):
    frames = [(0, ip_tcp(C6, S6, 50020, 443, SYN, seq=1)), (1000 * MS, ip_tcp(C6, S6, 50020, 443, SYN, seq=1))]
    p = tmp_path / "none.pcap"
    p.write_bytes(pcap(frames, nanosecond=True))
    m = ra.packet_metrics(parse(p), T, [S6])
    assert not m["success"] and m["tcp_setup_time_ms"]["status"] == "not_available"
    assert m["attempts"][0]["result"] == "no_reply" and m["attempts"][0]["syn_count"] == 2
    assert m["inter_family_attempt_delay_ms"]["status"] == "not_observed"
    assert m["per_family"]["v4"]["first_syn_ms"]["status"] == "not_observed"


# --- privacy ------------------------------------------------------------------------------------

def test_host_identifiers_and_leaks():
    ids = ra.host_identifiers(["192.168.1.12", "2401:db00:8813:25e0:7427:11cf:c133:a4da", "fe80::1"])
    assert "2401:db00:8813:25e0" in ids and "192.168.1.12" in ids and "fe80::1" in ids
    assert ra.leaks('{"dst": "2401:DB00:8813:25E0::99"}', ids) == ["2401:db00:8813:25e0"]
    assert ra.leaks(json.dumps({"dst": S6}), ids) == []


# --- records and summary ------------------------------------------------------------------------

def _record(client: str, rnd: int, packet: dict, target: str = T, complete: bool = True) -> dict:
    meta = {"session": "realnet-20261209T120000Z", "run_id": f"x_{client}_{rnd}", "kind": ra.KINDS[client],
            "client": client, "target": target, "url": f"https://{target}/", "round": rnd, "seq": rnd,
            "time": {"start_utc": f"2026-12-09T12:{rnd:02d}:00Z", "end_utc": f"2026-12-09T12:{rnd:02d}:01Z",
                     "start_local": f"2026-12-09T17:{rnd:02d}:00+05:30", "end_local": f"2026-12-09T17:{rnd:02d}:01+05:30"},
            "code_version": "abc1234", "environment": {"gai_conf": {"used": ra.GAI_CONF_USED}}}
    cap = {"interface": "wlp1s0", "promiscuous": False, "complete": complete}
    return ra.build_record(meta=meta, packet=packet, client_log={"remote_ip": S6}, capture=cap)


def _pk(v4: float | None, v6: float | None, winner: str = "v6", setup: float = 20.0) -> dict:
    def fam(x):
        return {"syn_to_synack_ms": ra.metric(x) if x is not None else ra.metric(None, "not_observed")}
    return {"winning_family": winner, "first_family": winner, "success": True,
            "tcp_setup_time_ms": ra.metric(setup), "inter_family_attempt_delay_ms": ra.metric(None, "not_observed"),
            "per_family": {"v4": fam(v4), "v6": fam(v6)}, "udp_443": {"packets": 0},
            "attempts": [{"family": winner, "dst": S6, "result": "won"}], "failed_or_abandoned": 0}


def test_validate_record():
    rec = _record("curl", 1, _pk(None, 20.0))
    assert ra.validate(rec) == [] and rec["cross_check"] == "agree" and rec["label"] == "Real network, uncontrolled"
    bad = copy.deepcopy(rec)
    bad["packet"]["attempts"][0]["src"] = C6
    assert any("source address" in p for p in ra.validate(bad))
    for key, val in (("label", "Lab"), ("session", "20261209T120000Z"), ("code_version", "abc-dirty"),
                     ("client", "curl@he200")):
        b = copy.deepcopy(rec)
        b[key] = val
        assert ra.validate(b), key
    b = copy.deepcopy(rec)
    b["capture"]["promiscuous"] = True
    assert ra.validate(b)


def test_summary_reference_diff_and_expectation(tmp_path):
    recs = []
    for r in range(1, 11):
        recs.append(_record("curl", r, _pk(None, 20.0 + r)))
        recs.append(_record("chromium", r, _pk(None, 21.0, setup=22.0)))
        recs.append(_record("curl-4", r, _pk(10.0 + r, None, winner="v4")))
        recs.append(_record("curl-6", r, _pk(None, 15.0 + 2 * r)))
    recs.append(_record("curl", 11, _pk(None, 99.0, setup=999.0), complete=False))   # incomplete: not in figures
    s = ra.summarise(recs)
    t = s["targets"][T]
    assert s["runs"] == {"client": 21, "reference": 20}
    assert t["clients"]["curl"]["runs"] == 11 and t["clients"]["curl"]["capture_complete"] == 10
    assert t["clients"]["curl"]["tcp_setup_time_ms_median"] == 20.0
    assert t["reference"]["ipv6_minus_ipv4_ms"]["median"] == 10.5 and t["reference"]["paired_rounds"] == 10
    assert t["reference"]["syn_to_synack_ms_median"] == {"v4": 15.5, "v6": 26.0}
    assert t["comparison_with_lab"]["curl"]["diff_median_vs_reference"]["far_below"] is True
    assert t["comparison_with_lab"]["chromium"]["ipv6_rtt_median_vs_lab_T"]["below"] is True
    assert s["expectation"]["held"] is True
    # a 120 ms difference is not "far below" ~200 ms (half = 100 ms)
    far = [_record("curl-4", 1, _pk(20.0, None, winner="v4")), _record("curl-6", 1, _pk(None, 140.0))]
    assert ra.summarise(far)["expectation"]["held"] is False
    md = ra.summary_markdown(s)
    assert "Real network, uncontrolled" in md and "Packet-level (pcap)" in md and "Interpretation" in md


def test_summary_cli_writes_and_checks(tmp_path):
    d = tmp_path / "runs" / "realnet-20261209T120000Z"
    d.mkdir(parents=True)
    for r in (_record("curl-4", 1, _pk(10.0, None, winner="v4")), _record("curl-6", 1, _pk(None, 12.0))):
        (d / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")
    out = tmp_path / "out"
    assert ra.main(["summary", "--records", str(tmp_path / "runs"), "--out", str(out)]) == 0
    assert ra.main(["summary", "--records", str(tmp_path / "runs"), "--out", str(out), "--check"]) == 0
    (out / "summary.md").write_text("changed", encoding="utf-8")
    assert ra.main(["summary", "--records", str(tmp_path / "runs"), "--out", str(out), "--check"]) == 1


# --- kept apart from the lab datasets -----------------------------------------------------------

REALNET_HEADER = ("---\ntitle: A2 real-network observation\nlabel: Real network, uncontrolled\n"
                  "certified: false\n---\n# A2\n")


def test_lab_manifest_loader_refuses_realnet(tmp_path):
    real = ra.REPO / "docs" / "datasets" / "realnet.md"
    doc = real if real.exists() else tmp_path / "realnet.md"
    if not real.exists():
        doc.write_text(REALNET_HEADER, encoding="utf-8")
    with pytest.raises(sm.DatasetError):
        sm.load_manifest(doc, require_header=True)


def test_realnet_records_never_under_lab_runs():
    assert "generated" not in ra.RECORDS_DIR.parts and ra.RECORDS_DIR.parts[-3:] == ("data", "realnet", "runs")
    assert rr.WORK.parts[-3:] == ("data", "generated", "realnet")   # raw pcaps, logs: gitignored


def _artefacts(tmp_path: Path, monkeypatch, stderr_extra: str = "") -> dict:
    monkeypatch.setattr(rr, "WORK", tmp_path / "work")
    sess = "realnet-20261209T120000Z"
    logs = tmp_path / "work" / sess / "logs"
    logs.mkdir(parents=True)
    rid = f"{sess}_r01_001_www-cloudflare-com_curl"
    p = _race_pcap(tmp_path)
    (logs / f"{rid}.stdout").write_text(f"200|{S6}|0.001|0.041|0.2|1|0.09|0", encoding="utf-8")
    (logs / f"{rid}.stderr").write_text(f"* IPv6: {S6}\n* IPv4: {S4}\n*   Trying [{S6}]:443...\n"
                                        f"* Connected to {T} ({S6}) port 443\n" + stderr_extra, encoding="utf-8")
    return {"session": sess, "run_id": rid, "kind": "client", "client": "curl", "target": T,
            "url": f"https://{T}/", "round": 1, "seq": 1,
            "time": {"start_utc": "a", "end_utc": "b", "start_local": "c", "end_local": "d"},
            "code_version": "abc1234", "environment": {"gai_conf": {"used": ra.GAI_CONF_USED}},
            "client_info": {}, "client_command": rr.client_command(rr.curl_argv(T, "curl")), "exit_code": 0,
            "system_resolver_order": [S6, S4], "filter_addresses": [S4, S6], "filter": ra.capture_filter([S4, S6]),
            "tcpdump_stderr": "40 packets captured\n40 packets received by filter\n0 packets dropped by kernel\n",
            "pcap": str(p), "netlog": None}


def test_build_from_artefacts(tmp_path, monkeypatch):
    meta = _artefacts(tmp_path, monkeypatch)
    rec = rr.build_from_artefacts(meta, ra.host_identifiers([C4, C6]))
    assert ra.validate(rec) == []
    assert rec["capture"]["complete"] and rec["capture"]["pcap_sha256"] and not rec["capture"]["pcap_deleted"]
    assert rec["packet"]["winning_family"] == "v6" and rec["cross_check"] == "agree"
    assert rec["client_log"]["curl_verbose"]["connected"] == S6
    assert rec["client_log"]["system_resolver"]["families"] == ["v6", "v4"]
    text = json.dumps(rec)
    assert C6 not in text and C4 not in text and "2001:db8:aa:bb" not in text


def test_build_refuses_a_leak_and_flags_outside_filter(tmp_path, monkeypatch):
    meta = _artefacts(tmp_path, monkeypatch, stderr_extra=f"curl: (7) from {C6}\n")
    with pytest.raises(rr.RealnetError, match="host identifier"):
        rr.build_from_artefacts(meta, ra.host_identifiers([C4, C6]))
    meta = _artefacts(tmp_path / "b", monkeypatch)
    meta["filter_addresses"] = [S4]
    rec = rr.build_from_artefacts(meta, [])
    assert rec["capture"]["client_address_outside_filter"] and not rec["capture"]["complete"]


def test_purge_checks_hash_then_deletes(tmp_path, monkeypatch):
    meta = _artefacts(tmp_path, monkeypatch)
    rec = rr.build_from_artefacts(meta, [])
    monkeypatch.setattr(ra, "RECORDS_DIR", tmp_path / "records")
    rr.write_record(rec)
    pdir = rr.WORK / meta["session"] / "pcap"
    pdir.mkdir(parents=True)
    target = pdir / f"{meta['run_id']}.pcap"
    target.write_bytes(Path(meta["pcap"]).read_bytes())
    assert rr.purge(meta["session"]) == 0 and not target.exists()
    after = json.loads((tmp_path / "records" / meta["session"] / f"{meta['run_id']}.json").read_text())
    assert after["capture"]["pcap_deleted"] is True and ra.validate(after) == []
    target.write_bytes(b"different")
    with pytest.raises(rr.RealnetError, match="sha256"):
        rr.purge(meta["session"])
    assert target.exists()


@pytest.mark.skipif(not ra.RECORDS_DIR.is_dir(), reason="no A2 records in this checkout")
def test_committed_records_and_summary():
    recs = ra.load_records(ra.RECORDS_DIR)          # validates every record
    assert recs and all(r["capture"]["pcap_deleted"] for r in recs)
    assert not list(ra.RECORDS_DIR.rglob("*.pcap"))
    summary = json.dumps(ra.summarise(recs), indent=2, sort_keys=True) + "\n"
    assert (ra.SUMMARY_DIR / "summary.json").read_text(encoding="utf-8") == summary
    assert (ra.SUMMARY_DIR / "summary.md").read_text(encoding="utf-8") == ra.summary_markdown(ra.summarise(recs))


# --- happylab replay refuses A2 ------------------------------------------------------------------

def test_happylab_replay_refuses_realnet_records():
    """happylab-probe/1 replays only the five original lab datasets: an A2 record is refused, and so is a
    lab-shaped record that names the A2 session."""
    from probe.replay import ProbeError, check_scope
    for rec in ra.load_records(ra.RECORDS_DIR) if ra.RECORDS_DIR.is_dir() else []:
        with pytest.raises(ProbeError, match="not supported in happylab-probe/1"):
            check_scope(rec, rec["run_id"])
    lab_shaped = {"schema_version": "0.5", "environment": {"session_id": "realnet-20261209T184026Z"},
                  "client": {"name": "curl"}, "scenario": {"id": "C0"}}
    with pytest.raises(ProbeError, match=r"later datasets \(realnet included\)"):
        check_scope(lab_shaped, "lab-shaped")
