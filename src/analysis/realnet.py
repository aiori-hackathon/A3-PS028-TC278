"""A2: a small real-network observation, deliberately uncontrolled (records, metrics, summary).

Label: "Real network, uncontrolled". These records are never certified like lab data, never
enter a lab dataset, summary, figure, web page or the deck total. Design and pre-registered
expectation: docs/findings/realnet.md. Runner: src/runner/realnet_run.py.

What a record holds, by evidence:
  - Packet-level (pcap): TCP attempts to the target's addresses on port 443, as captured on the
    host's Wi-Fi interface; winning family, TCP setup time, inter-family attempt delay, first SYN
    and SYN-to-SYN-ACK per family, failed or abandoned attempts, UDP/443 packets.
  - Client log: curl -v / -w output, the Chromium report and NetLog, and the runner's own
    `getent ahosts` just before the run (DNS answers and their order).
Nothing here states what a client implements, decides or intends.

Which connection is the run's: an attempt whose TLS ClientHello names a different server is
another host's connection (Chromium's background traffic can share Google's addresses) and is set
aside. The winner is the earliest completed handshake whose ClientHello names the target. The
race is every remaining attempt whose first SYN came before the winner's handshake completed;
later connections (subresources) are counted, not raced. The fixed metric definitions are
unchanged: TCP setup time = first SYN of the race to the ACK completing the winning handshake.

Privacy: a record never holds the host's own addresses (no source addresses are stored at all),
and `leaks()` checks the written text for them, and for the host's IPv6 /64 prefix, before it is
written. Raw pcaps are never committed and are deleted after parsing.

    .venv/bin/python src/analysis/realnet.py summary --records data/realnet/runs   # writes data/realnet/summary.{json,md}
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import statistics
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis.parse_pcap import Attempt, Timeline  # noqa: E402
from analysis.tls_records import analyse_connection  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCHEMA = "realnet-0.1"
LABEL = "Real network, uncontrolled"
EVIDENCE = {"packet": "Packet-level (pcap)", "client": "Client log", "interp": "Interpretation",
            "derived": "Derived (pcap − lab RTT)"}   # same wording as dashboard.TAG_LABEL
RECORDS_DIR = REPO / "data" / "realnet" / "runs"
SUMMARY_DIR = REPO / "data" / "realnet"
PORT = 443
INTERFACE = "wlp1s0"

# Chosen after the pre-check of 2026-12-09 (A and AAAA via the system resolver; both families
# answered HTTPS on 443). www.youtube.com also passed and was dropped: same Google address ranges.
TARGETS = ("happy-eyeballs.net", "www.google.com", "www.wikipedia.org", "www.cloudflare.com",
           "www.facebook.com")
CLIENTS = ("curl", "chromium")
REFERENCES = ("curl-4", "curl-6")        # forced-family probes: labelled reference, not client runs
KINDS = {"curl": "client", "chromium": "client", "curl-4": "reference", "curl-6": "reference"}
REFERENCE_FAMILY = {"curl-4": "v4", "curl-6": "v6"}

# The lab crossovers to compare against (docs/report.md, section on crossovers). T is the
# packet-level median from the jitter-loss campaign: the attempt delay plus the lab's IPv4 handshake
# (about 21 ms). The IPv6 - IPv4 difference is compared with T minus that handshake (~200 / ~300 ms).
LAB_T_MS = {"curl": 221.96, "chromium": 322.47}
DIFF_REF_MS = {"curl": 200.0, "chromium": 300.0}
# Pre-registered (docs/findings/realnet.md): "far below" means below half the reference.
FAR_BELOW_FRACTION = 0.5

GAI_CONF_USED = ("run-local empty file bind-mounted over /etc/gai.conf in a private mount namespace "
                 "(unshare -m) for this client process only: glibc's RFC 6724 defaults apply to getaddrinfo")
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


# --- small helpers -----------------------------------------------------------------------------

def _ms(ns: int) -> float:
    return round(ns / 1_000_000, 3)


def metric(value=None, status: str = "computed", note: str | None = None) -> dict:
    out = {"value": value, "status": status}
    if note:
        out["note"] = note
    return out


def family_of(addr: str | None) -> str | None:
    if not addr:
        return None
    a = addr.strip().strip("[]")
    try:
        return "v6" if ipaddress.ip_address(a).version == 6 else "v4"
    except ValueError:
        return None


def canon(addr: str | None) -> str | None:
    if not addr:
        return None
    a = addr.strip().strip("[]")
    try:
        return str(ipaddress.ip_address(a))
    except ValueError:
        return a


def slug(target: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-")


# --- schedule -----------------------------------------------------------------------------------

def schedule(rounds: int, targets: tuple[str, ...] = TARGETS) -> list[dict]:
    """Round-robin order: every round visits every target. The starting target rotates by one each
    round; per target the two client runs come first, then the two reference probes. Even rounds
    swap both pairs, so neither client nor family always goes first."""
    items = []
    seq = 0
    for r in range(1, rounds + 1):
        k = (r - 1) % len(targets)
        order = targets[k:] + targets[:k]
        clients = CLIENTS if r % 2 else CLIENTS[::-1]
        refs = REFERENCES if r % 2 else REFERENCES[::-1]
        for t in order:
            for c in (*clients, *refs):
                seq += 1
                items.append({"round": r, "seq": seq, "target": t, "client": c, "kind": KINDS[c]})
    return items


def capture_filter(addresses: list[str]) -> str:
    """tcpdump filter: TCP or UDP port 443 to or from the target's addresses only."""
    if not addresses:
        raise ValueError("no addresses to capture")
    hosts = " or ".join(f"host {canon(a)}" for a in sorted(set(map(canon, addresses))))
    return f"(tcp port {PORT} or udp port {PORT}) and ({hosts})"


# --- client logs --------------------------------------------------------------------------------

def parse_getent(output: str) -> list[str]:
    """`getent ahosts NAME` -> addresses in the order getaddrinfo returned them (STREAM lines)."""
    out = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "STREAM":
            out.append(canon(parts[0]))
    return out


_TRY = re.compile(r"^\*\s+Trying\s+\[?([0-9A-Fa-f:.]+)\]?:(\d+)")
_CONNECTED = re.compile(r"^\* Connected to \S+ \(([0-9A-Fa-f:.]+)\) port (\d+)")


def parse_curl_verbose(stderr: str) -> dict:
    """curl 8.5.0 -v: the resolved addresses as curl printed them per family, the addresses it
    printed as tried (in order) and the one it printed as connected. Client log, not packets."""
    out: dict = {"ipv6": None, "ipv4": None, "tried": [], "connected": None}
    for line in stderr.splitlines():
        m = re.match(r"^\* IPv([46]): (.*)$", line)
        if m:
            vals = [canon(x) for x in m.group(2).split(",") if x.strip() and x.strip() != "(none)"]
            out["ipv6" if m.group(1) == "6" else "ipv4"] = vals
            continue
        m = _TRY.match(line)
        if m:
            out["tried"].append(canon(m.group(1)))
            continue
        m = _CONNECTED.match(line)
        if m and out["connected"] is None:
            out["connected"] = canon(m.group(1))
    return out


def netlog_resolver(netlog: dict | None, host: str) -> dict:
    """Which resolver path Chromium's NetLog shows for `host`, and the address order its built-in
    DNS task produced, if it produced one. Client log. Whether the run-local gai.conf sorting
    applied is only stated as shown or not shown by the NetLog; it is never assumed."""
    out = {"jobs": 0, "dns_task": "absent", "system_task": "absent", "dns_task_order": None,
           "https_record_data": None, "gai_conf_sorting": None}
    if not netlog:
        out["gai_conf_sorting"] = "NetLog missing or unreadable: not known"
        return out
    try:
        types = {v: k for k, v in netlog["constants"]["logEventTypes"].items()}
        events = netlog["events"]
    except (KeyError, TypeError, AttributeError):
        out["gai_conf_sorting"] = "NetLog missing or unreadable: not known"
        return out
    jobs = set()
    for e in events:
        p = e.get("params") or {}
        if types.get(e.get("type")) == "HOST_RESOLVER_MANAGER_JOB" and p.get("host") in (
                host, f"https://{host}", f"http://{host}"):
            jobs.add((e.get("source") or {}).get("id"))
    out["jobs"] = len(jobs)
    https_seen = False
    for e in events:
        if (e.get("source") or {}).get("id") not in jobs:
            continue
        t, p, phase = types.get(e.get("type")), e.get("params") or {}, e.get("phase")
        if t in ("HOST_RESOLVER_DNS_TASK", "HOST_RESOLVER_SYSTEM_TASK"):
            key = "dns_task" if t == "HOST_RESOLVER_DNS_TASK" else "system_task"
            if phase == 1 and out[key] == "absent":
                out[key] = "started"
            elif phase == 2:
                failed = "failure_result" in p or (p.get("net_error") not in (None, 0))
                out[key] = "failed" if failed else "succeeded"
        results = p.get("results") if isinstance(p.get("results"), list) else []
        for r in results:
            # Chromium 156 logs a usable HTTPS record as type "metadata" (ALPNs, ECH config); "data" kept too
            if r.get("query_type") == "HTTPS" and r.get("type") in ("data", "metadata"):
                https_seen = True
            if (t == "HOST_RESOLVER_DNS_TASK" and r.get("query_type") == "UNSPECIFIED" and r.get("endpoints")
                    and out["dns_task_order"] is None):
                out["dns_task_order"] = [canon(x.get("address")) for x in r["endpoints"]]
    out["https_record_data"] = https_seen if jobs else None
    if not jobs:
        out["gai_conf_sorting"] = "no resolver job for the target in the NetLog: not known"
    elif out["system_task"] == "succeeded":
        out["gai_conf_sorting"] = ("the NetLog shows a system-resolver task (HOST_RESOLVER_SYSTEM_TASK) that "
                                   "succeeded for the target; the run-local gai.conf can apply on that path "
                                   "[Interpretation]")
    elif out["dns_task"] == "succeeded":
        out["gai_conf_sorting"] = ("the NetLog shows only Chromium's built-in DNS task (HOST_RESOLVER_DNS_TASK) "
                                   "resolving the target, no successful system-resolver task; the run-local "
                                   "gai.conf sorting is not shown to apply [Interpretation]")
    else:
        out["gai_conf_sorting"] = "no successful resolver task for the target in the NetLog: not known"
    return out


# --- packets ------------------------------------------------------------------------------------

def _sni(a: Attempt) -> str | None:
    conn = analyse_connection(a)
    if conn is None or not conn.client_hello_info:
        return None
    return conn.client_hello_info.get("server_name")


def packet_metrics(tl: Timeline, target: str, target_addresses: list[str]) -> dict:
    """The run's race, from the capture (packet-level). See the module docstring for the rule."""
    addrs = {canon(a) for a in target_addresses}
    attempts = [a for a in tl.attempts if a.dport == PORT and canon(a.dst) in addrs]
    sni = {id(a): _sni(a) for a in attempts}
    other_sni = [a for a in attempts if sni[id(a)] not in (None, target)]
    own = [a for a in attempts if a not in other_sni]
    candidates = [a for a in own if a.handshake_completed and sni[id(a)] == target]
    winner = min(candidates, key=lambda a: a.handshake_ack_ns) if candidates else None
    cutoff = winner.handshake_ack_ns if winner else None
    race = [a for a in own if cutoff is None or a.first_syn_ns <= cutoff]
    later = [a for a in own if a not in race]
    t0 = min((a.first_syn_ns for a in race), default=None)

    def rel(ns):
        return None if ns is None or t0 is None else _ms(ns - t0)

    rows = []
    for a in race:
        if a is winner:
            res = "won"
        elif a.server_rst_ns is not None and not a.handshake_completed:
            res = "failed"
        elif winner is not None or a.handshake_completed:
            res = "abandoned"
        else:
            res = "no_reply"
        rows.append({"family": a.family, "dst": canon(a.dst), "result": res, "syn_count": a.syn_count,
                     "first_syn_ms": rel(a.first_syn_ns), "synack_ms": rel(a.synack_ns),
                     "handshake_ack_ms": rel(a.handshake_ack_ns),
                     "syn_to_synack_ms": None if a.synack_ns is None else _ms(a.synack_ns - a.first_syn_ns),
                     "server_name": sni[id(a)]})

    first_by_family: dict[str, int] = {}
    for a in race:
        first_by_family.setdefault(a.family, a.first_syn_ns)
    fams = sorted(first_by_family, key=first_by_family.get)
    per_family = {}
    for f in ("v4", "v6"):
        fa = [a for a in race if a.family == f]
        answered = [a for a in fa if a.synack_ns is not None]
        rtt = answered[0] if answered else None
        per_family[f] = {
            "first_syn_ms": metric(rel(first_by_family[f])) if f in first_by_family
            else metric(None, "not_observed", "no SYN of this family in the race"),
            "syn_to_synack_ms": metric(_ms(rtt.synack_ns - rtt.first_syn_ns),
                                       note=(f"{rtt.syn_count - 1} SYN retransmission(s): measured from the first SYN"
                                             if rtt.syn_count > 1 else None)) if rtt
            else metric(None, "not_observed", "no SYN-ACK of this family in the race"),
        }

    if winner is not None and t0 is not None:
        setup = metric(_ms(winner.handshake_ack_ns - t0))
    else:
        setup = metric(None, "not_available", "no completed handshake whose ClientHello names the target")
    inter = (metric(_ms(first_by_family[fams[1]] - first_by_family[fams[0]])) if len(fams) >= 2
             else metric(None, "not_observed", "only one family attempted"))
    udp = [p for p in tl.other_udp if PORT in (p.sport, p.dport)
           and (canon(p.src) in addrs or canon(p.dst) in addrs)]
    return {
        "winning_family": winner.family if winner else None,
        "success": winner is not None,
        "tcp_setup_time_ms": setup,
        "inter_family_attempt_delay_ms": inter,
        "families_tried": fams,
        "first_family": fams[0] if fams else None,
        "per_family": per_family,
        "attempts": rows,
        "failed_or_abandoned": sum(1 for r in rows if r["result"] != "won"),
        "later_connections": len(later),
        "other_server_name_connections": len(other_sni),
        "udp_443": {"packets": len(udp), "v4": sum(1 for p in udp if p.family == "v4"),
                    "v6": sum(1 for p in udp if p.family == "v6")},
        "anomalies": list(tl.anomalies),
    }


def cross_check(packet: dict, client_ip: str | None) -> str:
    """'agree' if the client log's connected address is the winning attempt's address."""
    won = [r for r in packet["attempts"] if r["result"] == "won"]
    if not won or not client_ip:
        return "not_available"
    return "agree" if canon(client_ip) == won[0]["dst"] else "disagree"


# --- privacy ------------------------------------------------------------------------------------

def host_identifiers(addresses: list[str]) -> list[str]:
    """Strings that must never appear in a committed record: each of the host's own addresses
    (global and link-local) and, for each global IPv6 address, its /64 prefix."""
    out = set()
    for a in addresses:
        ip = ipaddress.ip_address(a.split("%")[0])
        out.add(str(ip))
        if ip.version == 6 and ip.is_global:
            net = ipaddress.ip_network(f"{ip}/64", strict=False)
            hextets = net.network_address.exploded.split(":")[:4]
            out.add(":".join(h.lstrip("0") or "0" for h in hextets))
    return sorted(out)


def leaks(text: str, identifiers: list[str]) -> list[str]:
    low = text.lower()
    return [i for i in identifiers if i.lower() in low]


# --- record -------------------------------------------------------------------------------------

REQUIRED = ("schema", "label", "session", "run_id", "kind", "client", "target", "url", "round", "seq",
            "time", "code_version", "environment", "capture", "client_log", "packet", "cross_check",
            "evidence")


def validate(rec: dict) -> list[str]:
    """Problems with a realnet record ([] = valid)."""
    p = [f"missing {k}" for k in REQUIRED if k not in rec]
    if p:
        return p
    if rec["schema"] != SCHEMA:
        p.append(f"schema {rec['schema']!r} is not {SCHEMA}")
    if rec["label"] != LABEL:
        p.append(f"label must be {LABEL!r}")
    if rec["client"] not in KINDS or rec["kind"] != KINDS.get(rec["client"]):
        p.append(f"client {rec['client']!r} / kind {rec['kind']!r} do not match")
    if rec["target"] not in TARGETS:
        p.append(f"target {rec['target']!r} is not one of the A2 targets")
    if not rec["session"].startswith("realnet-"):
        p.append("session must start with realnet-")
    if rec["code_version"].endswith("-dirty"):
        p.append("code version is -dirty")
    if rec["capture"].get("interface") != INTERFACE or rec["capture"].get("promiscuous") is not False:
        p.append("capture must be on wlp1s0 with promiscuous mode off (-p)")
    if "gai_conf" not in rec["environment"]:
        p.append("environment.gai_conf missing")
    if rec["cross_check"] not in ("agree", "disagree", "not_available"):
        p.append(f"cross_check {rec['cross_check']!r}")
    if rec["evidence"].get("packet") != EVIDENCE["packet"] or rec["evidence"].get("client_log") != EVIDENCE["client"]:
        p.append("evidence tags are not the project's wording")
    for row in rec["packet"].get("attempts", []):
        if set(row) & {"src", "sport"}:
            p.append("an attempt row holds a source address or port")
    return p


def build_record(*, meta: dict, packet: dict | None, client_log: dict, capture: dict) -> dict:
    """Assemble a record from what the runner saved. meta: session, run_id, kind, client, target,
    url, round, seq, time, code_version, environment, client_info."""
    pk = packet if packet is not None else {"success": False, "winning_family": None,
                                            "note": "capture not parsed"}
    client_ip = client_log.get("remote_ip")
    rec = {
        "schema": SCHEMA, "label": LABEL,
        **{k: meta[k] for k in ("session", "run_id", "kind", "client", "target", "url", "round", "seq",
                                "time", "code_version", "environment")},
        "client_info": meta.get("client_info", {}),
        "capture": capture,
        "client_log": client_log,
        "packet": pk,
        "cross_check": cross_check(pk, client_ip) if packet is not None else "not_available",
        "evidence": {"packet": EVIDENCE["packet"], "client_log": EVIDENCE["client"],
                     "comparison_with_lab": EVIDENCE["interp"]},
    }
    return rec


# --- summary ------------------------------------------------------------------------------------

def _med(xs: list[float]) -> float | None:
    return round(statistics.median(xs), 3) if xs else None


def _val(m: dict | None) -> float | None:
    return m.get("value") if isinstance(m, dict) and m.get("status") == "computed" else None


def load_records(path: Path) -> list[dict]:
    recs = []
    for f in sorted(path.rglob("*.json")):
        r = json.loads(f.read_text(encoding="utf-8"))
        problems = validate(r)
        if problems:
            raise ValueError(f"{f}: {'; '.join(problems)}")
        recs.append(r)
    return recs


def summarise(records: list[dict]) -> dict:
    """Per target: client figures (client runs only) and reference RTTs (reference probes only),
    with the pre-registered comparison against the lab crossovers."""
    out: dict = {"label": LABEL, "schema": SCHEMA, "sessions": sorted({r["session"] for r in records}),
                 "runs": {"client": sum(r["kind"] == "client" for r in records),
                          "reference": sum(r["kind"] == "reference" for r in records)},
                 "time_utc": [min((r["time"]["start_utc"] for r in records), default=None),
                              max((r["time"]["end_utc"] for r in records), default=None)],
                 "time_local": [min((r["time"]["start_local"] for r in records), default=None),
                                max((r["time"]["end_local"] for r in records), default=None)],
                 "evidence": EVIDENCE, "lab_T_ms": LAB_T_MS, "diff_reference_ms": DIFF_REF_MS,
                 "far_below_fraction": FAR_BELOW_FRACTION, "targets": {}}
    for t in TARGETS:
        rt = [r for r in records if r["target"] == t]
        if not rt:
            continue
        clients = {}
        for c in CLIENTS:
            rc = [r for r in rt if r["client"] == c]
            ok = [r for r in rc if r["capture"].get("complete")]
            setups = [v for r in ok if (v := _val(r["packet"].get("tcp_setup_time_ms"))) is not None]
            inters = [v for r in ok if (v := _val(r["packet"].get("inter_family_attempt_delay_ms"))) is not None]
            clients[c] = {
                "runs": len(rc), "capture_complete": len(ok),
                "success": sum(1 for r in ok if r["packet"].get("success")),
                "winning_family": {f: sum(1 for r in ok if r["packet"].get("winning_family") == f) for f in ("v4", "v6")},
                "first_family": {f: sum(1 for r in ok if r["packet"].get("first_family") == f) for f in ("v4", "v6")},
                "tcp_setup_time_ms_median": _med(setups),
                "inter_family_attempt_delay_ms": {"observed_in": len(inters), "median": _med(inters)},
                "failed_or_abandoned": sum(r["packet"].get("failed_or_abandoned", 0) for r in ok),
                "udp_443_packets": sum(r["packet"].get("udp_443", {}).get("packets", 0) for r in rc),
                "cross_check": {k: sum(1 for r in rc if r["cross_check"] == k)
                                for k in ("agree", "disagree", "not_available")},
            }
        ref = {f: {} for f in ("v4", "v6")}
        for c, f in REFERENCE_FAMILY.items():
            for r in rt:
                if r["client"] == c and r["capture"].get("complete"):
                    v = _val(r["packet"].get("per_family", {}).get(f, {}).get("syn_to_synack_ms"))
                    if v is not None:
                        ref[f][r["round"]] = v
        paired = [ref["v6"][k] - ref["v4"][k] for k in sorted(set(ref["v4"]) & set(ref["v6"]))]
        v6m, diffm = _med(list(ref["v6"].values())), _med(paired)
        comparison = {}
        for c in CLIENTS:
            comparison[c] = {
                "ipv6_rtt_median_vs_lab_T": None if v6m is None else {
                    "lab_T_ms": LAB_T_MS[c], "ipv6_rtt_median_ms": v6m, "below": v6m < LAB_T_MS[c]},
                "diff_median_vs_reference": None if diffm is None else {
                    "reference_ms": DIFF_REF_MS[c], "diff_median_ms": round(diffm, 3),
                    "far_below": diffm < FAR_BELOW_FRACTION * DIFF_REF_MS[c]},
            }
        out["targets"][t] = {
            "clients": clients,
            "reference": {
                "probes": {c: sum(1 for r in rt if r["client"] == c) for c in REFERENCES},
                "syn_to_synack_ms_median": {"v4": _med(list(ref["v4"].values())), "v6": v6m},
                "syn_to_synack_ms_range": {f: [min(ref[f].values()), max(ref[f].values())] if ref[f] else None
                                           for f in ("v4", "v6")},
                "paired_rounds": len(paired),
                "ipv6_minus_ipv4_ms": {"median": diffm,
                                       "range": [round(min(paired), 3), round(max(paired), 3)] if paired else None},
                "udp_443_packets": sum(r["packet"].get("udp_443", {}).get("packets", 0)
                                       for r in rt if r["kind"] == "reference"),
            },
            "comparison_with_lab": comparison,
        }
    diffs = [v["comparison_with_lab"]["curl"]["diff_median_vs_reference"] for v in out["targets"].values()]
    out["expectation"] = {
        "text": ("on every target the median IPv6 - IPv4 SYN-to-SYN-ACK difference (reference probes, paired by "
                 "round) is below half of ~200 ms (curl), and so below half of ~300 ms (Chromium)"),
        "held": (all(d is not None and d["far_below"] for d in diffs) if diffs else None),
        "evidence": EVIDENCE["interp"],
    }
    return out


def _f(x) -> str:
    return "–" if x is None else (f"{x:.2f}" if isinstance(x, float) else str(x))


def summary_markdown(s: dict) -> str:
    L = [f"# A2 real-network observation: summary", "",
         f"**Label: {s['label']}.** Not certified like lab data; excluded from every lab summary and the deck total.",
         "", f"- Sessions: {', '.join(s['sessions'])}",
         f"- Runs: {s['runs']['client']} client runs, {s['runs']['reference']} reference probes",
         f"- Time (UTC): {s['time_utc'][0]} to {s['time_utc'][1]}; local: {s['time_local'][0]} to {s['time_local'][1]}",
         "", f"## Client runs [{EVIDENCE['packet']}]", "",
         "| Target | Client | Runs (complete) | Success | First family v6/v4 | Winner v6/v4 | TCP setup median (ms) "
         "| Inter-family delay: runs, median (ms) | Failed/abandoned attempts | UDP/443 packets | Cross-check agree |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for t, v in s["targets"].items():
        for c, x in v["clients"].items():
            L.append(f"| {t} | {c} | {x['runs']} ({x['capture_complete']}) | {x['success']} | "
                     f"{x['first_family']['v6']}/{x['first_family']['v4']} | "
                     f"{x['winning_family']['v6']}/{x['winning_family']['v4']} | {_f(x['tcp_setup_time_ms_median'])} | "
                     f"{x['inter_family_attempt_delay_ms']['observed_in']}, {_f(x['inter_family_attempt_delay_ms']['median'])} | "
                     f"{x['failed_or_abandoned']} | {x['udp_443_packets']} | {x['cross_check']['agree']}/{x['runs']} |")
    L += ["", f"## Reference probes (curl -4 / curl -6) [{EVIDENCE['packet']}]", "",
          "| Target | SYN-to-SYN-ACK median v4 (ms) | v6 (ms) | v6 − v4 paired median (ms) | range (ms) | pairs |",
          "|---|---|---|---|---|---|"]
    for t, v in s["targets"].items():
        r = v["reference"]
        rng = r["ipv6_minus_ipv4_ms"]["range"]
        L.append(f"| {t} | {_f(r['syn_to_synack_ms_median']['v4'])} | {_f(r['syn_to_synack_ms_median']['v6'])} | "
                 f"{_f(r['ipv6_minus_ipv4_ms']['median'])} | {'–' if not rng else f'{rng[0]:.2f} to {rng[1]:.2f}'} | "
                 f"{r['paired_rounds']} |")
    L += ["", f"## Against the lab crossovers [{EVIDENCE['interp']}]", "",
          f"Lab T: curl {LAB_T_MS['curl']} ms, Chromium {LAB_T_MS['chromium']} ms (attempt delay plus the lab's "
          f"~21 ms IPv4 handshake). The difference is set against ~{DIFF_REF_MS['curl']:.0f} / "
          f"~{DIFF_REF_MS['chromium']:.0f} ms; \"far below\" = below {FAR_BELOW_FRACTION:g} of that (pre-registered).",
          "", "| Target | IPv6 RTT median (ms) | below curl T | below Chromium T | v6 − v4 median (ms) | far below ~200 | far below ~300 |",
          "|---|---|---|---|---|---|---|"]
    for t, v in s["targets"].items():
        c, ch = v["comparison_with_lab"]["curl"], v["comparison_with_lab"]["chromium"]
        a, b = c["ipv6_rtt_median_vs_lab_T"], ch["ipv6_rtt_median_vs_lab_T"]
        d, e = c["diff_median_vs_reference"], ch["diff_median_vs_reference"]
        L.append(f"| {t} | {_f(a and a['ipv6_rtt_median_ms'])} | {_f(a and a['below'])} | {_f(b and b['below'])} | "
                 f"{_f(d and d['diff_median_ms'])} | {_f(d and d['far_below'])} | {_f(e and e['far_below'])} |")
    L += ["", f"Pre-registered expectation ({s['expectation']['text']}): "
          f"**{'held' if s['expectation']['held'] else 'did not hold' if s['expectation']['held'] is False else 'not evaluated'}**.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("summary", help="write data/realnet/summary.json and summary.md from the records")
    s.add_argument("--records", type=Path, default=RECORDS_DIR)
    s.add_argument("--out", type=Path, default=SUMMARY_DIR)
    s.add_argument("--check", action="store_true", help="fail if the committed summary differs")
    a = ap.parse_args(argv)
    summary = summarise(load_records(a.records))
    js = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    md = summary_markdown(summary)
    if a.check:
        same = ((a.out / "summary.json").read_text(encoding="utf-8") == js
                and (a.out / "summary.md").read_text(encoding="utf-8") == md)
        print("realnet summary up to date" if same else "realnet summary differs from the records")
        return 0 if same else 1
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "summary.json").write_text(js, encoding="utf-8")
    (a.out / "summary.md").write_text(md, encoding="utf-8")
    print(f"wrote {a.out / 'summary.json'} and summary.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
