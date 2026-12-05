"""HTTPS (dataset https-core) against the frozen plain-HTTP core dataset, cell by cell.

    .venv/bin/python src/analysis/https_vs_http.py            # print the comparison, write the data file and figures
    .venv/bin/python src/analysis/https_vs_http.py --check    # recompute and compare with the data file (exit 1 if not equal)
    .venv/bin/python src/analysis/https_vs_http.py --data-only

Reads docs/dataset.md (core, http) and docs/datasets/https-core.md (https) through summarise.load_dataset
and load_runs, so every refusal rule of a dataset applies (repetitions, cross-checks, lab verify, scheme,
clean code version). Writes docs/figures/https_vs_http_data.json, the report figure
docs/figures/fig5_https_vs_http_full.{svg,png} and the slide figure docs/figures/slides/slide_https_vs_http.{svg,png}.

Per cell (client x scenario) it compares, with the evidence tag of each quantity:
  winning family        Packet-level (pcap)        counts of runs won by IPv6 / IPv4 / no winner, both schemes
  TCP setup time        Packet-level (pcap)        median and 95% bootstrap CI of the median, both schemes
  time to secure conn.  Packet-level (pcap)        HTTPS only: median, quartiles
  secure − setup        Packet-level (pcap)        per run, TTSC − TCP setup (same connection, same clock)
    split into: ACK -> ClientHello, ClientHello -> server's last byte before the client's first encrypted
    record, that last byte -> the client's first encrypted record (all three from the same capture)
  excess over one RTT   Derived (pcap − lab RTT)   per run, (TTSC − TCP setup) − the winning family's ping RTT
  DNS time              Packet-level (pcap)        median, both schemes (S6's delay shows only here)

Expectations, fixed in this file before any HTTPS run existed (EXPECT); a cell that misses one is reported
as a mismatch, never adjusted:
  winning family  identical counts (every core cell is unanimous)
  TCP setup       about the same: a mismatch only if |median difference| > 1 ms AND the two CIs do not overlap
  secure time     TCP setup plus about one RTT: the median excess lies within [-2, +5] ms
The windows are project choices, not standards: RFC 8446 defines the messages, not their timing.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis.metrics import bootstrap_median_ci  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "docs" / "figures"
DATA_FILE = "https_vs_http_data.json"
HTTPS_DATASET = "https-core"
# Same-kernel plain-HTTP control (docs/datasets/veth-control-43.md): C0 and S1, run on https-core's kernel on
# the same day, after the HTTPS campaign and before this comparison was first run. It is shown NEXT TO the
# frozen core, never instead of it: the checks against EXPECT stay against the frozen core.
CONTROL_DATASET = "veth-control-43"
CLIENTS = ("curl", "chromium")
SCENARIOS = ("C0", "S1", "S2", "S3", "S4", "S5", "S6")
EXPECT = {
    "winning_family": "identical counts of IPv6 wins, IPv4 wins and runs without a winner",
    "tcp_setup_ms": {"max_abs_median_difference": 1.0, "and_cis_disjoint": True},
    "secure_excess_ms": {"window": [-2.0, 5.0],
                         "of": "median over runs of (time to secure connection - TCP setup - winning family's ping RTT)"},
}
# The frozen core ran on another kernel than every later dataset. A known cross-kernel shift on plain HTTP,
# from docs/report.md L10 (variant-control against core, curl S1; cause not established):
KNOWN_KERNEL_SHIFT = {
    "cell": "curl S1, plain HTTP", "delta_median_ms": -0.618, "cis_overlap": False,
    "kernels": ["7.0.0-38-generic (core)", "7.0.0-43-generic (variant-control)"],
    "source": "docs/report.md L10; docs/datasets/variant-control.md"}
# What to run before explaining a TCP setup mismatch by TLS when the kernels differ: plain HTTP on the
# HTTPS dataset's kernel, two cells per client, 20 reps, as its own dataset.
SAME_KERNEL_CONTROL = {"scenarios": ["C0", "S1"], "clients": list(CLIENTS), "reps": 20,
                       "command": "sudo .venv/bin/python src/runner/run_matrix.py "
                                  "--only C0:curl,C0:chromium,S1:curl,S1:chromium"}
TAGS = {"winning_family": "Packet-level (pcap)", "tcp_setup": "Packet-level (pcap)",
        "secure": "Packet-level (pcap)", "excess": "Derived (pcap − lab RTT)", "dns": "Packet-level (pcap)",
        "netlog": "Client log"}


# --- per run (pure) -------------------------------------------------------------------------------

def _val(f: dict | None):
    return f["value"] if f and f.get("status") == "computed" else None


def netlog_tls(path: Path) -> dict | None:
    """Client log (Chromium NetLog, whole-millisecond times): for the first SSL_CONNECT that completed, its
    duration and the duration of the CERT_VERIFIER_JOB that ran on that socket. None if either is missing."""
    d = json.loads(path.read_text(encoding="utf-8"))
    ty = {v: k for k, v in d["constants"]["logEventTypes"].items()}
    ph = {v: k for k, v in d["constants"]["logEventPhase"].items()}
    begin, job_begin, job_ms = {}, {}, {}
    for e in d["events"]:
        n, p, sid, t = ty.get(e["type"]), ph.get(e["phase"]), e["source"]["id"], int(e["time"])
        if n == "SSL_CONNECT" and p == "PHASE_BEGIN":
            begin[sid] = t
        elif n == "CERT_VERIFIER_REQUEST_BOUND_TO_JOB":     # logged on the socket, after the job began
            job_begin.setdefault(e["params"]["source_dependency"]["id"], [None, None])[0] = sid
        elif n == "CERT_VERIFIER_JOB" and p == "PHASE_BEGIN":
            job_begin.setdefault(sid, [None, None])[1] = t
        elif n == "CERT_VERIFIER_JOB" and p == "PHASE_END" and sid in job_begin:
            sock, t0 = job_begin[sid]
            if sock is not None and t0 is not None:
                job_ms[sock] = t - t0
        elif n == "SSL_CONNECT" and p == "PHASE_END" and "cipher_suite" in e.get("params", {}) and sid in begin:
            if sid not in job_ms:
                return None
            return {"ssl_connect_ms": t - begin[sid], "cert_verifier_job_ms": job_ms[sid]}
    return None


def run_row(r: dict) -> dict:
    """The values this comparison uses from one record (http or https)."""
    obs, met = r["packet_observations"], r["metrics"]
    winner, setup = _val(obs["winning_family"]), _val(met["tcp_setup_time_ms"])
    row = {"run_id": r["run_id"], "winner": winner, "setup_ms": setup, "dns_ms": _val(met["dns_time_ms"])}
    if "tls" not in r:
        return row
    t = r["tls"]
    ttsc = _val(met.get("time_to_secure_connection_ms"))
    rtt = _val((r["scenario"].get("measured_rtt_ms") or {}).get(winner)) if winner else None
    attempts = _val(obs["attempts"]) or []
    first_syn = min((a["first_syn_ns"] for a in attempts), default=None)
    conn = _val(t.get("winning_connection")) or {}
    row.update(ttsc_ms=ttsc, rtt_win_ms=rtt, version=_val(t["version"]), hrr=_val(t["hello_retry_request"]),
               client_hello_bytes=_val(t["client_hello_bytes"]), client_hello_segments=_val(t["client_hello_segments"]),
               connections_with_client_hello=_val(t["connections_with_client_hello"]),
               key_exchange_group=_val(t["key_exchange_group"]))
    nl = (r.get("outcome", {}).get("client_report") or {}).get("netlog_path")
    if nl and (REPO / nl).is_file():
        row["netlog"] = netlog_tls(REPO / nl)
    if ttsc is not None and setup is not None:
        row["secure_minus_setup_ms"] = round(ttsc - setup, 3)
        if rtt is not None:
            row["excess_ms"] = round(ttsc - setup - rtt, 3)
        ch, last, enc = (conn.get("client_hello_ns"), conn.get("server_flight_last_byte_ns"),
                         conn.get("client_first_encrypted_record_ns"))
        if None not in (first_syn, ch, last, enc):
            ack = first_syn + round(setup * 1e6)
            row["parts_ms"] = {"ack_to_client_hello": round((ch - ack) / 1e6, 3),
                               "client_hello_to_server_last_byte": round((last - ch) / 1e6, 3),
                               "server_last_byte_to_client_encrypted": round((enc - last) / 1e6, 3)}
    return row


# --- per cell (pure) ------------------------------------------------------------------------------

def _stats(xs) -> dict | None:
    v = sorted(x for x in xs if x is not None)
    if not v:
        return None
    q = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
    return {"n": len(v), "median": round(statistics.median(v), 3), "q1": round(q[0], 3), "q3": round(q[2], 3),
            "min": v[0], "max": v[-1]}


def _winners(rows: list[dict]) -> dict:
    c = Counter(r["winner"] for r in rows)
    return {"v6": c.get("v6", 0), "v4": c.get("v4", 0), "none": c.get(None, 0)}


def _setup(rows: list[dict]) -> dict:
    vals = [r["setup_ms"] for r in rows if r["setup_ms"] is not None]
    ci = bootstrap_median_ci(vals)
    return {"stats": _stats(vals), "ci95": None if ci is None else [ci["lo"], ci["hi"]]}


def compare_cell(http: list[dict], https: list[dict]) -> dict:
    """One cell: both schemes side by side, and the three checks against EXPECT."""
    h_set, s_set = _setup(http), _setup(https)
    secure = {"ttsc_ms": _stats(r.get("ttsc_ms") for r in https),
              "secure_minus_setup_ms": _stats(r.get("secure_minus_setup_ms") for r in https),
              "rtt_win_ms": _stats(r.get("rtt_win_ms") for r in https),
              "excess_ms": _stats(r.get("excess_ms") for r in https),
              "parts_ms": {k: _stats(r["parts_ms"][k] for r in https if "parts_ms" in r)
                           for k in ("ack_to_client_hello", "client_hello_to_server_last_byte",
                                     "server_last_byte_to_client_encrypted")},
              "not_computed": sum(1 for r in https if r.get("ttsc_ms") is None)}
    nls = [r["netlog"] for r in https if r.get("netlog")]
    if nls:   # Chromium only: Client log, whole milliseconds
        secure["netlog_ms"] = {"cert_verifier_job": _stats(x["cert_verifier_job_ms"] for x in nls),
                               "ssl_connect": _stats(x["ssl_connect_ms"] for x in nls), "runs": len(nls)}
    tls = {"versions": dict(Counter(str(r.get("version")) for r in https)),
           "hello_retry_requests": sum(1 for r in https if r.get("hrr")),
           "key_exchange_groups": dict(Counter(str(r.get("key_exchange_group")) for r in https)),
           "client_hello_bytes": _stats(r.get("client_hello_bytes") for r in https),
           "client_hello_segments": dict(Counter(str(r.get("client_hello_segments")) for r in https)),
           "connections_with_client_hello": dict(Counter(str(r.get("connections_with_client_hello")) for r in https))}

    wh, ws = _winners(http), _winners(https)
    checks = {"winning_family": {"http": wh, "https": ws, "match": wh == ws}}
    hm, sm_ = (h_set["stats"] or {}).get("median"), (s_set["stats"] or {}).get("median")
    if hm is None or sm_ is None:
        checks["tcp_setup"] = {"delta_median_ms": None, "cis_overlap": None, "match": None,
                               "note": "no TCP setup time in one of the schemes"}
    else:
        delta = round(sm_ - hm, 3)
        a, b = h_set["ci95"], s_set["ci95"]
        overlap = None if a is None or b is None else not (a[1] < b[0] or b[1] < a[0])
        lim = EXPECT["tcp_setup_ms"]["max_abs_median_difference"]
        checks["tcp_setup"] = {"delta_median_ms": delta, "cis_overlap": overlap,
                               "match": not (abs(delta) > lim and overlap is False)}
    ex = (secure["excess_ms"] or {}).get("median")
    lo, hi = EXPECT["secure_excess_ms"]["window"]
    checks["secure"] = {"excess_median_ms": ex, "match": None if ex is None else lo <= ex <= hi}
    return {"http": {"n": len(http), "winners": wh, "tcp_setup": h_set, "dns_ms": _stats(r["dns_ms"] for r in http)},
            "https": {"n": len(https), "winners": ws, "tcp_setup": s_set, "dns_ms": _stats(r["dns_ms"] for r in https),
                      "secure": secure, "tls": tls},
            "checks": checks}


def compare(http_cells: dict, https_cells: dict, labels: dict | None = None) -> dict:
    """http_cells / https_cells: {(client, scenario): [run_row, ...]}."""
    cells, mismatches = [], []
    for c in CLIENTS:
        for s in SCENARIOS:
            if (c, s) not in http_cells or (c, s) not in https_cells:
                continue
            cell = {"client": c, "scenario": s, "label": (labels or {}).get(s, s),
                    **compare_cell(http_cells[(c, s)], https_cells[(c, s)])}
            cells.append(cell)
            for k, chk in cell["checks"].items():
                if chk["match"] is False:
                    mismatches.append({"client": c, "scenario": s, "check": k,
                                       **{x: y for x, y in chk.items() if x != "match"}})
                elif chk["match"] is None:
                    mismatches.append({"client": c, "scenario": s, "check": k, "undetermined": True,
                                       **{x: y for x, y in chk.items() if x != "match"}})
    return {"expectations": EXPECT, "evidence_tags": TAGS, "cells": cells, "mismatches": mismatches}


def _shift(a: dict, b: dict) -> dict | None:
    """b - a for two _setup() results: median difference and whether the 95% CIs overlap."""
    am, bm = (a["stats"] or {}).get("median"), (b["stats"] or {}).get("median")
    if am is None or bm is None:
        return None
    x, y = a["ci95"], b["ci95"]
    overlap = None if x is None or y is None else not (x[1] < y[0] or y[1] < x[0])
    return {"delta_median_ms": round(bm - am, 3), "cis_overlap": overlap}


def add_same_kernel(d: dict, control_cells: dict) -> dict:
    """Put the same-kernel HTTP cells next to the frozen core and split HTTPS - core into two steps:
    kernel (control - core, both plain HTTP) and TLS (HTTPS - control, same kernel). Both Packet-level (pcap).
    The pre-registered checks and the mismatch list are not touched."""
    lim = EXPECT["tcp_setup_ms"]["max_abs_median_difference"]
    for cell in d["cells"]:
        rows = control_cells.get((cell["client"], cell["scenario"]))
        if not rows:
            continue
        ctl = _setup(rows)
        kern, tls = _shift(cell["http"]["tcp_setup"], ctl), _shift(ctl, cell["https"]["tcp_setup"])
        cell["same_kernel_http"] = {"n": len(rows), "winners": _winners(rows), "tcp_setup": ctl,
                                    "dns_ms": _stats(r["dns_ms"] for r in rows)}
        cell["setup_steps"] = {
            "kernel": kern, "tls": tls,
            "tls_within_expectation": None if tls is None else not (abs(tls["delta_median_ms"]) > lim
                                                                     and tls["cis_overlap"] is False),
            "winners_same_kernel_match": _winners(rows) == cell["https"]["winners"],
            "note": "kernel = same-kernel HTTP - frozen core; tls = HTTPS - same-kernel HTTP; the same rule as "
                    "EXPECT applied to tls is shown for reading only and is not one of the pre-registered checks"}
    return d


def kernel_confound(kernels: dict, mismatches: list[dict]) -> dict:
    """kernels: {"http": [...], "https": [...]} from the records. A difference is a confound for every
    HTTP/HTTPS difference; a TCP setup mismatch then calls for the same-kernel HTTP control first."""
    differ = set(kernels.get("http", [])) != set(kernels.get("https", []))
    setup_miss = [f"{m['client']} {m['scenario']}" for m in mismatches
                  if m["check"] == "tcp_setup" and not m.get("undetermined")]
    out = {"kernels": kernels, "differ": differ}
    if differ:
        out["known_shift"] = KNOWN_KERNEL_SHIFT
        out["note"] = ("The two datasets ran on different kernels, so every HTTPS - HTTP difference mixes TLS "
                       "with the kernel change (and the time between campaigns).")
    if differ and setup_miss:
        out["tcp_setup_mismatches"] = setup_miss
        out["proposed_control"] = {**SAME_KERNEL_CONTROL, "kernel": sorted(kernels["https"]),
                                   "why": "separate the kernel change from TLS before explaining a TCP setup "
                                          "mismatch by TLS"}
    return out


# --- reading the datasets ---------------------------------------------------------------------------

def collect() -> dict:
    from analysis.scenario_config import load_config
    from analysis.summarise import load_dataset, load_runs
    from analysis.syn_retransmit import load_records

    out = {}
    cells = {}
    provenance = {}
    for scheme, name in (("http", "core"), ("https", HTTPS_DATASET), ("control", CONTROL_DATASET)):
        m = load_dataset(name)
        want = "http" if scheme == "control" else scheme
        if m.shape.scheme != want:
            raise ValueError(f"dataset {name} is {m.shape.scheme}, expected {want}")
        load_runs(m.sessions, expected=m.shape.reps, repo=None, adaptive=m.shape.adaptive, scheme=want)  # refusals
        recs = load_records({sid for _, _, sid in m.sessions})
        cells[scheme] = {k: [run_row(r) for r in sorted(v, key=lambda r: r["scenario"]["repetition"])]
                         for k, v in recs.items()}
        provenance[scheme] = {
            "dataset": str(m.path.relative_to(REPO)), "sessions": len(m.sessions),
            "client_versions": {c: sorted({r["client"]["version"] for (cc, _), v in recs.items() if cc == c for r in v})
                                for c in CLIENTS},
            "code_versions": sorted({r["environment"]["git_commit"] for v in recs.values() for r in v}),
            "server": sorted({r["environment"].get("server", "") for v in recs.values() for r in v}),
            "kernels": sorted({str(r["environment"].get("kernel")) for v in recs.values() for r in v})}
    labels = {s: load_config()["scenarios"][s]["label"] for s in SCENARIOS}
    out = compare(cells["http"], cells["https"], labels)
    out["provenance"] = provenance
    out["kernel_confound"] = kernel_confound({k: provenance[k]["kernels"] for k in ("http", "https")},
                                             out["mismatches"])
    out["kernel_confound"]["same_kernel_control"] = {"dataset": provenance["control"]["dataset"],
                                                    "kernels": provenance["control"]["kernels"]}
    return add_same_kernel(out, cells["control"])


def text_report(d: dict) -> str:
    lines = ["HTTPS (https-core) against plain HTTP (core), per cell. Medians in ms.",
             f"{'client':8} {'scn':3}  {'win http':>12} {'win https':>12}  {'setup http':>10} {'setup https':>11} "
             f"{'delta':>7}  {'TTSC':>8} {'TTSC-setup':>10} {'RTT win':>8} {'excess':>7}  checks"]
    for c in d["cells"]:
        w = lambda x: f"{x['v6']}/{x['v4']}/{x['none']}"   # noqa: E731
        med = lambda s: "-" if not s else f"{s['median']:.3f}"   # noqa: E731
        sec, ch = c["https"]["secure"], c["checks"]
        flags = ", ".join(f"{k} {'ok' if v['match'] else ('MISMATCH' if v['match'] is False else 'n/a')}"
                          for k, v in ch.items())
        lines.append(f"{c['client']:8} {c['scenario']:3}  {w(c['http']['winners']):>12} {w(c['https']['winners']):>12}  "
                     f"{med(c['http']['tcp_setup']['stats']):>10} {med(c['https']['tcp_setup']['stats']):>11} "
                     f"{'' if ch['tcp_setup']['delta_median_ms'] is None else ch['tcp_setup']['delta_median_ms']:>7}  "
                     f"{med(sec['ttsc_ms']):>8} {med(sec['secure_minus_setup_ms']):>10} {med(sec['rtt_win_ms']):>8} "
                     f"{med(sec['excess_ms']):>7}  {flags}")
    lines.append("win = IPv6 wins / IPv4 wins / no winner (packet-level). excess = TTSC - setup - winner's ping RTT "
                 "(derived, pcap - lab RTT).")
    lines.append(f"mismatches: {len(d['mismatches'])}" + "".join(f"\n  {m}" for m in d["mismatches"]))
    kc = d.get("kernel_confound")
    if kc and kc["differ"]:
        ks = kc["known_shift"]
        lines.append(f"CONFOUND: kernels differ (http {kc['kernels']['http']}, https {kc['kernels']['https']}). "
                     f"Known plain-HTTP cross-kernel shift: {ks['cell']} {ks['delta_median_ms']} ms, CIs do not "
                     f"overlap ({ks['source']}).")
    if kc and "proposed_control" in kc:
        pc = kc["proposed_control"]
        lines.append(f"TCP setup mismatch in {', '.join(kc['tcp_setup_mismatches'])}: run the same-kernel HTTP control "
                     f"before explaining it by TLS: {', '.join(pc['scenarios'])} x {', '.join(pc['clients'])} x "
                     f"{pc['reps']} on {', '.join(pc['kernel'])}:\n  {pc['command']}")
    lines.append("Where TTSC - setup goes, medians in ms (three pcap intervals; NetLog for Chromium is a Client log, "
                 "whole ms):")
    lines.append(f"  {'client':8} {'scn':3}  {'ACK->CH':>8} {'CH->srv last':>12} {'srv last->enc':>13}  "
                 f"{'NetLog cert verifier job':>24}")
    for c in d["cells"]:
        sec = c["https"]["secure"]
        pm = {k: ("-" if not v else f"{v['median']:.3f}") for k, v in sec["parts_ms"].items()}
        nl = (sec.get("netlog_ms") or {}).get("cert_verifier_job")
        nl_text = "-" if not nl else f"{nl['median']:g} [{nl['min']}-{nl['max']}]"
        lines.append(f"  {c['client']:8} {c['scenario']:3}  {pm['ack_to_client_hello']:>8} "
                     f"{pm['client_hello_to_server_last_byte']:>12} {pm['server_last_byte_to_client_encrypted']:>13}  "
                     f"{nl_text:>24}")
    sk = [c for c in d["cells"] if "same_kernel_http" in c]
    if sk:
        lines.append("Same-kernel plain-HTTP control (" + d["kernel_confound"]["same_kernel_control"]["dataset"]
                     + "), next to the frozen core. TCP setup medians in ms; deltas with [CIs overlap?].")
        lines.append(f"  {'client':8} {'scn':3}  {'core http':>9} {'ctl http':>9} {'https':>9}  "
                     f"{'kernel (ctl-core)':>20} {'TLS (https-ctl)':>20}  {'win ctl':>8}")
        for c in sk:
            st = c["setup_steps"]
            f = lambda s: "-" if s is None else f"{s['delta_median_ms']:+.3f} [{'yes' if s['cis_overlap'] else 'no'}]"  # noqa: E731
            med = lambda s: "-" if not s else f"{s['median']:.3f}"   # noqa: E731
            w = c["same_kernel_http"]["winners"]
            lines.append(f"  {c['client']:8} {c['scenario']:3}  {med(c['http']['tcp_setup']['stats']):>9} "
                         f"{med(c['same_kernel_http']['tcp_setup']['stats']):>9} {med(c['https']['tcp_setup']['stats']):>9}  "
                         f"{f(st['kernel']):>20} {f(st['tls']):>20}  {w['v6']}/{w['v4']}/{w['none']:>2}")
    return "\n".join(lines)


def data_json(d: dict) -> str:
    return json.dumps(d, indent=1, ensure_ascii=False) + "\n"


# --- figures --------------------------------------------------------------------------------------

REPORT_NAME = "fig5_https_vs_http_full"
SLIDE_NAME = "slide_https_vs_http"


def _xrange(values, window, pad_frac: float = 0.12) -> list[float]:
    """An x range that always shows the whole expectation window and every value."""
    vals = [v for v in values if v is not None] + list(window)
    lo, hi = min(vals), max(vals)
    pad = (hi - lo) * pad_frac or 1.0
    return [lo - pad, hi + pad]


def _band(fig, x0, x1, col: int, colour: str) -> None:
    """The expectation window as a shaded rectangle behind the data, spanning the panel's full height."""
    fig.add_shape(type="rect", x0=x0, x1=x1, y0=0, y1=1, xref="x" if col == 1 else "x2", yref="paper",
                  fillcolor=colour, line_width=0, layer="below")


def _panel_values(d: dict):
    delta = [k["checks"]["tcp_setup"]["delta_median_ms"] for k in d["cells"]] + [
        k["setup_steps"]["tls"]["delta_median_ms"] for k in d["cells"] if (k.get("setup_steps") or {}).get("tls")]
    ex = [v for k in d["cells"] for e in [k["https"]["secure"]["excess_ms"] or {}] for v in (e.get("q1"), e.get("q3"))]
    return delta, ex


def _rows(d: dict):
    """y positions: scenarios top to bottom, the two clients offset within each row."""
    ys = {s: len(SCENARIOS) - i for i, s in enumerate(SCENARIOS)}
    off = {"curl": 0.15, "chromium": -0.15}
    return ys, off


def fig_report(d: dict):
    """Two panels on shared scenario rows: TCP setup difference (pcap) and excess over one RTT (pcap − lab RTT)."""
    from plotly.subplots import make_subplots

    from analysis import figures as F
    go = F._go()
    ys, off = _rows(d)
    fig = make_subplots(rows=1, cols=2, shared_yaxes=True, horizontal_spacing=0.06,
                        subplot_titles=["<b>TCP setup: HTTPS − HTTP</b> (median)",
                                        "<b>Secure − setup − winner's RTT</b> (median, IQR)"])
    for a in fig.layout.annotations:
        a.font = {"size": F.F_AXIS, "color": F.INK}
    lim = EXPECT["tcp_setup_ms"]["max_abs_median_difference"]
    lo, hi = EXPECT["secure_excess_ms"]["window"]
    _band(fig, -lim, lim, 1, "rgba(11,11,11,0.06)")
    _band(fig, lo, hi, 2, "rgba(11,11,11,0.06)")
    for c in CLIENTS:
        cells = [k for k in d["cells"] if k["client"] == c]
        col, sym = F.CLIENT[c]["colour"], F.CLIENT[c]["symbol"]
        marker = {"size": F.MARK, "color": col, "symbol": sym, "line": {"color": F.INK, "width": 2}}
        fig.add_trace(go.Scatter(x=[k["checks"]["tcp_setup"]["delta_median_ms"] for k in cells],
                                 y=[ys[k["scenario"]] + off[c] for k in cells], mode="markers", marker=marker,
                                 name=F.CLIENT[c]["name"], showlegend=False), row=1, col=1)
        sk = [k for k in cells if (k.get("setup_steps") or {}).get("tls")]
        fig.add_trace(go.Scatter(x=[k["setup_steps"]["tls"]["delta_median_ms"] for k in sk],
                                 y=[ys[k["scenario"]] + off[c] for k in sk], mode="markers",
                                 marker={**marker, "color": "rgba(0,0,0,0)", "line": {"color": col, "width": 3}},
                                 name=f"{F.CLIENT[c]['name']}, against same-kernel HTTP", showlegend=False),
                      row=1, col=1)
        ex = [k["https"]["secure"]["excess_ms"] or {} for k in cells]
        fig.add_trace(go.Scatter(x=[e.get("median") for e in ex], y=[ys[k["scenario"]] + off[c] for k in cells],
                                 mode="markers", marker=marker, showlegend=False,
                                 error_x={"type": "data", "symmetric": False, "thickness": F.LINE / 2, "width": 0,
                                          "color": col,
                                          "array": [None if not e else e["q3"] - e["median"] for e in ex],
                                          "arrayminus": [None if not e else e["median"] - e["q1"] for e in ex]}),
                      row=1, col=2)
    lay = F._base_layout(F.FULL, "HTTPS against the plain-HTTP core, per cell",
                         margin={"l": 90, "r": 30, "t": 110, "b": 290})
    lay["title"]["y"] = 0.985
    fig.update_layout(**lay)
    fig.update_yaxes(F._axis("", tickvals=[ys[s] for s in SCENARIOS], ticktext=list(SCENARIOS),
                             range=[0.4, len(SCENARIOS) + 0.6]))
    delta, ex = _panel_values(d)
    fig.update_xaxes(F._axis("ms, Packet-level (pcap)", range=_xrange(delta, (-lim, lim))), row=1, col=1)
    fig.update_xaxes(F._axis("ms, Derived (pcap − lab RTT)", range=_xrange(ex, (lo, hi))), row=1, col=2)
    fig.add_annotation(x=0, y=-0.4, xref="paper", yref="paper", xanchor="left", yanchor="top", showarrow=False,
                       align="left", font={"size": F.F_NOTE, "color": F.INK2},
                       text="● curl   ▲ Chromium.   Filled: HTTPS against the frozen core (kernel 7.0.0-38).<br>"
                            "Hollow (C0, S1 only): HTTPS against the same-kernel HTTP control veth-control-43 "
                            "(7.0.0-43).<br>"
                            f"Shaded: the expectation fixed before the HTTPS runs (left |difference| ≤ {lim:g} ms; "
                            f"right {lo:g} to +{hi:g} ms).<br>"
                            "Winning family per cell: docs/findings/https_vs_http.md.")
    return fig


def fig_slide(d: dict):
    """Slide version: the same two panels in the deck's style, direct labels, no legend box."""
    from plotly.subplots import make_subplots

    from analysis import slide_figures as SF
    from analysis.figures import CLIENT
    go = SF._go()
    ys, off = _rows(d)
    fig = make_subplots(rows=1, cols=2, shared_yaxes=True, horizontal_spacing=0.08,
                        subplot_titles=["TCP setup, HTTPS − HTTP", "Secure − setup − RTT"])
    for a in fig.layout.annotations:
        a.font = {"size": SF.PANEL, "color": SF.INK}
    lim = EXPECT["tcp_setup_ms"]["max_abs_median_difference"]
    lo, hi = EXPECT["secure_excess_ms"]["window"]
    _band(fig, -lim, lim, 1, "rgba(18,38,200,0.12)")
    _band(fig, lo, hi, 2, "rgba(18,38,200,0.12)")
    for c in CLIENTS:
        cells = [k for k in d["cells"] if k["client"] == c]
        col, sym = CLIENT[c]["colour"], CLIENT[c]["symbol"]
        marker = {"size": SF.MARK, "color": col, "symbol": sym, "line": {"color": "#ffffff", "width": 1}}
        y = [ys[k["scenario"]] + off[c] for k in cells]
        fig.add_trace(go.Scatter(x=[k["checks"]["tcp_setup"]["delta_median_ms"] for k in cells], y=y,
                                 mode="markers", marker=marker), row=1, col=1)
        sk = [k for k in cells if (k.get("setup_steps") or {}).get("tls")]
        fig.add_trace(go.Scatter(x=[k["setup_steps"]["tls"]["delta_median_ms"] for k in sk],
                                 y=[ys[k["scenario"]] + off[c] for k in sk], mode="markers",
                                 marker={**marker, "color": "rgba(0,0,0,0)", "line": {"color": col, "width": 2}}),
                      row=1, col=1)
        fig.add_trace(go.Scatter(x=[(k["https"]["secure"]["excess_ms"] or {}).get("median") for k in cells], y=y,
                                 mode="markers", marker=marker), row=1, col=2)
    fig.update_layout(**SF._layout(SLIDE_NAME, margin={"l": 40, "r": 12, "t": 30, "b": 72}))
    fig.update_yaxes(SF._ygrid(tickvals=[ys[s] for s in SCENARIOS], ticktext=list(SCENARIOS),
                               range=[0.4, len(SCENARIOS) + 0.6]))
    delta, ex = _panel_values(d)
    fig.update_xaxes(SF._axis("ms (pcap)", range=_xrange(delta, (-lim, lim))), row=1, col=1)
    fig.update_xaxes(SF._axis("ms (pcap − lab RTT)", range=_xrange([v for v in ex], (lo, hi))), row=1, col=2)
    SF._label(fig, 0.0, 0.0, "● curl  ▲ Chromium  hollow: vs same-kernel HTTP  shaded: expected before the runs",
              xref="paper",
              yref="paper", xanchor="left", yanchor="top", yshift=-50, font={"size": SF.LABEL, "color": SF.MUTED})
    return fig


def render(d: dict, out: Path = OUT, slides_out: Path = OUT / "slides") -> list[Path]:
    from analysis import figures as F
    from analysis import slide_figures as SF
    return F.render({REPORT_NAME: (fig_report(d), F.FULL)}, out) + SF.render({SLIDE_NAME: fig_slide(d)}, slides_out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true")
    g.add_argument("--data-only", action="store_true")
    a = ap.parse_args(argv)
    d = collect()
    text = data_json(d)
    path = OUT / DATA_FILE
    if a.check:
        ok = path.exists() and path.read_text(encoding="utf-8") == text
        print(f"{path.relative_to(REPO)}: {'up to date' if ok else 'OUT OF DATE: re-run https_vs_http.py'}")
        return 0 if ok else 1
    print(text_report(d))
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path.relative_to(REPO)}")
    if not a.data_only:
        for p in render(d):
            print(f"wrote {p.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
