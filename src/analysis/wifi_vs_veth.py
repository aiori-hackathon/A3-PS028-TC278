"""The wifi-hwsim lab variant (dataset wifi-sim) against the veth lab, cell by cell.

    .venv/bin/python src/analysis/wifi_vs_veth.py            # print the comparison, write the data file and figures
    .venv/bin/python src/analysis/wifi_vs_veth.py --check    # recompute and compare with the data file (exit 1 if not equal)
    .venv/bin/python src/analysis/wifi_vs_veth.py --data-only

Reads docs/dataset.md (core: veth, plain HTTP, kernel 7.0.0-38) and docs/datasets/wifi-sim.md (link
wifi-hwsim, plain HTTP) through summarise.load_dataset and load_runs, so every refusal rule applies
(repetitions, cross-checks, lab verify, scheme, link and its per-run link checks, clean code version).
Same-kernel veth references, shown next to the core and never pooled with it. Each cell takes the
first of these that has it (pick_same_kernel):
  1. veth-control-43 (veth, plain HTTP, C0 and S1 x curl and Chromium, kernel 7.0.0-43)
  2. variant-control, plain curl S1 (veth, kernel 7.0.0-43): a fallback only
S2-S6 have no same-kernel veth reference.
Writes docs/figures/wifi_vs_veth_data.json, the report figure docs/figures/fig6_wifi_vs_veth_full.{svg,png}
and the slide figure docs/figures/slides/slide_wifi_vs_veth.{svg,png}.

Per cell (client x scenario), with the evidence tag of each quantity:
  winning family            Packet-level (pcap)        counts of runs won by IPv6 / IPv4 / no winner
  inter-family attempt delay Packet-level (pcap)       median and 95% bootstrap CI of the median; runs where it
                                                       is not observed are counted, not filled in
  TCP setup time            Packet-level (pcap)        median and 95% bootstrap CI of the median
  setup minus RTT shift     Derived (pcap − lab RTT)   (wifi − veth median TCP setup) − (wifi − veth median of
                                                       the winning family's ping RTT): the part of a setup
                                                       difference the measured path RTT does not account for
  DNS time                  Packet-level (pcap)        median (S6's 300 ms AAAA delay shows only here)

EXPECTATIONS, fixed in this file and committed before any wifi-sim run or wifi RTT measurement existed
(EXPECT); a cell that misses one is reported as a mismatch, never adjusted:
  winning family              identical counts
  inter-family attempt delay  a mismatch only if |median difference| > 1 ms AND the two CIs do not overlap;
                              observed in neither dataset: no mismatch; observed in only one: a mismatch
  TCP setup                   a mismatch only if |median difference| > 1 ms AND the two CIs do not overlap
The windows are project choices, not standards. The comparison with the core mixes the link change with
a kernel change (7.0.0-38 against 7.0.0-43) and the time between campaigns: that confound is reported
with the known plain-HTTP cross-kernel shift (https_vs_http.KNOWN_KERNEL_SHIFT), and the same-kernel veth
cells are shown beside the core wherever they exist.

CHAR_RULE (the link characterisation in src/lab/wifi_char.sh, same text): fixed before any wifi RTT data.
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

from analysis.https_vs_http import KNOWN_KERNEL_SHIFT  # noqa: E402
from analysis.metrics import bootstrap_median_ci  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "docs" / "figures"
DATA_FILE = "wifi_vs_veth_data.json"
WIFI_DATASET = "wifi-sim"
SAME_KERNEL_DATASETS = ("veth-control-43", "variant-control")   # in order of preference per cell
CLIENTS = ("curl", "chromium")
SCENARIOS = ("C0", "S1", "S2", "S3", "S4", "S5", "S6")
EXPECT = {
    "winning_family": "identical counts of IPv6 wins, IPv4 wins and runs without a winner",
    "inter_family_attempt_delay_ms": {"max_abs_median_difference": 1.0, "and_cis_disjoint": True,
                                      "not_observed_in_both": "no mismatch",
                                      "observed_in_one_only": "mismatch"},
    "tcp_setup_ms": {"max_abs_median_difference": 1.0, "and_cis_disjoint": True},
}
CHAR_RULE = {
    "per_family": {"excess_ms_max": 0.5, "sd_ms_max": 0.5, "idle_gap_max_dev_ms": 1.0},
    "excess": "median RTT over the 802.11 link (both families' netem at 0 ms) minus the median RTT over the "
              "ctl veth, measured at the same time",
    "pass": "netem values and verify targets stay identical to the veth lab; nothing is compensated",
    "fail": "stop; the numbers go to review before any campaign",
    "script": "src/lab/wifi_char.sh",
}
LIMITATIONS = [
    "mac80211_hwsim is an ideal medium: no interference, fading, contention or retries.",
    "hwsim runs without wmediumd, so there is no loss model and no airtime model.",
    "DNS goes over the ctl veth, not the 802.11 link; real clients resolve over Wi-Fi too.",
    "Station power save is off; real clients usually have it on.",
    "Both families share one link here, unlike the veth lab's separate v4 and v6 links.",
]
LINK_LABEL = "Simulated 802.11 (mac80211_hwsim)"
TAGS = {"winning_family": "Packet-level (pcap)", "inter_family": "Packet-level (pcap)",
        "tcp_setup": "Packet-level (pcap)", "setup_minus_rtt_shift": "Derived (pcap − lab RTT)",
        "dns": "Packet-level (pcap)"}


# --- per run (pure) -------------------------------------------------------------------------------

def _val(f: dict | None):
    return f["value"] if f and f.get("status") == "computed" else None


def run_row(r: dict) -> dict:
    obs, met = r["packet_observations"], r["metrics"]
    winner = _val(obs["winning_family"])
    rtt = _val((r["scenario"].get("measured_rtt_ms") or {}).get(winner)) if winner else None
    return {"run_id": r["run_id"], "winner": winner, "setup_ms": _val(met["tcp_setup_time_ms"]),
            "inter_ms": _val(met["inter_family_attempt_delay_ms"]), "dns_ms": _val(met["dns_time_ms"]),
            "rtt_win_ms": rtt}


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


def _with_ci(rows: list[dict], key: str) -> dict:
    vals = [r[key] for r in rows if r[key] is not None]
    ci = bootstrap_median_ci(vals)
    return {"stats": _stats(vals), "ci95": None if ci is None else [ci["lo"], ci["hi"]],
            "not_observed": sum(1 for r in rows if r[key] is None)}


def _median_check(ref: dict, wifi: dict, lim: float, one_sided_is_mismatch: bool = False) -> dict:
    rm, wm = (ref["stats"] or {}).get("median"), (wifi["stats"] or {}).get("median")
    if rm is None and wm is None:
        return {"delta_median_ms": None, "cis_overlap": None, "match": True, "note": "not observed in either"}
    if rm is None or wm is None:
        return {"delta_median_ms": None, "cis_overlap": None,
                "match": False if one_sided_is_mismatch else None,
                "note": f"observed only in {'wifi' if rm is None else 'veth'}"}
    delta = round(wm - rm, 3)
    a, b = ref["ci95"], wifi["ci95"]
    overlap = None if a is None or b is None else not (a[1] < b[0] or b[1] < a[0])
    return {"delta_median_ms": delta, "cis_overlap": overlap, "match": not (abs(delta) > lim and overlap is False)}


def compare_cell(ref: list[dict], wifi: list[dict]) -> dict:
    """One cell: a veth reference (core or same-kernel) against wifi-sim, and the checks against EXPECT."""
    side = lambda rows: {"n": len(rows), "winners": _winners(rows), "tcp_setup": _with_ci(rows, "setup_ms"),  # noqa: E731
                         "inter_family": _with_ci(rows, "inter_ms"), "dns_ms": _stats(r["dns_ms"] for r in rows),
                         "rtt_win_ms": _stats(r["rtt_win_ms"] for r in rows)}
    r, w = side(ref), side(wifi)
    checks = {
        "winning_family": {"veth": r["winners"], "wifi": w["winners"], "match": r["winners"] == w["winners"]},
        "inter_family": _median_check(r["inter_family"], w["inter_family"],
                                      EXPECT["inter_family_attempt_delay_ms"]["max_abs_median_difference"],
                                      one_sided_is_mismatch=True),
        "tcp_setup": _median_check(r["tcp_setup"], w["tcp_setup"], EXPECT["tcp_setup_ms"]["max_abs_median_difference"]),
    }
    ds, rr, rw = checks["tcp_setup"]["delta_median_ms"], (r["rtt_win_ms"] or {}).get("median"), (w["rtt_win_ms"] or {}).get("median")
    derived = None if None in (ds, rr, rw) else {"rtt_shift_ms": round(rw - rr, 3), "setup_minus_rtt_shift_ms": round(ds - (rw - rr), 3)}
    return {"veth": r, "wifi": w, "checks": checks, "derived": derived}


def compare(ref_cells: dict, wifi_cells: dict, labels: dict | None = None, ref_name: str = "core") -> dict:
    """ref_cells / wifi_cells: {(client, scenario): [run_row, ...]}."""
    cells, mismatches = [], []
    for c in CLIENTS:
        for s in SCENARIOS:
            if (c, s) not in ref_cells or (c, s) not in wifi_cells:
                continue
            cell = {"client": c, "scenario": s, "label": (labels or {}).get(s, s), "reference": ref_name,
                    **compare_cell(ref_cells[(c, s)], wifi_cells[(c, s)])}
            cells.append(cell)
            for k, chk in cell["checks"].items():
                if chk["match"] is not True:
                    mismatches.append({"client": c, "scenario": s, "check": k, "reference": ref_name,
                                       **({"undetermined": True} if chk["match"] is None else {}),
                                       **{x: y for x, y in chk.items() if x != "match"}})
    return {"cells": cells, "mismatches": mismatches}


def kernel_confound(kernels: dict) -> dict:
    """kernels: {"veth": [...], "wifi": [...]} from the records."""
    differ = set(kernels.get("veth", [])) != set(kernels.get("wifi", []))
    out = {"kernels": kernels, "differ": differ}
    if differ:
        out["known_shift"] = KNOWN_KERNEL_SHIFT
        out["note"] = ("The core and wifi-sim ran on different kernels, so every wifi − core difference mixes the "
                       "link change with the kernel change (and the time between campaigns). The same-kernel veth "
                       "cells, where they exist, separate the two.")
    return out


# --- reading the datasets ---------------------------------------------------------------------------

def _load(name: str, link: str) -> tuple[dict, dict]:
    from analysis.summarise import load_dataset, load_runs
    from analysis.syn_retransmit import load_records
    m = load_dataset(name)
    if m.shape.link != link or m.shape.scheme != "http":
        raise ValueError(f"dataset {name} is {m.shape.link}/{m.shape.scheme}, expected {link}/http")
    load_runs(m.sessions, expected=m.shape.reps, repo=None, adaptive=m.shape.adaptive, scheme="http", link=link)
    recs = {k: v for k, v in load_records({sid for _, _, sid in m.sessions}).items() if k[0] in CLIENTS}
    cells = {k: [run_row(r) for r in sorted(v, key=lambda r: r["scenario"]["repetition"])] for k, v in recs.items()}
    prov = {"dataset": str(m.path.relative_to(REPO)), "sessions": len(m.sessions), "link": link,
            "cells": sorted(f"{c} {s}" for c, s in cells),
            "client_versions": {c: sorted({r["client"]["version"] for (cc, _), v in recs.items() if cc == c for r in v})
                                for c in CLIENTS if any(cc == c for cc, _ in recs)},
            "code_versions": sorted({r["environment"]["git_commit"] for v in recs.values() for r in v}),
            "kernels": sorted({str(r["environment"].get("kernel")) for v in recs.values() for r in v})}
    return cells, prov


def pick_same_kernel(results: list[dict]) -> dict:
    """results: compare() output per same-kernel dataset, in order of preference. Each cell is taken from
    the first dataset that has it (never pooled across datasets)."""
    chosen: dict = {}
    for res in results:
        for cell in res["cells"]:
            chosen.setdefault((cell["client"], cell["scenario"]), cell)
    cells = [chosen[k] for k in sorted(chosen, key=lambda k: (CLIENTS.index(k[0]), SCENARIOS.index(k[1])))]
    keep = {(c["client"], c["scenario"], c["reference"]) for c in cells}
    mism = [m for res in results for m in res["mismatches"] if (m["client"], m["scenario"], m["reference"]) in keep]
    return {"cells": cells, "mismatches": mism}


def same_kernel(wifi: dict, labels: dict) -> tuple[dict, dict]:
    results, prov = [], {}
    for name in SAME_KERNEL_DATASETS:
        if not (REPO / "docs" / "datasets" / f"{name}.md").exists():
            continue
        cells, p = _load(name, "veth")
        results.append(compare(cells, wifi, labels, name))
        prov[name] = p
    return pick_same_kernel(results), prov


def collect() -> dict:
    from analysis.scenario_config import load_config
    core, core_p = _load("core", "veth")
    wifi, wifi_p = _load(WIFI_DATASET, "wifi-hwsim")
    labels = {s: load_config()["scenarios"][s]["label"] for s in SCENARIOS}
    out = {"link": LINK_LABEL, "expectations": EXPECT, "char_rule": CHAR_RULE, "limitations": LIMITATIONS,
           "evidence_tags": TAGS}
    out.update(compare(core, wifi, labels, "core"))
    out["same_kernel"], same_prov = same_kernel(wifi, labels)
    out["provenance"] = {"core": core_p, "wifi": wifi_p, **same_prov}
    out["kernel_confound"] = kernel_confound({"veth": core_p["kernels"], "wifi": wifi_p["kernels"]})
    return out


def text_report(d: dict) -> str:
    lines = [f"wifi-sim ({d['link']}) against the veth core, per cell. Medians in ms.",
             f"{'client':8} {'scn':3}  {'win veth':>9} {'win wifi':>9}  {'inter veth':>10} {'inter wifi':>10} {'delta':>7}  "
             f"{'setup veth':>10} {'setup wifi':>10} {'delta':>7} {'-RTT':>7}  checks"]
    med = lambda s: "-" if not s else f"{s['median']:.3f}"   # noqa: E731
    w = lambda x: f"{x['v6']}/{x['v4']}/{x['none']}"   # noqa: E731
    for block in ("cells", "same_kernel"):
        cells = d[block] if block == "cells" else d["same_kernel"]["cells"]
        if block == "same_kernel" and cells:
            lines.append("Same kernel (7.0.0-43) veth references:")
        for c in cells:
            ch = c["checks"]
            flags = ", ".join(f"{k} {'ok' if v['match'] else ('MISMATCH' if v['match'] is False else 'n/a')}"
                              for k, v in ch.items())
            dv = lambda x: "" if x is None else x   # noqa: E731
            lines.append(f"{c['client']:8} {c['scenario']:3}  {w(c['veth']['winners']):>9} {w(c['wifi']['winners']):>9}  "
                         f"{med(c['veth']['inter_family']['stats']):>10} {med(c['wifi']['inter_family']['stats']):>10} "
                         f"{dv(ch['inter_family']['delta_median_ms']):>7}  "
                         f"{med(c['veth']['tcp_setup']['stats']):>10} {med(c['wifi']['tcp_setup']['stats']):>10} "
                         f"{dv(ch['tcp_setup']['delta_median_ms']):>7} "
                         f"{dv((c['derived'] or {}).get('setup_minus_rtt_shift_ms')):>7}  {flags}"
                         + ("" if block == "cells" else f"  [{c['reference']}]"))
    lines.append("win = IPv6 wins / IPv4 wins / no winner (packet-level). -RTT = setup delta minus the winner's "
                 "ping-RTT delta (derived, pcap − lab RTT).")
    lines.append(f"mismatches against the core: {len(d['mismatches'])}" + "".join(f"\n  {m}" for m in d["mismatches"]))
    lines.append(f"mismatches against same-kernel veth: {len(d['same_kernel']['mismatches'])}"
                 + "".join(f"\n  {m}" for m in d["same_kernel"]["mismatches"]))
    kc = d["kernel_confound"]
    if kc["differ"]:
        ks = kc["known_shift"]
        lines.append(f"CONFOUND: kernels differ (veth core {kc['kernels']['veth']}, wifi {kc['kernels']['wifi']}). "
                     f"Known plain-HTTP cross-kernel shift: {ks['cell']} {ks['delta_median_ms']} ms, CIs do not "
                     f"overlap ({ks['source']}).")
    lines.append("LIMITATIONS: " + " ".join(d["limitations"]))
    return "\n".join(lines)


def data_json(d: dict) -> str:
    return json.dumps(d, indent=1, ensure_ascii=False) + "\n"


# --- figures --------------------------------------------------------------------------------------

REPORT_NAME = "fig6_wifi_vs_veth_full"
SLIDE_NAME = "slide_wifi_vs_veth"
PANELS = (("inter_family", "Inter-family attempt delay"), ("tcp_setup", "TCP setup time"))


def _xrange(values, lim: float, pad_frac: float = 0.12) -> list[float]:
    vals = [v for v in values if v is not None] + [-lim, lim]
    lo, hi = min(vals), max(vals)
    pad = (hi - lo) * pad_frac or 1.0
    return [lo - pad, hi + pad]


def _rows():
    ys = {s: len(SCENARIOS) - i for i, s in enumerate(SCENARIOS)}
    return ys, {"curl": 0.15, "chromium": -0.15}


def _deltas(cells, key):
    return [c["checks"][key]["delta_median_ms"] for c in cells]


def _band(fig, lim: float, col: int, colour: str) -> None:
    fig.add_shape(type="rect", x0=-lim, x1=lim, y0=0, y1=1, xref="x" if col == 1 else "x2", yref="paper",
                  fillcolor=colour, line_width=0, layer="below")


def fig_report(d: dict):
    """Two panels on shared scenario rows: wifi − veth median difference of the inter-family attempt delay and of
    the TCP setup time (both packet-level). Filled markers: against the core (other kernel); hollow: against a
    same-kernel veth reference, where one exists."""
    from plotly.subplots import make_subplots

    from analysis import figures as F
    go = F._go()
    ys, off = _rows()
    lim = EXPECT["tcp_setup_ms"]["max_abs_median_difference"]
    fig = make_subplots(rows=1, cols=2, shared_yaxes=True, horizontal_spacing=0.06,
                        subplot_titles=[f"<b>{t}: wifi − veth</b> (median)" for _, t in PANELS])
    for a in fig.layout.annotations:
        a.font = {"size": F.F_AXIS, "color": F.INK}
    for col in (1, 2):
        _band(fig, lim, col, "rgba(18,38,200,0.09)")   # visible on the report's grey plot background
    for block, hollow in (("cells", False), ("same", True)):
        cells_all = d["cells"] if block == "cells" else d["same_kernel"]["cells"]
        for c in CLIENTS:
            cells = [k for k in cells_all if k["client"] == c]
            if not cells:
                continue
            colour = F.CLIENT[c]["colour"]
            marker = {"size": F.MARK, "color": "#ffffff" if hollow else colour, "symbol": F.CLIENT[c]["symbol"],
                      "line": {"color": colour if hollow else F.INK, "width": 2}}
            name = F.CLIENT[c]["name"] + (" vs same-kernel veth" if hollow else " vs core (other kernel)")
            for col, (key, _) in enumerate(PANELS, start=1):
                fig.add_trace(go.Scatter(x=_deltas(cells, key), y=[ys[k["scenario"]] + off[c] for k in cells],
                                         mode="markers", marker=marker, name=name, legendgroup=f"{c}{block}",
                                         showlegend=col == 1), row=1, col=col)
    lay = F._base_layout(F.FULL, f"{LINK_LABEL} against the veth lab, per cell",
                         margin={"l": 90, "r": 30, "t": 175, "b": 215})
    # legend in its own band between the title and the panel titles
    lay["legend"].update({"orientation": "h", "x": 0, "xanchor": "left", "y": 1.13, "yanchor": "bottom",
                          "borderwidth": 0, "bgcolor": "rgba(0,0,0,0)"})
    fig.update_layout(**lay)
    fig.update_yaxes(F._axis("", tickvals=[ys[s] for s in SCENARIOS], ticktext=list(SCENARIOS),
                             range=[0.4, len(SCENARIOS) + 0.6]))
    for col, (key, _) in enumerate(PANELS, start=1):
        vals = _deltas(d["cells"], key) + _deltas(d["same_kernel"]["cells"], key)
        fig.update_xaxes(F._axis("ms, Packet-level (pcap)", range=_xrange(vals, lim)), row=1, col=col)
    fig.add_annotation(x=0, y=-0.36, xref="paper", yref="paper", xanchor="left", yanchor="top", showarrow=False,
                       align="left", font={"size": F.F_NOTE, "color": F.INK2},
                       text=f"Shaded: |difference| ≤ {lim:g} ms, the expectation fixed before the wifi runs. "
                            "No marker: not observed in either dataset.<br>hwsim is an ideal medium (no loss, "
                            "contention or airtime model); DNS over the ctl veth; station power save off.")
    return fig


def fig_slide(d: dict):
    from plotly.subplots import make_subplots

    from analysis import slide_figures as SF
    from analysis.figures import CLIENT
    go = SF._go()
    ys, off = _rows()
    lim = EXPECT["tcp_setup_ms"]["max_abs_median_difference"]
    fig = make_subplots(rows=1, cols=2, shared_yaxes=True, horizontal_spacing=0.08,
                        subplot_titles=["Inter-family delay, wifi − veth", "TCP setup, wifi − veth"])
    for a in fig.layout.annotations:
        a.font = {"size": SF.PANEL, "color": SF.INK}
    for col in (1, 2):
        _band(fig, lim, col, "rgba(18,38,200,0.12)")
    for c in CLIENTS:
        cells = [k for k in d["cells"] if k["client"] == c]
        marker = {"size": SF.MARK, "color": CLIENT[c]["colour"], "symbol": CLIENT[c]["symbol"],
                  "line": {"color": "#ffffff", "width": 1}}
        y = [ys[k["scenario"]] + off[c] for k in cells]
        for col, (key, _) in enumerate(PANELS, start=1):
            fig.add_trace(go.Scatter(x=_deltas(cells, key), y=y, mode="markers", marker=marker), row=1, col=col)
    fig.update_layout(**SF._layout(SLIDE_NAME, margin={"l": 40, "r": 12, "t": 30, "b": 72}))
    fig.update_yaxes(SF._ygrid(tickvals=[ys[s] for s in SCENARIOS], ticktext=list(SCENARIOS),
                               range=[0.4, len(SCENARIOS) + 0.6]))
    for col, (key, _) in enumerate(PANELS, start=1):
        fig.update_xaxes(SF._axis("ms (pcap)", range=_xrange(_deltas(d["cells"], key), lim)), row=1, col=col)
    SF._label(fig, 0.0, 0.0, "● curl    ▲ Chromium    shaded: expected before the runs    simulated 802.11, "
              "ideal medium", xref="paper", yref="paper", xanchor="left", yanchor="top", yshift=-50,
              font={"size": SF.LABEL, "color": SF.MUTED})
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
    if not (REPO / "docs" / "datasets" / f"{WIFI_DATASET}.md").exists():
        print(f"docs/datasets/{WIFI_DATASET}.md does not exist yet: nothing to compare (no wifi-sim runs certified)")
        return 0 if a.check else 1
    d = collect()
    text = data_json(d)
    path = OUT / DATA_FILE
    if a.check:
        ok = path.exists() and path.read_text(encoding="utf-8") == text
        print(f"{path.relative_to(REPO)}: {'up to date' if ok else 'OUT OF DATE: re-run wifi_vs_veth.py'}")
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
