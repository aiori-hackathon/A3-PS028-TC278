"""Analysis and scoring of the wifi-real-v2 campaign (docs/findings/wifi_real_v2.md). Read-only.

    .venv/bin/python src/analysis/wifi_real_v2.py [--json]

Written and tested before any v2 data existed, so that the scoring cannot be fitted to them. It reads the campaign's
progress file (data/generated/lab/wifi-real-v2_campaign.jsonl) and the run records it names, uses complete
blocks and pairs only, and prints:
  - what ran: complete and incomplete blocks and pairs, every invalid run with its reason and outcome;
  - per cell the winners, attempt delay, TCP setup time, DNS time and penalty, with 95 % CIs from a bootstrap
    over whole blocks, next to wifi-sim's cell (docs/figures/wifi_vs_veth_data.json, the same kernel);
  - every prediction as held or failed, with the measured value; a prediction without data is "not scored";
  - the crossover variants reported next to X1, which never change its verdict.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis.metrics import wilson_ci  # noqa: E402
from analysis.wifi_real_v2_predict import CLIENTS, CROSSOVER, SCENARIOS, win_fraction  # noqa: E402
from analysis.wifi_vs_veth import _stats, run_row  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
PROGRESS = REPO / "data" / "generated" / "lab" / "wifi-real-v2_campaign.jsonl"
WIFI_SIM_DATA = REPO / "docs" / "figures" / "wifi_vs_veth_data.json"
RESAMPLES, SEED = 10000, 20261213
CELLS = [(c, s) for c in CLIENTS for s in SCENARIOS]
V6_WINS = ("C0", "S3", "S4", "S5", "S6")
# The frozen prediction (docs/findings/wifi_real_v2.md, commit cece6c7).
SETUP = {("T1", s, c): (21.0, 25.0) for s in ("C0", "S4", "S5", "S6") for c in CLIENTS} \
    | {("T2", "S3", c): (171.0, 175.0) for c in CLIENTS} \
    | {("T3", s, "curl"): (222.0, 226.5) for s in ("S1", "S2")} \
    | {("T4", s, "chromium"): (322.0, 326.5) for s in ("S1", "S2")}
PENALTY = {("P1", s, "curl"): (199.0, 204.0) for s in ("S1", "S2")} \
    | {("P2", s, "chromium"): (299.0, 304.0) for s in ("S1", "S2")} \
    | {("P3", "S3", c): (148.0, 152.5) for c in CLIENTS} \
    | {("P4", s, c): (-2.5, 2.5) for s in ("S4", "S5", "S6") for c in CLIENTS}
DELAY = {"curl": (200.3, 202.0), "chromium": (300.3, 302.0)}
X1 = {"curl": 0.76, "chromium": 0.78}
# Reported next to X1, never part of its verdict: frames to the station in order; the jitter model with the IPv6
# spread only; with both families' spread.
X1_VARIANTS = {"curl": (0.80, 0.80, 0.71), "chromium": (0.82, 0.81, 0.73)}
PENALTY_MISMATCH_MS, DELAY_MISMATCH_MS = 3.0, 1.0


# --- input -------------------------------------------------------------------------------------------

def select(events: list[dict]) -> dict:
    """The valid runs of complete units, and what is left out."""
    ends = {(e["kind"], e["number"], e["unit_try"]): e for e in events if e["event"] == "unit_end"}
    starts = [(e["kind"], e["number"], e["unit_try"]) for e in events if e["event"] == "unit_start"]
    complete = {k for k, e in ends.items() if e["complete"]}
    runs = [e for e in events if e["event"] == "run"]
    key = lambda r: (r["kind"], r["number"], r["unit_try"])  # noqa: E731
    return {"runs": [r for r in runs if r["valid"] and key(r) in complete],
            "invalid": [r for r in runs if not r["valid"]],
            "complete": {k: sorted(n for kind, n, _ in complete if kind == k) for k in ("block", "pair")},
            "incomplete": [{"kind": k, "number": n, "try": t, "reason": (ends.get((k, n, t)) or {}).get("reason", "no end")}
                           for k, n, t in starts if (k, n, t) not in complete]}


def v2_row(rec: dict) -> dict:
    link = rec["link"]
    row = run_row(rec)
    att = rec["packet_observations"]["attempts"].get("value") or []
    second = next((a["first_syn_ns"] for a in att if a["family"] != att[0]["family"]), None) if att else None
    row["second_before_done"] = (second is not None and row["setup_ms"] is not None
                                 and second < att[0]["first_syn_ns"] + row["setup_ms"] * 1e6)
    row["server_side_ms"] = link["winning_handshake"]["server_side_handshake_ms"]
    row["radio_handshake_ms"] = link["winning_handshake"]["radio_handshake_ms"]
    row["air"] = link["air"]
    row["checks"] = [*link["netem_checks"]["pre"], link["netem_checks"]["post"]]
    row["block"], row["client"], row["scenario"] = link["unit"]["number"], rec["client"]["name"], rec["scenario"]["id"]
    return row


# --- cells -------------------------------------------------------------------------------------------

def _median(v) -> float | None:
    v = [x for x in v if x is not None]
    return statistics.median(v) if v else None


def block_cis(rows: list[dict], resamples: int = RESAMPLES) -> dict:
    """95 % CIs over whole blocks: {(metric, client, scenario): [lo, hi]}; metric is setup_ms, inter_ms, dns_ms or
    penalty. One draw of blocks is used for every cell, so a penalty's two cells are resampled together."""
    by = {(r["client"], r["scenario"], r["block"]): r for r in rows}
    blocks = sorted({r["block"] for r in rows})
    if len(blocks) < 2:
        return {}
    rng, draws = random.Random(SEED), {}
    for _ in range(resamples):
        pick = rng.choices(blocks, k=len(blocks))
        med = {}
        for c, s in CELLS:
            for m in ("setup_ms", "inter_ms", "dns_ms"):
                med[m, c, s] = _median(by[c, s, b][m] for b in pick if (c, s, b) in by)
                if med[m, c, s] is not None:
                    draws.setdefault((m, c, s), []).append(med[m, c, s])
            a, b0 = med["setup_ms", c, s], med["setup_ms", c, "C0"]
            if s != "C0" and a is not None and b0 is not None:
                draws.setdefault(("penalty", c, s), []).append(a - b0)
    out = {}
    for k, v in draws.items():
        v.sort()
        out[k] = [round(v[int(0.025 * len(v))], 3), round(v[min(len(v) - 1, int(0.975 * len(v)))], 3)]
    return out


def wifi_sim_cells(data: dict) -> dict:
    """wifi-sim's medians and CIs per cell, with its penalties."""
    out = {}
    for c in data["cells"]:
        w = c["wifi"]
        out[c["client"], c["scenario"]] = {
            "setup": w["tcp_setup"]["stats"]["median"], "inter": (w["inter_family"]["stats"] or {}).get("median"),
            "inter_ci": w["inter_family"]["ci95"], "dns": w["dns_ms"]["median"]}
    for (c, s), v in out.items():
        v["penalty"] = None if s == "C0" else round(v["setup"] - out[c, "C0"]["setup"], 3)
    return out


def cells(rows: list[dict], sim: dict, resamples: int = RESAMPLES) -> dict:
    ci, out = block_cis(rows, resamples), {}
    for c, s in CELLS:
        rs = [r for r in rows if (r["client"], r["scenario"]) == (c, s)]
        st = _stats(r["setup_ms"] for r in rs)
        out[c, s] = {"n": len(rs), "v6_wins": sum(r["winner"] == "v6" for r in rs),
                     "v4_wins": sum(r["winner"] == "v4" for r in rs), "setup": st, "setup_ci": ci.get(("setup_ms", c, s)),
                     "inter": _stats(r["inter_ms"] for r in rs), "inter_ci": ci.get(("inter_ms", c, s)),
                     "dns": _median(r["dns_ms"] for r in rs), "penalty": None, "penalty_ci": ci.get(("penalty", c, s)),
                     "server_side": _median(r["server_side_ms"] for r in rs),
                     "radio_handshake": _median(r["radio_handshake_ms"] for r in rs), "wifi_sim": sim[c, s]}
    for (c, s), v in out.items():
        base = out[c, "C0"]["setup"]
        if s != "C0" and v["setup"] and base:
            v["penalty"] = round(v["setup"]["median"] - base["median"], 3)
    return out


def penalty_mismatch(cell: dict) -> bool | None:
    """More than 3 ms from wifi-sim's penalty and v2's CI excludes it."""
    p, ci, ref = cell["penalty"], cell["penalty_ci"], cell["wifi_sim"]["penalty"]
    return None if p is None or ci is None else abs(p - ref) > PENALTY_MISMATCH_MS and not ci[0] <= ref <= ci[1]


def delay_mismatch(cell: dict) -> bool | None:
    """wifi_vs_veth.EXPECT: medians more than 1 ms apart and disjoint CIs; observed in one dataset only counts."""
    a, b = (cell["inter"] or {}).get("median"), cell["wifi_sim"]["inter"]
    if a is None or b is None:
        return (a is None) != (b is None)
    x, y = cell["inter_ci"], cell["wifi_sim"]["inter_ci"]
    return None if x is None or y is None else abs(a - b) > DELAY_MISMATCH_MS and (x[1] < y[0] or y[1] < x[0])


# --- scoring -----------------------------------------------------------------------------------------

def score_blocks(rows: list[dict], cs: dict) -> list[dict]:
    """W, D, T, P, N, L2 and L4, in the document's order. held is None when there is nothing to score."""
    out = []

    def add(name, held, measured):
        out.append({"id": name, "held": None if held is None else bool(held), "measured": measured})
    if not rows:
        return out
    odd = [r["run_id"] for r in rows if r["winner"] != ("v6" if r["scenario"] in V6_WINS else "v4")]
    add("W1", len(odd) <= math.ceil(len(rows) / 280), f"{len(odd)} of {len(rows)} runs differ: {odd}")
    s3 = [r for r in rows if r["scenario"] == "S3"]
    add("W2", all(r["winner"] == "v6" for r in s3), f"{sum(r['winner'] == 'v6' for r in s3)} of {len(s3)} to IPv6")
    d = {(c, s): cs[c, s] for c in CLIENTS for s in ("S1", "S2")}
    mm = [k for k, v in d.items() if delay_mismatch(v)]
    med = {k: (v["inter"] or {}).get("median") for k, v in d.items()}
    early = [r["run_id"] for r in rows if r["scenario"] in V6_WINS and r["second_before_done"]]
    unknown = any(delay_mismatch(v) is None for v in d.values())
    add("D1", None if unknown else not mm and not early and all(
        m is not None and DELAY[c][0] <= m <= DELAY[c][1] for (c, _), m in med.items()),
        f"medians {_keys(med)}; mismatches {mm}; second family before the handshake completed elsewhere: {early}")
    for names, table, field in ((("T1", "T2", "T3", "T4"), SETUP, "setup"), (("P1", "P2", "P3", "P4"), PENALTY, "penalty")):
        for name in names:
            got = {}
            for (n, s, c) in table:
                if n == name:
                    v = cs[c, s][field]
                    got[c, s] = v["median"] if isinstance(v, dict) else v
            lim = next(v for k, v in table.items() if k[0] == name)
            add(name, all(v is not None and lim[0] <= v <= lim[1] for v in got.values()), f"{_keys(got)} in {lim}")
        if field == "setup":
            diff = {k: None if not v["setup"] else round(v["setup"]["median"] - v["wifi_sim"]["setup"], 3) for k, v in cs.items()}
            add("T5", all(v is not None and v > 0 for v in diff.values()), _keys(diff))
            iqr = {k: None if not v["setup"] else round(v["setup"]["q3"] - v["setup"]["q1"], 3) for k, v in cs.items()}
            add("T6", sum(v is not None and v >= 1.0 for v in iqr.values()) >= 12, _keys(iqr))
    pm = {k: penalty_mismatch(v) for k, v in cs.items() if k[1] != "C0"}
    add("P5", None if None in pm.values() else not any(pm.values()), f"mismatches: {[k for k, v in pm.items() if v]}")
    dns = {k: v["dns"] for k, v in cs.items()}
    add("N1", all(v is not None and abs(v - cs[k]["wifi_sim"]["dns"]) <= 1.0 for k, v in dns.items())
        and all(300 <= (dns[c, "S6"] or 0) <= 303 for c in CLIENTS), _keys(dns))
    per_block = {}
    for r in rows:
        for c in r["checks"]:
            for f in c["families"].values():
                per_block.setdefault(r["block"], []).extend(x for x in f["link_radio_ms"] if x is not None)
    bm = [statistics.median(v) for v in per_block.values() if v]
    add("L2", None if len(bm) < 2 else max(bm) - min(bm) >= 0.5,
        f"block medians {min(bm, default=0):.2f} to {max(bm, default=0):.2f} ms")
    ss = {k: v["server_side"] for k, v in cs.items()}
    add("L4", all(v is not None and (170.0 <= v <= 171.3 if k[1] == "S3" else 20.0 <= v <= 21.3) for k, v in ss.items()),
        _keys(ss))
    return out


def score_checks(attempts: list[dict], rows: list[dict]) -> list[dict]:
    """L1, L3 and K1 over every check of the campaign, those of invalid runs included: leaving them out would remove
    exactly the checks that went wrong. K2 over the valid runs."""
    if not rows:
        return []
    first = [c for r in attempts for i, c in enumerate(r["checks"]) if c["when"] == "post" or i == 0]
    fam = [f for r in attempts for c in r["checks"] for f in c["families"].values() if f["loss_pct"] != 100]
    inside = sum(f["radio_ms"] is not None and 0.9 <= f["radio_ms"] <= 3.5 for f in fam)
    sent = sum(f["sent"] or 0 for f in fam)
    lost = sent - sum(f["received"] or 0 for f in fam)
    ok = sum(not any("netem" in p or "tc shows" in p or "blackhole" in p for p in c["problems"]) for c in first)
    iso = [p for c in first for p in c["problems"] if "band of" in p]
    air = [(r["air"]["air_retries"], r["air"]["air_failed"]) for r in rows]
    return [{"id": "L1", "held": inside >= 0.95 * len(fam),
             "measured": f"{inside} of {len(fam)} checks between 0.9 and 3.5 ms"},
            {"id": "L3", "held": lost <= 0.001 * sent, "measured": f"{lost} of {sent} pings lost"},
            {"id": "K1", "held": ok >= 0.99 * len(first) and not iso,
             "measured": f"netem passed first time in {ok} of {len(first)} checks; isolation faults {iso}"},
            {"id": "K2", "held": all(a == (0, 0) for a in air),
             "measured": f"{sum(a == (0, 0) for a in air)} of {len(air)} runs with 0 retries and 0 failed frames"}]


def score_pairs(rows: list[dict], delays: dict | None) -> list[dict]:
    """X1 and X2, and 'X1, own pings' (the same formula on the crossover runs' own pre-run pings; no verdict)."""
    out, mixed = [], {}
    for c in CLIENTS:
        cell, rtt = CROSSOVER[c]
        rs = [r for r in rows if (r["client"], r["scenario"]) == (c, cell)]
        if not rs:
            out.append({"id": f"X1 {c}", "held": None, "measured": "no complete pairs"})
            continue
        k, n = sum(r["winner"] == "v6" for r in rs), len(rs)
        ci = wilson_ci(k, n)
        out.append({"id": f"X1 {c}", "held": ci["lo"] <= X1[c] <= ci["hi"],
                    "measured": f"IPv6 won {k} of {n} = {k / n:.2f}, Wilson 95 % [{ci['lo']:.2f}, {ci['hi']:.2f}], predicted {X1[c]}; "
                                f"variants (no verdict) {X1_VARIANTS[c]}"})
        mixed[c] = min(k, n - k) >= 5 * n / 100
        if delays:
            own = []
            for r in rs:
                pre = [x for x in r["checks"][:-1] if x["pass"]][-1]["families"]
                own.append(win_fraction(delays[c], [x - rtt for x in pre["v6"]["rtt_ms"]],
                                        [x - 20 for x in pre["v4"]["rtt_ms"]], rtt))
            out.append({"id": f"X1, own pings {c}", "held": None, "measured": f"{statistics.fmean(own):.2f} (no verdict)"})
    out.append({"id": "X2", "held": all(mixed.values()) if len(mixed) == 2 else None, "measured": f"mixed: {mixed}"})
    return out


def _keys(d: dict) -> str:
    return ", ".join(f"{c} {s} {v:.3f}" if isinstance(v, float) else f"{c} {s} {v}" for (c, s), v in d.items())


# --- report ------------------------------------------------------------------------------------------

def analyse(events: list[dict], load, sim: dict, delays: dict | None, resamples: int = RESAMPLES) -> dict:
    sel = select(events)
    rows = {"block": [], "pair": []}
    for r in sel["runs"]:
        rows[r["kind"]].append(v2_row(load(r["record"])))
    cs = cells(rows["block"], sim, resamples)
    invalid = []
    for r in sel["invalid"]:
        rec = load(r["record"]) if r["record"] else None
        invalid.append({"run_id": r["run_id"], "reasons": r["reasons"],
                        "winner": run_row(rec)["winner"] if rec else "no client ran",
                        "setup_ms": run_row(rec)["setup_ms"] if rec else None})
    attempts = [e for e in events if e["event"] == "run"]
    return {"complete": sel["complete"], "incomplete": sel["incomplete"], "invalid": invalid, "cells": cs,
            "scores": score_blocks(rows["block"], cs) + score_checks(attempts, rows["block"] + rows["pair"])
            + score_pairs(rows["pair"], delays)}


def report(res: dict) -> str:
    n = res["complete"]
    out = [f"complete blocks: {len(n['block'])} of 20; complete pairs: {len(n['pair'])} of 100",
           f"incomplete: {res['incomplete'] or 'none'}", f"invalid runs left out: {len(res['invalid'])}"]
    out += [f"  {r['run_id']}: {'; '.join(r['reasons'])} (winner {r['winner']}, setup {r['setup_ms']} ms)" for r in res["invalid"]]
    out += ["", "medians in ms, [95 % CI over blocks], wifi-sim's median after '|'   [Packet-level (pcap)]"]
    for (c, s), v in res["cells"].items():
        w = v["wifi_sim"]
        out.append(f"{c:<9}{s}  n={v['n']:<3} IPv6 {v['v6_wins']} IPv4 {v['v4_wins']}  setup "
                   f"{(v['setup'] or {}).get('median')} {v['setup_ci']} | {w['setup']}  attempt delay "
                   f"{(v['inter'] or {}).get('median')} {v['inter_ci']} | {w['inter']}  penalty {v['penalty']} "
                   f"{v['penalty_ci']} | {w['penalty']}  dns {v['dns']} | {w['dns']}  server side {v['server_side']}  "
                   f"radio {v['radio_handshake']}")
    out += ["", "predictions (docs/findings/wifi_real_v2.md)"]
    out += [f"{s['id']:<24}{'not scored' if s['held'] is None else 'held' if s['held'] else 'FAILED':<12}{s['measured']}"
            for s in res["scores"]]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if not PROGRESS.exists():
        print(f"no campaign yet: {PROGRESS.relative_to(REPO)} does not exist", file=sys.stderr)
        return 2
    from analysis.wifi_real_v2_predict import load_inputs
    events = [json.loads(x) for x in PROGRESS.read_text(encoding="utf-8").splitlines() if x.strip()]
    res = analyse(events, lambda p: json.loads((REPO / p).read_text(encoding="utf-8")),
                  wifi_sim_cells(json.loads(WIFI_SIM_DATA.read_text(encoding="utf-8"))), load_inputs()[2])
    if a.json:
        res["cells"] = {f"{c}/{s}": v for (c, s), v in res["cells"].items()}
        print(json.dumps(res, indent=1))
    else:
        print(report(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
