"""The wifi-real-v2 datasets: manifest checks, the committed results file and what was looked at after the data.

    .venv/bin/python src/analysis/wifi_real_v2_results.py            # write docs/figures/wifi_real_v2_data.json
    .venv/bin/python src/analysis/wifi_real_v2_results.py --check    # recompute everything from the records, compare

Needs the local records and captures (data/generated/, captures/). Scores come from analysis/wifi_real_v2.py, which
was written before the data and is not changed here. This file was written after the data. It adds:
  - load(name): one of the two manifests (docs/datasets/wifi-real-v2.md, wifi-real-v2-crossover.md) and its runs.
    Unlike every other dataset, all cells come from one session, because the runs were shuffled;
  - the data-quality check on T6: TCP setup time read again from tcpdump's text output, without the project's parser
    or metric code, for every block run and for the veth and wifi-sim runs;
  - the exploratory look at the crossover runs: the order of the two SYN-ACKs at the access point and at the client.
Real-Wi-Fi data: never certified, in no total, refused by happylab replay.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis import link_legs  # noqa: E402
from analysis import wifi_real_v2 as v2  # noqa: E402
from analysis.summarise import (DATASETS_DIR, REAL_RADIO_LABEL, REAL_RADIO_V2_DATASETS, RUNS_DIR,  # noqa: E402
                                DatasetError, load_dataset, load_manifest)
from analysis.validate_record import link_problems, record_link, validate  # noqa: E402
from analysis.wifi_real_v2_predict import load_inputs  # noqa: E402
from runner.child_env import child_env  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
DATA = REPO / "docs" / "figures" / "wifi_real_v2_data.json"
KIND = {"wifi-real-v2": "block", "wifi-real-v2-crossover": "pair"}
NARROW = ("C0", "S4", "S5")          # Chromium's cells with an IQR of 0.03 ms
TOGETHER_MS = 0.1


# --- datasets ----------------------------------------------------------------------------------------

def check_runs(name: str, shape, sessions, records: list[dict]) -> list[str]:
    """Problems of a v2 dataset's records against its manifest (empty if none)."""
    sids, out = {s for _, _, s in sessions}, []
    if len(sids) != 1:
        out.append(f"the manifest names {len(sids)} sessions; the campaign was one")
    cells = collections.defaultdict(list)
    for r in records:
        link, rid = r["link"], r["run_id"]
        cells[r["client"]["name"], r["scenario"]["id"]].append(link["unit"]["number"])
        out += [f"{rid}: {p}" for p in validate(r) + link_problems(r)]
        if record_link(r) != "wifi-real-v2" or link["unit"]["kind"] != KIND[name]:
            out.append(f"{rid}: not a {KIND[name]} run of wifi-real-v2")
        if not link["validity"]["valid"] or r["cross_checks"]["status"] != "agree":
            out.append(f"{rid}: invalid, or its cross-checks disagree")
        if r["environment"]["git_commit"].endswith("-dirty") or r["environment"].get("purpose"):
            out.append(f"{rid}: -dirty code or a pilot")
    if sorted(cells) != sorted(shape.cells):
        out.append(f"cells {sorted(cells)}, the manifest declares {sorted(shape.cells)}")
    out += [f"{c}/{s}: {len(n)} runs, not one each of 1..{shape.reps}" for (c, s), n in cells.items()
            if sorted(n) != list(range(1, shape.reps + 1))]
    return out


def load(name: str, runs_dir: Path = RUNS_DIR, hashes: bool = True) -> list[dict]:
    """The checked records of one v2 dataset, in the order they ran."""
    m = load_manifest(DATASETS_DIR / f"{name}.md", require_header=True)
    sid = m.sessions[0][2]
    recs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(runs_dir.glob("*.json")) if p.name >= sid]
    recs = [r for r in recs if r["environment"].get("session_id") == sid and r["link"]["unit"]["kind"] == KIND[name]]
    problems = check_runs(name, m.shape, m.sessions, recs)
    if hashes:
        for r in recs:
            files = [(r["evidence"]["pcap_path"], r["evidence"]["pcap_sha256"])]
            files += [(c["pcap_path"], c["pcap_sha256"]) for c in r["link"]["captures"].values()]
            problems += [f"{p}: hash differs" for p, h in files if hashlib.sha256((REPO / p).read_bytes()).hexdigest() != h]
    if problems:
        raise DatasetError(f"{name}: " + "; ".join(problems[:10]))
    return sorted(recs, key=lambda r: r["timestamps"]["client_start_epoch_ns"])


def summary(name: str) -> dict:
    m = load_manifest(DATASETS_DIR / f"{name}.md", require_header=True)
    return {"name": name, "link": m.shape.link, "label": REAL_RADIO_LABEL, "certified": False,
            "counted_in_totals": False, "runs": len(load(name)), "session": m.sessions[0][2]}


# --- T6: setup time without the project's parser ------------------------------------------------------

_LINE = re.compile(r"^(\d+)\.(\d{9}) .*?IP6? (\S+) > (\S+): Flags \[([^\]]+)\](?:, seq (\d+)(?::\d+)?)?(?:, ack (\d+))?")


def setup_from_text(text: str) -> dict:
    """TCP setup time from `tcpdump -n -tt -S --nano` output of the client capture ("tcp port 80"): first SYN to the
    ACK that completes the handshake of the connection that carries the request. Packet numbers count those lines."""
    pk = [(i, int(m[1]) * 10**9 + int(m[2]), m[3], m[4], m[5], m[6] and int(m[6]), m[7] and int(m[7]))
          for i, line in enumerate(text.splitlines(), 1) if (m := _LINE.match(line))]
    first = next(p for p in pk if p[4] == "S")
    conn = next(p[2] for p in pk if p[3].endswith(".80") and "P" in p[4])
    synack = next(p for p in pk if p[4] == "S." and p[3] == conn)
    ack = next(p for p in pk if p[2] == conn and p[4] == "." and p[6] == synack[5] + 1)
    return {"setup_ms": round((ack[1] - first[1]) / 1e6, 3), "packets": [first[0], synack[0], ack[0]]}


def setup_from_pcap(rel: str) -> dict:
    return setup_from_text(subprocess.run(["tcpdump", "-n", "-tt", "-S", "--nano", "-r", str(REPO / rel), "tcp port 80"],
                                          capture_output=True, text=True, env=child_env(), check=True).stdout)


def _iqr(values) -> float:
    q = statistics.quantiles(sorted(values), n=4, method="inclusive")
    return round(q[2] - q[0], 3)


def _recheck(records: list[dict]) -> tuple[dict, dict]:
    """({agreement}, {(client, scenario): [(record, recomputed)]})."""
    cells, differ = collections.defaultdict(list), 0
    for r in records:
        got = setup_from_pcap(r["evidence"]["pcap_path"])
        differ += abs(got["setup_ms"] - r["metrics"]["tcp_setup_time_ms"]["value"]) > 0.0005
        cells["chromium" if "chromium" in r["client"]["name"] else "curl", r["scenario"]["id"]].append((r, got))
    return {"runs": len(records), "differ": differ}, cells


def t6_check(blocks: list[dict]) -> dict:
    agree, cells = _recheck(blocks)
    out = {"recomputed": {"wifi-real-v2": agree}, "chromium_iqr_ms": {}, "raw": {}}
    val = lambda r: r["metrics"]["tcp_setup_time_ms"]["value"]  # noqa: E731
    iqrs = lambda c: {s: _iqr(val(r) for r, _ in c["chromium", s]) for s in NARROW if ("chromium", s) in c}  # noqa: E731
    out["chromium_iqr_ms"]["wifi-real-v2"] = iqrs(cells)
    out["radio_iqr_ms"] = {s: _iqr(r["link"]["winning_handshake"]["radio_handshake_ms"] for r, _ in cells["chromium", s])
                           for s in NARROW}
    for s in NARROW:
        rows = sorted(cells["chromium", s], key=lambda x: x[0]["link"]["unit"]["number"])[:10]
        out["raw"][s] = [{"block": r["link"]["unit"]["number"], "setup_ms": val(r), "recomputed_ms": g["setup_ms"],
                          "packets": g["packets"], "radio_ms": r["link"]["winning_handshake"]["radio_handshake_ms"],
                          "server_side_ms": r["link"]["winning_handshake"]["server_side_handshake_ms"],
                          "capture": Path(r["evidence"]["pcap_path"]).name} for r, g in rows]
    wanted = {ds: {s for _, _, s in load_dataset(ds).sessions} for ds in ("core", "veth-control-43", "wifi-sim")}
    by = collections.defaultdict(list)
    for p in RUNS_DIR.glob("*.json"):
        r = json.loads(p.read_text(encoding="utf-8"))
        by[r["environment"].get("session_id")].append(r)
    for ds, sids in wanted.items():
        agree, cells = _recheck([r for s in sorted(sids) for r in by[s]])
        out["recomputed"][ds], out["chromium_iqr_ms"][ds] = agree, iqrs(cells)
    return out


# --- crossover runs: order of the SYN-ACKs (exploratory) -----------------------------------------------

def synack_order(rec: dict) -> dict:
    """Departure (hl-rap) and arrival (hl-rsta) of the first SYN-ACK of each family's first attempt, read from the
    captures. Positive gaps: IPv6 first. without_uplink_ms: the departure gap if both SYNs had crossed equally fast."""
    first = {}
    for a in rec["link"]["attempt_legs"]:
        first.setdefault(a["family"], a)
    window = (rec["timestamps"]["client_start_epoch_ns"], rec["timestamps"]["capture_end_epoch_ns"])
    t = {}
    for iface in (link_legs.AP, link_legs.STA):
        ev = link_legs.read_events(REPO / rec["link"]["captures"][iface]["pcap_path"])
        for i, e in enumerate(ev):
            if e.kind == "synack" and window[0] <= e.ts_ns <= window[1] and e.key == (first[e.family]["src_port"],):
                t.setdefault((iface, e.family), (i, e.ts_ns))
    ap4, ap6, st4, st6 = (t[i, f] for i in (link_legs.AP, link_legs.STA) for f in ("v4", "v6"))
    left = (ap4[1] - ap6[1]) / 1e6
    return {"winner": rec["packet_observations"]["winning_family"]["value"], "client": rec["client"]["name"],
            "first_to_leave": "v6" if ap6[0] < ap4[0] else "v4", "first_to_arrive": "v6" if st6[0] < st4[0] else "v4",
            "left_gap_ms": round(left, 3), "arrived_gap_ms": round((st4[1] - st6[1]) / 1e6, 3),
            "without_uplink_ms": round(left - first["v4"]["uplink_ms"] + first["v6"]["uplink_ms"], 3)}


def exploratory(pairs: list[dict]) -> dict:
    rows = [synack_order(r) for r in pairs]
    v4 = [r for r in rows if r["first_to_leave"] == "v4"]
    count = lambda rs, **kw: sum(all(r[k] == x for k, x in kw.items()) for r in rs)  # noqa: E731
    return {"runs": len(rows), "same_order_at_client": sum(r["first_to_leave"] == r["first_to_arrive"] for r in rows),
            "v6_left_first": {"runs": len(rows) - len(v4), "v6_won": count(rows, first_to_leave="v6", winner="v6")},
            "v4_left_first": {"runs": len(v4), "largest_lead_ms": max(-r["left_gap_ms"] for r in v4),
                              "largest_gap_at_client_ms": max(abs(r["arrived_gap_ms"]) for r in v4),
                              **{c: {"runs": count(v4, client=c), "v6_won": count(v4, client=c, winner="v6"),
                                     "v4_won": count(v4, client=c, winner="v4")} for c in v2.CLIENTS}},
            "arrived_together_v6_left_first": sum(r["first_to_leave"] == "v6" and abs(r["arrived_gap_ms"]) < TOGETHER_MS
                                                  for r in rows),
            "departure_order_differs_without_uplink": sum((r["left_gap_ms"] > 0) != (r["without_uplink_ms"] > 0)
                                                          for r in rows)}


# --- output ------------------------------------------------------------------------------------------

def results() -> dict:
    blocks, pairs = load("wifi-real-v2"), load("wifi-real-v2-crossover")
    events = [json.loads(x) for x in v2.PROGRESS.read_text(encoding="utf-8").splitlines() if x.strip()]
    res = v2.analyse(events, lambda p: json.loads((REPO / p).read_text(encoding="utf-8")),
                     v2.wifi_sim_cells(json.loads(v2.WIFI_SIM_DATA.read_text(encoding="utf-8"))),
                     load_inputs()[2])
    cells = {f"{c}/{s}": {**v, **{k: None if v[k] is None else round(v[k], 3) for k in ("dns", "server_side", "radio_handshake")}}
             for (c, s), v in res["cells"].items()}
    return {"label": REAL_RADIO_LABEL, "certified": False, "counted_in_totals": False,
            "datasets": [summary(n) for n in REAL_RADIO_V2_DATASETS],
            "complete": {k: len(v) for k, v in res["complete"].items()}, "incomplete": res["incomplete"],
            "invalid": res["invalid"], "scores": res["scores"], "cells": cells, "t6_check": t6_check(blocks),
            "exploratory": exploratory(pairs)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    text = json.dumps(results(), indent=1) + "\n"
    rel = DATA.relative_to(REPO)
    if a.check:
        same = DATA.exists() and DATA.read_text(encoding="utf-8") == text
        print(f"{rel}: {'up to date' if same else 'DIFFERS from the records'}")
        return 0 if same else 1
    DATA.write_text(text, encoding="utf-8")
    print(f"wrote {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
