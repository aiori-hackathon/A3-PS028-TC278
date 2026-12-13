"""Machine check before the wifi-real campaign: a fresh veth run on 7.0.0-43 against veth-control-43.

    .venv/bin/python src/analysis/machine_check.py [--dataset machine-check-43] [--json]

Before the radios are moved, the veth lab runs C0 and S1 x curl and Chromium x 20 on the kernel the
Wi-Fi campaign uses (7.0.0-43-generic, booted from GRUB). Those cells are compared with veth-control-43
(the same cells, same kernel, 5-6 Dec 2026) using the rule of src/analysis/wifi_vs_veth.py, unchanged
(EXPECT: winning family identical counts; inter-family attempt delay and TCP setup time a mismatch only if
|median difference| > 1 ms AND the 95% bootstrap CIs do not overlap).

PRE-REGISTERED (docs/findings/wifi_real.md, committed before the check ran): 0 mismatches, and every
record of both datasets on 7.0.0-43-generic. Any mismatch, or any other kernel, stops the wifi-real
campaign and is reported; nothing is adjusted.

Exit 0: PASS. Exit 1: FAIL (mismatch or kernel). Exit 2: a dataset could not be loaded.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a script: make src/ importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis.wifi_vs_veth import EXPECT, compare  # noqa: E402

REFERENCE = "veth-control-43"
DEFAULT_DATASET = "machine-check-43"
KERNEL = "7.0.0-43-generic"
CELLS = [(c, s) for c in ("curl", "chromium") for s in ("C0", "S1")]
PRE_REGISTERED = {"mismatches": 0, "kernel": KERNEL, "rule": "wifi_vs_veth.EXPECT, unchanged", "cells": CELLS}


def verdict(result: dict, kernels: dict[str, list[str]], present: set[tuple[str, str]]) -> dict:
    """result: compare() output (reference = veth-control-43, other side = the check dataset).
    kernels: dataset name -> the kernels seen in its records. present: cells found in BOTH datasets."""
    problems = []
    missing = [f"{c} {s}" for c, s in CELLS if (c, s) not in present]
    if missing:
        problems.append(f"cells missing from one of the datasets: {', '.join(missing)}")
    for name, ks in kernels.items():
        if ks != [KERNEL]:
            problems.append(f"{name} ran on {', '.join(ks) or 'no kernel recorded'}, expected {KERNEL} only")
    for m in result["mismatches"]:
        problems.append(f"mismatch {m['client']} {m['scenario']} {m['check']}: "
                        + ", ".join(f"{k}={v}" for k, v in m.items() if k not in ("client", "scenario", "check", "reference")))
    return {"pass": not problems, "problems": problems, "pre_registered": PRE_REGISTERED}


def collect(dataset: str) -> dict:
    from analysis.wifi_vs_veth import _load
    ref, ref_p = _load(REFERENCE, "veth")
    new, new_p = _load(dataset, "veth")
    ref = {k: v for k, v in ref.items() if k in CELLS}
    new = {k: v for k, v in new.items() if k in CELLS}
    res = compare(ref, new, None, REFERENCE)
    v = verdict(res, {REFERENCE: ref_p["kernels"], dataset: new_p["kernels"]}, set(ref) & set(new))
    return {"dataset": dataset, "reference": REFERENCE, "expect": EXPECT, **v, "cells": res["cells"],
            "provenance": {REFERENCE: ref_p, dataset: new_p}}


def text_report(d: dict) -> str:
    out = [f"Machine check: {d['dataset']} against {d['reference']} (veth, plain HTTP, {KERNEL})",
           "Pre-registered: 0 mismatches under wifi_vs_veth.EXPECT (unchanged); any mismatch stops the wifi-real campaign.", ""]
    for c in d["cells"]:
        ch = c["checks"]
        out.append(f"{c['client']:9s} {c['scenario']}  winners ref {ch['winning_family']['veth']} new {ch['winning_family']['wifi']}"
                   f"  setup d={ch['tcp_setup']['delta_median_ms']} ms (CIs overlap: {ch['tcp_setup']['cis_overlap']})"
                   f"  inter-family d={ch['inter_family']['delta_median_ms']} ms  [Packet-level (pcap)]")
    out.append("")
    out += [f"  {p}" for p in d["problems"]]
    out.append(f"MACHINE CHECK: {'PASS' if d['pass'] else 'FAIL: stop the wifi-real campaign and report'}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default=DEFAULT_DATASET)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        d = collect(a.dataset)
    except Exception as exc:  # noqa: BLE001  (a dataset that cannot be loaded is reported, not hidden)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(d, indent=1, default=str) if a.json else text_report(d))
    return 0 if d["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
