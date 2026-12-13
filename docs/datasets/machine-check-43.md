---
title: Machine check before the wifi-real campaign (kernel 7.0.0-43)
description: C0 and S1 x curl and Chromium x 20 reps over plain HTTP on the veth lab, repeated before the radios are used
clients: [curl, chromium]
scenarios: [C0, S1]
reps: 20
---
# Machine check before the wifi-real campaign (kernel 7.0.0-43)

A repeat of [`veth-control-43`](veth-control-43.md) (same cells, same kernel, veth lab, plain HTTP), run
before the real radios are used. It tests whether the machine, the kernel and the veth lab still give the
5 Dec 2026 results, so that a wifi-real − wifi-sim difference is not a change of the machine since then.

- **Run:** 2026-12-12, 14:19–14:38 UTC, `run_matrix.py --only C0:curl,C0:chromium,S1:curl,S1:chromium`.
- **Code version:** `ade7792` with a clean tree; schema 0.5 records.
- **Host:** kernel 7.0.0-43-generic in all 80 records. **Clients:** curl 8.5.0; Chromium 156.0.8078.4.
- **Link:** veth. No real radio was used.
- **Checks:** every batch check PASS; 80/80 cross-checks `agree`.

## Pre-registered rule

Fixed in [`docs/findings/wifi_real.md`](../findings/wifi_real.md) (*Machine check*, prediction M1), commit
`5560ca4`, before this run: 0 mismatches against `veth-control-43` under `wifi_vs_veth.EXPECT`, unchanged,
and every record of both datasets on 7.0.0-43-generic. Any mismatch stops the wifi-real campaign. This
manifest was written from the session IDs and run metadata, before the comparison was run.

**Result (12 Dec 2026):** `MACHINE CHECK: PASS`, exit 0, from `src/analysis/machine_check.py`, as reported
by Sam, who ran it. Under the rule above, PASS means 0 mismatches and every record on 7.0.0-43-generic (M1
holds), so the machine check does not stop the wifi-real campaign.

Output (run by Sam, recorded 13 Dec 2026). Differences are this dataset minus `veth-control-43`, medians over
20 runs per cell [Packet-level (pcap)]:

| Client | Scenario | Winners, both datasets | TCP setup time | 95 % CIs overlap | Inter-family attempt delay |
|---|---|---|---|---|---|
| curl | C0 | IPv6 20/20 | +0.044 ms | yes | not observed |
| curl | S1 | IPv4 20/20 | +0.274 ms | yes | +0.452 ms |
| chromium | C0 | IPv6 20/20 | +0.003 ms | yes | not observed |
| chromium | S1 | IPv4 20/20 | −0.670 ms | yes | −0.059 ms |

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | C0 | `20261212T141926Z` | 20/20 good repetitions, batch check PASS |
| 2 | chromium | C0 | `20261212T142344Z` | 20/20 good repetitions, batch check PASS |
| 3 | curl | S1 | `20261212T142827Z` | 20/20 good repetitions, batch check PASS |
| 4 | chromium | S1 | `20261212T143328Z` | 20/20 good repetitions, batch check PASS |

## Notes

- Used by `src/analysis/machine_check.py` only. The core dataset and `veth-control-43` are unchanged.
