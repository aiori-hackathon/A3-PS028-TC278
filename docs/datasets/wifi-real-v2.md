---
title: Real 802.11 radios, shuffled blocks (wifi-real-v2)
description: C0, S1-S6 x curl, Chromium x 20 blocks over two real radios in an isolated lab BSS; real-Wi-Fi data, not certified and in no total
clients: [curl, chromium]
scenarios: [C0, S1, S2, S3, S4, S5, S6]
reps: 20
link: wifi-real-v2
---
# Real 802.11 radios, shuffled blocks

**Label: "Real 802.11 radios (isolated lab BSS)".** Real-Wi-Fi data: never certified like lab data, counted in no
total, never pooled with another dataset, refused by `happylab replay`. The required PS-028 scenarios are covered by
the core dataset, not by this one.

Design, frozen prediction, results and limitations: [`findings/wifi_real_v2.md`](../findings/wifi_real_v2.md). The design
was shaped by the pilot of the first one ([`findings/wifi_real.md`](../findings/wifi_real.md)), which never ran a campaign.

- **Run:** 2026-12-13, 13:15–15:07 UTC, `src/runner/wifi_real_v2.py --campaign`, one session and one lab bring-up for
  this dataset and [`wifi-real-v2-crossover`](wifi-real-v2-crossover.md). The blocks came first.
- **Order:** 20 blocks of 14 runs, each cell once per block, in the order fixed in the design.
- **Complete:** 20 of 20 blocks, 280 runs. None invalid, none repeated, no pause.
- **Checks:** before and after every run, netem and isolation from captures. All passed the first time.
- **Code version:** `9cfc378` with a clean tree, in all records (schema 0.10). The prediction was frozen before it, at
  `cece6c7`.
- **Host:** kernel 7.0.0-43-generic, the `wifi-sim` kernel.
- **Clients:** curl 8.5.0; Chromium 156.0.8078.4 through Playwright 1.64.1.
- **Radios:** AP: USB dongle, driver `rtw88_8821au`. Station: the laptop's own card, driver `rtw89_8852bte`. 5 GHz
  channel 36, 20 MHz 802.11n, power save off, regulatory domain IN at runtime only (00 before setup).
- **Pilot** (not in this dataset): session `20261213T123456Z`, one block, passed on the same code.

## Format

Every row names the same session, because the runs of all cells were shuffled in it. A run's cell is in its record
(`client.name`, `scenario.id`) and its block in `link.unit`. `summarise.py` refuses this dataset;
`src/analysis/wifi_real_v2_results.py` reads and checks it.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | C0 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 2 | chromium | C0 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 3 | curl | S1 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 4 | chromium | S1 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 5 | curl | S2 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 6 | chromium | S2 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 7 | curl | S3 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 8 | chromium | S3 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 9 | curl | S4 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 10 | chromium | S4 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 11 | curl | S5 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 12 | chromium | S5 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 13 | curl | S6 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
| 14 | chromium | S6 | `20261213T131545Z` | 20/20 valid, blocks 1–20, no repeat |
