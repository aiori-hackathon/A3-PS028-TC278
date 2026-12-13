---
title: Real 802.11 radios, near the crossover (wifi-real-v2-crossover)
description: curl Gv6d200 and Chromium Gv6d300 x 100 pairs over two real radios in an isolated lab BSS; real-Wi-Fi data, not certified and in no total
clients: [curl, chromium]
scenarios: [Gv6d200, Gv6d300]
reps: 100
absent_cells: ["curl:Gv6d300", "chromium:Gv6d200"]
link: wifi-real-v2
---
# Real 802.11 radios, near the crossover

**Label: "Real 802.11 radios (isolated lab BSS)".** Real-Wi-Fi data: never certified like lab data, counted in no
total, never pooled with another dataset, refused by `happylab replay`.

Design, frozen prediction, results and limitations: [`findings/wifi_real_v2.md`](../findings/wifi_real_v2.md).

- **Run:** 2026-12-13, 13:15–15:07 UTC, in the same session as [`wifi-real-v2`](wifi-real-v2.md), after its 20 blocks.
- **Order:** 100 pairs, one run of each client per pair, in the order fixed in the design.
- **Complete:** 100 of 100 pairs, 200 runs. None invalid, none repeated.
- **Checks:** before and after every run, netem and isolation from captures. All passed the first time.
- **No C0 here:** each client has one scenario, so no scenario penalty can be computed from this dataset.
- **Code version:** `9cfc378` with a clean tree, in all records (schema 0.10). The prediction was frozen before it, at
  `cece6c7`.
- **Host:** kernel 7.0.0-43-generic, the `wifi-sim` kernel.
- **Clients:** curl 8.5.0; Chromium 156.0.8078.4 through Playwright 1.64.1.
- **Radios:** AP: USB dongle, driver `rtw88_8821au`. Station: the laptop's own card, driver `rtw89_8852bte`. 5 GHz
  channel 36, 20 MHz 802.11n, power save off, regulatory domain IN at runtime only (00 before setup).

## Format

As in [`wifi-real-v2`](wifi-real-v2.md#format): both rows name the one session; a run's pair is in `link.unit`.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | Gv6d200 | `20261213T131545Z` | 100/100 valid, pairs 1–100, no repeat |
| 2 | chromium | Gv6d300 | `20261213T131545Z` | 100/100 valid, pairs 1–100, no repeat |
