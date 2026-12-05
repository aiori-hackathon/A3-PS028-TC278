---
title: Same-kernel plain-HTTP control (kernel 7.0.0-43)
description: C0 and S1 x curl and Chromium x 20 reps over plain HTTP, on the kernel of https-core
clients: [curl, chromium]
scenarios: [C0, S1]
reps: 20
---
# Same-kernel plain-HTTP control (kernel 7.0.0-43)

The frozen core dataset ran on kernel 7.0.0-38-generic; [`https-core`](https-core.md) ran on
7.0.0-43-generic, and a cross-kernel shift is already known on plain HTTP (curl S1, −0.618 ms,
CIs not overlapping; `docs/report.md` L10). This control repeats C0 and S1 for both clients over
plain HTTP, unchanged from the core, on the same host and kernel as `https-core`, on the same day,
so an HTTPS − HTTP difference can be split into a kernel part and a TLS part.

- **Run:** 2026-12-05, 14:24–14:43 UTC (19.2 min),
  `run_matrix.py --only C0:curl,C0:chromium,S1:curl,S1:chromium`.
- **Code version:** `aa8eebf` with a clean tree (the same as `https-core`); schema 0.5 records.
- **Host:** kernel 7.0.0-43-generic. **Clients:** curl 8.5.0; Chromium 156.0.8078.4 through
  Playwright 1.64.1.
- **Checks:** every batch check PASS; 80/80 cross-checks `agree`.
- Not a full core repeat: only C0 and S1, the two cells chosen before the HTTPS data were compared.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | C0 | `20261205T142434Z` | 20/20 good repetitions, batch check PASS |
| 2 | chromium | C0 | `20261205T142847Z` | 20/20 good repetitions, batch check PASS |
| 3 | curl | S1 | `20261205T143325Z` | 20/20 good repetitions, batch check PASS |
| 4 | chromium | S1 | `20261205T143824Z` | 20/20 good repetitions, batch check PASS |

## Notes

- Used by `src/analysis/https_vs_http.py` as the same-kernel HTTP reference for C0 and S1, shown
  next to the frozen core. The core dataset is unchanged.
