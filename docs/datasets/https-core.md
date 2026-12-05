---
title: HTTPS core
description: C0 and S1-S6 x curl and Chromium x 20 reps over HTTPS (TLS 1.3 on port 443), kernel 7.0.0-43
clients: [curl, chromium]
scenarios: [C0, S1, S2, S3, S4, S5, S6]
reps: 20
scheme: https
---
# HTTPS core

The seven required scenarios, the same page as the core dataset, fetched over HTTPS: TLS 1.3 on
port 443 from `src/config/nginx_https.conf` (nginx 1.24.0, both families, HTTP/1.1, no session
resumption, no early data), with the lab certificate from `src/lab/tls.sh`. curl trusts the lab CA
with `--cacert`; Chromium trusts it through the NSS store under the `HOME` the runner gives its
browser process. Neither client is told to ignore certificate errors. Records are schema 0.6
(`tls` block, `metrics.time_to_secure_connection_ms`; see
[`run_record_schema.md`](../run_record_schema.md#https-runs-06)).

- **Run:** 2026-12-05, 08:20–09:24 UTC (64.4 min), `run_matrix.py --scheme https`, all 14 batches
  one after another on one lab bring-up.
- **Code version:** `aa8eebf` with a clean tree. The expectations of the comparison
  (`src/analysis/https_vs_http.py`, `EXPECT`) were committed in `b58de09`, before any HTTPS run.
- **Host:** kernel 7.0.0-43-generic. The frozen core ran on 7.0.0-38-generic; see
  [`veth-control-43`](veth-control-43.md) for the same-kernel plain-HTTP control.
- **Clients:** curl 8.5.0 (OpenSSL 3.0.13); Chromium 156.0.8078.4 through Playwright 1.64.1.
- **Lab certificate (every run):** CA SHA-256 `a0666a82ce9557ea452b515cc7294a416bb7c22f7d22e3e010eb75ea6b21f97b`,
  server certificate `862ad523d395bdd08691f3299a9cef008313184d3265256267b8292abc135435`.
- **Checks:** every batch check PASS; 280/280 cross-checks `agree`; TLS 1.3 in 280/280, no
  HelloRetryRequest, one connection with a ClientHello per run; time to secure connection computed
  in 280/280.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | C0 | `20261205T082041Z` | 20/20 good repetitions, batch check PASS |
| 2 | chromium | C0 | `20261205T082449Z` | 20/20 good repetitions, batch check PASS |
| 3 | curl | S1 | `20261205T082913Z` | 20/20 good repetitions, batch check PASS |
| 4 | chromium | S1 | `20261205T083406Z` | 20/20 good repetitions, batch check PASS |
| 5 | curl | S2 | `20261205T083919Z` | 20/20 good repetitions, batch check PASS |
| 6 | chromium | S2 | `20261205T084345Z` | 20/20 good repetitions, batch check PASS |
| 7 | curl | S3 | `20261205T084828Z` | 20/20 good repetitions, batch check PASS |
| 8 | chromium | S3 | `20261205T085249Z` | 20/20 good repetitions, batch check PASS |
| 9 | curl | S4 | `20261205T085728Z` | 20/20 good repetitions, batch check PASS |
| 10 | chromium | S4 | `20261205T090217Z` | 20/20 good repetitions, batch check PASS |
| 11 | curl | S5 | `20261205T090720Z` | 20/20 good repetitions, batch check PASS |
| 12 | chromium | S5 | `20261205T091139Z` | 20/20 good repetitions, batch check PASS |
| 13 | curl | S6 | `20261205T091617Z` | 20/20 good repetitions, batch check PASS |
| 14 | chromium | S6 | `20261205T092035Z` | 20/20 good repetitions, batch check PASS |

## Notes

- The pilot sessions of the same day (`20261205T073652Z`, `20261205T073856Z`, `20261205T074109Z`)
  are not part of this dataset; see the table of records outside the certified datasets in
  [`README.md`](README.md).
- Findings: [`docs/findings/https_vs_http.md`](../findings/https_vs_http.md).
