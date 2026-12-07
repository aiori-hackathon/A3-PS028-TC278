---
title: QUIC (chromium)
description: C0, S1, S2, S3, S6 x Chromium x 20 reps over HTTP/3, with QUIC forced by a test flag, HappyEyeballsV3 at its default (off), kernel 7.0.0-43
clients: [chromium]
scenarios: [C0, S1, S2, S3, S6]
reps: 20
scheme: quic
---
# QUIC (chromium)

Five of the required scenarios, the same page as `https-core`, fetched over HTTP/3 with QUIC forced by
a test flag (`--origin-to-force-quic-on=www.hl.test:443`). Nothing in this dataset describes normal
browsing, where Chromium finds QUIC through Alt-Svc or DNS HTTPS records and races it against TCP.
The lab server offers HTTP/3 only (no TCP listener). Chromium trusts the lab CA through the NSS store
under the `HOME` the runner gives its browser process, as in `https-core`; no certificate error is
ignored. Records are schema 0.8 (`quic` block, `metrics.quic_setup_time_ms`,
`metrics.quic_inter_family_attempt_delay_ms`; see [`run_record_schema.md`](../run_record_schema.md)).
Design and pre-registered expectations: [`quic_design.md`](../quic_design.md),
[`findings/quic.md`](../findings/quic.md) and `src/analysis/quic_vs_tcp.py` (`EXPECT`, commit `e72aeff`).

- **Run:** 2026-12-06, 19:48–20:33 UTC (45.0 min), `orchestrate.py --client chromium --scheme quic`,
  one session per scenario, on one lab bring-up, without `--qlog`.
- **Code version:** `2e64e8b` with a clean tree, in all 100 records.
- **Host:** kernel 7.0.0-43-generic (the same as `https-core`).
- **Client:** Chrome for Testing 156.0.8078.4 (Chromium 156.0.8078.4, commit `f842f52e`) through
  Playwright 1.64.1; a fresh browser process and a fresh temporary profile per run.
- **Chromium switches, with QUIC forced by a test flag** (verbatim in every record's NetLog command
  line, `quic.client_settings.netlog_command_line`; checked per run, launch check `ok` in 100/100):
  - `--origin-to-force-quic-on=www.hl.test:443`
  - exactly one `--enable-features` switch, Playwright's own `--enable-features=CDPScreenshotNewSurface`
    (the same single switch as every earlier certified Chromium run). HappyEyeballsV3 is left at its
    default; the NetLog has no `HTTP_STREAM_POOL_*` event in 100/100 runs (Client log).
  - one merged `--disable-features=AvoidUnnecessaryBeforeUnloadCheckSync,DestroyProfileOnBrowserClose,DialMediaRouteProvider,GlobalMediaControls,HttpsUpgrades,LensOverlay,MediaRouter,PaintHolding,ThirdPartyStoragePartitioning,BlockOriginHeaderModificationOnRedirect,AvoidCorsURLLoaderRestartOnRedirect,Translate,AutoDeElevate,OptimizationHints,NetworkTimeServiceQuerying,AimEnabled,msForceBrowserSignIn,msEdgeUpdateLaunchServicesPreferredVersion,DnsOverHttps`
    (Playwright's list plus `DnsOverHttps`; Playwright's own `--disable-features` is removed with
    `ignore_default_args`)
  - `--log-net-log=<run netlog path>` and `--net-log-capture-mode=Default`
  - not passed: `--disable-quic` (Playwright's default, removed), `--ignore-certificate-errors` and any
    SPKI override.
- **Server:** Caddy v2.11.9 (quic-go v0.63.0, built with go1.27.3), the official release binary
  (SHA-256 `a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf`), config
  `src/config/caddy_quic.json` rendered per session (SHA-256 `a993dce4b8c0dac426744c25c3595c7ed29871ad65a87a0470780581bcefd08f`):
  HTTP/3 only on UDP 443 of both families, TLS 1.3, key exchange x25519 only, session tickets disabled,
  0-RTT refused, `QUIC_GO_DISABLE_GSO=true`.
- **Lab certificate (every run):** CA SHA-256 `a0666a82ce9557ea452b515cc7294a416bb7c22f7d22e3e010eb75ea6b21f97b`,
  server certificate `862ad523d395bdd08691f3299a9cef008313184d3265256267b8292abc135435`.
- **Checks:** every batch check PASS (`check_batch.py --scheme quic`); 100/100 cross-checks `agree`;
  QUIC v1 in every run; no Retry, Version Negotiation or 0-RTT packet; no HelloRetryRequest; every
  resumption check passed (no `pre_shared_key` or `early_data` in any ClientHello).
- **Capture stop:** these sessions were collected with the fixed 0.5 s tail wait (`TAIL_WAIT_S`): the
  capture is stopped 0.5 s after the client process exits. A later commit changes this for future QUIC
  sessions only (a quiet-link wait); it does not apply to any record here.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | chromium | C0 | `20261206T194841Z` | 20/20 good repetitions, batch check PASS |
| 2 | chromium | S1 | `20261206T195537Z` | 20/20 good repetitions, batch check PASS; 20/20 failed loads (`net::ERR_QUIC_PROTOCOL_ERROR`), a valid outcome |
| 3 | chromium | S2 | `20261206T201038Z` | 20/20 good repetitions, batch check PASS |
| 4 | chromium | S3 | `20261206T201942Z` | 20/20 good repetitions, batch check PASS |
| 5 | chromium | S6 | `20261206T202652Z` | 20/20 good repetitions, batch check PASS |

## Notes

- S4 and S5 (IPv4 impaired) are not part of the QUIC design; see [`quic_design.md`](../quic_design.md).
- This manifest is read by `src/analysis/quic_vs_tcp.py`, which certifies it through `check_batch`
  (scheme quic). `summarise.py` does not summarise QUIC datasets and refuses this manifest.
- **QUIC records outside this dataset and `quic-hev3`** (kept on disk, in no manifest, never counted):
  - the pilot sessions `20261206T180136Z` (5, at `5d27c5f`), `20261206T184232Z` (5, at `68a4739`) and
    the plain re-pilot `20261206T194057Z` (5, at `2e64e8b`). All carry `environment.purpose` = pilot,
    which `check_batch` refuses. Pilots 1 and 2 are described in [`findings/quic.md`](../findings/quic.md).
  - the chromium@hev3 pilots and the one replaced chromium@hev3 S2 run are listed in
    [`quic-hev3.md`](quic-hev3.md).
- Findings: [`docs/findings/quic.md`](../findings/quic.md).
