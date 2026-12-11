---
title: QUIC (chromium@hev3)
description: C0, S1, S2, S3, S6 x Chromium with HappyEyeballsV3 enabled x 20 reps over HTTP/3, with QUIC forced by a test flag, kernel 7.0.0-43
clients: [chromium@hev3]
scenarios: [C0, S1, S2, S3, S6]
reps: 20
scheme: quic
replaced_runs: [20261206T205627Z_S2_chromium-hev3_r02]
---
# QUIC (chromium@hev3)

The same five scenarios, page, server and lab as [`quic`](quic.md), with QUIC forced by a test flag
(`--origin-to-force-quic-on=www.hl.test:443`). The only difference is the client setting
`chromium@hev3`: `HappyEyeballsV3` is added to Chromium's one `--enable-features` switch. Nothing in
this dataset describes normal browsing, where Chromium finds QUIC through Alt-Svc or DNS HTTPS
records and races it against TCP. No certificate error is ignored. Records are schema 0.8.
Design and pre-registered expectations: [`quic_design.md`](../quic_design.md),
[`findings/quic.md`](../findings/quic.md) and `src/analysis/quic_vs_tcp.py` (`EXPECT`, commit `e72aeff`).

- **Run:** `orchestrate.py --client chromium@hev3 --scheme quic`, without `--qlog`, in two periods:
  - 2026-12-06, 20:33–20:56 UTC: C0, S1, and S2 repetitions 1–2. The session stopped at S2 r02 (below).
  - 2026-12-07, 04:47–05:09 UTC: S2 repetitions 2–20 (`--first-rep 2 --reps 19`), then S3 and S6.
- **Code version:** `2e64e8b` with a clean tree, in all 101 records (the same commit as `quic`).
- **Host:** kernel 7.0.0-43-generic.
- **Client:** Chrome for Testing 156.0.8078.4 (Chromium 156.0.8078.4, commit `f842f52e`) through
  Playwright 1.64.1; a fresh browser process and a fresh temporary profile per run.
- **Chromium switches, with QUIC forced by a test flag** (verbatim in every record's NetLog command
  line; launch check `ok` in 100/100):
  - `--origin-to-force-quic-on=www.hl.test:443`
  - exactly one `--enable-features` switch, `--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3`.
    Playwright's own `--enable-features=CDPScreenshotNewSurface` is removed with `ignore_default_args`
    and merged into this one. The NetLog has `HTTP_STREAM_POOL_*` events in 100/100 runs (76–112 per
    run; Client log), so the feature state is consistent with the setting in every run.
  - the same merged `--disable-features=AvoidUnnecessaryBeforeUnloadCheckSync,DestroyProfileOnBrowserClose,DialMediaRouteProvider,GlobalMediaControls,HttpsUpgrades,LensOverlay,MediaRouter,PaintHolding,ThirdPartyStoragePartitioning,BlockOriginHeaderModificationOnRedirect,AvoidCorsURLLoaderRestartOnRedirect,Translate,AutoDeElevate,OptimizationHints,NetworkTimeServiceQuerying,AimEnabled,msForceBrowserSignIn,msEdgeUpdateLaunchServicesPreferredVersion,DnsOverHttps`
    as `quic`
  - `--log-net-log=<run netlog path>` and `--net-log-capture-mode=Default`
  - not passed: `--disable-quic`, `--ignore-certificate-errors` and any SPKI override.
- **Server:** Caddy v2.11.9 (quic-go v0.63.0, built with go1.27.3), the same binary and rendered config
  as `quic` (config SHA-256 `a993dce4b8c0dac426744c25c3595c7ed29871ad65a87a0470780581bcefd08f`).
- **Lab certificate (every run):** CA SHA-256 `a0666a82ce9557ea452b515cc7294a416bb7c22f7d22e3e010eb75ea6b21f97b`,
  server certificate `862ad523d395bdd08691f3299a9cef008313184d3265256267b8292abc135435`.
- **Checks:** 100/100 good repetitions; cross-checks `agree` in the 100 records of the dataset; QUIC v1
  in every run; no Retry, Version Negotiation or 0-RTT packet; no HelloRetryRequest; every resumption
  check passed. Batch checks: C0, S1, S3 and S6 PASS. S2 reports **FAIL with 20/20 good repetitions**:
  the batch still holds the flagged first r02 (below), which the re-run r02 replaced. `check_batch` is
  unchanged and reports this as it is; `quic_vs_tcp.py` accepts the cell only because this manifest
  names that run in `replaced_runs`.
- **Capture stop:** these sessions were collected with the fixed 0.5 s tail wait (`TAIL_WAIT_S`): the
  capture is stopped 0.5 s after the client process exits. A later commit changes this for future QUIC
  sessions only (a quiet-link wait); it does not apply to any record here.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | chromium@hev3 | C0 | `20261206T203357Z` | 20/20 good repetitions, batch check PASS |
| 2 | chromium@hev3 | S1 | `20261206T204056Z` | 20/20 good repetitions, batch check PASS; 20/20 failed loads (`net::ERR_QUIC_PROTOCOL_ERROR`), a valid outcome |
| 3 | chromium@hev3 | S2 | `20261206T205559Z` + `20261207T044721Z` | r01 from the first session, r02–r20 from the second; 20/20 good repetitions; batch check FAIL only for the replaced r02 (below) |
| 4 | chromium@hev3 | S3 | `20261207T045556Z` | 20/20 good repetitions, batch check PASS |
| 5 | chromium@hev3 | S6 | `20261207T050305Z` | 20/20 good repetitions, batch check PASS; `dns_time_ms` not meaningful (see Notes) |

## The S2 r02 stop (`20261206T205627Z_S2_chromium-hev3_r02`)

The orchestrator stopped the session after this run because the capture was incomplete. The run is
kept on disk, unchanged, and is not part of the dataset. Repetition 2 was run again in session
`20261207T044721Z` on the same commit.

- **Client log (tcpdump's own summary in the run log):** 245 packets captured, 246 received by filter,
  0 dropped by kernel. The record's cross-check is `conflict (capture)`, which `check_batch` flags.
- **Packet-level (pcap):** the file holds 245 records and ends on a record boundary (not truncated).
  The client process exited, and the capture was stopped 526.8 ms later (0.5 s tail wait, then SIGINT to
  tcpdump). After the exit, the server's IPv6 1-RTT packets on the finished connection kept arriving over the 620 ms
  path, and the client host answered each with an ICMPv6 packet about 0.1 ms later:

  | After client exit | Packet |
  |---|---|
  | +246.0 ms | server 1-RTT, 26 B; ICMPv6 from the client at +246.1 |
  | +255.6 ms | server 1-RTT, 148 B and 31 B; ICMPv6 for each at +255.7 |
  | +468.2 ms | server 1-RTT, 28 B; ICMPv6 at +468.3 |
  | +501.5 ms | server 1-RTT, 22 B; **no ICMPv6 in the file** |

- **Interpretation:** the 246th packet is most likely the ICMPv6 reply to the +501.5 ms packet,
  matched by the filter but not written before tcpdump stopped. In every S2 run of both settings (41
  runs, this one included) the last captured packet comes 439.7–501.5 ms after the client exit
  (Packet-level (pcap)), against 323 ms at most in any other cell. So the 0.5 s tail wait sits at the
  edge for S2; the capture check stopped one of those 41 runs. **No metric is affected:** the client exited 1,397.5 ms after
  the run's first Initial, so these packets come 1.64–1.90 s after it, long after the first client 1-RTT packet that ends `quic_setup_time_ms`
  (630.976 ms in this run), and the record's other values are as in the other S2 runs.

## Notes

- S4 and S5 (IPv4 impaired) are not part of the QUIC design; see [`quic_design.md`](../quic_design.md).
- This manifest is read by `src/analysis/quic_vs_tcp.py`, which certifies it through `check_batch`
  (scheme quic). `summarise.py` does not summarise QUIC datasets and refuses this manifest.
- **QUIC records outside this dataset and `quic`** (kept on disk, in no manifest, never counted): the
  chromium@hev3 pilot sessions `20261206T180416Z` (5, at `5d27c5f`) and `20261206T184454Z` (5, at
  `68a4739`), both with `environment.purpose` = pilot, and the replaced run above. The plain pilots are
  listed in [`quic.md`](quic.md).
- **S6: `dns_time_ms` is not meaningful.** In 20/20 S6 runs the AAAA answer reached the client host 40.3–95.1
  ms after the client process had exited (Packet-level (pcap)), so the stored `dns_time_ms` (median 301.775)
  ends at an answer the client never received. Use the A answer instead: the earliest IPv4 Initial left
  51.309–52.625 ms after it (median 52.164).
- Findings: [`docs/findings/quic.md`](../findings/quic.md).
