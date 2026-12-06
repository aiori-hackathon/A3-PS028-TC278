# Happy Eyeballs over QUIC, with QUIC forced by `--origin-to-force-quic-on` (a test flag)

**Status: expectations only.** No QUIC run exists yet. This file and `src/analysis/quic_vs_tcp.py`
(`EXPECT`) were committed before the pilot. They are not changed after it: results and any mismatch are
added below, under their own headings.

**Framing (applies to every sentence here and in the results).**
- Every result is "with QUIC forced by `--origin-to-force-quic-on` (a test flag)".
- In normal browsing, Chromium learns of QUIC through Alt-Svc or DNS HTTPS records, and TCP remains
  available. Nothing here describes that case.
- Source readings appear only as `Interpretation (source reading)`, with file and line. Claims rest on
  packets.

Evidence tags: `Packet-level (pcap)`, `Client log`, `Derived (pcap − lab RTT)`, `Interpretation`.

## Settings

| Label | Chromium 156.0.8078.4 launch |
|---|---|
| `chromium` | `--origin-to-force-quic-on=www.hl.test:443`; HappyEyeballsV3 left at its default (disabled) |
| `chromium@hev3` | the same, plus `--enable-features=HappyEyeballsV3`; nothing else differs |

- **Cells:** C0, S1, S2, S3, S6, 20 runs each per setting. Pilot: one run per cell per setting.
- **Campaign order:** `chromium` first. `chromium@hev3` second, only if time allows inside the time box
  (end of Wednesday 9 Dec 2026).

## Metrics (new names; the TCP metrics are not redefined)

- **`quic_setup_time_ms`:** from the run's first client Initial to the first client 1-RTT
  (short-header) packet on the winning attempt.
- **`quic_inter_family_attempt_delay_ms`:** the second family's first client Initial minus the first
  family's. `not_observed` if only one family sent an Initial.
- **Attempt:** one client 4-tuple plus the client's original DCID.
- **Winner:** the attempt that carries client 1-RTT packets.
- **The TCP comparison is `time_to_secure_connection_ms` (TTSC) from `https-core`.** Both metrics end
  at the client's first packet under application keys. QUIC folds the transport and TLS handshakes
  into one round trip.

## Reference: Chromium in `https-core` (TCP + TLS 1.3)

Medians over 20 records per cell, in ms. RTT is the winning family's pre-run ping median.

| Cell | Session | Winners v6/v4/none | TCP setup | TTSC | Inter-family (TCP) | DNS | RTT | E = TTSC − RTT |
|---|---|---|---|---|---|---|---|---|
| C0 | `20261205T082449Z` | 20/0/0 | 20.088 | 46.615 | not observed | 0.764 | 20.125 | 26.490 |
| S1 | `20261205T083406Z` | 0/20/0 | 321.568 | 350.093 | 300.949 | 0.839 | 20.4 | 329.693 |
| S2 | `20261205T084345Z` | 0/20/0 | 321.162 | 348.763 | 300.853 | 0.792 | 20.55 | 328.213 |
| S3 | `20261205T085249Z` | 20/0/0 | 170.182 | 348.525 | not observed | 0.915 | 171.0 | 177.525 |
| S6 | `20261205T092035Z` | 20/0/0 | 21.021 | 48.876 | not observed | 301.318 | 21.05 | 27.826 |

Over TCP in S1 and S2, Chromium also opened a second IPv6 connection about 250 ms after the first.
That pattern is documented in [`chromium_s1_second_v6_syn.md`](chromium_s1_second_v6_syn.md).

## Hypothesis A: what the TCP results lead us to expect (both settings)

There are no TCP data with HappyEyeballsV3 on, so A is the same for both settings.

| Cell | Winners v6/v4/none | `quic_inter_family_attempt_delay_ms` | Second v6 attempt | `quic_setup_time_ms` |
|---|---|---|---|---|
| C0 | 20/0/0 | not observed | none | 26.490 ± 5 |
| S1 | 0/20/0 | 300.949 ± 10 | at 250 ± 10 ms | 329.693 ± 5 |
| S2 | 0/20/0 | 300.853 ± 10 | at 250 ± 10 ms | 328.213 ± 5 |
| S3 | 20/0/0 | not observed | none | 177.525 ± 5 |
| S6 | 20/0/0 | not observed | none | 27.826 ± 5 |

- **S6, both hypotheses and both settings:** `dns_time_ms` and the first Initial are always reported
  together.
- **S6 under A:** the first Initial is IPv6 and comes 0–5 ms after the AAAA answer. There is no IPv4
  Initial.

## Hypothesis B: a reading of the Chromium source (`Interpretation (source reading)`)

Chromium 156.0.8078.4, commit `f842f52e`. This is the same `cl` that every one of our Chromium NetLogs
reports.

**Both settings:**
- `net/http/http_stream_factory_job.cc:145-148`: with QUIC forced, the main job uses QUIC.
- `net/http/http_stream_factory_job_controller.cc:925-926`: no DNS-ALPN H3 job is created when QUIC is
  forced.
- `net/quic/quic_session_pool.cc:2877-2881` and `net/quic/crypto/proof_verifier_chromium.cc:427-430`:
  QUIC accepts a non-built-in root only for hosts listed in the flag. Certificate verification itself
  still runs.

**`chromium` (HappyEyeballsV3 off):**
- `net/base/features.cc:126` declares `kHappyEyeballsV3` `FEATURE_DISABLED_BY_DEFAULT`.
- `net/quic/quic_session_pool_direct_job.cc:190-229` creates one `QuicSessionAttempt` to
  `ip_endpoints.front()`. Its comment reads: "This logic only knows how to try one endpoint result".

**`chromium@hev3`:**
- `http_stream_factory_job_controller.cc:908-913`: requests go to the HttpStreamPool.
- `net/http/http_stream_pool_job.cc:44-46`: a forced-QUIC group allows QUIC only.
- `net/http/http_stream_pool_attempt_manager.cc`:
  - `:1343-1346`: one QUIC attempt ("Support multiple QUIC attempts" is a TODO).
  - `:1650-1676`: the attempt goes to `ipv6_endpoints[0]`, otherwise to `ipv4_endpoints[0]`.
  - `:922-926`: if that attempt fails and TCP is not allowed, the request fails.
- `net/dns/dns_task_results_manager.cc`:
  - `:80-84` and `:283-316`: when A arrives before AAAA, the IPv4 endpoints are published after a
    50 ms resolution delay.
  - `:341-343`: the endpoints also wait for the HTTPS-record answer. The lab DNS server answers that
    query at once with no data.

| Cell | `chromium` under B | `chromium@hev3` under B |
|---|---|---|
| C0 | as A | as A |
| S1 | **failed load**, 0/0/20 (see below) | **failed load**, 0/0/20 (see below) |
| S2 | IPv6 only, one attempt, winners 20/0/0. Setup 627.365 ± 10 (v6 RTT 621.0 + C0 overhead 6.365). IPv6 Initial retransmissions are likely before the first server packet; they are recorded, with no count pre-registered | as `chromium` |
| S3 | as A | as A |
| S6 | as A | first Initial is **IPv4**, 45–60 ms after the A answer. No IPv6 Initial. Winners 0/20/0. Setup 26.490 ± 5. `dns_time_ms` is still about 300 ms: the AAAA query went out before the first Initial and its answer arrives after it |

### What a failed load must look like (B, S1, both settings)

**Packet-level (pcap):**
- Client Initials go only to `[2001:db8:28:6::2]:443`, from one source port, with one original DCID.
  That is a single attempt.
- The first flight is one or two Initial datagrams. Chromium's ClientHello was 1,914–2,010 bytes over
  TCP.
- Retransmissions repeat the ClientHello's CRYPTO offsets (read from the decrypted Initial). The gaps
  between successive retransmission flights do not shrink. RFC 9002 §6.2.1 is background only; no gap
  value is pre-registered.
- There is no server packet, no ICMP error, no IPv4 Initial and no TCP SYN.
- The client's last packet on the attempt comes 4–11 s after its first Initial, and nothing follows it
  on that attempt.
  - Background only: the pinned quiche, `a1628192`, sets `kInitialIdleTimeoutSecs = 5` and
    `kMaxTimeForCryptoHandshakeSecs = 10` in `quiche/quic/core/quic_constants.h:159,163`.

**Client log:**
- Playwright reports a navigation error containing `net::ERR_QUIC_PROTOCOL_ERROR`.
  - `Interpretation (source reading)`: `net/quic/quic_chromium_client_session.cc:2258` runs the connect
    callback with that error when the connection closes before the handshake completes.
- The error arrives before the 60 s navigation limit, so it is not a Playwright timeout.

**Record:** a full record with `outcome.success = false`. A failed load is a valid outcome, not a
harness error. It stays in the dataset and is counted.

## Mismatch rules (per cell, per setting, against each hypothesis)

A cell is a mismatch against a hypothesis when any of these holds:
- **Winners:** the counts (v6 / v4 / none) differ.
- **Inter-family delay:** `quic_inter_family_attempt_delay_ms` is observed where none is expected, or
  is missing where one is expected, or its median is more than 10 ms from the expected value.
- **Second IPv6 attempt** (a new DCID and source port to the same address): absent where one is
  expected, present where none is, or its median start is more than 10 ms from the expected time.
- **Setup:** |median `quic_setup_time_ms` − expected| exceeds the tolerance given in the table.
- **S6:** the first Initial is from another family than expected, or falls outside the window after the
  named DNS answer.
- **S1 under B:** any item of the failed-load description is not met.

The tolerances are project choices. No RFC defines QUIC timing. A mismatch is a finding to report and is
never tuned away. In particular, HappyEyeballsV3 is not switched on in the default setting to remove one.

## Pilot 1 (6 Dec 2026): sessions `20261206T180136Z` (chromium) and `20261206T180416Z` (chromium@hev3)

All results are with QUIC forced by `--origin-to-force-quic-on` (a test flag). These are pilot runs:
one per cell, `environment.purpose` = pilot, and no dataset uses them. The pre-registered rules apply to
medians of 20 runs, so a single run can only show a *possible* mismatch. Nothing was tuned after the
pilot: no expectation, tolerance or setting changed.

### Harness problem found: two `--enable-features` switches

- **Client log:** Playwright 1.64.1 adds `--enable-features=CDPScreenshotNewSurface` by default
  (driver `coreBundle.js:36229`). Chromium recorded it on every pilot command line. The hev3 runs
  therefore had two `--enable-features` switches. The launch check failed every run and replaced the
  client's own outcome. That produced the eight `success` conflicts: the client was marked failed while
  the capture showed a completed handshake.
- **Fix (commit after this pilot):** QUIC runs remove Playwright's switch and pass one merged switch:
  `CDPScreenshotNewSurface` for chromium, plus `HappyEyeballsV3` for chromium@hev3. Playwright's
  injected switches are recorded in every QUIC record. (The plain-chromium half of this fix left
  Chromium with no `--enable-features` switch at all; it was corrected after pilot 2, see below.)
- **Feature state:** it is now read from the NetLog (Client log), not from argv.
  - In this pilot, the five hev3 NetLogs had 76–112 `HTTP_STREAM_POOL_*` events each; the five plain
    NetLogs had none.
  - A record where the NetLog disagrees with the setting is a cross-check conflict.
  - Re-checked with the fixed rule, the four plain-run conflicts disappear. The hev3 runs are re-tested
    in pilot 2.
- **Earlier datasets, recorded and not changed (Client log):** every certified Chromium run's NetLog
  has exactly one `--enable-features` switch, `--enable-features=CDPScreenshotNewSurface`.

  | Dataset | Chromium runs |
  |---|---|
  | core | 140 |
  | https-core | 140 |
  | jitter-loss | 310 |
  | latency-sweep | 90 |
  | veth-control-43 | 40 |
  | wifi-sim | 140 |

  None of the 908 Chromium NetLogs under `data/generated/logs` from before this pilot has an
  `HTTP_STREAM_POOL_*` event. Those runs did not use `--enable-features` for anything of ours, so the
  single switch did not displace anything.

### Per run (Packet-level (pcap) unless tagged)

Times are in ms after the run's first client Initial. RTT is the pre-run ping median.

| Cell | Setting | Winner | First Initial per family | `quic_setup_time_ms` | Client Initial retransmissions | HRR / Retry / VN / 0-RTT |
|---|---|---|---|---|---|---|
| C0 | chromium | v6 | v6 0 (v4 none) | 57.179 | none | none |
| C0 | hev3 | v6 | v6 0 | 39.632 | none | none |
| S1 | chromium | none (failed load) | v6 0 | not_observed | 301.7, 903.4, 2104.4 | none |
| S1 | hev3 | none (failed load) | v6 0 | not_observed | 299.9, 900.7, 2102.2 | none |
| S2 | chromium | v6 | v6 0 | 643.994 | 301.3 | none |
| S2 | hev3 | v6 | v6 0 | 639.497 | 300.2 | none |
| S3 | chromium | v6 | v6 0 | 203.207 | none | none |
| S3 | hev3 | v6 | v6 0 | 194.484 | none | none |
| S6 | chromium | v6 | v6 0 | 39.791 | none | none |
| S6 | hev3 | v4 | v4 0 (v6 none) | 38.234 | none | none |

No run sent an Initial of the second family, so `quic_inter_family_attempt_delay_ms` is `not_observed`
everywhere. Every ClientHello took two client Initials (1,875–1,945 bytes of CRYPTO data,
X25519MLKEM768 and x25519 key shares, no `pre_shared_key`, no `early_data`). Every ServerHello chose
x25519, so there was no HelloRetryRequest.

**Splitting `quic_setup_time_ms` (successful runs).**

Columns, in order:

- **(a)** from the client Initial that completes the ClientHello to the server's first flight. The
  first flight is one 1,200-byte datagram: Initial (ServerHello), Handshake (776–789 B) and a 1-RTT
  packet.
- **(b)** from there to the client's Initial ACK, coalesced with a 36-byte Handshake packet.
- **(c)** from there to a 69-byte client Handshake packet. No packet travels in either direction during
  this interval.
- **(d)** from there to the first client 1-RTT packet.

| Run | RTT | ClientHello done | (a) | (b) | (c) | (d) | NetLog `CERT_VERIFY_PROC` (Client log) |
|---|---|---|---|---|---|---|---|
| C0 chromium | 20.1 | 2.518 | 21.332 | 7.266 | 25.847 | 0.216 | 32→56 |
| C0 hev3 | 20.1 | 0.070 | 21.394 | 5.309 | 12.408 | 0.451 | 22→39 |
| S2 chromium | 620.0 | 2.243 | 621.916 | 1.844 | 17.702 | 0.289 | 626→643 |
| S2 hev3 | 620.0 | 0.097 | 621.002 | 3.540 | 14.402 | 0.456 | 623→638 |
| S3 chromium | 170.0 | 1.803 | 171.294 | 5.402 | 24.464 | 0.244 | 175→202 |
| S3 hev3 | 170.0 | 0.074 | 172.636 | 4.252 | 17.288 | 0.234 | 174→192 |
| S6 chromium | 20.1 | 0.116 | 21.515 | 6.406 | 11.547 | 0.207 | 28→40 |
| S6 hev3 | 20.1 | 0.099 | 21.258 | 2.265 | 14.161 | 0.451 | 24→38 |

- **(a) is one RTT plus 1.0–2.6 ms in every run** (Derived (pcap − lab RTT)). No extra round trip
  occurs before the client's first 1-RTT packet.
- **Server qlog** (a pilot check, not one of the evidence tags): it agrees with the pcap.
  - The server sent its first flight 0.025–0.031 ms after receiving the ClientHello's second Initial.
  - No server 1-RTT packet carried a CRYPTO frame, so no NewSessionTicket was sent.
  - No Retry was sent, and every connection answered `:status 200`.
- **Client log:** the last column is the NetLog's `CERT_VERIFY_PROC` (whole ms on the client's clock,
  aligned on its first QUIC packet sent). It starts near the end of (a) or within (b) and ends within
  about 2 ms of the 69-byte Handshake packet, taking 12–27 ms. In the https-core TCP reference (C0,
  runs 1–3), the same event took 4–5 ms.
- **Interpretation:** the extra time over the expectation sits in (b)+(c), on the client side, while the
  certificate check logged by the client is in progress. The packets cannot say why it took longer here
  than over TCP. The pilot makes no claim about it.
- **Server retransmissions after setup (S2 only):** the server repeated its Initial (about 824 ms) and
  its Handshake (about 1,024 and 1,246 ms). All of this comes after the
  client's first 1-RTT packet, so it does not enter `quic_setup_time_ms`.

**S1 (both settings), the failed load.**

- **Packet-level (pcap):** one IPv6 attempt only: one source port and one original DCID, no new DCID,
  no second attempt, and no IPv4 Initial.
  - The ClientHello was sent at 0 and 0.07–0.15 ms.
  - It was retransmitted at about 300, 900 and 2,100 ms, intervals of about 300, 600 and 1,200 ms.
  - At 4,000.289 ms (chromium) and 3,999.804 ms (hev3) the client sent an Initial carrying
    CONNECTION_CLOSE, decrypted: error 0, reason `25:No recent network activity after 4000265us.
    Timeout:4s` (hev3: `after 4000847us`).
  - After that the attempt sent nothing more.
- **Client log:** NetLog QUIC_SESSION_CLOSED with quic_error 25 and the same details. The request ended
  with `net::ERR_QUIC_PROTOCOL_ERROR` (−356) in both settings.
  - The client process ran 6.4 s in total, browser start and close included.
  - The run's wall time of about 48 s is mostly the pre-run verify: about 30 s for the blackholed
    family's ping and UDP probe timeouts. It is not Chromium's own waiting.
- In pilot 1 the record's `outcome.error` held only the launch-check message. The runner now keeps the
  navigation error next to it.

**S6 with chromium@hev3 (IPv4 won).** Times are in ms relative to the first client Initial.

- **Packet-level (pcap), DNS:** the HTTPS, AAAA and A queries went out at −55.87, −55.72 and −55.59.
  The HTTPS answer (empty) arrived at −54.30 and the A answer at −53.77. The AAAA answer arrived at
  +246.06; it was delayed 300 ms by the scenario.
- The first IPv4 Initial came **53.77 ms after the A answer** (and 54.30 ms after the HTTPS answer).
- **No IPv6 Initial** appears anywhere in the capture, including after the AAAA answer at 246 ms. The
  capture runs past 246 ms: the last client packet in the window is at 212 ms, and the capture ends
  after the client exits.
- For comparison, S6 chromium: its only Initial (IPv6) left **7.18 ms after the AAAA answer**. The A
  answer had arrived 299.9 ms earlier.

### Comparison with the pre-registered hypotheses (one run each: indication only)

| Cell | Setting | A (TCP results) | B (source reading) |
|---|---|---|---|
| C0 | both | winner v6 ✓; setup 26.49 ± 5 ✗ (57.18 / 39.63) | same as A |
| S1 | both | ✗: expected v4 win after about 301 ms; observed a failed load | ✓ failed load, IPv6 only, `ERR_QUIC_PROTOCOL_ERROR`. Give-up window 4–11 s: chromium 4.000 s ✓ (at the edge); hev3 3.9998 s ✗ (0.2 ms below) |
| S2 | both | ✗: expected v4 win; observed v6 | winner v6 ✓; setup 627.365 ± 10 ✗ (643.99 / 639.50) |
| S3 | both | winner v6 ✓; setup 177.525 ± 5 ✗ (203.21 / 194.48) | same as A |
| S6 | chromium | winner v6 ✓; first Initial 0–5 ms after AAAA ✗ (7.18); setup 27.826 ± 5 ✗ (39.79) | same as A |
| S6 | hev3 | ✗: expected v6 | winner v4 ✓; first Initial 45–60 ms after the A answer ✓ (53.77); setup 26.49 ± 5 ✗ (38.23) |

**Possible mismatches to watch in the campaign** (not decided on one run):

- `quic_setup_time_ms` is 12–31 ms above the expectation in every successful cell. The packet split puts
  the difference in (b)+(c) above.
- S6 chromium: the first Initial came 7.18 ms after the AAAA answer, against 0–5 ms registered.
- S1 hev3: the give-up was 0.2 ms below the registered 4–11 s window.

The winner and failed-load predictions of hypothesis B held in all ten runs. The winner predictions of A
failed for S1 and S2 (both settings) and for S6 hev3.

## Pilot 2 (6 Dec 2026): sessions `20261206T184232Z` (chromium) and `20261206T184454Z` (chromium@hev3)

All results are with QUIC forced by `--origin-to-force-quic-on` (a test flag). These are pilot runs at
commit `68a4739`, with qlog. No dataset uses them, and nothing was tuned after this pilot.

### Harness: chromium@hev3 clean; plain chromium had no `--enable-features` switch

- **chromium@hev3, all 5 runs (Client log):**
  - The launch check was `ok`.
  - The NetLog command line had exactly one switch, `--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3`.
  - `HTTP_STREAM_POOL_*` events: 78, 110, 95, 78 and 76, so `consistent` was true in every run.
  - The cross-checks agreed.
  - S1 ended with `net::ERR_QUIC_PROTOCOL_ERROR`, and the record kept it.
- **Plain chromium, all 5 runs (Client log):** the NetLog command line had **no** `--enable-features`
  switch. The launch check failed, and the four successful loads got `success` conflicts.
- **Cause (source reading of Playwright 1.64.1, `coreBundle.js:41191-41192`):**
  - Playwright appends the caller's `args` to its defaults, then removes every entry equal to an
    `ignore_default_args` item, the caller's own included.
  - The plain switch from the pilot 1 fix was string-identical to Playwright's default, which was also
    ignored, so both copies were dropped.
- **Fix:**
  - Plain chromium keeps Playwright's own `--enable-features=CDPScreenshotNewSurface` and passes none of
    its own. That is the same single switch as every earlier certified Chromium run.
  - chromium@hev3 is unchanged.
  - The runner now refuses any switch of its own that equals an ignored default.
- **Consequence for the comparison below:** the plain runs of this pilot ran **without**
  `CDPScreenshotNewSurface`. That launch differs from pilot 1, from the earlier datasets and from the
  campaign.

### Setup-time split, pilot 2 (Packet-level (pcap); intervals as defined for pilot 1)

| Run | RTT | ClientHello done | (a) | (b) | (c) | (d) | `quic_setup_time_ms` | NetLog `CERT_VERIFY_PROC` (Client log) |
|---|---|---|---|---|---|---|---|---|
| C0 chromium | 20.6 | 0.034 | 20.843 | 1.851 | 3.510 | 0.106 | 26.344 | 21→26 |
| C0 hev3 | 20.2 | 0.039 | 21.056 | 1.750 | 3.193 | 0.101 | 26.139 | 22→26 |
| S2 chromium | 621.0 | 0.074 | 622.398 | 1.407 | 6.443 | 0.290 | 630.612 | 624→629 |
| S2 hev3 | 620.0 | 0.083 | 621.523 | 1.170 | 6.155 | 0.267 | 629.198 | 623→629 |
| S3 chromium | 171.0 | 0.037 | 171.046 | 1.436 | 4.626 | 0.101 | 177.246 | 172→177 |
| S3 hev3 | 170.0 | 0.049 | 171.057 | 2.361 | 3.799 | 0.160 | 177.426 | 172→177 |
| S6 chromium | 20.7 | 0.088 | 20.888 | 2.112 | 3.578 | 0.142 | 26.808 | 22→26 |
| S6 hev3 | 20.1 | 0.071 | 21.041 | 1.824 | 2.643 | 0.166 | 25.745 | 22→25 |

S2 had one client Initial retransmission, at 300.2 ms (chromium) and 300.5 ms (hev3), as in pilot 1.

### What changed between pilot 1 and pilot 2

| Interval | Pilot 1 (8 runs) | Pilot 2 (8 runs) |
|---|---|---|
| ClientHello done (second Initial) | 0.070–2.518 ms (1.8–2.5 ms in plain C0, S2 and S3) | 0.034–0.088 ms |
| (a) minus RTT (Derived (pcap − lab RTT)) | 1.0–2.6 ms | 0.05–1.5 ms |
| (b) server flight → client Initial ACK | 1.8–7.3 ms | 1.2–2.4 ms |
| (c) Initial ACK → 69-byte Handshake packet | 11.5–25.8 ms | 2.6–6.4 ms |
| (d) → first 1-RTT packet | 0.21–0.46 ms | 0.10–0.29 ms |
| `CERT_VERIFY_PROC` duration (Client log) | 12–27 ms | 3–6 ms |

- **Packet-level (pcap):** the difference is almost entirely client-side, in (b) and (c). Neither pilot
  has an extra round trip, HelloRetryRequest, Retry or added server packet. The server's processing time
  in the qlog was 0.025–0.031 ms in pilot 1.
- **Client log:** the certificate check took 3–6 ms in pilot 2. That matches the 4–5 ms of https-core
  C0 over TCP; in pilot 1 it took 12–27 ms.
- **Launch flags do not line up with the change (Client log):** compared cell by cell, the command lines
  differ only in `--enable-features`, and Chromium 156.0.8078.4, Playwright 1.64.1 and the empty field
  trials are the same.

  | Setting | Pilot 1 | Pilot 2 |
  |---|---|---|
  | chromium | `CDPScreenshotNewSurface`: slow | no switch: fast |
  | chromium@hev3 | two switches: slow | the merged switch, including `CDPScreenshotNewSurface`: fast |

  No single switch is present in both slow settings and absent from both fast ones.
- **Interpretation:** the pilot 1 excess looks like a slower client host during that session (the
  ClientHello's two Initials were also 1.8–2.5 ms apart in three plain pilot 1 runs, against under 0.12 ms
  elsewhere). Nothing recorded identifies the cause. The campaign will show which regime is typical.
  The "possible mismatch" on setup time from pilot 1 is therefore not confirmed: pilot 2 lies inside
  the registered windows for C0 (26.49 ± 5) and S3 (177.525 ± 5), with S2 at 629–631 against
  627.365 ± 10. S6 (25.7–26.8) is inside hypothesis A's 27.826 ± 5.
