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

## Campaign (6–7 Dec 2026): datasets `quic` and `quic-hev3`

All results are with QUIC forced by `--origin-to-force-quic-on` (a test flag). Nothing here describes
normal browsing. Manifests: [`docs/datasets/quic.md`](../datasets/quic.md) (chromium) and
[`docs/datasets/quic-hev3.md`](../datasets/quic-hev3.md) (chromium@hev3). 20 runs per cell and setting,
200 records, all at `2e64e8b` with a clean tree.

Every number below comes from `src/analysis/quic_vs_tcp.py`, which certifies both manifests through
`check_batch` and writes `docs/figures/quic_vs_tcp_data.json`. The pre-registration above (hypotheses,
windows, `EXPECT`) and `docs/quic_design.md` are unchanged; no window was moved and nothing was tuned.
Times are medians over 20 runs unless stated, in ms. `quic_setup_time_ms` and
`quic_inter_family_attempt_delay_ms` are as defined in the Metrics section; this section calls the
run's earliest client Initial "t = 0".

### Batch checks (`check_batch.py --scheme quic`)

| Setting | C0 | S1 | S2 | S3 | S6 |
|---|---|---|---|---|---|
| chromium | PASS 20/20 | PASS 20/20 | PASS 20/20 | PASS 20/20 | PASS 20/20 |
| chromium@hev3 | PASS 20/20 | PASS 20/20 | **FAIL, 20/20 good repetitions** | PASS 20/20 | PASS 20/20 |

chromium@hev3 S2 spans sessions `20261206T205559Z` and `20261207T044721Z`. Its batch still holds the
flagged run `20261206T205627Z_S2_chromium-hev3_r02` (`cross_checks conflict (capture)`), which the
re-run r02 replaced; `check_batch` is unchanged and reports FAIL for that reason only. The capture
detail of that run, and why no metric is affected, are in the `quic-hev3` manifest.

### Summary per cell

Winners are runs won by IPv6 / IPv4 / no winner (Packet-level (pcap)). Excess is
`quic_setup_time_ms` minus the winning family's pre-run ping RTT (Derived (pcap − lab RTT)).

| Cell | Setting | Winners v6/v4/none | Attempts per run | `quic_setup_time_ms` [IQR] | Excess | vs A (TCP results) | vs B (source reading) |
|---|---|---|---|---|---|---|---|
| C0 | chromium | 20/0/0 | one, IPv6 | 27.193 [26.428–27.374] | 6.693 | match | match |
| C0 | chromium@hev3 | 20/0/0 | one, IPv6 | 27.572 [27.250–27.898] | 6.514 | match | match |
| S1 | chromium | 0/0/20 | one, IPv6 | not observed (failed load) | — | **mismatch** | **mismatch** (2 items) |
| S1 | chromium@hev3 | 0/0/20 | one, IPv6 | not observed (failed load) | — | **mismatch** | **mismatch** (2 items) |
| S2 | chromium | 20/0/0 | one, IPv6 | 629.872 [629.283–630.046] | 8.872 | **mismatch** | match |
| S2 | chromium@hev3 | 20/0/0 | one, IPv6 | 627.601 [626.943–628.674] | 6.628 | **mismatch** | match |
| S3 | chromium | 20/0/0 | one, IPv6 | 180.094 [179.152–180.507] | 9.094 | match | match |
| S3 | chromium@hev3 | 20/0/0 | one, IPv6 | 177.813 [176.831–178.473] | 7.239 | match | match |
| S6 | chromium | 20/0/0 | one, IPv6 | 29.523 [29.046–29.802] | 8.523 | match | match |
| S6 | chromium@hev3 | 0/20/0 | one, IPv4 | 27.290 [26.928–27.690] | 6.492 | **mismatch** | match |

- **Packet-level (pcap), every one of the 200 runs:** exactly one QUIC attempt (one source port, one
  original DCID). No run sent an Initial of the other family, so `quic_inter_family_attempt_delay_ms`
  is `not_observed` everywhere. No TCP SYN in any run. QUIC v1 in every run; no Retry, Version
  Negotiation or 0-RTT packet; every ServerHello chose x25519 with TLS_AES_128_GCM_SHA256, with no
  HelloRetryRequest and no `pre_shared_key`.
- **Client log:** the launch check was `ok` in 200/200 runs. chromium had no `HTTP_STREAM_POOL_*` event
  in any NetLog; chromium@hev3 had 76–112 in every NetLog (78 in C0 and S3, 112 in S1, 93–95 in S2, 76
  in S6). The feature state is consistent with the setting in 200/200.

### Misses, against each hypothesis, with their numbers

**Against A (what the TCP results lead us to expect):**

| Cell | Setting | Item | Expected | Observed |
|---|---|---|---|---|
| S1 | both | winners | 0/20/0 (IPv4 wins) | 0/0/20 (failed load) |
| S1 | both | inter-family delay | 300.949 ± 10 | not observed: no IPv4 Initial |
| S1 | both | second IPv6 attempt | at 250 ± 10 | none |
| S1 | both | setup | 329.693 ± 5 | not observed |
| S2 | both | winners | 0/20/0 | 20/0/0 (IPv6 wins) |
| S2 | both | inter-family delay | 300.853 ± 10 | not observed |
| S2 | both | second IPv6 attempt | at 250 ± 10 | none |
| S2 | chromium | setup | 328.213 ± 5 | 629.872 (+301.659) |
| S2 | chromium@hev3 | setup | 328.213 ± 5 | 627.601 (+299.388) |
| S6 | chromium@hev3 | winners | 20/0/0 | 0/20/0 (IPv4 wins) |
| S6 | chromium@hev3 | family of the earliest Initial | v6 | v4 in 20/20 |
| S6 | chromium@hev3 | earliest Initial after the AAAA answer | 0–5 in every run | −248.851 (−250.460 to −247.807): before the AAAA answer, in 20/20 |

**Against B (source reading).** Everything in B's tables held: the winners in all ten cells, the
setups of C0, S2 (627.365 ± 10), S3 and S6, and S6 hev3's IPv4 Initial 45–60 ms after the A answer. Two
items of the pre-registered failed-load description (S1) missed:

| Cell | Setting | Item | Expected | Observed |
|---|---|---|---|---|
| S1 | chromium | client's last packet after t = 0 | 4,000–11,000 in every run | median 4,000.609, range 3,999.857–4,001.878; **1 of 20 runs below, by 0.143 ms** |
| S1 | chromium@hev3 | the same | 4,000–11,000 in every run | median 4,000.837, range 3,999.627–4,002.443; **1 of 20 runs below, by 0.373 ms** |
| S1 | chromium | no ICMP error | none | ICMP errors in 7 of 20 runs (see below) |
| S1 | chromium@hev3 | no ICMP error | none | ICMP errors in 3 of 20 runs (see below) |

- **The ICMP errors (Packet-level (pcap)):** all eleven are ICMP port-unreachable messages *sent by the
  client host* to the lab DNS server (198.51.100.1 → 198.51.100.53) on the control link `hl-ctlc`,
  before the client exits. None is on the QUIC path (`hl-v4c`, `hl-v6c`), and the client received no
  ICMP error in any S1 run. The same kind of message appears in every cell of both settings (C0: 8 in
  each setting). **Interpretation:** the item was written to exclude ICMP errors from the blackholed path,
  and none occurred; but the item as registered says "no ICMP error", so it is reported as missed.
- **Give-up (Packet-level (pcap)):** the client's last packet on the attempt is an Initial carrying
  CONNECTION_CLOSE (decrypted), error 0, reason `25:No recent network activity after …us. Timeout:4s` in
  40/40 runs. The window's lower edge was 4 s. 38 runs lie 0.004–2.443 ms above it, and two lie
  below it, by 0.143 and 0.373 ms. **Interpretation:** the packets cannot show where the client starts the
  4 s it names; the capture measures from the earliest Initial.

**Near-misses.** No check passed by less than 1 ms (the reporting aid in `quic_vs_tcp.py`; not a
window). The smallest margins of the passing checks:

| Cell | Setting | Check | Observed | Distance to the window edge |
|---|---|---|---|---|
| S6 | chromium | earliest Initial 0–5 after the AAAA answer | 1.933 (1.338–2.421) | 1.338 (lower edge, per run) |
| S3 | chromium | setup 177.525 ± 5 | 180.094 (+2.569) | 2.431 |
| S6 | chromium | setup 27.826 ± 5 | 29.523 (+1.697) | 3.303 |
| C0 | chromium@hev3 | setup 26.490 ± 5 | 27.572 (+1.082) | 3.918 |
| C0 | chromium | setup 26.490 ± 5 | 27.193 (+0.703) | 4.297 |
| S6 | chromium@hev3 | IPv4 Initial 45–60 after the A answer | 52.164 (51.309–52.625) | 6.309 (lower edge, per run) |
| S2 | chromium | setup 627.365 ± 10 (B) | 629.872 (+2.507) | 7.493 |

### The pilots' watch list, against campaign data

| Item from the pilots | Pilot | Campaign (20 runs) |
|---|---|---|
| setup above the expectation in every successful cell | 12–31 ms over (pilot 1); inside (pilot 2) | inside every registered setup window; excess over one RTT 6.5–9.1 ms (medians) |
| S6 chromium: Initial after the AAAA answer | 7.18 ms (pilot 1) | 1.338–2.421 ms, median 1.933: inside 0–5 in 20/20 |
| S1 chromium@hev3: give-up just under 4 s | 3,999.804 ms (pilot 1) | one run below 4,000 in each setting (3,999.627 hev3; 3,999.857 chromium); medians above |

### QUIC against TCP (`https-core`, Chromium, the same five scenarios)

TCP numbers are from `https-core` (5 Dec 2026, the same kernel, client and Playwright, 20 runs per
cell), recomputed from its certified records. The QUIC comparison quantity is `quic_setup_time_ms`,
and its TCP counterpart is `time_to_secure_connection_ms` (TTSC). Their end points differ; see the next
subsection before reading the setup columns.

#### Start and end of the two metrics

Both definitions are in `docs/run_record_schema.md`. Both are read from the same kind of capture
(`tcpdump -i any` in `hl-client`), and neither number was recomputed or adjusted here.

| | `quic_setup_time_ms` (0.8) | `time_to_secure_connection_ms` (0.6) |
|---|---|---|
| Start | the run's earliest client Initial, over all attempts | the run's earliest SYN, over all attempts |
| End | the client's earliest 1-RTT (short-header) packet on the winning attempt: its earliest packet under **application** keys | the packet carrying the start of the client's earliest TLS record of outer type `application_data` sent after the ServerHello on the winning connection: its earliest record under **handshake** keys (Interpretation: its Finished) |

- **Start: the same.** Both start at the run's earliest packet of a connection attempt, before any
  answer from the server (Packet-level (pcap)). The SYN carries no TLS; the earliest Initial carries the
  ClientHello. That is the protocols' difference, which the comparison is meant to show, not a
  difference of definition.
- **End: not the same.** TTSC ends at the client's earliest encrypted TLS record, which under TLS 1.3 is
  protected with handshake keys (Interpretation: it is the client's Finished). QUIC carries the client's
  Finished in a Handshake packet, so `quic_setup_time_ms` ends one step later, at the client's earliest
  packet under application keys. Both ends are packets the client *sent*; neither shows the moment the
  client saw the handshake complete.
- **How far apart (Packet-level (pcap)):** in all 160 runs with a winner, the earliest client 1-RTT
  packet left after the client's earliest Handshake packet on the same attempt, never in the same
  datagram: by 3.026–7.830 ms (median 6.182) for chromium and 2.912–6.427 ms (median 4.533) for
  chromium@hev3. The capture cannot show which Handshake packet carries the Finished (Handshake packets
  are encrypted with keys the capture does not have), so the earliest one may be an acknowledgement only.
- **Interpretation:** the QUIC end point is later than the TCP one by up to this gap, so `quic_setup_time_ms`
  is not a like-for-like twin of TTSC. The differences in the table below (19–171 ms in C0, S3 and S6;
  about 280 ms in S2) are much larger than the gap, so the direction of every comparison stands. The
  6.5–9.1 ms excess of QUIC setup over one RTT is of the same order as the gap and should not be read as
  client processing time alone.
- The pre-registration above (Metrics section, line 36) and the module docstring of `quic_vs_tcp.py` state
  that TTSC, like QUIC setup, ends at the client's earliest packet under application keys. That is right
  for QUIC and inexact for TTSC, as shown here. Both are left as committed in `e72aeff`; hypothesis A's
  setup expectation (TTSC − one RTT) inherits the same difference.

| Cell | Winner TCP | Winner QUIC (chromium / hev3) | Other family tried? TCP | QUIC | TCP setup | TTSC | QUIC setup (chromium / hev3) |
|---|---|---|---|---|---|---|---|
| C0 | v6 20/20 | v6 / v6 | no | no | 20.088 | 46.615 | 27.193 / 27.572 |
| S1 | v4 20/20 | none / none (failed load) | yes: IPv4 after 300.949; second IPv6 SYN at 250.363 | no | 321.568 | 350.093 | not observed |
| S2 | v4 20/20 | v6 / v6 | yes: IPv4 after 300.853; second IPv6 SYN at 250.071 | no | 321.162 | 348.763 | 629.872 / 627.601 |
| S3 | v6 20/20 | v6 / v6 | no | no | 170.182 | 348.525 | 180.094 / 177.813 |
| S6 | v6 20/20 | v6 / **v4** | no | no | 21.021 | 48.876 | 29.523 / 27.290 |

- **Which family wins (Packet-level (pcap)):** the same as TCP in C0, S3 and S6 for chromium. It differs
  in S1 (no winner over QUIC), in S2 (IPv6 over QUIC, IPv4 over TCP) and in S6 for chromium@hev3 (IPv4).
  There are no TCP data with HappyEyeballsV3 on, so the S6 hev3 difference has no TCP counterpart.
- **Is the other family ever tried? (Packet-level (pcap)):** over TCP, Chromium opened IPv4 about 301 ms
  after IPv6 in S1 and S2 (all 40 runs), plus a second IPv6 connection about 250 ms after the earliest
  SYN. Over QUIC, neither setting sent an Initial of the other family in any of the 200 runs, and no
  run had a second attempt of the same family.
- **Fallback in S1:**
  - TCP: 20/20 loads succeeded over IPv4, TTSC 350.093 (Packet-level (pcap)).
  - QUIC, both settings (Packet-level (pcap)): one IPv6 attempt, a ClientHello flight of two Initial
    datagrams, retransmissions at 301.2 / 902.1 / 2,103.7 (chromium) and 301.0 / 902.4 / 2,104.1
    (chromium@hev3), so the gaps are about 301, 601 and 1,201 ms. Then a CONNECTION_CLOSE at about 4.0 s
    and nothing more. No server packet, no IPv4 Initial and no TCP SYN.
  - Client log: `net::ERR_QUIC_PROTOCOL_ERROR` in 40/40 runs, client process 4.67–4.89 s, well inside the
    60 s navigation limit. 0/40 loads succeeded.
- **Setup times:**
  - C0, S3 and S6 for chromium: QUIC setup is 19.4, 168.4 and 19.4 ms below TTSC (Packet-level (pcap)).
    That is 1.1, 2.6 and 1.6 ms less than the winning family's RTT in the QUIC sessions (20.5, 171.0 and
    21.0 ms) (Derived (pcap − lab RTT)). For chromium@hev3: 19.0, 170.7 and 21.6 ms below TTSC.
    **Interpretation:** consistent with QUIC saving about one round trip against TCP followed by TLS 1.3,
    as hypothesis A assumed (S6 hev3 compares an IPv4 QUIC setup with an IPv6 TCP one).
  - S2: QUIC completed over the 620 ms IPv6 path. Its setup is 281.1 ms (chromium) and 278.8 ms (hev3)
    above the TTSC of TCP, which completed over IPv4 instead (Packet-level (pcap)).
  - The excess of QUIC setup over one RTT is 6.5–9.1 ms (medians, Derived (pcap − lab RTT)). With TCP, C0's
    TTSC minus two RTTs is 6.365 ms.
- **DNS (Packet-level (pcap)):** `dns_time_ms` medians 0.82–0.96 in C0–S3 for both settings, 301.692
  (chromium) in S6; https-core S6: 301.318. For chromium@hev3 in S6, `dns_time_ms` (301.775) is **not
  meaningful**: it ends at an AAAA answer that arrived after the client had exited (next subsection).

### S6 with chromium@hev3: the AAAA answer comes after the client exits

- **Packet-level (pcap):** from the A answer to the earliest IPv4 Initial: median 52.164 ms, range
  51.309–52.625 ms (20 runs; IQR 51.869–52.247). From the empty HTTPS-record answer: 52.365 ms. The AAAA answer arrived 248.851 ms after t = 0. In 20/20 runs
  that was **after the client process had exited**: 40.3–95.1 ms after it (median 61.2). The client host
  answered each such AAAA answer with an ICMP port-unreachable message on the control link.
- So "no IPv6 Initial" holds for the whole capture, but the browser was no longer running when the
  IPv6 address arrived.
- **`dns_time_ms` is not meaningful in this cell.** Its value (median 301.775) ends at the AAAA answer,
  which the client never received. It is not used for this cell anywhere in the comparison, the figure
  or the slide.
- **Interpretation:** a gap of about 52 ms from the A answer to the IPv4 Initial is consistent with the
  50 ms Resolution Delay recommended in RFC 8305 Section 3 and in draft-ietf-happy-happyeyeballs-v3-06.
  The packets show the gap, not its cause, and say nothing about how Chromium sets it.
  - **Correction (9 Dec 2026).** The bullet above is left as committed, and nothing was recomputed.
    It wrongly gives 50 ms as the Resolution Delay that draft-ietf-happy-happyeyeballs-v3-06
    recommends. -06 recommends 25 ms (Section 4.2: "The RECOMMENDED value for the Resolution
    Delay is 25 milliseconds."; Section 10 repeats it). 50 ms is the value in RFC 8305 Section 3
    and in -04 Section 4.2. -04 is the revision this project pins. So read the Interpretation as: the gap is consistent with the 50 ms in
    RFC 8305 and -04, and longer than the 25 ms that -06 recommends.
- For chromium in S6, the AAAA answer arrived before the client exit in 20/20 runs, and its only Initial
  (IPv6) left 1.338–2.421 ms after it.

### Interpretation

With QUIC forced by a test flag, both settings made exactly one connection attempt per load, to one
address. Over TCP, Chromium raced IPv6 and IPv4 in S1 and S2, and those loads succeeded.

- chromium@hev3 differed from chromium in one cell: in S6 it started on IPv4 about 52 ms after the A
  answer, and did not wait for the AAAA answer. This is what hypothesis B registered from the source
  reading (`Interpretation (source reading)`).
- With the IPv6 path blackholed (S1), neither setting tried IPv4 within the 4 s before it gave up, and
  the load failed.
- These are observations of this lab setup only. They say nothing about Chromium's behaviour when QUIC
  is discovered normally and TCP remains available.

### Figure and slide

- Report figure: `docs/figures/fig7_quic_vs_tcp_full.{svg,png}`; slide figure:
  `docs/figures/slides/slide_quic_vs_tcp.{svg,png}`. Both are drawn by `src/analysis/quic_vs_tcp.py` from
  `docs/figures/quic_vs_tcp_data.json` and labelled "QUIC forced by a test flag". The deck is not changed
  here; Step 7 places the slide.
- The figure plots `quic_setup_time_ms` and TTSC only, and its footnote states that their end points
  differ. Neither the figure nor the slide uses `dns_time_ms`.
- **Slide text** (title, then bullets, each with its evidence tag):

  > **Happy Eyeballs over QUIC — QUIC forced by a test flag**
  >
  > - Chromium 156, 20 runs per cell, two settings: HappyEyeballsV3 at its default (off) and on.
  >   *Packet-level (pcap)*
  > - Every load made exactly one QUIC attempt to one address; no run tried the other family.
  >   Over TCP, Chromium added IPv4 about 301 ms into S1 and S2. *Packet-level (pcap)*
  > - IPv6 blackholed (S1): 0/40 loads succeeded. The client retransmitted at about 0.3, 0.9 and 2.1 s
  >   and closed at about 4.0 s with `net::ERR_QUIC_PROTOCOL_ERROR`. Over TCP: 20/20 over IPv4.
  >   *Packet-level (pcap)*, *Client log*
  > - IPv6 +600 ms (S2): QUIC completed over IPv6 in about 628–630 ms; TCP+TLS completed over IPv4 in
  >   about 349 ms. *Packet-level (pcap)*
  > - Healthy paths: QUIC setup about one RTT below TCP+TLS (C0 27 vs 47 ms). *Derived (pcap − lab RTT)*
  > - Same start, different end: both from the earliest attempt packet (Initial / SYN). QUIC ends at the
  >   client's earliest 1-RTT packet; TCP+TLS at its earliest encrypted record (its Finished:
  >   *Interpretation*). The QUIC end came 2.9–7.8 ms after the client's earliest Handshake packet.
  >   *Packet-level (pcap)*
  > - AAAA delayed (S6): with HappyEyeballsV3 on, IPv4 in 20/20, 52.2 ms (51.3–52.6) after the A answer.
  >   *Packet-level (pcap)* Consistent with the 50 ms Resolution Delay of RFC 8305 §3. *Interpretation*
  > - Lab only: this says nothing about normal browsing, where TCP stays available. *Interpretation*

**Added 14 Dec 2026, Chromium's TCP figure:** Chromium's published resolution delay for TCP is 15 ms, according to the IETF 126 HAPPY minutes ("TCP: incremental resolution fully implemented and near shipping; 15ms resolution delay when a AAAA response is outstanding", <https://datatracker.ietf.org/doc/minutes-126-happy/>) and the commit message of draft PR #148 ("Chromium uses 15ms", <https://github.com/ietf-wg-happy/draft-happy-eyeballs-v3/pull/148>); our 52.2 ms was measured with QUIC forced by a test flag and HappyEyeballsV3 on, and we have no TCP runs with HappyEyeballsV3 on, so the two are not directly comparable.
