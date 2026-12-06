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
