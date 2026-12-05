# HTTPS against plain HTTP: the same seven scenarios over TLS 1.3

**Question.** Does fetching the same page over HTTPS (TLS 1.3 over TCP) change what the core dataset
showed over plain HTTP: which address family wins, the TCP setup time, and how long it takes until
the connection is secure?

**Answer, in one paragraph.**
- **Winning family:** identical in all 14 cells (Packet-level (pcap)).
- **TCP setup time:** within the expectation in all 14 cells. Every HTTPS median is 0.01–0.93 ms
  lower than the frozen core's. In the four cells that have a same-kernel plain-HTTP control, most
  of that shift is already there over plain HTTP on the newer kernel; the part left for TLS is
  −0.12 to +0.16 ms.
- **Time to secure connection:** within the expected window for curl in all 7 cells. It is
  **outside the window for Chromium in all 7 cells**, which is a mismatch and is reported as one.
  Chromium's extra time sits between the server's last handshake byte and the client's first
  encrypted record. Chromium's NetLog logs a certificate verification job of 4–8 ms in that
  interval.

Evidence tags used here: `Packet-level (pcap)`, `Client log`, `Derived (pcap − lab RTT)`,
`Interpretation`.

## Data

| Dataset | What | Kernel | Records |
|---|---|---|---|
| [`core`](../dataset.md) (frozen) | plain HTTP, C0 and S1–S6 × curl and Chromium × 20 | 7.0.0-38 | 280, schema 0.2 |
| [`https-core`](../datasets/https-core.md) | the same over HTTPS | 7.0.0-43 | 280, schema 0.6 |
| [`veth-control-43`](../datasets/veth-control-43.md) | plain HTTP, C0 and S1 × both clients × 20 | 7.0.0-43 | 80, schema 0.5 |

- **Collection:** `https-core` and `veth-control-43` ran on 2026-12-05 from code version `aa8eebf`
  (clean tree), with curl 8.5.0 (OpenSSL 3.0.13), Chromium 156.0.8078.4 (Playwright 1.64.1) and
  nginx 1.24.0.
- **Checks:** every batch check passed, and all 360 cross-checks `agree`.
- **Success:** every run in all three datasets succeeded (20/20 per cell).
- **Failed or abandoned attempts:** the same per run in all three datasets: S1 and S2 have 1 for
  curl and 2 for Chromium; every other cell has 0.

**Server and trust.** The server is TLS 1.3 only, with no session resumption, no tickets and no
early data (`src/config/nginx_https.conf`). Each client trusts the lab CA through its normal trust
path:
- curl: `--cacert`;
- Chromium: the NSS store under the `HOME` the runner gives its browser process.

Neither client is told to ignore certificate errors.

**TLS observed (Packet-level (pcap)):**
- TLS 1.3 in 280/280 runs, with no HelloRetryRequest.
- Key exchange: x25519 in 280/280.
- Cipher suite: TLS_AES_256_GCM_SHA384 in all curl runs, TLS_AES_128_GCM_SHA256 in all Chromium runs.
- One connection carried a ClientHello in every run.
- ClientHello size: 512 bytes for curl, 1,914–2,010 bytes for Chromium.

## The metrics

- **TCP setup time:** unchanged. It runs from the first SYN to the ACK completing the winning
  handshake, so it contains no TLS.
- **Time to secure connection (TTSC):** a new metric, schema 0.6 (defined in
  [`run_record_schema.md`](../run_record_schema.md#https-runs-06)). It runs from the run's first SYN
  to the first byte of the first record that meets all of these conditions:
  - its outer type is `application_data` (23);
  - the client sent it on the winning connection;
  - the client sent it after the ServerHello.

  The client's plaintext ChangeCipherSpec (type 20) is skipped. In every HTTPS run of both clients
  it travelled in the same captured segment as that first encrypted record.
- **What the capture cannot show:**
  - That this record is the client's Finished is an Interpretation, because TLS 1.3 encrypts it.
  - The HTTP status is encrypted, so the pcap side of the success check is "the server sent
    encrypted data after the client's request".
- **Excess** = TTSC − TCP setup − the winning family's ping RTT measured before the run. This is
  Derived (pcap − lab RTT). It is what remains after one round trip, which is the minimum a TLS 1.3
  full handshake adds before the client can send encrypted data.
- **The three intervals of TTSC − TCP setup,** all Packet-level (pcap), from the same capture:
  - ACK → ClientHello;
  - ClientHello → the server's last byte before the client's first encrypted record;
  - that byte → the client's first encrypted record.

## Expectations fixed before the data

Committed in `b58de09` (`src/analysis/https_vs_http.py`, `EXPECT`) before any HTTPS run, and not
changed since:

| Check | Expected | A cell is a mismatch when |
|---|---|---|
| Winning family | identical | the counts of IPv6 wins / IPv4 wins / no winner differ |
| TCP setup | about the same | \|HTTPS − HTTP median\| > 1 ms **and** the two 95 % CIs do not overlap |
| Time to secure connection | TCP setup plus about one RTT | median excess outside [−2, +5] ms |

These windows are project choices. RFC 8446 defines the handshake messages, not their timing.

## Results per cell

Medians in ms. Winners are given as IPv6 / IPv4 / none. TCP setup is Packet-level (pcap); excess is
Derived (pcap − lab RTT).

| Client | Scn | Winners HTTP | Winners HTTPS | Setup HTTP | Setup HTTPS | Δ setup | TTSC | Excess [IQR] | Checks |
|---|---|---|---|---|---|---|---|---|---|
| curl | C0 | 20/0/0 | 20/0/0 | 20.697 | 20.126 | −0.571 | 44.859 | 4.226 [3.877, 4.764] | all met |
| curl | S1 | 0/20/0 | 0/20/0 | 222.221 | 221.529 | −0.692 | 246.363 | 4.303 [3.868, 4.894] | all met |
| curl | S2 | 0/20/0 | 0/20/0 | 222.188 | 221.487 | −0.701 | 247.267 | 4.832 [4.289, 5.891] | all met |
| curl | S3 | 20/0/0 | 20/0/0 | 171.171 | 170.745 | −0.426 | 346.077 | 4.623 [4.097, 5.394] | all met |
| curl | S4 | 20/0/0 | 20/0/0 | 20.715 | 20.108 | −0.607 | 44.846 | 4.389 [3.800, 5.013] | all met |
| curl | S5 | 20/0/0 | 20/0/0 | 20.697 | 20.099 | −0.598 | 44.788 | 4.550 [3.472, 5.155] | all met |
| curl | S6 | 20/0/0 | 20/0/0 | 20.812 | 20.712 | −0.100 | 46.199 | 4.474 [4.050, 4.647] | all met |
| Chromium | C0 | 20/0/0 | 20/0/0 | 20.135 | 20.088 | −0.047 | 46.615 | 6.431 [5.995, 6.808] | **TTSC mismatch** |
| Chromium | S1 | 0/20/0 | 0/20/0 | 322.392 | 321.568 | −0.824 | 350.093 | 8.122 [7.096, 8.747] | **TTSC mismatch** |
| Chromium | S2 | 0/20/0 | 0/20/0 | 321.986 | 321.162 | −0.824 | 348.763 | 7.568 [6.542, 8.479] | **TTSC mismatch** |
| Chromium | S3 | 20/0/0 | 20/0/0 | 171.109 | 170.182 | −0.927 | 348.525 | 7.260 [6.931, 7.522] | **TTSC mismatch** |
| Chromium | S4 | 20/0/0 | 20/0/0 | 20.139 | 20.091 | −0.048 | 46.095 | 5.924 [5.716, 6.574] | **TTSC mismatch** |
| Chromium | S5 | 20/0/0 | 20/0/0 | 20.139 | 20.129 | −0.010 | 47.128 | 6.337 [5.864, 6.617] | **TTSC mismatch** |
| Chromium | S6 | 20/0/0 | 20/0/0 | 21.317 | 21.021 | −0.296 | 48.876 | 6.851 [6.370, 7.272] | **TTSC mismatch** |

S3's TTSC includes one more 171 ms round trip, because the TLS handshake runs on the winning IPv6
link, whose RTT is 171 ms. The excess subtracts that link's own ping RTT.

![HTTPS against plain HTTP per cell](../figures/fig5_https_vs_http_full.png)

Slide version: [`figures/slides/slide_https_vs_http.png`](../figures/slides/slide_https_vs_http.png).
Data: [`figures/https_vs_http_data.json`](../figures/https_vs_http_data.json).

## Finding 1: the winning family does not change

Every one of the 14 cells has the same winner counts over HTTPS as over plain HTTP: IPv6 20/20 in
C0, S3, S4, S5 and S6, and IPv4 20/20 in S1 and S2 (Packet-level (pcap)). This was expected,
because the race ends at the TCP handshake and TLS starts after it. In S6, as over HTTP, no run of
either client sent an IPv4 SYN, and the first SYN (IPv6) followed the delayed AAAA answer by under
1.2 ms (see [DNS and S6](#dns-and-s6)).

## Finding 2: TCP setup is within the expectation; the shift is mostly the kernel

All 14 cells are within the expectation. All 14 HTTPS medians are lower than the core's, by
0.010–0.927 ms (Packet-level (pcap)).

**Confound.** The core ran on kernel 7.0.0-38 on 26 October; `https-core` ran on 7.0.0-43 on
5 December. A plain-HTTP cross-kernel shift was already known (`docs/report.md` L10: curl S1,
−0.618 ms, CIs not overlapping). Every HTTPS − core difference therefore mixes TLS with the kernel
change and the six weeks between the campaigns.

**The same-kernel control** separates the two for C0 and S1. It is plain HTTP, run on the HTTPS
campaign's kernel on the same day. Its TCP setup medians, in ms, with Δ given as [95 % CIs overlap?]
(Packet-level (pcap)):

| Client | Scn | Core HTTP (7.0.0-38) | Control HTTP (7.0.0-43) | HTTPS (7.0.0-43) | Kernel step: control − core | TLS step: HTTPS − control |
|---|---|---|---|---|---|---|
| curl | C0 | 20.697 | 20.203 | 20.126 | −0.494 [no] | −0.077 [no] |
| curl | S1 | 222.221 | 221.366 | 221.529 | −0.855 [no] | +0.163 [yes] |
| Chromium | C0 | 20.135 | 20.154 | 20.088 | +0.019 [yes] | −0.066 [no] |
| Chromium | S1 | 322.392 | 321.684 | 321.568 | −0.708 [no] | −0.116 [yes] |

- **Kernel step:** in three of the four cells it is larger than the TLS step, and its CIs do not
  overlap.
- **TLS step:** −0.116 to +0.163 ms. In S1 the CIs overlap. In C0 (−0.077 ms curl, −0.066 ms
  Chromium) the CIs are disjoint, so the difference is statistically distinguishable, but it is
  well below the 1 ms threshold of the expectation. It is a measured difference, not "no
  difference".
- **Winners:** the control's winner counts match HTTPS in all four cells.
- **Comparison with variant-control:** the control's curl S1 median, 221.366 ms, sits next to the
  221.603 ms that variant-control measured on the same kernel on 21 November.
- **S2–S6:** there is no same-kernel control, so how much of their HTTPS − core shift is the kernel
  is not measured here. Interpretation: the same direction as in C0 and S1 is consistent with a
  kernel step, but that is not established for those cells.
- **Report figure:** the hollow markers show HTTPS against the control.
- **Status:** the pre-registered check stays against the frozen core. The control is shown next to
  it and does not replace it.

## Finding 3 (mismatch): time to secure connection is above "setup plus one RTT" for Chromium

The expectation was a median excess within [−2, +5] ms. The results:
- **curl:** 4.226–4.832 ms, within the window in all 7 cells, but close to its upper edge. The upper
  quartile is above +5 ms in S2, S3, S4 and S5.
- **Chromium:** 5.924–8.122 ms, **outside the window in all 7 cells**.

The window is not changed after the fact.

Where the time goes, as medians in ms. The three intervals are Packet-level (pcap); NetLog is a
Client log with whole-millisecond times:

| Client | Scn | ACK → ClientHello | ClientHello → server's last byte | Server's last byte → first encrypted record | NetLog CERT_VERIFIER_JOB, median [min–max] |
|---|---|---|---|---|---|
| curl | C0 | 2.366 | 20.869 | 1.402 | no client log |
| curl | S1 | 2.359 | 20.779 | 1.443 | no client log |
| curl | S2 | 2.479 | 21.057 | 1.750 | no client log |
| curl | S3 | 2.499 | 171.213 | 1.640 | no client log |
| curl | S4 | 2.183 | 20.829 | 1.406 | no client log |
| curl | S5 | 2.475 | 20.706 | 1.353 | no client log |
| curl | S6 | 2.575 | 21.508 | 1.456 | no client log |
| Chromium | C0 | 0.616 | 20.538 | 5.394 | 5 [4–7] |
| Chromium | S1 | 1.006 | 20.880 | 6.134 | 5 [4–7] |
| Chromium | S2 | 0.970 | 20.924 | 5.780 | 5 [4–7] |
| Chromium | S3 | 0.964 | 171.100 | 5.850 | 5 [4–8] |
| Chromium | S4 | 0.611 | 20.471 | 5.013 | 5 [4–6] |
| Chromium | S5 | 0.734 | 20.644 | 5.539 | 5 [4–6] |
| Chromium | S6 | 0.700 | 21.206 | 5.659 | 5 [4–6] |

- **The network interval matches.** The median ClientHello → server's last byte is −0.16 to
  +0.61 ms from the winning link's median ping RTT in every cell, for both clients (Packet-level
  (pcap) and Derived (pcap − lab RTT)). The server's handshake flight therefore arrives as expected,
  and the excess is time at the client between packets.
- **curl's excess:** 2.2–2.6 ms between its TCP ACK and its ClientHello, plus 1.4–1.8 ms after
  the server's flight.
- **Chromium's excess:** 0.6–1.0 ms before its ClientHello, plus 5.0–6.1 ms after the server's
  flight.
- **NetLog (Client log):** in all 140 Chromium HTTPS runs, NetLog records a `CERT_VERIFIER_JOB`
  bound to the winning socket. In every run it begins after `SSL_CERTIFICATES_RECEIVED` and ends
  before the client's Finished is logged as sent. It lasts 4–8 ms (median 5 ms).
- **Interpretation:** most of Chromium's extra time after the server's flight is spent in the
  interval its NetLog labels as certificate verification. The capture cannot show what either
  client does in these intervals, and nothing here states what either client implements.
- **Not explained:** why curl's 2.4 ms falls before its ClientHello. No client log covers it.
- **Possible contributors, not separated by these data (Interpretation):** the lab certificate is
  not in Chromium's built-in root store, so it is verified against the NSS store only; Chromium's
  ClientHello is larger (1,914–2,010 bytes, against 512 for curl).

**Pilot versus campaign.** The pilot (3 runs per cell, before the campaign) already showed the
Chromium excess above +5 ms. The expectation was left as committed and the campaign was run
unchanged.

## DNS and S6

- **DNS time:** it is not part of TCP setup or TTSC, which both start at the first SYN. S6's 300 ms
  AAAA delay shows only in DNS time, so both are given here.
- **S6 DNS time (Packet-level (pcap)):** curl 302.070 ms over HTTP and 301.919 ms over HTTPS;
  Chromium 301.851 ms and 301.318 ms.
- **S6 TCP setup, same order:** 20.812 / 20.712 ms (curl) and 21.317 / 21.021 ms (Chromium).
- **S6 packet timing (Packet-level (pcap), 20 runs per cell, ms):**

  | Client | Scheme | Query order | First SYN − AAAA answer, median [min, max] | First SYN − A answer, median | IPv4 SYNs |
  |---|---|---|---|---|---|
  | curl | HTTP (core) | A, AAAA | 0.694 [0.559, 0.837] | 301.774 | 0 |
  | curl | HTTPS | A, AAAA | 0.724 [0.464, 0.929] | 301.786 | 0 |
  | Chromium | HTTP (core) | HTTPS, AAAA, A | 0.787 [0.502, 1.020] | 301.785 | 0 |
  | Chromium | HTTPS | HTTPS, AAAA, A | 0.594 [0.324, 1.115] | 301.263 | 0 |

  In every S6 run of both schemes, the first SYN (IPv6) is sent 0.32–1.12 ms after the AAAA
  answer and about 301 ms after the A answer, and no IPv4 SYN appears. The 3-run pilot gave
  0.7–1.0 ms; over 20 runs per cell the range is wider. These are packet times only; nothing here
  states why the client sends its first SYN when it does.
- **Query types (Packet-level (pcap), matching hl_dns's log count for count):** HTTPS adds no DNS
  query type for either client.
  - curl sends A and AAAA.
  - Chromium sends A, AAAA and HTTPS (type 65) for www.hl.test over both schemes, once each per
    run, plus A, AAAA and HTTPS queries for www.google.com, update.googleapis.com and
    accounts.google.com, which hl_dns refuses (checked in the C0 and S6 sessions of both datasets).
  - hl_dns answers type 65 for www.hl.test with NOERROR and no answer records.

## Limitations

- One host, one lab, one server software, and one certificate (EC P-256, a lab CA).
- The kernel and the date differ between the core and `https-core`. The same-kernel control
  covers C0 and S1 only.
- The NetLog has whole-millisecond resolution. curl has no comparable client log in these runs.
- `client_hello_segments` counts segments as captured in hl-client. Segmentation offload on the
  veth can merge them, so Chromium's ~2 kB ClientHello was captured as one segment.
- The expectation windows are the project's own; RFC 8446 does not define handshake timing.

## Reproduce

```
.venv/bin/python src/analysis/summarise.py --dataset https-core
.venv/bin/python src/analysis/summarise.py --dataset veth-control-43
.venv/bin/python src/analysis/https_vs_http.py            # table, data file, report and slide figures
.venv/bin/python src/analysis/https_vs_http.py --check    # the committed data file is up to date
.venv/bin/python src/analysis/https_pilot.py <session>    # per-run DNS and TLS record view
```
