# HappyLab technical report: Happy Eyeballs IPv4/IPv6 fallback measurement

AIORI-3 PS-028 · team code A3-PS028-TC278 · backend and measurement only (the website is out of scope).

First draft 2026-11-01, updated 2026-12-13 for the finals. The lab data are **2,248 certified runs in 11
datasets, including 1,328 in the five original datasets** (section 1.5). Where the numbers come from:
- **Sections 1 and 2:** the core dataset, the 280-run dataset listed in [`dataset.md`](dataset.md), as
  summarised by `src/analysis/summarise.py`, and the Chromium note in
  [`findings/chromium_s1_second_v6_syn.md`](findings/chromium_s1_second_v6_syn.md).
- **Section 3 (Limitations):** the same, plus the later datasets it names. L10 uses `variant-control`.
- **Section 4 (Related work):** also the extension findings in [`findings/`](findings/), naming the
  campaign for each number, and the prior work's published values, attributed to that paper's authors.
- **Section 5 (Finals additions):** the findings file named in each subsection.

Nothing is estimated or carried over from configuration.

## Conventions

**Evidence labels.** These are the same four labels the dashboard uses: Packet-level (pcap), Client log, Derived (pcap − lab RTT) and Interpretation.
- **[Packet-level (pcap)]** comes from the packet capture taken inside the client namespace.
- **[Client log]** comes from what a client reported about itself: curl's `-w` output, or Chromium's NetLog.
- **[Derived (pcap − lab RTT)]** combines the packet-level TCP setup time with the winning family's RTT from the lab's ping check before the run (the oracle baseline and cost of racing). It is computed, not seen on the wire.
- **[Interpretation]** is our reading of the evidence. It is never a measurement.

**Wording rules.** These come from the project's CLAUDE.md, and both rules below are in it.
- RFC 8305 is a reference design, not a predictor. This report never says RFC 8305 predicts an
  exact completion time. Its 250 ms Connection Attempt Delay is a reference point, not a pass or fail threshold.
- The delay scenarios are **mobile-inspired latency conditions**. They are not carrier measurements.
- The Happy Eyeballs v3 draft (pinned at -04; the current revision is -06, see section 4.7) is background only. The report makes no conformance claim from undocumented client internals.

**Metric definitions.** These are fixed and are not redefined here.
- **TCP setup time:** from the run's first SYN, of either family, to the ACK that completes the
  winning handshake. DNS time is reported separately.
- **Inter-family attempt delay:** the second family's first SYN minus the first family's first SYN.
  It is "not observed" when only one family was tried.
- **Scenario penalty:** the client's median TCP setup time minus its own median in C0.
- Every run also records the winning family, success or failure, and failed or abandoned attempts.

**Standard terms.** The report also uses the terms Connection Attempt Delay (CAD) and Resolution
Delay (RD) from RFC 8305. Section 4.2 maps them to the metrics above, which stay as defined.

## 1. Methodology

### 1.1 Lab

The lab is two Linux network namespaces on one host: `hl-client` and `hl-server`. They are joined by three veth links.

| Link | Client end | Server end | Role |
|---|---|---|---|
| v6 | `hl-v6c` 2001:db8:28:6::1/64 | `hl-v6s` 2001:db8:28:6::2/64 | IPv6 data path, impaired by scenarios |
| v4 | `hl-v4c` 192.0.2.1/24 | `hl-v4s` 192.0.2.2/24 | IPv4 data path, impaired by scenarios |
| ctl | `hl-ctlc` 198.51.100.1/24 | `hl-ctls` 198.51.100.53/24 | DNS only, never impaired |

All addresses are documentation prefixes (RFC 5737, RFC 3849) and never leave the namespaces. The
host's default namespace, Wi-Fi interface, routes, firewall and `/etc/gai.conf` are not touched.

- **Server:** nginx 1.24.0 in `hl-server` serves `http://www.hl.test/`. It uses HTTP/1.1 with keep-alive off and returns a small fixed reply.
- **DNS:** `src/dns/hl_dns.py` (dnslib) is authoritative for `www.hl.test`, with A 192.0.2.2 and
  AAAA 2001:db8:28:6::2 at TTL 0. Each query type gets its own reply, and the delay can be set per type.
- **Client resolver files:** `hl-client` uses lab-only `resolv.conf` and `gai.conf` files from
  `/etc/netns/hl-client/`. `ip netns exec` mounts them over `/etc/` for processes in that namespace only.

### 1.2 Impairments

All impairments are applied on the server side. The client interfaces, which are the capture point,
carry no qdisc, so the capture sees every client packet at the moment it is sent.
- **Server to client:** netem on the server end of each link.
- **Client to server:** the server end's ingress is redirected to an ifb device (`hl-ifb4`/`hl-ifb6`), and netem is applied there.
- **Baseline:** 10 ms each way on both data links, which gives a 20 ms target RTT.
- **"+N ms RTT":** N ms is added to that 20 ms baseline and split equally across the two directions. Each way is 10 + N/2 ms and the target is 20 + N ms. For example, S2 and S5 use 310 ms each way, for a 620 ms target.
- **Blackhole:** 100% netem loss in both directions. Static `nud permanent` neighbour entries mean
  the loss is a silent drop, not an ARP/ND failure that would produce "host unreachable" errors.

| Scenario | IPv6 path | IPv4 path | DNS | Verify target (v4 / v6) |
|---|---|---|---|---|
| C0 healthy baseline | baseline | baseline | immediate | 20 / 20 ms |
| S1 IPv6 blackhole | 100% loss | baseline | immediate | 20 ms / blackhole |
| S2 IPv6 +600 ms RTT | 310 ms each way | baseline | immediate | 20 / 620 ms |
| S3 IPv6 +150 ms RTT | 85 ms each way | baseline | immediate | 20 / 170 ms |
| S4 IPv4 blackhole | baseline | 100% loss | immediate | blackhole / 20 ms |
| S5 IPv4 +600 ms RTT | baseline | 310 ms each way | immediate | 620 / 20 ms |
| S6 AAAA delayed 300 ms | baseline | baseline | AAAA reply held 300 ms, A immediate | 20 / 20 ms |
| X1 compound stress (optional in our proposal) | not configured | not configured | n/a | **not measured** |

### 1.3 One run

`src/runner/orchestrate.py` runs each repetition in this order:
1. Apply the scenario with `src/lab/netem.sh`.
2. Run `src/lab/verify.sh` to measure the real RTT with 10 pings per family.
   - A numeric target passes when loss is 0 and the median is within max(2 ms, 10% of target) of it.
   - A blackhole passes only with 100% loss and no ICMP errors.
   - The control link must stay under 2 ms.
3. Start tcpdump in `hl-client` (`-i any --immediate-mode`).
4. Run the client in `hl-client` as the normal user, with `PYTHONPATH` and `LD_LIBRARY_PATH` removed from its environment.
5. Stop the capture and read tcpdump's dropped and written packet counts.
6. Restore the baseline and verify again.
7. Parse the capture for this run's time window and write a record (schema 0.2) with its SHA-256.

The orchestrator does not retry. A failed verify or an incomplete capture stops the session.

**Clients.** Versions and configuration are recorded in every run.
- **curl** 8.5.0 (libcurl 8.5.0, OpenSSL 3.0.13):
  - command: `curl -q -sS --noproxy '*' --max-time 10 -o /dev/null -w … http://www.hl.test/`
  - its Happy Eyeballs timeout was left at its default (not set)
  - it resolves through glibc
- **Chromium** 156.0.8078.4 via Playwright 1.64.1:
  - the full browser (not the headless shell) in new headless mode, a fresh browser process and profile per run, with Playwright's default of no sandbox
  - loads `http://www.hl.test/chromium.html`
  - QUIC, DNS-over-HTTPS and HTTPS-Upgrades are disabled
  - a NetLog is written for every run, and the launch flags are read back from it and checked

**Client builds.**
- **Browser:** the client referred to here as Chromium is Google Chrome for Testing 156.0.8078.4
  (branch-heads/8078@{#13}), as reported by NetLog clientInfo, installed by `playwright install chromium`.
  - All 1,422 lab NetLogs on the lab machine (`data/generated/logs/`, counted on 2026-12-13; the 140 of the
    core dataset, every later lab campaign and the pilots) report the same clientInfo: name `Google Chrome for Testing`,
    version `156.0.8078.4`, `official` build, cl
    `f842f52ef39fd97b449eb27cff414bf05a98ddce-refs/branch-heads/8078@{#13}`.
  - The binary is `~/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome` (Playwright build 1248).
  - "Chromium" remains the short name in code, records and this report.
- **curl:** full `curl -V` output. Only its first line is stored in each run record.

  ```
  curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 (+libidn2/2.3.7) libssh/0.10.6/openssl/zlib nghttp2/1.59.0 librtmp/2.3 OpenLDAP/2.6.10
  Release-Date: 2023-12-06, security patched: 8.5.0-2ubuntu10.16
  Protocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp
  Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM PSL SPNEGO SSL threadsafe TLS-SRP UnixSockets zstd
  ```

  - **Provenance:** captured on 2026-11-18 from `/usr/bin/curl`, with `PYTHONPATH` and `LD_LIBRARY_PATH` unset.
    - The first line is identical to the one stored in the dataset records.
    - The dpkg log shows the `curl` and `libcurl4t64` packages (8.5.0-2ubuntu10.16) were last installed or upgraded on 2026-10-16, before the dataset was run on 2026-10-26.
    - The kernel changed between the core dataset and that capture, from 7.0.0-38 to 7.0.0-43. That does not affect `curl -V` output.
  - **AsynchDNS is present,** and no c-ares library appears in the version line.
    - [Interpretation, from curl's documentation, not observed] This combination is curl's threaded resolver, which
      resolves through glibc's `getaddrinfo` in a separate thread rather than blocking the transfer.
    - AsynchDNS alone does not say whether the A and AAAA queries are sent in parallel.
  - [Packet-level (pcap)] **The A and AAAA queries were sent together.** In all 140 curl captures in the core dataset:
    - both queries for `www.hl.test` were sent from the same source port, A first;
    - the AAAA query followed 0.024 / 0.038 / 0.056 ms (min / median / max) later.

**Records and cross-checks.** Each metric is stored as `{value, status}`, where the status is
`computed`, `not_observed` or `not_applicable`. Every record compares six fields between the
client's report and the capture:
- winning family
- success
- HTTP status
- connected address against the winning handshake
- unexpected traffic (port 443, QUIC, other ports)
- capture completeness

### 1.4 Core dataset

- **Matrix:** the full matrix of 7 scenarios × 2 clients × 20 repetitions (**280 runs**, 14 sessions) ran
  unattended on 2026-10-26.
  - code version `ecba28c` (clean)
  - kernel 7.0.0-38-generic, Python 3.12.3
  - duration 64.6 min
- **Checks:** every batch passed the batch check, and the checks were re-run independently on 2026-10-27:
  - 20 records and 20 pcaps per cell
  - repetitions 1–20, each exactly once
  - hashes match
  - lab verify passed before and after every run
  - **0 cross-check conflicts**
- **Summaries:** produced by `summarise.py`, which reads only the 14 sessions in `dataset.md` and stops on any conflict or failed verify.

### 1.5 All datasets, totals and kernels

**2,248 certified runs in 11 datasets, including 1,328 in the five original datasets.** A dataset is
certified when a manifest lists it and every one of its records passes the checks
([`datasets/README.md`](datasets/README.md#certified-and-core-totals)). "Core dataset" always means the
280 runs of section 1.4, which are the first of the five.

| Dataset | Runs | Counted as | Kernel | What it is |
|---|---|---|---|---|
| `core` | 280 | certified, original | 7.0.0-38 | Plain HTTP over veth |
| `variant-control` | 40 | certified, original | 7.0.0-43 | Plain HTTP over veth |
| `jitter-loss` | 558 | certified, original | 7.0.0-43 | Plain HTTP over veth |
| `latency-sweep` | 180 | certified, original | 7.0.0-43 | Plain HTTP over veth |
| `he-sweep` | 270 | certified, original | 7.0.0-43 | Plain HTTP over veth |
| `https-core` | 280 | certified | 7.0.0-43 | HTTPS (TLS 1.3) over veth |
| `veth-control-43` | 80 | certified | 7.0.0-43 | Plain HTTP over veth (same-kernel control) |
| `wifi-sim` | 280 | certified | 7.0.0-43 | Simulated 802.11 (mac80211_hwsim) |
| `quic` | 100 | certified | 7.0.0-43 | QUIC forced by a test flag, over veth |
| `quic-hev3` | 100 | certified | 7.0.0-43 | QUIC forced by a test flag, over veth, HappyEyeballsV3 on |
| `machine-check-43` | 80 | certified | 7.0.0-43 | Plain HTTP over veth (machine check) |
| `realnet` | 100 | **not certified, not counted** | 7.0.0-44 | Real network, uncontrolled (plus 100 reference probes) |
| `wifi-real-v2` | 280 | **not certified, not counted** | 7.0.0-43 | Real 802.11 radios (isolated lab BSS) |
| `wifi-real-v2-crossover` | 200 | **not certified, not counted** | 7.0.0-43 | Real 802.11 radios (isolated lab BSS) |

So the certified data come from **two kernels**: the core dataset on 7.0.0-38, and the other ten
datasets on 7.0.0-43. Real-network and real-radio data are never certified and never counted.

## 2. Results

These are the results of the core dataset. The later campaigns are in section 5.

### 2.1 Summary table

All figures are [Packet-level (pcap)] medians over 20 runs, with the interquartile range in brackets.
The winning family is shown as IPv6 wins / IPv4 wins. Attempt order is the order of first SYNs per
attempt; `v6>v6>v4` means two IPv6 attempts, then IPv4.

**curl**

| Scenario | Wins v6/v4 | TCP setup ms | Penalty ms | Inter-family delay | Abandoned per run | Attempt order | DNS ms |
|---|---|---|---|---|---|---|---|
| C0 | 20/0 | 20.697 [20.676–20.878] | 0 | not observed ×20 | 0 | v6 | 1.198 |
| S1 | 0/20 | 222.221 [222.016–222.541] | 201.524 | 200.956 ms (20/20) | 1 | v6>v4 | 1.131 |
| S2 | 0/20 | 222.188 [222.002–222.459] | 201.491 | 200.956 ms (20/20) | 1 | v6>v4 | 1.105 |
| S3 | 20/0 | 171.171 [170.757–171.214] | 150.474 | not observed ×20 | 0 | v6 | 0.994 |
| S4 | 20/0 | 20.715 [20.527–20.890] | 0.018 | not observed ×20 | 0 | v6 | 1.171 |
| S5 | 20/0 | 20.697 [20.474–21.032] | 0.001 | not observed ×20 | 0 | v6 | 1.123 |
| S6 | 20/0 | 20.812 [20.722–21.126] | 0.115 | not observed ×20 | 0 | v6 | **302.070** |

**Chromium**

| Scenario | Wins v6/v4 | TCP setup ms | Penalty ms | Inter-family delay | Abandoned per run | Attempt order | DNS ms |
|---|---|---|---|---|---|---|---|
| C0 | 20/0 | 20.135 [20.128–20.148] | 0 | not observed ×20 | 0 | v6 | 0.894 |
| S1 | 0/20 | 322.392 [322.115–323.402] | 302.257 | 301.067 ms (20/20) | 2 | v6>v6>v4 | 0.957 |
| S2 | 0/20 | 321.986 [321.593–322.708] | 301.851 | 301.120 ms (20/20) | 2 | v6>v6>v4 | 0.887 |
| S3 | 20/0 | 171.109 [170.672–172.360] | 150.975 | not observed ×20 | 0 | v6 | 0.844 |
| S4 | 20/0 | 20.139 [20.124–20.147] | 0.004 | not observed ×20 | 0 | v6 | 0.966 |
| S5 | 20/0 | 20.139 [20.130–20.146] | 0.004 | not observed ×20 | 0 | v6 | 0.939 |
| S6 | 20/0 | 21.317 [20.701–22.179] | 1.182 | not observed ×20 | 0 | v6 | **301.851** |

Every run succeeded with HTTP 200 (280/280) [Client log], and the capture agrees in every run.
- **SYN retransmissions:** there were no kernel SYN retransmissions on any of the 400 attempts in the core dataset [Packet-level (pcap)].
- **Small penalties:** the S4, S5 and curl S6 penalties are well under 1 ms, which is inside the C0 interquartile ranges.
  [Interpretation] They should be read as no measurable penalty, not as small effects.
- **Chromium in S6:** its penalty is larger, 1.182 ms, and its median lies outside the C0 interquartile
  range. The data do not explain it. Section 5.6 gives the same cell over real radios.
- **X1:** not measured. It has no figures.

### 2.2 IPv6 blackhole and +600 ms IPv6 (S1, S2)

[Packet-level (pcap)] Both clients started on IPv6. Neither IPv6 handshake completed before an IPv4
handshake did, so IPv4 won all 80 runs (both clients, S1 and S2).
- **curl:** opened IPv4 a median 200.956 ms after its first IPv6 SYN in both scenarios. Setup took 222.221 ms (S1)
  and 222.188 ms (S2), with one abandoned IPv6 attempt per run.
- **Chromium:** sent a **second IPv6 SYN from a new source port**, a median 250.625 ms (S1) and
  250.69 ms (S2) after the first. It then opened IPv4 at a median 301.067 ms (S1) and 301.12 ms (S2).
  Setup took 322.392 ms and 321.986 ms, with two abandoned IPv6 attempts per run.
- **Late IPv6 replies in S2:** in the S2 pilot captures, the IPv6 SYN-ACKs arrived about one 620 ms RTT after each
  IPv6 SYN. By then IPv4 had already won, and the client answered each with a RST (see the findings note).

[Client log] Chromium's NetLog marks the second IPv6 attempt as a separate socket-pool connect
job with `backup_job: true`, in 20/20 runs in each of S1 and S2. In 20/20 runs the IPv4 attempt
is started by the **original** job's second connector, not by the backup job. The pilot analysis
lined each NetLog entry up with its pcap SYN to within 1 ms, and matched the IPv4 socket's local port.

[Interpretation]
- The second IPv6 SYN is a Chromium backup attempt to the same address, not a TCP retransmission.
  A retransmission would reuse the socket and 4-tuple, and none was seen.
- It explains the extra SYN and the second abandoned attempt. But the data gives no sign that it
  holds back the IPv4 start.
- Chromium's setup in S1 is 100.171 ms longer than curl's, and in S2 99.798 ms longer. That gap
  matches the later IPv4 start (about 301 ms against about 201 ms). It is better described as Chromium
  starting IPv4 later than curl than as overhead from the backup attempt.
- The ~250 ms and ~301 ms values are **observed delays, not documented constants**. They are not
  presented as Chromium's internal timer values.

Against RFC 8305 as a reference design: both clients waited before trying IPv4 instead of starting
both families at once. Neither observed delay is a test of the RFC's 250 ms recommended Connection
Attempt Delay, and none is claimed.

### 2.3 Moderately slower IPv6 (S3, +150 ms)

[Packet-level (pcap)] Both clients connected over IPv6 in all 20 runs. Setup took a median
171.171 ms (curl) and 171.109 ms (Chromium), and neither sent a SYN of the other family. The penalty
was about 150 ms, which matches the added 150 ms of RTT.

[Interpretation] The IPv6 handshake (about 171 ms) completed before the point at which each
client started a further attempt in S1/S2: about 201 ms for curl, and about 250 ms for
Chromium's backup attempt. So no fallback was needed.

### 2.4 Impaired IPv4 (S4 blackhole, S5 +600 ms)

[Packet-level (pcap)] In all 80 S4/S5 runs both clients tried IPv6 first and connected in about one
baseline RTT. **No IPv4 SYN was sent in any run** (0/20 in each cell).

[Client log] Chromium's NetLog shows its resolver ordering IPv6 before IPv4 in 20/20 runs in each of S4 and S5.

[Interpretation] The impaired IPv4 path was never exercised, so S4 and S5 show no effect for
either client. That means the IPv4 impairment wasn't reached in this lab. It does not show that a
broken IPv4 path is harmless in general (see Limitations, L2).

### 2.5 Delayed AAAA answer (S6)

[Packet-level (pcap)] Times are measured from the first `www.hl.test` query.

| | A answer | AAAA answer | First SYN | DNS time min / median / max |
|---|---|---|---|---|
| curl | 0.993 ms (max 1.257) | 302.070 ms (max 302.915) | 302.763 ms (max 303.551) | 301.586 / 302.070 / 302.915 ms |
| Chromium | 0.837 ms (max 1.331) | 301.851 ms (max 304.467) | 302.695 ms (max 305.113) | 300.577 / 301.851 / 304.467 ms |

- **First SYN after the AAAA answer:** in **20/20 runs for each client**, the first SYN went out only after the delayed AAAA answer.
  It was over IPv6 every time, even though the A answer had arrived about 1 ms in.
- **No early IPv4 SYN:** in S6 no client sent an IPv4 SYN within 50 ms of the A answer, which differs
  from the 50 ms Resolution Delay RFC 8305 recommends. In fact neither client sent an IPv4 SYN at any
  point in S6 (0/20 runs each). From `summarise.py`, the first SYN of either family went out
  301.153 / 301.774 / 302.526 ms (min / median / max) after the first A answer for curl, and
  300.794 / 301.785 / 303.782 ms for Chromium.
- **Chromium's HTTPS query:** Chromium also queried the HTTPS record type, which was answered at a median 0.63 ms.
- **Setup time:** TCP setup stayed at baseline, 20.812 ms (curl) and 21.317 ms (Chromium).

[Interpretation] Because the first SYN followed the AAAA answer, the 300 ms delay appears in DNS
time, not in TCP setup time, which starts at the first SYN. S6 must always be reported with both
numbers. The captures show when each packet was sent, not why: they say nothing about how either
client's resolver or connection logic is built, and no claim is made about it. The observation holds
for these two client versions in this lab only.

### 2.6 Baseline repeatability (C0)

[Packet-level (pcap)] A separate, complete curl C0 batch (session `20261026T190919Z`, same code
version) ran about 11 minutes before the matrix, with a median setup of 20.681 ms against the dataset's
20.697 ms. It is reported only as a repeatability check and is not pooled into the baseline.

## 3. Limitations

L1–L10 are about the core dataset unless they name another one. L11–L16 cover the finals additions of
section 5.

**L1. Netem values are nominal; the measured RTT is what we report.**
- **Provisional values:** the configured delays in `src/config/scenarios.yaml` are marked provisional.
- **Measured before each run:** the real RTT was measured before every run, and the run went ahead only if `verify.sh` passed. The measured median RTT is stored in every record.
- **What the dataset measured:** baseline medians were 21.1–21.2 ms per cell (every run between 20.35 and 21.4 ms), S3 IPv6 171.0 ms, and S2 IPv6 and S5 IPv4 621.0 ms. Both blackholes were measured at 100% loss with 0 ICMP errors.
- **Pilots:** these values were validated with 1–3 repetition pilots before the full matrix ran:
  - every scenario, for curl (sessions `20261026T064544Z`, `20261026T074423Z`)
  - every scenario, for Chromium (sessions `20261026T125239Z`, `20261026T181302Z`, `20261026T182411Z`)
  - The pilots ran on earlier, uncommitted code and are not part of the dataset.
- **Timing of the measurement:** the RTT is measured with ICMP before the client runs, not during the TCP exchange.

**L2. The IPv6 preference belongs to this lab's resolver set-up, not a host or universal default.**
- **curl:** curl resolves through glibc. In `hl-client` it sees the lab's own
  `/etc/netns/hl-client/gai.conf`, which contains only comments. With no rules, glibc's built-in
  default policy applies, and that policy prefers IPv6.
- **Chromium:** Chromium did not take its order from `gai.conf`. It used its own built-in DNS client,
  which ordered IPv6 first in 140/140 runs [Client log]. The two clients reached the same order by different routes.
- **The host's own `/etc/gai.conf`:** it prefers IPv4 and was deliberately left untouched. It does not affect
  the measured processes: every client ran inside `hl-client`, where `ip netns exec` mounts the lab
  file over `/etc/gai.conf`.
- **Consequence:** the S4/S5 result (IPv4 never tried) holds only under this IPv6-preferred
  ordering. An IPv4-first policy was not tested.

**L3. Chromium's 250 ms and 301 ms points are observations, not documented values.** They are consistent
across 40 core dataset runs plus 5 pilot runs, and the later TCP campaigns show similar delays (sections
4.3 and 5.6). They come from one Chromium version (156.0.8078.4) in new
headless mode under Playwright, with QUIC, DNS-over-HTTPS and HTTPS-Upgrades disabled. Other
versions, headed mode or default feature settings may behave differently.

**L4. One version of each client and one host, on two kernels.**
- **Clients:** curl 8.5.0 and Chromium 156.0.8078.4 in every dataset.
- **Kernels:** the core dataset ran on 7.0.0-38-generic, and the other ten certified datasets on
  7.0.0-43-generic (section 1.5). L10 and section 5.1 show what that change does to comparisons. No second host
  was used.
- **Protocols:** the five original datasets are plain HTTP on port 80. TLS 1.3 and QUIC have since been
  measured in separate datasets (sections 5.1 and 5.3), QUIC only when forced by a test flag. **SVCB was not
  measured:** the lab's DNS server answers HTTPS-record (type 65) queries with no records.
- **curl's timeout:** curl ran with its default Happy Eyeballs timeout in the core dataset. `he-sweep`
  varies it (section 4.3).

**L5. The conditions are simplified.** The delay scenarios are mobile-inspired latency conditions on veth
links, not carrier measurements. Sections 5.2 and 5.6 repeat the scenarios over simulated and real 802.11
links. In the core dataset (the jitter-loss extension adds IPv6 jitter, partial
loss and one compound control; see [its findings](findings/syn_retransmission_partial_loss.md)):
- fixed symmetric delay with no jitter
- no partial loss: loss is either 0% or 100%
- one family impaired at a time
- DNS on an unimpaired separate link, with only the AAAA answer delayed in S6

**L6. Sample size.** There are 20 runs per client and scenario in the core dataset (5 to 50 per cell in the other certified datasets, and 100 per client in
the uncertified real-radio crossover cells). Medians and interquartile ranges are reported.
No significance tests were run on the core dataset, and its sub-millisecond differences (for example the S4/S5 penalties) are
not interpreted.

**L7. Capture point and resolution.**
- All timings come from one capture inside `hl-client`, with microsecond timestamps.
- There is no server-side capture (except over the real radios, section 5.6), so one-way delays are not measured separately.
- Client-reported values (curl `-w` output, NetLog) are used only where labelled [Client log].

**L8. X1 (compound stress) was not configured or measured.** [PS-028](../PS-028.pdf) asks for six scenarios and does
not mention X1. X1 was an optional extra in our own proposal, to run only if time allowed. It was never
added to `src/config/scenarios.yaml`, and the report gives no figures for it.

**L9. RFC 8305 is a reference only.** The data shows when each client opened each attempt. It does not
test conformance to RFC 8305 or the Happy Eyeballs v3 draft, and none is claimed. The v3 draft is
pinned at revision -04. The current revision is -06, dated 27 November 2026 (section 4.7).

**L10. Cross-kernel comparison of curl S1 ([`variant-control`](datasets/variant-control.md), `src/analysis/variant_control.py`).**
Cross-kernel comparison: curl S1 (variant-control) differed from curl S1 (core dataset) by -0.618 ms in median TCP setup time (221.603 ms, 95% CI 221.214-222.002, n=20, against 222.221 ms, 95% CI 222.099-222.435, n=20; on kernel 7.0.0-43-generic against 7.0.0-38-generic). The intervals do not overlap. The cause is not established by these data. In context (interpretation): the difference is 0.28% of the core median and about 326 times smaller than curl's S1 scenario penalty in the core dataset (201.524 ms), so it does not affect conclusions that rest on differences of that size; it is, however, larger than the sub-millisecond quantities in curl's core results (S4–S6 penalties of 0.001–0.115 ms, C0 and S4–S6 costs of racing of −0.30 to −0.48 ms, median CI widths of 0.137–0.370 ms), whose sensitivity to the kernel change these data cannot rule out. Those ranges are curl's only. Chromium's S4–S6 penalties are 0.004, 0.004 and 1.182 ms, and its C0 and S4–S6 costs of racing −0.99 to +0.17 ms; its S6 penalty is larger than the curl S1 kernel shift. For both clients in C0 and S1, section 5.1 shows the kernel step with a same-kernel control (it also includes the weeks between the campaigns).

**L11. HTTPS (section 5.1).** One server, one lab certificate and one TLS version. The same-kernel control
covers C0 and S1 only, so in S2–S6 the kernel change and TLS are not separated.

**L12. QUIC (section 5.3).** QUIC was forced by a test flag in every run, so normal browsing is untested.
Chromium only, five scenarios, and one server that offers HTTP/3 only. There are no TCP runs with
HappyEyeballsV3 on.

**L13. Simulated 802.11 (section 5.2).** The simulated medium has no loss, contention, retries or airtime,
and DNS does not cross it. It is not evidence about real radios.

**L14. Real Wi-Fi radios (section 5.6).** One access point, one station, one position, one channel and one
session, with both radios in one laptop. DNS does not cross the air, and power save is off. The v2 design
was shaped by the v1 pilot, its win-rate model failed for curl, and the crossover finding is exploratory.
These data are not certified and not counted.

**L15. Adaptive timeout (section 5.4).** Curl only, three conditions and 10 runs per cell, in synthetic
sequences scored offline. No client ran with such a policy. There is no healthy IPv6 path with an RTT
between 50 and 170 ms.

**L16. Real network (section 5.5).** One uncontrolled session on one home network, with no control and no
repeat, and with QUIC disabled. It is not a measurement of the ISP, the sites or the clients in general.
These data are not certified and not counted.

## 4. Related work

### 4.1 Prior work: Sattler et al.

The closest prior work is Sattler et al., "Lazy Eye Inspection: Capturing the State of Happy
Eyeballs Implementations" [R1].

**Their method, as they describe it.**
- A local testbed of two directly connected hosts, with tc-netem delaying IPv6 and DNS.
- The Connection Attempt Delay is inferred from packet captures.
- A public web-based tester as well as the testbed.
- Clients: Firefox, Chrome, Edge, Chromium, curl, wget and Safari, plus recursive resolvers.
- At least 20 repetitions per client, with delays stepped from 0 to 400 ms in 5 ms increments.

**Their published findings, as they state them.**
- curl's Connection Attempt Delay is 200 ms. Chromium-based browsers use 300 ms.
- Neither client implements the Resolution Delay.
- Chromium waits for the A record and relies on the resolver's timeout. A HEv3 feature flag added
  in April 2024 removes that behaviour.
- Both clients try only one IPv6 and one IPv4 address during fallback.

**Their claims stay theirs.** Wherever a statement says what a client implements, for example that it does
not implement the Resolution Delay, it is the authors' conclusion and is attributed to them here.
This report does not adopt claims about client internals. Our own S6 wording (section 2.5) stays at
what the packets show.

### 4.2 Standard terms: CAD and RD

RFC 8305 [R2] defines the two delays that the field's vocabulary is built on:
- **Connection Attempt Delay (CAD), section 5:** the time a client waits after starting one
  connection attempt before starting the next. The RFC recommends 250 ms.
- **Resolution Delay (RD), section 3:** the time a client waits for the AAAA answer when the A answer
  arrives first, before starting with IPv4. The RFC recommends 50 ms.

Our fixed metrics stay as defined in Conventions. They map to these terms as follows. Each of our
quantities is a measured interval between packets. It is not a reading of a client's configured timer.

| RFC 8305 term | Our measurement | Evidence | Section |
|---|---|---|---|
| CAD, when the next attempt uses the other family | Inter-family attempt delay: the second family's first SYN minus the first family's first SYN | Packet-level (pcap) | 2.1, 2.2 |
| CAD, when the next attempt uses the same family | Not one of our metrics. Reported as the gap between Chromium's two IPv6 SYNs | Packet-level (pcap) | 2.2, 4.4 |
| RD | Not one of our metrics. In S6 we report the time from the first A answer to the first SYN, and that SYN's family. DNS time is reported separately | Packet-level (pcap) | 2.5 |
| (no RFC term) | T: the run's first SYN to the first SYN-ACK of its IPv4 attempt. It is the inter-family attempt delay plus the IPv4 handshake | Packet-level (pcap); the decomposition is derived | 4.3 |

### 4.3 The published delays beside our measured delays

Sattler et al. (IMC 2025) report a 300 ms Connection Attempt Delay for Chrome and Chromium ("All
Chromium-based browsers", their section 5.1) and 200 ms for curl (the same section). Our measured
median inter-family attempt delay was 300.3–301.1 ms for Chromium and 200.4–200.9 ms for curl, in every
jitter-loss cell where it was observed [Packet-level (pcap);
[`syn_retransmission_partial_loss.md`](findings/syn_retransmission_partial_loss.md)]. These were measured
in a separate lab with our own client builds (curl 8.5.0, Chromium 156.0.8078.4). It is not a
discovery: they published the values first.

T is given to two decimal places, with the campaign it was measured in, as in the findings docs.

| Client | Published CAD [R1] | Inter-family attempt delay, core S1 / S2 | T, jitter-loss | T, latency-sweep | Outcome flip, latency-sweep (IPv6 RTT) |
|---|---|---|---|---|---|
| curl | 200 ms | 200.956 / 200.956 ms | 221.96 ms (n=40) | 221.84 ms (n=70) | 221–226 ms |
| Chromium | 300 ms | 301.067 / 301.120 ms | 322.47 ms (n=17) | 321.99 ms (n=50) | 321–326 ms |

- **Evidence.** All the times are packet-level medians. The outcome flip comes from which family
  won and uses no packet times. Its edges are verify-ping RTTs and are good to about 1 ms. Sources:
  sections 2.1–2.2,
  [`syn_retransmission_partial_loss.md`](findings/syn_retransmission_partial_loss.md) and
  [`latency_and_he_sweeps.md`](findings/latency_and_he_sweeps.md).
- **The core S1 / S2 column.** These are the medians of the frozen core dataset
  ([`dataset.md`](dataset.md)), as `src/analysis/summarise.py` computes them. `src/analysis/figures.py`
  pins the S1 values in `CORE_FACTS`, and `src/tests/test_figures.py` recomputes them from the run
  records.
- **T against the published values.** T is the attempt delay plus the IPv4 handshake, which takes
  about 21 ms in this lab [Derived]. So T (221.96 and 322.47 ms) does not match the published values.
  The attempt delays in the third column are the ones that compare with the 200 ms they report for
  curl and the 300 ms they report for Chromium-based browsers.

**The he-sweep is the check (curl only).** We ran curl with `--happy-eyeballs-timeout-ms` set to eight
values from 50 to 500 ms, with IPv6 blackholed (he-sweep, 10 runs per cell).
- **Prediction.** It was set before the run: T ≈ configured timeout + IPv4 handshake.
- **Result.** T minus that prediction was +0.69 to +1.99 ms in all eight variants [Derived from
  packet-level medians]. So T minus the handshake tracks the configured timeout in every variant,
  slightly late each time.
- **A step we don't explain.** The residual steps up between 250 and 300 ms, and these data offer
  no explanation for it.
- **Control.** curl@he200 sets curl's documented default [R4]. It sent its IPv4 SYN at 200.833 ms,
  against plain curl's 200.832 ms.
- **Chromium.** It takes no such option, so it has no equivalent check. Its 300 ms is an observed
  delay only (L3).

### 4.4 A refinement: one IPv6 address, two connection attempts

Sattler et al. report that both clients try only one IPv6 and one IPv4 address during fallback. Our
captures add a detail about attempts, not addresses.

[Packet-level (pcap)]
- **Two IPv6 SYNs.** In 40 of 40 Chromium S1 and S2 runs, the capture shows two IPv6 SYNs to the
  same address, 2001:db8:28:6::2, from different source ports.
- **Timing.** The second SYN follows the first by a median 250.625 ms (S1) and 250.69 ms (S2),
  about 250.6 ms.
- **No retransmissions.** No socket sent a second SYN: there were zero same-socket SYN
  retransmissions on any attempt in the core dataset.
- **Then IPv4.** One IPv4 SYN follows at about 301 ms.
- **curl** made one attempt per family.

So Chromium used one IPv6 address and made two connection attempts to it. This refines the
published observation and does not contradict it.
- **Addresses.** The lab's DNS returns one AAAA and one A record, so our data cannot show how many
  addresses either client would try if offered more.
- **Wording.** This is packet-level only. It says nothing about what Chromium implements or
  intends (section 2.2 gives the client-log view).

The 250.6 ms interval sits near the 250 ms default that RFC 8305 section 5 recommends for the
Connection Attempt Delay.

### 4.5 What this work adds

| Addition | What it shows | Source |
|---|---|---|
| Cost of racing against an oracle baseline. Not measured in that work | TCP setup time minus the winning family's pre-run ping RTT, per run [Derived (pcap − lab RTT)]. Where IPv4 won in the latency sweep, the cell medians were 200.76–201.48 ms (curl) and 300.43–302.17 ms (Chromium). Where IPv6 won, they were within ±0.9 ms of zero | [`latency_and_he_sweeps.md`](findings/latency_and_he_sweeps.md) |
| Partial loss and jitter on IPv6, where outcomes become probabilistic | Win fractions with 95% Wilson intervals over 558 runs. A model, P(IPv6 wins) = Φ((T − μ)/σ), has inputs measured independently of the outcomes it predicts. T comes from the no-jitter twin captures, and μ and σ from the verify pings. Its values match all four jitter cells within their Wilson intervals. The model was written up together with the jitter results, so this is not a prediction registered before they existed. Its T values were fixed before the latency sweep ran, and the sweep confirmed them: both fall inside the outcome-flip brackets | [`syn_retransmission_partial_loss.md`](findings/syn_retransmission_partial_loss.md), [`latency_and_he_sweeps.md`](findings/latency_and_he_sweeps.md) |
| curl's timeout varied across eight values, rather than one default inferred | T tracks timeout + IPv4 handshake from 50 to 500 ms (section 4.3) | [`latency_and_he_sweeps.md`](findings/latency_and_he_sweeps.md) |
| A compound control, `Gv6c30`: IPv4 blackholed plus 30% loss each way on IPv6. It is a generated extension, not X1 | Kernel SYN retransmissions become visible [Packet-level (pcap)]. The gaps between same-socket SYNs were about 1 s up to the fifth SYN, with no doubling. [Interpretation] This matches `net.ipv4.tcp_syn_linear_timeouts` = 4 in hl-client | [`syn_retransmission_partial_loss.md`](findings/syn_retransmission_partial_loss.md) |
| Certified datasets | Every analysis reads only the sessions a manifest lists. Each record carries its pcap's SHA-256. `summarise.py` refuses a missing, duplicated or undeclared cell, a cross-check conflict or a failed verify, and nothing is skipped or filled in | [`datasets/README.md`](datasets/README.md), [`dataset.md`](dataset.md) |

### 4.6 Partly answered: Chromium in S6

S6 delays the AAAA answer by 300 ms, and the A answer arrives about 1 ms in.
- **What the packets show.** Chromium 156.0.8078.4 sent no IPv4 SYN at any point in S6 (0/20 runs).
  Its first SYN was IPv6, after the AAAA answer (section 2.5).
- **What the prior work describes.** Sattler et al. describe a HEv3 feature flag, added in
  April 2024, that removes Chromium's wait for the A record.
- **The question.** Is the behaviour behind that flag on by default in the version we ran, and does it
  change S6?

What we can now say, from the QUIC campaign ([`quic.md`](findings/quic.md)):
- **Off by default in this build.** The Chromium 156.0.8078.4 source declares the `HappyEyeballsV3`
  feature as disabled by default [Interpretation, from reading the source]. With the feature turned on,
  every NetLog has `HTTP_STREAM_POOL_*` events. None of the 908 Chromium NetLogs from before that
  campaign has one, the core dataset's included [Client log].
- **Tested on and off, over QUIC only.** With QUIC forced by a test flag, turning the feature on changed S6:
  the first IPv4 Initial left a median 52.2 ms (51.3–52.6 ms) after the A answer, and IPv4 won 20 of 20
  [Packet-level (pcap)]. That is consistent with the 50 ms resolution delay in this build's source
  [Interpretation] (section 5.3).

Still open:
- We have no TCP runs with the feature on, so we cannot compare with the 15 ms that Chromium's developers
  give for TCP (section 5.3).
- S6 delays the AAAA answer, not the A answer, so the wait that Sattler et al. describe was not tested.
- We ran a single Chromium version.

### 4.7 References

- **[R1]** P. Sattler, M. Kirstein, L. Wüstrich, J. Zirngibl and G. Carle, "Lazy Eye Inspection:
  Capturing the State of Happy Eyeballs Implementations", ACM IMC 2025,
  doi:[10.1145/3730567.3732925](https://doi.org/10.1145/3730567.3732925). Preprint
  [arXiv:2412.00263](https://arxiv.org/abs/2412.00263). It is also listed by TUM as
  `sattler2025happyeyeballs`.
- **[R2]** D. Schinazi and T. Pauly, "Happy Eyeballs Version 2: Better Connectivity Using
  Concurrency", [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305), IETF, December 2017.
- **[R3]** T. Pauly, D. Schinazi, N. Jaju and K. Ishibashi, "Happy Eyeballs Version 3: Better
  Connectivity Using Concurrency",
  [draft-ietf-happy-happyeyeballs-v3-04](https://datatracker.ietf.org/doc/draft-ietf-happy-happyeyeballs-v3/04/),
  2026-07-01. It is work in progress and background only.
  - **Pin.** We pinned revision -04 and keep it.
  - **Status, checked on IETF Datatracker on 2026-12-13.** The current revision is
    [-06](https://www.ietf.org/archive/id/draft-ietf-happy-happyeyeballs-v3-06.txt), dated 27 November 2026
    (the Datatracker lists it as 26 November). It is in working group last call [R6]. It is still an
    Internet-Draft of the HAPPY working group, and is not an RFC.
  - **What changed for us.** -04 recommends a Resolution Delay of 50 ms, and -06 recommends 25 ms (both in
    section 4.2). Section 5.3 sets our measurement beside these values.
  - **History.** The document began as the individual draft `draft-pauly-v6ops-happy-eyeballs-v3`
    (last revision -02, 2024), named for v6ops. That was replaced by
    `draft-pauly-happy-happyeyeballs-v3`, and in April 2025 the HAPPY working group adopted it as
    `draft-ietf-happy-happyeyeballs-v3`.
  - **PS-028 condition.** [PS-028](../PS-028.pdf) asks for v3 to be treated as pinned "unless its publication
    status is confirmed at launch". We checked that status on 2026-12-13: v3 is not published as
    an RFC, so the pin stands and v3 remains background only.
- **[R4]** curl's documented Happy Eyeballs default (200 ms):
  [`--happy-eyeballs-timeout-ms`](https://curl.se/docs/manpage.html#--happy-eyeballs-timeout-ms).
- **[R5]** HAPPY working group, draft repository, pull request
  [#148](https://github.com/ietf-wg-happy/draft-happy-eyeballs-v3/pull/148), "Lower recommended Resolution
  Delay from 50ms to 25ms", merged 2026-10-28. Its commit message gives as reasons "Firefox uses 25ms,
  Chromium uses 15ms" and Apple's measurements. Read on 2026-12-13.
- **[R6]** HAPPY working group,
  ["WG Last Call: draft-ietf-happy-happyeyeballs-v3-06 (Ends 2026-12-23)"](https://mailarchive.ietf.org/arch/msg/happy/C_25VITo_4O0aHSIYJrMDc5crdo/),
  2026-12-04.
- **[R7]** HAPPY working group,
  [minutes of the IETF 126 meeting](https://datatracker.ietf.org/doc/minutes-126-happy/), item "Update on
  Google/Chromium Implementation, Including Optimistic DNS". Read on 2026-12-14.

## 5. Finals additions (December 2026)

Everything in this section was added after the core dataset. Each subsection takes its numbers from
the findings file it names, and that file holds the method, the pre-registered expectations and the
full tables. The clients are the same builds as in section 1.3. Times are medians in ms, over 20 runs
per cell unless stated. The run totals are in section 1.5.

### 5.1 HTTPS against plain HTTP

Source: [`https_vs_http.md`](findings/https_vs_http.md). Datasets:
[`https-core`](datasets/https-core.md) (280 runs, TLS 1.3 over TCP, C0 and S1–S6, both clients) and
[`veth-control-43`](datasets/veth-control-43.md) (80 plain-HTTP runs, C0 and S1). Both ran on kernel
7.0.0-43, so the second is the same-kernel control for the first.

- **Winning family:** identical to the core dataset in all 14 cells [Packet-level (pcap)].
- **TCP setup time against the core dataset:** every HTTPS median is lower, by 0.010–0.927 ms
  [Packet-level (pcap)]. All 14 cells are within the pre-registered expectation. This comparison also
  crosses the kernel change, from 7.0.0-38 to 7.0.0-43.
- **TCP setup time against the same-kernel control:** the part left for TLS is −0.116 to +0.163 ms
  [Packet-level (pcap)]:

  | Client | Scenario | Core HTTP (7.0.0-38) | Control HTTP (7.0.0-43) | HTTPS (7.0.0-43) | Kernel step | TLS step |
  |---|---|---|---|---|---|---|
  | curl | C0 | 20.697 | 20.203 | 20.126 | −0.494 | −0.077 |
  | curl | S1 | 222.221 | 221.366 | 221.529 | −0.855 | +0.163 |
  | Chromium | C0 | 20.135 | 20.154 | 20.088 | +0.019 | −0.066 |
  | Chromium | S1 | 322.392 | 321.684 | 321.568 | −0.708 | −0.116 |

- **Time to secure connection** is a separate metric: from the run's first SYN to the client's first
  encrypted record after the ServerHello. We expected TCP setup plus about one RTT, with the excess
  inside [−2, +5] ms. Excess is [Derived (pcap − lab RTT)].
  - **curl:** 4.226–4.832 ms, inside the window in all 7 cells.
  - **Chromium:** 5.924–8.122 ms, **outside the window in all 7 cells**. This is a mismatch, and the
    window was not changed.
  - **Where Chromium's time sits:** 5.0–6.1 ms falls between the server's last handshake byte and
    the client's first encrypted record [Packet-level (pcap)]. Chromium's NetLog logs a certificate
    verification job of 4–8 ms in that interval [Client log]. The capture cannot show what the client
    does there.
- **S6:** as over plain HTTP, no run sent an IPv4 SYN, and the first SYN followed the AAAA answer by
  0.32–1.12 ms [Packet-level (pcap)]. DNS time was 301.919 ms (curl) and 301.318 ms (Chromium), and TCP
  setup time 20.712 and 21.021 ms [Packet-level (pcap)].

S2–S6 have no same-kernel control, so how much of their shift is the kernel is not measured.
Figure: [`fig5_https_vs_http_full`](figures/fig5_https_vs_http_full.svg).

### 5.2 Simulated 802.11

**Label: "Simulated 802.11 (mac80211_hwsim)".** Source: [`wifi_sim.md`](findings/wifi_sim.md). Dataset:
[`wifi-sim`](datasets/wifi-sim.md) (280 plain-HTTP runs, C0 and S1–S6, both clients, kernel 7.0.0-43).
The client reaches the server over two simulated radios, and both families share that one link. No real
radio is involved.

- **Against the pre-registered expectations:** 0 mismatches in 14 cells against the core dataset, and 0
  in the 4 cells that have a same-kernel veth reference (`veth-control-43`).
- **Winning family:** identical counts in all 14 cells [Packet-level (pcap)].
- **Inter-family attempt delay (S1, S2):** −0.035 and −0.072 ms (curl) and −0.116 and −0.048 ms
  (Chromium) from the core dataset [Packet-level (pcap)].
- **TCP setup time:** every cell is within 1 ms of the core dataset. The differences run from −0.631 to
  +0.053 ms [Packet-level (pcap)]. Against the same-kernel control they are +0.034 to +0.710 ms.
- **S6 DNS time:** 301.2 ms (curl) and 301.4 ms (Chromium) [Packet-level (pcap)]. DNS uses the control
  link, not the simulated radio link. TCP setup time was 20.24 and 20.69 ms, so the 300 ms delay again shows
  in DNS time only.

[Interpretation] In this lab, the Linux 802.11 stack and a shared dual-stack link did not change the
race by more than the pre-registered 1 ms. This says nothing about a real radio: the simulation has no
loss, contention, retries or airtime.
Figure: [`fig6_wifi_vs_veth_full`](figures/fig6_wifi_vs_veth_full.svg).

### 5.3 QUIC, with QUIC forced by a test flag

Source: [`quic.md`](findings/quic.md). Datasets: [`quic`](datasets/quic.md) and
[`quic-hev3`](datasets/quic-hev3.md), 100 Chromium runs each (C0, S1, S2, S3, S6). In the first,
Chromium's HappyEyeballsV3 feature is left at its default (off); in the second it is turned on.

**Every result here is with QUIC forced by a test flag** (`--origin-to-force-quic-on`). Normal
browsing, where QUIC is discovered and TCP stays available, is untested.

With QUIC forced by a test flag, the setup metric is `quic_setup_time_ms`: the run's first client
Initial to the client's first 1-RTT packet. The TCP column is `https-core`'s time to secure
connection. The two metrics start alike but end at different points. In the 160 runs with a winner,
the QUIC end point came 2.9–7.8 ms after the client's earliest Handshake packet [Packet-level (pcap)].

| Scenario | Winner, TCP + TLS | Winner, QUIC (off / on) | TCP + TLS, ms | QUIC setup (off / on), ms |
|---|---|---|---|---|
| C0 | IPv6 | IPv6 / IPv6 | 46.615 | 27.193 / 27.572 |
| S1 | IPv4 | none / none | 350.093 | not observed (load failed) |
| S2 | IPv4 | IPv6 / IPv6 | 348.763 | 629.872 / 627.601 |
| S3 | IPv6 | IPv6 / IPv6 | 348.525 | 180.094 / 177.813 |
| S6 | IPv6 | IPv6 / **IPv4** | 48.876 | 29.523 / 27.290 |

All values are [Packet-level (pcap)], 20 of 20 runs agreeing on the winner in every cell.

- **One attempt per load:** with QUIC forced by a test flag, all 200 runs made exactly one connection
  attempt, to one address. No run sent an Initial of the other family or a TCP SYN [Packet-level (pcap)].
- **S1, IPv6 blackhole:** with QUIC forced by a test flag, **no IPv4 attempt was made**. The client
  retransmitted at about 0.3, 0.9 and 2.1 s and closed at about 4.0 s [Packet-level (pcap)]. 0 of 40
  loads succeeded, each with `net::ERR_QUIC_PROTOCOL_ERROR` [Client log]. Normal browsing is untested.
- **S6, HappyEyeballsV3 off:** with QUIC forced by a test flag, the only Initial was IPv6,
  1.338–2.421 ms after the AAAA answer. DNS time was 301.692 ms and QUIC setup 29.523 ms
  [Packet-level (pcap)].
- **S6, HappyEyeballsV3 on:** with QUIC forced by a test flag, the first IPv4 Initial left a median
  **52.2 ms** (51.3–52.6 ms) after the A answer, and IPv4 won 20 of 20 [Packet-level (pcap)]. The AAAA answer arrived only after
  the browser had exited, so DNS time is not meaningful in this cell.

**Resolution Delay.** With QUIC forced by a test flag and HappyEyeballsV3 on, the first IPv4 Initial left a
median 52.2 ms (51.3–52.6 ms) after the A answer [Packet-level (pcap)]. This build's source has a 50 ms
resolution delay: `net/dns/dns_task_results_manager.cc:80-84`, where the constant `kResolutionDelay` is
`base::Milliseconds(50)`. The file and lines are recorded in [`quic.md`](findings/quic.md), under "Hypothesis
B: a reading of the Chromium source". The measurement is consistent with that value [Interpretation]. Packets
alone do not show which timer fired.

Chromium's published figure of 15 ms is for TCP. The IETF 126 HAPPY minutes record, in the update on the
Chromium implementation, "TCP: incremental resolution fully implemented and near shipping; 15ms resolution
delay when a AAAA response is outstanding" [R7], and the commit message of draft PR #148 says "Chromium uses
15ms" [R5]. Our runs are forced QUIC with HappyEyeballsV3 on, and we have no TCP runs with HappyEyeballsV3 on.
So the two figures are not directly comparable: the path is different, and the build or configuration may be
too.

| Resolution Delay | Value | What it is |
|---|---|---|
| RFC 8305 section 3 [R2]; HEv3 draft -04, section 4.2 [R3] | 50 ms | Recommended value |
| HEv3 draft -06, section 4.2 [R3] | 25 ms | Recommended value |
| Source of the build we ran, `kResolutionDelay` | 50 ms | Source reading [Interpretation] |
| IETF 126 HAPPY minutes [R7]; draft PR #148 commit message [R5] | 15 ms | Chromium's TCP figure, as stated there; not measured here |
| Our measurement, QUIC forced by a test flag, HappyEyeballsV3 on | 52.2 ms | A answer to first IPv4 Initial [Packet-level (pcap)] |

**Against the pre-registered hypotheses.** One set extrapolated from the TCP results; it missed in S1
and S2 for both settings and in S6 with HappyEyeballsV3 on. The other came from reading the source. It
matched every cell but S1, where two items of its description of the failed load missed. They are
listed in the findings file.
Figure: [`fig7_quic_vs_tcp_full`](figures/fig7_quic_vs_tcp_full.svg).

### 5.4 Adaptive timeout: an offline evaluation

Source: [`adaptive_timeout.md`](findings/adaptive_timeout.md); design and expectations:
[`adaptive_timeout_preregistration.md`](findings/adaptive_timeout_preregistration.md), committed before
any scoring code existed. This is an **evaluation** of history-based Connection Attempt Delays for
curl, not a new mechanism. RFC 8305 and the HEv3 draft already allow history to influence the delay.
No new measurement was made: 240 `he-sweep` runs (C0, S1 and S3 at eight timeouts, 10 runs per cell)
were composed into synthetic sequences of 60 connections, 1,000 sequences per family.

Mean TCP setup time per connection, ms [Derived (pcap − lab RTT)]:

| Sequence family | Fixed 200 (curl's default) | trivial | adaptive | adaptive-rtt | Fixed 100 | Oracle |
|---|---|---|---|---|---|---|
| A: C0 → S1 → C0 | 88.0 | 56.3 | 59.6 | 57.7 | 54.4 | 21.0 |
| B: C0 → S3 → C0 | 71.0 | 71.0 | 71.0 | 66.6 | 54.4 | 71.0 |
| C: S1 → S3 → C0 | 138.0 | 90.0 | 100.7 | 107.2 | 88.2 | 71.0 |
| D: random, mean dwell 10 | 125.8 | 92.6 | 100.4 | 97.6 | 81.1 | 65.8 |
| E: random, mean dwell 3 | 133.4 | 102.5 | 108.7 | 110.7 | 85.5 | 68.7 |

- **Against curl's default of 200 ms:** the three history-based policies cut the mean by 23–48 ms in
  families A, C, D and E [Derived (pcap − lab RTT)].
- **Against a fixed 100 ms:** none of them beats it on mean time [Derived (pcap − lab RTT)].
- **Frontier test (pre-registered):** adaptive-rtt is above the frontier of fixed timeouts of 100 ms or
  more only in D, by 1.52 ms (1–2 %) [Derived (pcap − lab RTT)]. It is on the frontier in B and behind it
  in C and E. D was the one miss against the registered expectations, which said "on or behind".
- **What history buys here** is IPv6 share, not speed [Interpretation]. Fixed 100 ms moves every S3
  connection to IPv4. The history-based policies keep some or all of them on IPv6, except trivial in C,
  which keeps none.
- **The missing case:** the lab has no healthy IPv6 path with an RTT between 50 and 170 ms. That is
  where a computed wait would matter most [Interpretation].

Figure: [`fig6_adaptive_timeout_full`](figures/fig6_adaptive_timeout_full.svg).

### 5.5 A real network, uncontrolled

**Label: "Real network, uncontrolled".** Sources: the design and pre-registered expectation in
[`findings/realnet.md`](findings/realnet.md), the results in [`datasets/realnet.md`](datasets/realnet.md).
One session on 2026-12-09 (UTC) ran 100 client runs over HTTPS from a home Wi-Fi network to five public
sites, plus 100 reference probes, on kernel 7.0.0-44. Chromium ran with QUIC disabled. These data are
**never certified and never counted** in any total.

- **First SYN and winner:** IPv6 in all 100 client runs [Packet-level (pcap)].
- **Pre-registered expectation: held.** The median IPv6 − IPv4 SYN-to-SYN-ACK difference was −13.80 to
  +2.10 ms across the five sites [Packet-level (pcap)]. The limit was half of the roughly 200 ms (curl)
  and 300 ms (Chromium) seen in the lab.
- **curl at happy-eyeballs.net:** in 8 of 10 runs an IPv4 SYN followed the IPv6 SYN after
  200.42–202.01 ms (median 200.94 ms), and IPv6 still completed first [Packet-level (pcap)]. The delay
  is of the same size as curl's 200.956 ms in the lab's S1 and S2 [Interpretation].
- **Chromium at happy-eyeballs.net:** no IPv4 SYN in any of 10 runs. In the two runs where the IPv6
  SYN-ACK took more than 250 ms, a second IPv6 connection started at 251.7 and 253.0 ms
  [Packet-level (pcap)].

There is no control and no repeat: the path, the load and the ISP's behaviour are unknown, and another
session may differ.

### 5.6 Real Wi-Fi radios

**Label: "Real 802.11 radios (isolated lab BSS)".** Two real radios in one laptop, on a BSS that only
the lab uses, with plain HTTP on kernel 7.0.0-43. These data are **never certified and never counted** in
any total.

**First design (v1): stopped at the pilot.** Source: [`wifi_real.md`](findings/wifi_real.md).
- **Link drift:** the same ping test gave medians 1.0–2.1 ms apart between rounds [Client log].
- **The check could not hold:** v1 verified each session against one fixed RTT, within about 2 ms. A
  link that drifts this much cannot meet that reliably [Interpretation].
- **Diagnostic outcome (d):** a diagnostic pilot with a decision rule fixed beforehand met none of its
  three candidate causes, so the pilot was reported as the result and no campaign ran.
- **v1's prediction was never tested, except M1,** the veth machine check before the radios moved. M1
  held, with 0 mismatches in 4 cells ([`machine-check-43`](datasets/machine-check-43.md)).

**Second design (v2): the campaign, shaped by the v1 pilot.** Source:
[`wifi_real_v2.md`](findings/wifi_real_v2.md). Its checks, its run order and its predicted numbers were
shaped by the v1 pilot, so it is not an independent test of v1's ideas. Its prediction was frozen before
any v2 data. On 2026-12-13 it ran **480 runs**, none invalid and none repeated:
[`wifi-real-v2`](datasets/wifi-real-v2.md) (280: 20 shuffled blocks of C0 and S1–S6 for both clients) and
[`wifi-real-v2-crossover`](datasets/wifi-real-v2-crossover.md) (200: 100 per client close to its
crossover).

**20 of 24 predictions held.** Among those that held [Packet-level (pcap)]:
- **Winners:** 0 of 280 runs differ from the predicted winner, which is the core dataset's winner in
  every cell.
- **Inter-family attempt delay:** curl 200.87 ms (S1) and 200.97 ms (S2); Chromium 301.01 and 301.19 ms.
- **TCP setup time:** 0.95–3.21 ms above `wifi-sim` in all 14 cells.
- **Scenario penalties:** 0 of 12 differ from `wifi-sim` under the pre-registered 3 ms rule.

**The four that failed** [Packet-level (pcap)]:

| Item | Predicted | Measured |
|---|---|---|
| X1, curl near its crossover | IPv6 wins 0.76 of runs | IPv6 won **100 of 100** |
| X2, mixed winners near the crossover | both clients | only Chromium (75 to 25); curl was not mixed |
| T6, spread of TCP setup time | IQR of at least 1.0 ms in 12 of 14 cells | 10 of 14 cells |
| L4, server-side handshake time | 20.0–21.3 ms in 12 cells | 11 of 12; curl S2 was 21.36 ms |

X1 held for Chromium (75 of 100 against 0.78). That does not support the model behind it, because the
same model failed for curl.

**Exploratory, found after seeing the data.** Nothing here was predicted or changes a verdict.
- **Return leg:** in the 200 crossover runs, the SYN-ACK that left the access point first also reached
  the client first, every time [Packet-level (pcap)].
- **IPv6's SYN-ACK left first in 165 runs:** IPv6 won all 165 [Packet-level (pcap)].
- **IPv4's left first in 35 near-ties,** by at most 0.43 ms. IPv6 won all 10 of curl's, and IPv4 won all
  25 of Chromium's [Packet-level (pcap)]. The captures do not show why, and we claim no reason.
- **Limit:** this covers the return leg only. With equal uplink times, the other family's SYN-ACK would
  have left first in 17 of the 200 runs [Interpretation]. So the radio as a whole cannot be said to have
  had no part in the order.

**Unexplained: Chromium in S6.** Its penalty was +2.2 ms (95 % CI 1.2 to 3.5) [Packet-level (pcap)]. That
is inside the predicted range, but the interval excludes zero. The delayed AAAA answer is not in it,
because TCP setup time excludes DNS. In S6, DNS time was 301.88 ms (curl) and 301.80 ms (Chromium), and TCP
setup time 22.52 and 23.31 ms [Packet-level (pcap)].

**Timing accuracy.** The timing of the client's own decisions (inter-family attempt delay, DNS and
resolution-delay timings) is unaffected by radio jitter: those intervals are read in the client's own
capture and cross no radio link. Anything that includes a radio round trip (TCP setup time, penalties,
the winner near the crossover) carries the radio's time: typically 1–4.5 ms per round trip (99th percentile
≤ 4.40 ms; highest single ping 9.24 ms) in the v1 pilot's pings without added delay [Client log].

### 5.7 Integration: the `happylab` probe

Source: [`integration.md`](integration.md). `scripts/happylab` packages the lab as one command that
another measurement system can ingest.
- **Output:** JSON Lines, one object per run, in the format `happylab-probe/1`
  ([schema](../schemas/happylab-probe-1.schema.json), JSON Schema draft 2020-12). Every measured value
  carries its evidence tag.
- **Replay:** `happylab replay` needs no lab and no sudo. It checks a capture's SHA-256, parses the
  capture again and compares the result with the run record. It accepts runs of the five original
  datasets only, and refuses HTTPS, QUIC, simulated and real Wi-Fi, real-network and later records.
- **Live:** `happylab run` performs one demo run on the lab host and prints it in the same format. Demo
  runs never enter a dataset.
- **Container:** an optional Docker image does replay only. It replayed the three committed examples
  byte for byte identical to the host. It has no live mode, because the lab needs the host kernel.

A probe object never certifies a run: `certified` is always `false`.

### 5.8 Upstream

The Chromium issue is **filed** (14 December 2026). The post to the HAPPY list is drafted and **has not been
sent**. It is to go out during the working group last call (WGLC) of HEv3 draft -06, which ends on 23 December
2026 [R6].

| Text | Subject | Link |
|---|---|---|
| [Chromium issue](upstream/chromium_issue_quic_s1_no_fallback.md) | With QUIC forced by a test flag, S1 makes no IPv4 attempt. It asks whether that is intended | [Issue 596546635](https://issues.chromium.org/issues/596546635), filed 14 December 2026 |
| [Post to the HAPPY list](upstream/ietf_happy_list_message.md) | The lab's measurements, with the Resolution Delay and Connection Attempt Delay results first | [HAPPY post link] |

## 6. Reproducing the figures

```
scripts/test.sh                                   # the full test suite, including parser and metric checks
.venv/bin/python src/analysis/summarise.py        # section 2 tables + interpretation, writes data/generated/summary/
.venv/bin/python src/analysis/dashboard.py        # the same data as an offline Plotly dashboard
```

These commands cover the core dataset. Each findings file named in section 5 lists its own.

The captures (`captures/`) and run records (`data/generated/`) are not in Git, so the commands
above need the lab machine's data. Each record carries its pcap's SHA-256. Each Chromium record carries
its NetLog path and connect-job entries.
