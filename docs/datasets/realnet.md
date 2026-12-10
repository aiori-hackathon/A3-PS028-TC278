---
title: A2 real-network observation (uncontrolled)
label: Real network, uncontrolled
certified: false
description: curl and Chromium over HTTPS on a home Wi-Fi network, five public targets, 10 runs per client per target plus forced-family reference probes
---
# A2 real-network observation (uncontrolled)

**Label: "Real network, uncontrolled".** This is not a lab dataset and it is never certified like one.
- **Header:** `summarise.load_manifest` deliberately refuses it, and `test_realnet.py` checks that it
  does.
- **Kept out of:** every lab summary, figure, dashboard, web page and the deck. It is never counted in
  any total, Step 7 included.
- **Its own summary:** `data/realnet/summary.md` and `summary.json`, written by
  `src/analysis/realnet.py summary`.
- **Design:** the design and the pre-registered expectation are in
  [`docs/findings/realnet.md`](../findings/realnet.md). That file was committed and pushed in
  `15d2f59` before the session ran. Its design and pre-registration have not been changed since;
  a "Changed after the run" section was added at its end on 2026-12-10.

## Session

| # | Session | Runs | Note |
|---|---|---|---|
| 1 | `realnet-20261209T184026Z` | 100 client runs, 100 reference probes | the only A2 session |

- **When:** 2026-12-09, 18:40:27–18:57:02 UTC (16.6 min), which is 2026-12-10, 00:10–00:27 IST
  (local time, after midnight). Each record has its own start and end times in UTC and IST.
- **Where:** the host root namespace, home Wi-Fi (Airtel), interface `wlp1s0`, kernel 7.0.0-44-generic.
  The run was wrapped in `systemd-inhibit --what=sleep:idle:handle-lid-switch`.
- **Code:**
  - Run at `15d2f59` with a clean tree; every record has `code_version: 15d2f59`.
  - Records rebuilt from the saved artefacts at `320ea18` (`analysis_code_version`). That commit
    fixed one Client-log field, `client_log.resolver.https_record_data`: Chromium logs HTTPS-record
    results as type `metadata`, and the first parse read only `data`. Nothing else changed.
- **Clients:**
  - curl 8.5.0 (OpenSSL 3.0.13), system CA store.
  - Chromium 156.0.8078.4 through Playwright 1.64.1, with the lab's launch settings (`--disable-quic`,
    `DnsOverHttps` and `HttpsUpgrades` disabled) and a fresh browser and profile per run.
  - Each run's Chromium report (Client log, kept in the gitignored run logs) gave 156.0.8078.4,
    Playwright 1.64.1 and `launch_check: ok` in all 50 runs. The records built at `320ea18` do not
    carry the browser version field; the runner adds it from the next session on.
- **Targets:** happy-eyeballs.net, www.google.com, www.wikipedia.org, www.cloudflare.com and
  www.facebook.com.
- **Order:** round-robin, 10 rounds (`realnet.schedule`).
- **Reference probes:** one `curl -4` and one `curl -6` per target per round, labelled `reference`
  and kept out of the client figures.

### gai.conf
- **The host's file:** `/etc/gai.conf` has one active line, `precedence ::ffff:0:0/96 100`, which
  ranks IPv4 first. It was never edited.
- **The run-local file:** every client run and probe ran in a private mount namespace with an empty
  run-local `gai.conf` bind-mounted over `/etc/gai.conf`, so glibc's RFC 6724 defaults applied. Each
  record says which file it used (`environment.gai_conf`).
- **The check:** in all 200 items, the runner's `getent ahosts` from inside that namespace listed
  IPv6 first (Client log).
- **Chromium:** in all 50 Chromium runs the NetLog shows only Chromium's built-in DNS task resolving
  the target, with no system-resolver task. Its DNS task listed IPv6 first in all 50 (Client log).
- **What this means:** the run-local gai.conf applies to curl only (client runs and reference
  probes). Chromium used its built-in DNS, so its IPv6-first order is its own, not the effect of the
  run-local gai.conf.

### QUIC
- **Setting:** these runs show the TCP race only, because Chromium ran with `--disable-quic`.
- **Not measured:** four of the five targets publish an HTTPS DNS record offering h3. With its
  default settings, Chromium would likely use h3 for some connections to those four [Interpretation].
- **NetLog:** Chromium's NetLog logged HTTPS-record data for the target in some runs only: Google
  10/10, Facebook 8/10, happy-eyeballs.net 7/10, Cloudflare 4/10, Wikipedia 0/10 (Client log).
  Wikipedia publishes no such record. Why the count varies for the same name is not known.

### Capture: the A2-only exception
- **What ran:** `tcpdump -i wlp1s0 -p --immediate-mode`, read-only, the A2-only exception in
  `CLAUDE.md`. The filter was TCP or UDP port 443 of the target's addresses only.
- **Completeness:** all 200 captures are complete. There were no kernel drops, and no client
  connected to an address outside its filter.
- **Deletion:** the 200 pcaps were deleted on 2026-12-10 with `realnet_run.py purge`, each checked
  first against the sha256 in its record (`capture.pcap_sha256`, `pcap_deleted: true`).
- **Kept locally only:** client logs and NetLogs, in `data/generated/realnet/` (gitignored).
- **Privacy:** records hold no source address. Before each record was written, it was checked
  against the host's addresses, its IPv6 /64 prefix and its MAC address.

## Checks
- **Records:** all 200 pass `realnet.validate`.
- **Success:** 200/200 have a winner whose ClientHello names the target, and the client reported
  success.
- **Cross-checks:** all 200 `agree` (the client's connected address is the winning attempt's).
- **Connections set aside by server name:** 20, all `ot.www.cloudflare.com`. That host shares
  www.cloudflare.com's addresses; there were 20 over the 10 Chromium runs to that target.

## What was observed

All of this is Packet-level (pcap) unless it is tagged otherwise. Medians and ranges per target are
in `data/realnet/summary.md`.

### The first SYN and the winner
- In all 100 client runs the first SYN was IPv6 and IPv6 completed the winning handshake.

### happy-eyeballs.net with curl
- **Runs with an IPv4 attempt (8 of 10):** an IPv4 SYN followed the IPv6 SYN after 200.42–202.01 ms
  (inter-family attempt delay, median 200.94 ms). In each of these 8 runs no IPv6 SYN-ACK had
  arrived by then.
  - The IPv6 SYN-ACK then arrived at 203.5–208.4 ms, first, so IPv6 won and the IPv4 attempt was
    abandoned.
  - The IPv4 SYN-ACKs came 172–277 ms after their SYN.
- **Runs without one (2 of 10):** the IPv6 SYN-ACK arrived at 159.8 ms and 189.0 ms, and no IPv4 SYN
  appeared.
- **Comparison:** this delay is of the same size as curl's inter-family attempt delay in the core lab
  scenarios S1 and S2 (200.956 ms) [Interpretation].

### happy-eyeballs.net with Chromium
- **No IPv4 attempt:** no IPv4 SYN in any run. The IPv6 SYN-ACK came 164.1–257.9 ms after the SYN.
- **Second IPv6 connection:** in the two runs where it came after 250 ms (255.2 and 257.9 ms), a
  second IPv6 connection to the same address started at 251.7 and 253.0 ms and was abandoned.
  Chromium's NetLog marks each of these as a backup connect job (Client log).

### Variation on the real paths
- **www.wikipedia.org:** curl and Chromium reached the same IPv6 address.
  - curl's TCP setup times were 55.8–151.3 ms (median 124.16).
  - Chromium's were 41.4–212.5 ms (median 46.87), 7 of 10 between 41 and 59 ms.
  - Cause not known.
- **Reference probes:** single rounds varied widely. The largest IPv6 − IPv4 pair was −203.65 ms:
  happy-eyeballs.net, round 4, where the IPv4 SYN-ACK came after 397.4 ms.

### UDP/443
- **What appeared:** 2 packets in the whole session, both in one Chromium run (www.google.com,
  round 7). One IPv4 and one IPv6 packet arrived from the target's addresses, 308 bytes each.
- **What did not:** no UDP/443 packet left the host in that capture.
- **Attribution:** their first byte has the long-header bit set, which is consistent with QUIC
  [Interpretation]. They are not attributed to the run's Chromium, which had `--disable-quic`, or to
  any other process.

## The pre-registered expectation [Interpretation]

> On every target, the median IPv6 − IPv4 SYN-to-SYN-ACK difference (reference probes, paired by
> round) stays below half of ~200 ms (curl), and so below half of ~300 ms (Chromium).

- **Result: held.** The medians were −13.80 to +2.10 ms across the five targets.
- **Absolute RTTs, as anticipated in the design:**
  - happy-eyeballs.net's median IPv6 SYN-to-SYN-ACK was 246.15 ms, above curl's lab T (221.96 ms)
    and below Chromium's (322.47 ms).
  - The other four targets were 8.65–97.09 ms.
- **The race at happy-eyeballs.net:** an IPv4 attempt appeared in curl runs on that target (above),
  and IPv6 still completed first every time, because its IPv4 path was as slow (median 251.13 ms).

## Unknowns (no control and no repeatability)

- **Path:** beyond the home router (the IPv4 path through the ISP's NAT and the IPv6 path), and
  any change in it during the session.
- **Load:** on the Wi-Fi and the ISP network.
- **ISP behaviour:** shaping, carrier-grade NAT, middleboxes.
- **Time of day:** one session, after midnight local time.
- **CDN choice.**
- **Caches:** the systemd-resolved cache and the kernel's per-destination TCP metrics.
- **The source of the 2 UDP/443 packets.**
- **Repeatability:** none. Another session, day or network may differ.

Nothing here states what curl or Chromium implement, decide or intend.

## Changed after the run (2026-12-10)

None of these changes any pre-registered result. The expectation is evaluated from the reference
probes' SYN-to-SYN-ACK times (Packet-level (pcap)), and none of the three touches packet parsing or
the summary's comparison.

| Change | Commit | What it changes | Pre-registered result changed? |
|---|---|---|---|
| NetLog HTTPS-record check reads type `metadata` as well as `data` | `320ea18` | One Client-log field, `client_log.resolver.https_record_data`. All 200 records were rebuilt from the saved artefacts before the pcaps were deleted. The code diff from `15d2f59` touches only that check and the new `analysis_code_version` stamp. | No |
| Chromium records carry `browser_version` and `playwright_version` | `97c8544` | Future sessions only. This session's records lack the fields; the saved client logs give 156.0.8078.4 and 1.64.1 in all 50 runs (above). | No |
| realnet excluded from manifest rebuilds (`summary_fingerprint.NOT_LAB_DATASETS`); `data/realnet/` fingerprinted | `97c8544` | `make demo-isolation-check` no longer tries to rebuild this manifest as a lab dataset (which summarise refuses). No record or summary changes. | No |
