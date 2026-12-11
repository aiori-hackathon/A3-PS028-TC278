# A2: real-network observation (design and pre-registration)

**Label: "Real network, uncontrolled".** This is a small observation on a real home network. It is
deliberately uncontrolled, it is not a lab measurement, and it is never certified like lab data. It
is kept out of every lab dataset, summary, figure, web page and the deck total (Step 7 included).
This document was committed and pushed before any A2 run. The manifest, `docs/datasets/realnet.md`,
is added only after the session has run and been checked.

## Set-up

- **Network:** home Wi-Fi (Airtel), interface `wlp1s0`, with a global IPv6 address. The host's own
  addresses, the network's name and the access point are never recorded in a committed file.
- **Clients:** the lab's curl 8.5.0, and Chromium 156.0.8078.4 (Chrome for Testing) driven by
  Playwright 1.64.1, over HTTPS, started as the user with `env=child_env()`.
- **Where they run:** the host root namespace, with the system resolver (`/etc/resolv.conf`, which
  points to the systemd-resolved stub). There is no netem, no `hl-*` namespace and no lab DNS.
- **curl:** the lab's settings (`-q` first, `--noproxy '*'`, `--max-time 10`), plus `-v` for the
  client log. It uses the system CA store and never `-k`.
- **Chromium:** the lab's launch settings, unchanged: `--disable-quic`, `DnsOverHttps` and
  `HttpsUpgrades` disabled, and a fresh browser and profile per run (so no cached Alt-Svc). No trust
  home is set, so certificates are verified against the browser's normal roots. There are no
  forced-QUIC flags.
  - **QUIC:** with `--disable-quic` these runs show the TCP race only. Four of the five targets
    publish an HTTPS DNS record offering h3 (pre-check below). With its defaults, Chromium would
    likely use h3 for some connections to those four [Interpretation]. That is not measured here.
  - **UDP/443:** packets to or from a target are counted in every run and reported whatever the count.

### gai.conf

- **The host's setting:** `/etc/gai.conf` has one active line, `precedence ::ffff:0:0/96 100`, which
  ranks IPv4 first. On 2026-12-09, `getent ahosts` in the host namespace listed every A record before
  every AAAA record for all six candidate names.
- **What the runs use:** every client run and reference probe runs in its own private mount
  namespace (`unshare --mount --propagation private`). Inside it, an empty run-local file
  (`data/generated/realnet/gai.conf`) is bind-mounted over `/etc/gai.conf`, then the client is started
  as the user with `runuser`. getaddrinfo in that process therefore uses glibc's RFC 6724 defaults.
  The host file is never edited.
- **Checks:**
  - Preflight checks that `getent ahosts` inside such a namespace lists an AAAA record first for
    every target.
  - The session refuses to start unless the same check passes again.
  - Every run records the `getent ahosts` order from its own namespace, taken just before the
    client starts.
- **Chromium:** whether this sorting applies to Chromium at all is read from its NetLog, never
  assumed. Each record states which resolver tasks the NetLog shows for the target (the built-in DNS
  task, `HOST_RESOLVER_DNS_TASK`, or the system-resolver task, `HOST_RESOLVER_SYSTEM_TASK`) and
  whether each succeeded.

### Capture: an A2-only exception

- **What it is:** an A2-only, read-only exception to the lab rule "never touch the host's Wi-Fi
  interface".
- **The capture:** `tcpdump -i wlp1s0 -p --immediate-mode`. `-p` keeps the interface out of
  promiscuous mode. The filter is TCP or UDP port 443 to or from the target's addresses only. Those
  are the addresses from `getent ahosts` just before the run, plus every address seen for that
  target earlier in the session.
- **Nothing else changes:** no route, address, qdisc, firewall rule or interface setting.
- **A run outside the filter:** if the client log names a connected address that is not in the
  filter, the run is marked `capture.complete: false`. It is kept and reported, never silently re-run.

## Targets (pre-check of 2026-12-09, before any run)

- **How:** the system resolver for A and AAAA, then one `curl -4` and one `curl -6` HTTPS request
  per name. This is Client log, one request each, no capture. The connect times include the lookup
  and are not RTTs.

| Target | A / AAAA | `curl -4` | `curl -6` | HTTPS record |
|---|---|---|---|---|
| happy-eyeballs.net (cited in PS-028) | 1 / 1 | 200, connect 0.27 s | 200, 0.20 s | h2, h3 |
| www.google.com | 8 / 8 | 200, 0.015 s | 200, 0.012 s | h2, h3 |
| www.wikipedia.org | 1 / 1 | 200, 0.11 s | 200, 0.04 s | none |
| www.cloudflare.com | 2 / 2 | 200, 0.008 s | 200, 0.006 s | h3, h2, address hints |
| www.facebook.com | 1 / 1 | 200, 0.013 s | 200, 0.016 s | h2, h3 |

www.youtube.com also passed and was dropped: it uses the same Google address ranges as www.google.com.

## Session

- **Size:** 10 rounds, round-robin (`realnet.schedule`).
  - Every round visits all five targets; the starting target moves on by one each round.
  - Per target: one curl run, one Chromium run, then the two reference probes (`curl -4`, `curl -6`).
  - Even rounds reverse the order of the clients and of the probes.
  - In total: 100 client runs (10 per client per target) and 100 reference probes.
- **Pacing:** 3 s between items, one capture per item.
- **Run under** `systemd-inhibit --what=sleep:idle:handle-lid-switch`, so the host cannot suspend
  mid-session.
- **Time:** each record has its start and end in UTC and in local time (IST).
- **Reference probes:** labelled `reference` and kept out of the client figures. In a healthy client
  run usually only one family is attempted, so the other family's RTT is "not observed". The probes
  give both families' SYN-to-SYN-ACK RTT in every round.

## What each record holds

Format: `data/realnet/runs/<session>/<run_id>.json`, schema `realnet-0.1` (`src/analysis/realnet.py`).

- **Packet-level (pcap):**
  - the winning family and success or failure
  - TCP setup time
  - the inter-family attempt delay ("not observed" if only one family was attempted)
  - the first SYN time and SYN-to-SYN-ACK RTT per family
  - each attempt's result (won, failed, abandoned, no reply) and SYN count
  - connections set aside, and later connections
  - UDP/443 packets per family
- **Client log:**
  - curl's `-w` fields and the addresses its `-v` output lists per family, tried and connected
  - Chromium's report, connect jobs and NetLog resolver tasks, with the address order from the
    built-in DNS task where there is one
  - the runner's `getent ahosts` order
  - A cross-check marks whether the client's connected address is the winning attempt's.
- **DNS:** lookups go through the systemd-resolved stub and its cache, so no DNS time is measured.

**Which connection belongs to the run:**
- **Set aside:** an attempt whose TLS ClientHello names a different server. Chromium's background
  connections can share Google's addresses.
- **Winner:** the earliest completed handshake whose ClientHello names the target.
- **Race:** every remaining attempt whose first SYN came before the winner's handshake completed.
  Later connections (subresources) are counted but not raced.
- The fixed metric definitions are unchanged: TCP setup time is the first SYN of the race to the
  ACK completing the winning handshake.

## Pre-registered expectation (Interpretation, written before any A2 data)

- **The lab values:**
  - The lab crossovers are T = 221.96 ms (curl) and 322.47 ms (Chromium), from the jitter-loss
    campaign.
  - T is the attempt delay plus the lab's IPv4 handshake, about 21 ms (`docs/report.md`).
  - The real-network quantity to compare is therefore the IPv6 − IPv4 RTT difference, against about
    200 ms (curl) and about 300 ms (Chromium).
- **The expectation:** on every target, the median IPv6 − IPv4 SYN-to-SYN-ACK difference (reference
  probes, paired by round) stays far below about 200 ms, and so below about 300 ms too.
  - **"Far below"** means below half: under 100 ms against curl's ~200 ms, and under 150 ms against
    Chromium's ~300 ms.
  - **Absolute IPv6 RTTs** are reported against 221.96 / 322.47 ms but are not expected to stay
    below them for distant targets. happy-eyeballs.net's pre-check connect times were already about
    0.2 s.
  - **Lab crossovers** were measured with IPv6 attempted first. They say nothing about runs in which
    IPv4 was attempted first.

`realnet.summarise` evaluates exactly this and reports "held" or "did not hold". The expectation is
not changed after the data exist.

## Unknowns (no control and no repeatability)

- **Path:** the route beyond the home router: the IPv4 path through the ISP's NAT and the IPv6 path.
- **Load:** on the home Wi-Fi (radio channel, other devices) and on the ISP network.
- **ISP behaviour:** shaping, carrier-grade NAT, middleboxes.
- **Time of day:** recorded, but one session cannot separate it from anything else.
- **CDN choice:** may differ between runs and between families.
- **Caches:** the state of the systemd-resolved cache, and of the kernel's per-destination TCP metrics.
- **Chromium's resolver path,** and whether the HTTPS records would lead to QUIC with default settings.
- **Repeatability:** none. Another session, another day or another network may differ.

Nothing here states what curl or Chromium implement, decide or intend.

## Retention and privacy

- **Committed:** only the parsed records (`data/realnet/runs/`) and the summary
  (`data/realnet/summary.json`, `summary.md`).
- **Never committed:** raw pcaps, client logs and NetLogs stay in `data/generated/realnet/`, which
  is gitignored.
- **Deleting the pcaps:** after the records are checked, `realnet_run.py purge` deletes each pcap,
  having first checked it against the sha256 in its record.
- **What a record holds:** no source addresses. Before a record is written, its text is checked for
  the host's addresses, its IPv6 /64 prefix and its MAC address; a match stops the session.

## Commands

    sudo .venv/bin/python src/runner/realnet_run.py preflight
    sudo systemd-inhibit --what=sleep:idle:handle-lid-switch --who=happylab-a2 --why="A2 real-network runs" \
        .venv/bin/python src/runner/realnet_run.py run --rounds 10
    .venv/bin/python src/runner/realnet_run.py purge --session realnet-<UTC>
    .venv/bin/python src/analysis/realnet.py summary

## Changed after the run (2026-12-10)

Everything above this section is the design as committed in `15d2f59` before the session and is
unchanged. The session (`realnet-20261209T184026Z`) and its results are in
[`docs/datasets/realnet.md`](../datasets/realnet.md).

- **gai.conf, as it turned out:** the run-local gai.conf applies to curl only (client runs and
  reference probes). Chromium used its built-in DNS in all 50 runs (NetLog, Client log), so its
  IPv6-first order is its own, not the effect of the run-local gai.conf.
- **Changes**, none of which changes any pre-registered result (the expectation rests on the
  reference probes' SYN-to-SYN-ACK times, Packet-level (pcap), which none of them touches):

| Change | Commit | Pre-registered result changed? |
|---|---|---|
| NetLog HTTPS-record check reads type `metadata` as well as `data` (one Client-log field; records rebuilt before the pcaps were deleted) | `320ea18` | No |
| Chromium records carry `browser_version` and `playwright_version` (future sessions; this session's versions are in the manifest from the saved client logs) | `97c8544` | No |
| realnet excluded from manifest rebuilds (`summary_fingerprint.NOT_LAB_DATASETS`) | `97c8544` | No |
