# The race over a real 802.11 link, second design (planned datasets `wifi-real-v2` and `wifi-real-v2-crossover`)

**Status: design and prediction approved by Sam (13 Dec 2026). Nothing has been built or run.** The commit that
adds this file freezes the [prediction](#prediction). Later findings go into dated notes below it.

**This design is shaped by the v1 pilot.** The first design ([`wifi_real.md`](wifi_real.md)) stopped after
its pilot, outcome (d): the link's median RTT moved by 1.0–2.1 ms between rounds [Client log], more than
v1's checks allow. v2 changes the checks, the run order and the predictions because of those data. The
numbers predicted here were computed partly from them. v2 is therefore not an independent test of v1's ideas.

**Label: "Real 802.11 radios (isolated lab BSS)"**, as in v1: never certified like lab data, never pooled
with another dataset, outside every total, refused by `happylab replay`. The required PS-028 scenarios are
already covered by the veth core dataset; this is an extension.

## Question

Over a real, jittery radio link, which family wins, when is the second family tried, and what does each
scenario cost, for curl and Chromium in C0 and S1–S6? And close to the crossover, does the link's own jitter
decide the winner as often as the pilot's RTT spread says?

**What it cannot show:** setup-time differences of 1–2 ms from `wifi-sim`, or which radio causes the jitter.

## What stays and what changes

Unchanged from v1: hardware, drivers, placement (dongle on its ~1 m extension cable), kernel
7.0.0-43-generic, `iw reg set IN` at runtime, channel rule, BSS, addresses, per-family netem on the server side
only, scenario values, DNS over the ctl veth, plain HTTP, the client-side capture, every existing metric, the
safety rules and the restore.

**Principle: verify what the lab controls, measure what it does not.**

| | v1 | v2 |
|---|---|---|
| **Netem check** | ping median against nominal + E | captures on `hl-rap` and `hl-ifbr`: median netem time within 1 ms of the configured value, per family and direction |
| **Link RTT** | must match one E per session | pings before and after each run, recorded with it, never used to adjust a result |
| **Isolation** | 50-ping median within 1 ms of a C0 reference | the unimpaired family's netem time in the same check, plus the band counters |
| **When to stop** | median out of tolerance | broken link only (below) |
| **Run order** | one scenario at a time | shuffled blocks, each with C0 and S1–S6 for both clients |
| **Analysis** | medians, CIs over runs | same metrics; CIs resampled by block, so drift between blocks is included |

There is no characterisation and no E in v2.

### The check around each run

Before the client starts, and again after it stops with the scenario still applied: 20 pings per family,
0.1 s apart, captured on `hl-rsta`, `hl-rap` and `hl-ifbr`. All three captures run through the client's run too.

1. **Netem, client to server:** `hl-rap` (in) to `hl-ifbr` (out). **Server to client:** `hl-ifbr` (request out)
   to `hl-rap` (reply out), which includes the kernel's echo reply time (about 0.05 ms in the pilot
   [Packet-level (pcap)]). Pass: each median within 1.0 ms of the configured one-way delay.
   On the pilot's netem 10/10 pings, 0 of 300 windows of 20 packets would have failed; the worst median was
   0.81 ms late [Packet-level (pcap)]. Delays of 85 and 310 ms have not been tried on this link; the v2 pilot
   tries them.
2. **Blackholed family:** all 20 requests arrive at `hl-rap` and none leaves `hl-ifbr`. No reply can exist, so
   the server-to-client side is checked from the qdisc's settings only.
3. **Isolation:** the unimpaired family passes item 1, and each family's pings are counted only in its own band.
4. **Link state:** associated, no reassociation, power save off, radios unblocked, client qdisc unshaped.
5. **Link limits, wide on purpose:** at most 1 of 20 pings lost per family that is not blackholed, and a median
   radio time (below) of at most 10 ms.

**New measurements (new names; no existing metric is redefined)**, all [Packet-level (pcap)] and on one kernel
clock:
- `link_radio_ms`: ping RTT minus the time between `hl-rap` (in) and `hl-rap` (out), i.e. both radio legs.
- `server_side_handshake_ms`: winning attempt's SYN arriving at `hl-rap` to its SYN-ACK leaving `hl-rap`
  (netem and server).
- `radio_handshake_ms`: the two radio legs of the winning handshake.

**Timing accuracy:** the inter-family attempt delay (first SYN to first SYN, both sent by the client) and the DNS
and resolution-delay timings (DNS uses the ctl veth) are intervals in the client capture, on the same host clock,
so radio jitter does not enter them; anything that includes a radio round trip (setup time, penalties, the winner near
the crossover) carries the measured radio time, which is recorded with every check.

### Invalid runs

A run is invalid only for a lab fault: an incomplete capture, a failed check (items 1–5) or an invalid record. If the
check *before* the client fails, it is repeated up to twice and no client runs until it passes. An invalid run is
repeated at the end of its block, up to twice. If it still fails, the campaign stops for review. Every
invalid run is kept, listed with its outcome and reason, and left out of the analysis.

**A lost or retransmitted SYN, an unexpected winner, a slow handshake or a client error is a result, never a
reason to repeat a run.**

## Campaign

**Blocks.** One block = C0 and S1–S6 × curl and Chromium, one run each (14 runs), in the fixed order
[below](#fixed-run-order). Target: **20 complete blocks** (280 runs).

**Stopping rule (fixed now).** Stop at 20 complete blocks or at **15 Dec 2026, 23:00 IST (17:30 UTC)**,
whichever comes first. No run starts after the deadline. Only complete blocks are analysed; the number of
complete blocks, and any incomplete one, is reported. Nothing is stopped or extended because of results. Pauses
are allowed only between blocks and are reported. Below 20 blocks the dataset has fewer than 20 repetitions per
cell, and its manifest says so.

**Crossover runs, after the blocks.** curl `Gv6d200` and Chromium `Gv6d300`, 100 runs each, as 100 pairs (one
run of each client, order fixed below) so that both cells see the same drift. The same deadline applies; only
complete pairs are analysed. If the blocks use up the time, the crossover runs are reported as not run.

**Expected duration.** `wifi-sim` took about 13–20 s per run [Client log]. With the longer checks, about 30 s per
run is assumed: about 2.5 h for the blocks and 1.7 h for the pairs. The v2 pilot measures it. [Interpretation]

## Analysis

- **Same metrics:** winning family, inter-family attempt delay, TCP setup time, DNS time, scenario penalty
  (the client's median setup time minus its own C0 median), failed or abandoned attempts.
- **95 % CIs:** bootstrap over whole blocks (10 000 resamples), so a penalty's C0 and scenario runs stay paired.
  Crossover win fractions: Wilson 95 % interval. If drift lasts longer than a block, neighbouring blocks are alike
  and these CIs are somewhat too narrow; a plot of `link_radio_ms` over time is always shown with them.
- **Against `wifi-sim`** (same kernel), cell by cell:
  - winners: the share of runs each family won;
  - inter-family attempt delay: `wifi_vs_veth.EXPECT` unchanged (mismatch: medians more than 1 ms apart and
    disjoint CIs), because this delay is measured before the radio;
  - scenario penalty: mismatch if more than **3 ms** apart and v2's CI excludes `wifi-sim`'s value;
  - setup time: the difference and its CI are shown, with no match or mismatch verdict.
- **Never done:** subtracting the link's RTT from a result, or dropping a run because of it.

## v2 pilot (before the campaign)

Setup, **one block**, a ping-only check at the two crossover settings (no client), teardown. It uses its own shuffle
(block 0). Pilot runs are marked as pilot and are never in a dataset.

**It passes only if all of these hold:**

1. Setup and its verify pass; teardown ends with `RESTORE: PASS`.
2. All 14 runs finish with valid records and no repeat, and no packet is dropped by any of the three captures.
3. Every netem and isolation check passes before and after every run, including at 85 and 310 ms and
   at the crossover settings (110 and 160 ms).
4. Link state and link limits pass throughout.
5. The block takes at most 12 minutes (20 blocks in at most 4 h).

**Not criteria:** which family won, any setup time or penalty, how large the link's RTT is below 10 ms. If the
pilot fails, only the failing script or check may change, in its own commit with the pilot's numbers, followed by
another pilot. The prediction is not edited.

## Prediction

Each item is scored held or failed against the numbers as measured, none edited once v2 data exist. Counts
assume 20 blocks; with fewer, "cells" stay the same and run counts scale.

**Where the numbers come from:** `src/analysis/wifi_real_v2_predict.py`. It combines the v1 diagnostic pilot's pings
with netem 10/10 (three rounds) with `wifi-sim`'s attempt delays (40 runs per client, median 200.887 and
300.964 ms) [Packet-level (pcap)]. Simulated 20-block campaigns give the central 95 % ranges; the ranges below
are wider, because three rounds are few and the pilot's pings were a steady stream, not a first packet after idle.

### Race outcomes [Packet-level (pcap)]

- **W1.** Winners: IPv6 wins C0, S3, S4, S5 and S6; IPv4 wins S1 and S2, for both clients. At most 1 of the 280
  runs differs.
- **W2.** S3 stays all-IPv6 for both clients (its IPv6 handshake, about 173 ms, is about 50 ms below curl's
  crossover and 150 ms below Chromium's).
- **D1.** Inter-family attempt delay in S1 and S2: 0 mismatches against `wifi-sim` in the 4 cells. Medians: curl
  200.3–202.0 ms, Chromium 300.3–302.0 ms. In the other cells no second family is seen before the handshake completes.

### TCP setup time, median per cell [Packet-level (pcap)]

| Cells | Simulated, 95 % range | **Predicted range** |
|---|---|---|
| **T1.** C0, S4, S5, S6 (both clients) | 21.6–23.8 ms | **21.0–25.0 ms** |
| **T2.** S3 (both) | 171.6–173.7 ms | **171.0–175.0 ms** |
| **T3.** S1, S2, curl | 222.8–225.0 ms | **222.0–226.5 ms** |
| **T4.** S1, S2, Chromium | 323.1–325.3 ms | **322.0–326.5 ms** |

- **T5.** v2 minus `wifi-sim` is positive in all 14 cells.
- **T6.** Spread: the IQR is at least 1.0 ms in at least 12 of 14 cells (`wifi-sim`: 0.02–2.15 ms).

### Scenario penalty [Packet-level (pcap)]

| Scenario | `wifi-sim`, curl / Chromium | Simulated, 95 % range | **Predicted range** |
|---|---|---|---|
| **P1.** S1, S2, curl | +201.8 / – | 199.8–202.9 ms | **199–204 ms** |
| **P2.** S1, S2, Chromium | – / +301.7 | 300.1–303.2 ms | **299–304 ms** |
| **P3.** S3, both | +150.4 / +150.3 | 148.4–151.6 ms | **148–152.5 ms** |
| **P4.** S4, S5, S6, both | 0.0 / 0.0 to +0.5 | −1.6 to +1.6 ms | **−2.5 to +2.5 ms** |

- **P5.** 0 of the 12 penalties is a mismatch under the 3 ms rule above.

### DNS time [Packet-level (pcap)]

- **N1.** Within 1 ms of `wifi-sim` in all 14 cells; S6 medians 300–303 ms. S6's delay shows here and not in its
  setup time (P4).

### The link and the checks

- **L1.** At least 95 % of the per-family checks have a median `link_radio_ms` between 0.9 and 3.5 ms.
  [Packet-level (pcap)]
- **L2.** It drifts: the highest and lowest block medians of `link_radio_ms` are at least 0.5 ms apart.
  [Packet-level (pcap)]
- **L3.** Ping loss over the campaign at most 0.1 %. [Client log] (The pilot lost none of 9 300 exchanges.)
- **L4.** `server_side_handshake_ms`: median 20.0–21.3 ms in every cell where the winner's netem is 10 ms each way
  (12 cells), and 170.0–171.3 ms in S3. [Packet-level (pcap)]
- **K1.** At least 99 % of netem checks pass the first time, and no isolation check fails. [Packet-level (pcap)]
- **K2.** The AP driver reports 0 retries and 0 failed frames in every run, as in the pilot. [Client log] That may
  mean only that this driver does not report them. [Interpretation]

### Crossover win rates (made from the pilot's RTT spread)

P(IPv6 wins) = P(N + x6 < A + 20 + x4): N is the IPv6 RTT (220 or 320 ms), A the client's attempt delay from
`wifi-sim`, x6 and x4 what single IPv6 and IPv4 pings of the same pilot round took beyond 20 ms. It is exact over all
combinations, then averaged over the three rounds. [Interpretation]

| | curl `Gv6d200` | Chromium `Gv6d300` |
|---|---|---|
| **X1. Predicted IPv6 win rate** | **0.76** | **0.78** |
| The same, from each pilot round alone | 0.70, 0.89, 0.69 | 0.73, 0.89, 0.72 |
| Veth lab, latency sweep [Packet-level (pcap)] | 5 of 5 | 5 of 5 |

- **Verdict:** held, per client, if the predicted rate lies inside the observed Wilson 95 % interval. With 100 runs
  that means 68–84 wins for curl and 70–86 for Chromium.
- **What this can tell:** a true rate of 0.60 would be called held about 6 % of the time for curl and 2 % for
  Chromium; a true rate of 0.95 almost never. A true rate of 0.70 would still pass 71 % and 55 % of the time.
- **X2.** Both clients have mixed outcomes: each family wins at least 5 of the 100 runs.

Three variants are reported **next to** the verdict and cannot change it. 100 runs are too few to tell them apart:

| Variant | curl | Chromium |
|---|---|---|
| Frames to the station arrive in the order they left `hl-rap`, so only the uplink and netem can swap the two | 0.80 | 0.82 |
| The committed jitter model, Φ((T − μ)/σ), IPv6 spread only | 0.80 | 0.81 |
| The same with both families' spread | 0.71 | 0.73 |

**Main weakness:** the prediction assumes the link during the crossover runs behaves like the three pilot rounds. If it
is calmer, as in round 2, IPv6 should win more often. The same formula is therefore also run with the crossover
runs' own pings, reported as `X1, own pings`, never as the verdict.

**If W, D and P hold** [Interpretation]: a close-range radio link with a few milliseconds of jitter changes neither the
winner nor the cost of any lab scenario at the scale of those costs. Only the near-crossover cells show the jitter.

## What happens to v1's prediction

It stays frozen in `wifi_real.md` (`5560ca4`) and is reported as **never tested, except M1**: the machine check ran
on 12 Dec 2026 and held. Where v2 asks a similar question, only v2's own prediction is scored.

| v1 item | Status |
|---|---|
| M1 | Tested and held (`machine-check-43`) |
| L1–L6 | Seen in v1 pilot data only; not scored. v2 has no characterisation |
| T2 (setup shift minus ping shift, within 2 ms) | **Cannot be tested under v2:** the link moves by 1.0–2.1 ms by itself |
| T1 (+0.5 to +6 ms; at least 10 mismatches under the 1 ms rule) | **Cannot be tested as written:** v2 gives no 1 ms verdict on setup time. v2's T5 asks only for the sign |
| I1 (1 ms isolation check passes 95 %) | **Cannot be tested:** that check is replaced |
| W1, W2, D1, T3, N1, K1, K2 | Not tested; v2 has its own W1, W2, D1, T6, N1, K1, K2 |
| J1–J3 | Not tested; v2 predicts numbers instead (X1, X2) |

## Limitations (known before any data)

- One AP, one station, one position, one channel, probably one evening. Not a survey of Wi-Fi.
- The channel is shared with neighbours the lab cannot control.
- Both radios are in one laptop and share its kernel and CPU. That is why one clock can time every leg, and also why
  the timing is not that of two separate machines.
- The extra captures run on the same machine during the client's run; v1 and `wifi-sim` captured in hl-client only.
- Power save is off, and DNS does not cross the air.
- The ranges and win rates were chosen after seeing the v1 pilot.

## Fixed run order

From `src/analysis/wifi_real_v2_predict.py --order`; seeded by the block or pair number only.

| Block | Runs, in order |
|---|---|
| 1 | S5 curl, S6 chromium, S4 chromium, S5 chromium, C0 curl, S3 curl, S1 curl, S4 curl, S2 chromium, S6 curl, S3 chromium, C0 chromium, S1 chromium, S2 curl |
| 2 | S4 chromium, S5 curl, S5 chromium, C0 curl, S6 curl, S4 curl, S6 chromium, S3 chromium, S1 curl, C0 chromium, S2 chromium, S3 curl, S2 curl, S1 chromium |
| 3 | S6 chromium, S1 curl, S3 curl, S1 chromium, S3 chromium, C0 curl, C0 chromium, S2 curl, S5 chromium, S5 curl, S4 chromium, S2 chromium, S6 curl, S4 curl |
| 4 | S2 chromium, S3 chromium, S6 curl, S4 curl, S1 curl, S1 chromium, S3 curl, S6 chromium, C0 curl, C0 chromium, S5 chromium, S4 chromium, S5 curl, S2 curl |
| 5 | C0 chromium, S4 curl, S5 curl, S5 chromium, S6 curl, S3 chromium, S3 curl, S1 chromium, S4 chromium, S2 chromium, C0 curl, S6 chromium, S2 curl, S1 curl |
| 6 | S2 curl, S6 chromium, S1 chromium, S1 curl, S3 curl, S2 chromium, S5 curl, C0 curl, S5 chromium, S6 curl, S3 chromium, C0 chromium, S4 curl, S4 chromium |
| 7 | S2 chromium, S4 curl, S4 chromium, S3 curl, S5 curl, C0 curl, S3 chromium, S2 curl, S6 chromium, S5 chromium, S1 curl, S1 chromium, C0 chromium, S6 curl |
| 8 | S6 chromium, S1 curl, S3 chromium, C0 curl, S3 curl, C0 chromium, S2 chromium, S4 curl, S2 curl, S5 chromium, S1 chromium, S4 chromium, S5 curl, S6 curl |
| 9 | S4 curl, S4 chromium, S5 chromium, S6 curl, S6 chromium, S5 curl, C0 curl, S1 curl, C0 chromium, S2 curl, S2 chromium, S3 curl, S3 chromium, S1 chromium |
| 10 | S3 curl, C0 curl, S1 curl, S5 curl, S5 chromium, S4 chromium, C0 chromium, S3 chromium, S1 chromium, S6 curl, S2 curl, S2 chromium, S6 chromium, S4 curl |
| 11 | C0 curl, S3 chromium, S5 chromium, S4 chromium, S1 chromium, S1 curl, S6 curl, C0 chromium, S2 chromium, S6 chromium, S5 curl, S4 curl, S2 curl, S3 curl |
| 12 | S4 chromium, S1 chromium, S4 curl, S3 curl, C0 curl, S6 chromium, C0 chromium, S1 curl, S6 curl, S2 chromium, S3 chromium, S2 curl, S5 chromium, S5 curl |
| 13 | S5 chromium, S4 curl, S6 chromium, C0 chromium, S5 curl, S4 chromium, S3 chromium, S1 chromium, S6 curl, S2 chromium, S3 curl, S1 curl, C0 curl, S2 curl |
| 14 | S3 curl, S2 curl, S5 curl, S6 chromium, S5 chromium, S1 chromium, S4 chromium, S6 curl, C0 curl, S4 curl, S2 chromium, C0 chromium, S1 curl, S3 chromium |
| 15 | S6 curl, S3 chromium, S1 chromium, S6 chromium, S2 chromium, S4 curl, C0 chromium, C0 curl, S5 chromium, S2 curl, S3 curl, S5 curl, S4 chromium, S1 curl |
| 16 | S1 curl, S4 curl, S6 chromium, C0 curl, S1 chromium, S3 curl, S4 chromium, S5 curl, S2 chromium, S3 chromium, S2 curl, S6 curl, C0 chromium, S5 chromium |
| 17 | S6 curl, S2 chromium, S1 curl, S2 curl, S3 curl, S4 chromium, C0 chromium, S1 chromium, S4 curl, S6 chromium, S5 chromium, S3 chromium, C0 curl, S5 curl |
| 18 | S1 chromium, C0 chromium, S1 curl, S6 chromium, S3 curl, S4 chromium, S2 chromium, S4 curl, S6 curl, C0 curl, S5 chromium, S2 curl, S3 chromium, S5 curl |
| 19 | S3 chromium, S4 curl, S6 curl, S1 chromium, S1 curl, C0 curl, S5 curl, S2 chromium, S5 chromium, S2 curl, S3 curl, C0 chromium, S4 chromium, S6 chromium |
| 20 | S6 curl, S1 chromium, S6 chromium, S2 chromium, S4 chromium, S4 curl, S5 chromium, S5 curl, S1 curl, C0 curl, S3 chromium, S2 curl, C0 chromium, S3 curl |

Crossover pairs run curl first, except these, which run Chromium first: 1 6 7 9 10 12 13 14 15 16 17 19 20 21 24 29 31 33 34 35 37 38 40 41 46 53 54 57 60 63 64 69 73 74 75 76 77 79 80 81 83 84 86 89 90 91 92 94 95 98.

## Results (13 December 2026)

Added after the campaign; nothing above this line was changed. Datasets: [`wifi-real-v2`](../datasets/wifi-real-v2.md)
(280 runs) and [`wifi-real-v2-crossover`](../datasets/wifi-real-v2-crossover.md) (200 runs). Numbers:
`docs/figures/wifi_real_v2_data.json`, recomputed from the records by `src/analysis/wifi_real_v2_results.py --check`.

**Read these with two facts in mind.** v2, its checks and its predicted numbers were shaped by the v1 pilot, so this is
not an independent test of v1's ideas. And v1's own prediction was **never tested, except M1** (the machine check).

### What ran

- 13:15–15:07 UTC, one session on code `9cfc378`: 20 of 20 blocks, then 100 of 100 pairs, in the fixed order.
- 480 runs, none invalid, none repeated, no pause. The stopping rule ended it at its targets, before the deadline.
- The v2 pilot (session `20261213T123456Z`, one block) passed all its criteria the same day. The scorer was run once on
  the pilot's records before the campaign, to see that it could read them. No code changed between pilot and campaign.
- The scoring code was committed before any v2 data (`9cfc378`) and was not changed after it.

### Every prediction, scored

**20 of 24 held, 4 failed.** Two values are curl / Chromium; the predicted range is in brackets. Medians over 20 blocks.

| Item | Verdict | Measured | Evidence |
|---|---|---|---|
| W1 | held | 0 of 280 runs differ from the predicted winner | Packet-level (pcap) |
| W2 | held | 40 of 40 S3 runs to IPv6 | Packet-level (pcap) |
| D1 | held | 0 mismatches in 4 cells; curl S1 200.87, S2 200.97 ms; Chromium S1 301.01, S2 301.19 ms; no second family before the handshake completed elsewhere | Packet-level (pcap) |
| T1 | held | curl / Chromium: C0 22.04 / 21.14; S4 21.53 / 21.14; S5 22.19 / 21.14; S6 22.52 / 23.31 ms (21.0–25.0) | Packet-level (pcap) |
| T2 | held | S3 173.10 / 172.03 ms (171.0–175.0) | Packet-level (pcap) |
| T3 | held | curl S1 224.87, S2 225.25 ms (222.0–226.5) | Packet-level (pcap) |
| T4 | held | Chromium S1 324.03, S2 325.05 ms (322.0–326.5) | Packet-level (pcap) |
| T5 | held | positive in 14 of 14 cells, 0.95 to 3.21 ms | Packet-level (pcap) |
| T6 | **FAILED** | IQR of at least 1.0 ms in 10 of 14 cells; 12 were predicted | Packet-level (pcap) |
| P1 | held | curl S1 202.83, S2 203.21 ms (199–204) | Packet-level (pcap) |
| P2 | held | Chromium S1 302.89, S2 303.91 ms (299–304) | Packet-level (pcap) |
| P3 | held | S3 151.07 / 150.89 ms (148–152.5) | Packet-level (pcap) |
| P4 | held | S4 −0.50 / 0.00; S5 0.15 / 0.00; S6 0.49 / 2.17 ms (−2.5 to +2.5) | Packet-level (pcap) |
| P5 | held | 0 of 12 penalties a mismatch under the 3 ms rule | Packet-level (pcap) |
| N1 | held | all 14 cells within 1 ms of `wifi-sim`; S6 301.88 / 301.80 ms | Packet-level (pcap) |
| L1 | held | 1730 of 1760 checks (98.3 %) between 0.9 and 3.5 ms | Packet-level (pcap) |
| L2 | held | block medians 1.32 to 2.68 ms, 1.36 ms apart | Packet-level (pcap) |
| L3 | held | 0 of 35 200 pings lost | Client log |
| L4 | **FAILED** | 11 of 12 cells in 20.0–21.3 ms; curl S2 21.36 ms. S3 170.95 / 170.25 ms (170.0–171.3) | Packet-level (pcap) |
| K1 | held | 960 of 960 netem checks passed the first time; no isolation fault | Packet-level (pcap) |
| K2 | held | 0 retries and 0 failed frames in 480 of 480 runs | Client log |
| X1 curl | **FAILED** | IPv6 won **100 of 100**, Wilson 95 % [0.96, 1.00]; predicted 0.76 | Packet-level (pcap) |
| X1 Chromium | held | IPv6 won 75 of 100, Wilson 95 % [0.66, 0.82]; predicted 0.78 | Packet-level (pcap) |
| X2 | **FAILED** | curl not mixed (100 to 0); Chromium mixed (75 to 25) | Packet-level (pcap) |

Reported next to X1, without a verdict [Interpretation]: the three variants (0.80, 0.80, 0.71 for curl; 0.82, 0.81, 0.73
for Chromium), and `X1, own pings`, the same formula on the crossover runs' own pings: 0.74 for curl and 0.77
for Chromium. None of them predicted curl's result.

### The four failures

- **X1, curl.** The predicted IPv6 win rate was 0.76; IPv6 won every run. The prediction is wrong for curl.
- **X2.** Mixed winners were predicted for both clients; only Chromium's were mixed.
- **T6.** The spread is narrower than predicted in four cells: curl S4 0.93 ms, Chromium C0 0.034 ms, Chromium S4 0.034 ms, Chromium S5 0.034 ms. Checked below.
- **L4.** curl S2's median server-side handshake was 21.36 ms, 0.06 ms above the limit.

X1 held for Chromium, but that does not support the model behind it: the same model failed for curl, and the
packet order below does not fit its assumption that the two families' delays are independent.

### Setup time and penalty per cell [Packet-level (pcap)]

ms; 95 % CIs from the bootstrap over blocks. `wifi-sim` ran on the same kernel, on another day.

| Cell | IPv6 wins | Setup, median [CI] | IQR | `wifi-sim` | Penalty [CI] | `wifi-sim` |
|---|---|---|---|---|---|---|
| curl C0 | 20/20 | 22.04 [21.66, 22.71] | 1.21 | 20.26 | – | – |
| curl S1 | 0/20 | 224.87 [224.16, 225.28] | 1.37 | 222.08 | 202.83 [201.83, 203.33] | 201.81 |
| curl S2 | 0/20 | 225.25 [224.38, 226.03] | 1.92 | 222.05 | 203.21 [201.96, 204.09] | 201.79 |
| curl S3 | 20/20 | 173.10 [172.49, 173.44] | 1.23 | 170.65 | 151.07 [149.94, 151.63] | 150.39 |
| curl S4 | 20/20 | 21.53 [21.36, 22.10] | 0.93 | 20.24 | −0.50 [−1.25, 0.33] | −0.02 |
| curl S5 | 20/20 | 22.19 [21.53, 22.71] | 1.30 | 20.25 | 0.15 [−0.98, 0.71] | −0.01 |
| curl S6 | 20/20 | 22.52 [21.55, 23.41] | 2.12 | 20.24 | 0.49 [−0.81, 1.45] | −0.02 |
| Chromium C0 | 20/20 | 21.14 [21.13, 21.16] | 0.034 | 20.19 | – | – |
| Chromium S1 | 0/20 | 324.03 [323.68, 324.95] | 1.36 | 321.89 | 302.89 [302.54, 303.81] | 301.70 |
| Chromium S2 | 0/20 | 325.05 [323.38, 326.02] | 3.10 | 321.84 | 303.91 [302.24, 304.89] | 301.65 |
| Chromium S3 | 20/20 | 172.03 [171.47, 172.56] | 1.19 | 170.48 | 150.89 [150.32, 151.42] | 150.29 |
| Chromium S4 | 20/20 | 21.14 [21.13, 21.16] | 0.034 | 20.18 | 0.00 [−0.02, 0.02] | −0.01 |
| Chromium S5 | 20/20 | 21.14 [21.12, 21.15] | 0.034 | 20.18 | 0.00 [−0.02, 0.02] | −0.01 |
| Chromium S6 | 20/20 | 23.31 [22.32, 24.67] | 2.71 | 20.69 | 2.17 [1.18, 3.53] | 0.50 |

### Data-quality check on T6

Question: are the 0.03 ms spreads of Chromium's C0, S4 and S5 real, or an error in the computation?

**They are real; nothing was fixed and nothing was rescored.**

- **Same computation.** `tcp_setup_time_ms` comes from the same parser and metric code for every cell and for veth: the
  first SYN to the ACK that completes the winning handshake, from the client capture.
- **Independent recomputation.** Setup time was read again from tcpdump's text output, without the project's parser or
  metric code. It agrees with the record in 280 of 280 v2 block runs, and in all runs of the veth core (280),
  `veth-control-43` (80) and `wifi-sim` (280).
- **The radio time is as narrow.** Measured from other captures, its IQR in the same cells is 0.025, 0.028 and
  0.029 ms.
- **The other links show the same pattern.** Chromium's IQR in C0, S4 and S5 is 0.021, 0.023 and 0.015 ms in the veth core and
  0.020, 0.017 and 0.017 ms in `wifi-sim`.

It is reported as observed. The captures do not show a cause.

The first ten blocks of each cell [Packet-level (pcap)]. "Again" is the independent reading. Packets are the SYN, SYN-ACK
and ACK by their number among the capture's `tcp port 80` packets; in all 30 runs they are 1, 2 and 3. Radio time is
`radio_handshake_ms`, from the `hl-rsta` and `hl-rap` captures of the same run.

| Cell | Block | Setup (ms) | Again (ms) | Radio (ms) | Server side (ms) | Client capture |
|---|---|---|---|---|---|---|
| C0 | 1 | 21.137 | 21.137 | 1.033 | 20.070 | `20261213T131828Z_C0_chromium_r01.pcap` |
| C0 | 2 | 21.187 | 21.187 | 1.045 | 20.110 | `20261213T132125Z_C0_chromium_r02.pcap` |
| C0 | 3 | 21.087 | 21.087 | 0.988 | 20.071 | `20261213T132403Z_C0_chromium_r03.pcap` |
| C0 | 4 | 21.136 | 21.136 | 1.039 | 20.061 | `20261213T132812Z_C0_chromium_r04.pcap` |
| C0 | 5 | 21.171 | 21.171 | 1.057 | 20.076 | `20261213T132925Z_C0_chromium_r05.pcap` |
| C0 | 6 | 21.131 | 21.131 | 1.018 | 20.081 | `20261213T133523Z_C0_chromium_r06.pcap` |
| C0 | 7 | 21.131 | 21.131 | 1.023 | 20.073 | `20261213T133903Z_C0_chromium_r07.pcap` |
| C0 | 8 | 21.170 | 21.170 | 1.054 | 20.081 | `20261213T134041Z_C0_chromium_r08.pcap` |
| C0 | 9 | 21.205 | 21.205 | 1.094 | 20.075 | `20261213T134450Z_C0_chromium_r09.pcap` |
| C0 | 10 | 21.105 | 21.105 | 1.015 | 20.058 | `20261213T134738Z_C0_chromium_r10.pcap` |
| S4 | 1 | 21.159 | 21.159 | 1.059 | 20.065 | `20261213T131619Z_S4_chromium_r01.pcap` |
| S4 | 2 | 21.122 | 21.122 | 1.018 | 20.068 | `20261213T131915Z_S4_chromium_r02.pcap` |
| S4 | 3 | 21.151 | 21.151 | 1.048 | 20.069 | `20261213T132455Z_S4_chromium_r03.pcap` |
| S4 | 4 | 21.126 | 21.126 | 1.032 | 20.060 | `20261213T132837Z_S4_chromium_r04.pcap` |
| S4 | 5 | 20.922 | 20.922 | 0.806 | 20.078 | `20261213T133116Z_S4_chromium_r05.pcap` |
| S4 | 6 | 21.108 | 21.108 | 1.002 | 20.071 | `20261213T133551Z_S4_chromium_r06.pcap` |
| S4 | 7 | 21.176 | 21.176 | 1.039 | 20.107 | `20261213T133642Z_S4_chromium_r07.pcap` |
| S4 | 8 | 21.139 | 21.139 | 1.045 | 20.060 | `20261213T134206Z_S4_chromium_r08.pcap` |
| S4 | 9 | 21.149 | 21.149 | 1.005 | 20.104 | `20261213T134312Z_S4_chromium_r09.pcap` |
| S4 | 10 | 21.271 | 21.271 | 1.109 | 20.125 | `20261213T134722Z_S4_chromium_r10.pcap` |
| S5 | 1 | 21.145 | 21.145 | 1.035 | 20.079 | `20261213T131637Z_S5_chromium_r01.pcap` |
| S5 | 2 | 21.153 | 21.153 | 1.054 | 20.063 | `20261213T131944Z_S5_chromium_r02.pcap` |
| S5 | 3 | 21.104 | 21.104 | 1.013 | 20.062 | `20261213T132428Z_S5_chromium_r03.pcap` |
| S5 | 4 | 21.168 | 21.168 | 1.053 | 20.076 | `20261213T132824Z_S5_chromium_r04.pcap` |
| S5 | 5 | 21.152 | 21.152 | 1.050 | 20.067 | `20261213T133005Z_S5_chromium_r05.pcap` |
| S5 | 6 | 21.128 | 21.128 | 1.029 | 20.063 | `20261213T133441Z_S5_chromium_r06.pcap` |
| S5 | 7 | 21.121 | 21.121 | 1.013 | 20.074 | `20261213T133815Z_S5_chromium_r07.pcap` |
| S5 | 8 | 21.126 | 21.126 | 0.993 | 20.098 | `20261213T134135Z_S5_chromium_r08.pcap` |
| S5 | 9 | 21.122 | 21.122 | 1.030 | 20.063 | `20261213T134328Z_S5_chromium_r09.pcap` |
| S5 | 10 | 21.195 | 21.195 | 1.064 | 20.092 | `20261213T134708Z_S5_chromium_r10.pcap` |

## Exploratory (after seeing the data)

Nothing in this section was predicted, and nothing in it changes a verdict above. It started from curl's unexpected
100 of 100.

### The order of the SYN-ACKs in the crossover runs

`hl-rap` is the access point and `hl-rsta` the client; each capture is taken on that radio's interface. For each run:
the first SYN-ACK of each family [Packet-level (pcap)].

- **The order never changed on the way to the client:** the SYN-ACK that left the access point first also arrived first
  in 200 of 200 runs.
- **IPv6's left first in 165 runs:** IPv6 won all 165.
- **IPv4's left first in 35 runs,** by at most 0.43 ms. Both then reached the client less than 0.1 ms apart (at most
  0.012 ms). In these near-ties the winners differ by client:

| IPv4's SYN-ACK left first | Runs | IPv6 won | IPv4 won |
|---|---|---|---|
| curl, `Gv6d200` | 10 | 10 | 0 |
| Chromium, `Gv6d300` | 25 | 0 | 25 |

The captures do not show why the two clients differ here, and no reason is claimed.

[Interpretation] On the way back to the client, the radio's delay appears to act on both families together, as on one
shared link, so the return leg did not decide the race. The prediction had drawn the two families' delays
independently, which lets one overtake the other.

This covers the return leg only. The two SYNs go out at different times, and their uplink times differ. Computed from
the packet times, with both SYNs given the same uplink time, the other family's SYN-ACK would have left first in 17 of
200 runs [Interpretation]. So the radio as a whole cannot be said to have had no part in the order.

### Chromium's penalty in S6

Chromium's S6 penalty was +2.2 ms (95 % CI 1.2 to 3.5) [Packet-level (pcap)]. It is inside P4's range, but its interval excludes
zero. curl's was +0.5 ms (−0.8 to 1.4), and `wifi-sim`'s for Chromium was +0.5 ms. Setup time excludes DNS, so the
delayed AAAA answer itself is not in it. It is unexplained.
