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
