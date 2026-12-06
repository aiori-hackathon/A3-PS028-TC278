# Adaptive Happy Eyeballs timeout for curl: an offline, pre-registered evaluation

**What this is:** a pre-registered, packet-level evaluation of history-based Connection Attempt
Delays for curl. It compares them with fixed timeouts and with the oracle, on broken and on
slow-but-working IPv6.

**What this is not:** a new mechanism. RFC 8305 and the HEv3 draft allow history to influence the
delay without saying how to compute it.

**Headline** (Derived (pcap − lab RTT); the reading of why is Interpretation):
- **Against curl's default:** the history-based policies (trivial, adaptive, adaptive-rtt) cut
  mean TCP setup time by 23–48 ms against fixed 200 ms in families A, C, D and E, and keep IPv6 on
  S3 (healthy-but-slower IPv6).
- **Against fixed 100 ms:** none of them beats it on mean time.
- **The frontier test:** adaptive-rtt is above the frontier of fixed timeouts ≥ 100 ms only in D
  (+1.52 ms, 1–2 %). It is on the frontier in B, and behind it in C and E.
- **What history buys here:** IPv6 share, not speed.
- **The missing case:** the lab has no healthy IPv6 path with an RTT between 50 and 170 ms. That is
  where a computed wait would matter most.

**How it was run:**
- The policies, sequences, metrics and expected results were committed in
  [`adaptive_timeout_preregistration.md`](adaptive_timeout_preregistration.md) (commit `2088cd2`)
  before any scoring code existed. Nothing in that file was changed afterwards.
- Every scored connection is a run already recorded in [`he-sweep`](../datasets/he-sweep.md):
  - 24 cells `curl@heN` × C0, S1, S3, 10 runs each, 240 runs;
  - curl 8.5.0, code `9a6de27`.
- No new measurement was made. No dataset or manifest was created or changed.
- Curl only, because it is the only client in the lab with a timeout setting.
- Nothing here says what curl, or any other client, implements or intends.

**Reproduce:** `src/analysis/adaptive_timeout.py`. Data:
[`docs/figures/adaptive_timeout_data.json`](../figures/adaptive_timeout_data.json). Tests:
`src/tests/test_adaptive_timeout.py`.

**Evidence levels:**
- **Packet-level (pcap):** per slot, the TCP setup time, the winning family and the SYN count of
  the measured run drawn for that slot.
- **Derived (pcap − lab RTT):** every number computed over sequences. That includes means,
  shares, gap closed, hull distances and bootstrap intervals. The oracle is the existing per-run
  metric (winning family's lab ping RTT), unchanged.
- **Interpretation:** marked where it appears.

## Design, in brief

The full design is in the pre-registration.

**Sequences:**
- One destination, 60 connections per sequence, 1000 seeds per family.
- **Fixed-phase families:**
  - A: C0 → S1 → C0
  - B: C0 → S3 → C0
  - C: S1 → S3 → C0
- **Markov families:** D (mean dwell 10) and E (mean dwell 3) switch among C0, S1 and S3.
- **F:** C0 → S1 → S4 → C0. Designed but unscored: there are no S4 or IPv4-first measurements,
  and they were deprioritised for the finals.
- **Run draws:** each slot draws a run index from its own seed, the same for every policy. The
  policy only picks which measured cell the run comes from.

**Policies:**
- See only earlier outcomes in the same sequence: winner, setup time, whether an IPv6 attempt
  lost, the wait and the order used.
- Two tests guard against leakage:
  - the observation type has no condition or run field;
  - changing later slots never changes an earlier decision.

**The policies compared:**
- **fixed N:** the grid 50–500 ms. 200 is curl's documented default. 50 is below RFC 8305's
  recommended minimum and is marked † below.
- **trivial:** wait 100 after a connection whose IPv6 attempt lost, otherwise 200.
- **adaptive** (EDS-style):
  - an IPv6 loss at a wait ≥ 200 opens a failure memory: the next K connections use 100, then one
    probe at the normal wait;
  - K starts at 4, doubles after each failed probe and is capped at 32;
  - the normal wait is max(200, 1.5 × EWMA of IPv6 setup), snapped up.
- **adaptive-rtt** (the headline candidate):
  - normal wait W = snap_up(clamp(mean + 4·sd of the last 8 IPv6 wins, 100, 500));
  - with fewer than 2 IPv6 wins, W = 200;
  - an IPv6 loss at W starts suspect mode, with the same K schedule at 100 and probes at
    max(200, 2W).
- **ucb1:** UCB1 over 100–500 ms, as an online-learning baseline.
- **adaptive-reorder:** comparison only. It puts IPv4 first in suspect mode, which breaks
  IPv6-first for a while. Designed but unscored: there are no IPv4-first measurements, and they
  were deprioritised for the finals.

**Guarantees:** none of the scored policies waits less than 100 ms or uses IPv4 only. Tests check
both.

**Uncertainty:**
- The bootstrap resamples the 10 runs within each cell, 200 times; it never resamples sequences.
- The effective sample is 10 runs per cell.
- As registered, each replicate rescores seeds 1000–1199, while the point estimates use all 1000
  seeds. Those pre-registered intervals are kept unchanged.
- Beside them is a full-seed bootstrap (seeds 1000–1999, the same resampled cells in every
  replicate), **corrected after scoring, not pre-registered**. See the note on D and E below.

## Before and after: fixed 200 ms (curl's default) against the history policies

Mean TCP setup time per connection in ms. A–C carry 95 % bootstrap intervals over runs within
cells.

| Family | fixed 200 (before) | trivial | adaptive | adaptive-rtt | fixed 100 | fixed 50 † | oracle |
|---|---|---|---|---|---|---|---|
| A: C0 → S1 → C0 | 88.0 [87.6, 88.3] | 56.3 | 59.6 | 57.7 [57.5, 57.9] | 54.4 | 37.8 | 21.0 |
| B: C0 → S3 → C0 | 71.0 [70.7, 71.3] | 71.0 | 71.0 | 66.6 [66.5, 66.7] | 54.4 | 37.9 | 71.0 |
| C: S1 → S3 → C0 | 138.0 [137.7, 138.2] | 90.0 | 100.7 | 107.2 [107.0, 107.4] | 88.2 | 54.8 | 71.0 |
| D: Markov, dwell 10 | 125.8 | 92.6 | 100.4 | 97.6 | 81.1 | 51.2 | 65.8 |
| E: Markov, dwell 3 | 133.4 | 102.5 | 108.7 | 110.7 | 85.5 | 53.4 | 68.7 |

Share of S3 connections won by IPv6. S3 is healthy-but-slower IPv6 at about 171 ms RTT, so this
is the trade-off.

| Family | fixed 200 | trivial | adaptive | adaptive-rtt | fixed 100 | fixed 50 † |
|---|---|---|---|---|---|---|
| B | 1.00 | 1.00 | 1.00 | 0.75 | 0 | 0 |
| C | 1.00 | 0 | 0.45 | 0.45 | 0 | 0 |
| D | 1.00 | 0.58 | 0.82 | 0.61 | 0 | 0 |
| E | 1.00 | 0.53 | 0.68 | 0.42 | 0 | 0 |

`gap_closed_share` = (mean_fixed200 − mean_policy) / (mean_fixed200 − mean_oracle), over the same
slots:
- reported as it comes out, never clipped;
- "undefined" when |denominator| < 1 ms.

| Family | denominator (ms) | trivial | adaptive | adaptive-rtt | fixed 100 | fixed 50 † | fixed 300 |
|---|---|---|---|---|---|---|---|
| A | 66.99 | 0.47 | 0.42 | 0.45 [0.45, 0.46] | 0.50 | 0.75 | −0.50 |
| B | −0.03 | undefined | undefined | undefined | undefined | undefined | undefined |
| C | 67.02 | 0.72 | 0.56 | 0.46 [0.46, 0.46] | 0.74 | 1.24 | −0.50 |
| D | 59.92 | 0.55 | 0.42 | 0.47 | 0.74 | 1.24 | −0.50 |
| E | 64.64 | 0.48 | 0.38 | 0.35 | 0.74 | 1.24 | −0.50 |

- **B:** IPv6 wins S3 under the default, so the default's oracle there is the IPv6 RTT, and B has
  no gap to close.
- **Shares above 1 (fixed 50 in C–E):** they come from moving S3 connections to IPv4, below the S3
  oracle. That is why S3 is also reported by time and IPv6 share.

**Best fixed timeout in hindsight:**
- Over the whole grid, it is 50 ms in every family, which is below RFC 8305's recommended minimum.
- Among ≥ 100 ms, it is 100 ms in every family.
- On mean time, no history policy comes close to either.

## Per-family detail

Columns:
- **Mean, median, p95, max:** TCP setup time in ms. p95 and max are measured values (nearest
  rank).
- **S3→IPv4:** S3 connections moved to IPv4 per sequence, and the setup time each one saved
  against fixed 200 (pooled over 1000 sequences).
- **SYNs/conn:** SYNs on both families, retransmissions included (none occurred).

**A: C0×20 → S1×20 → C0×20 (IPv6 outage and recovery).** 95 % intervals as above.

| Policy | Mean | Median | p95 | Max | S1 mean | SYNs/conn | Gap closed |
|---|---|---|---|---|---|---|---|
| fixed 50 † | 37.8 [37.5, 37.9] | 21.1 | 72.4 | 72.7 | 71.6 | 1.33 | 0.75 |
| fixed 100 | 54.4 [54.2, 54.6] | 20.6 | 123.2 | 123.3 | 122.0 | 1.33 | 0.50 |
| fixed 150 | 71.2 | 21.0 | 173.1 | 173.5 | 172.0 | 1.33 | 0.25 |
| fixed 200 | 88.0 [87.6, 88.3] | 21.3 | 222.8 | 223.1 | 222.0 | 1.33 | 0.00 |
| fixed 300 | 121.5 | 21.4 | 324.1 | 324.7 | 322.9 | 1.33 | −0.50 |
| fixed 500 | 187.9 | 20.8 | 523.7 | 523.8 | 522.8 | 1.33 | −1.49 |
| trivial | 56.3 [55.9, 56.7] | 21.3 | 123.2 | 223.1 | 127.0 | 1.33 | 0.47 |
| adaptive | 59.6 [59.3, 60.0] | 21.3 | 123.3 | 223.1 | 137.0 | 1.33 | 0.42 |
| adaptive-rtt | 57.7 [57.5, 57.9] | 20.6 | 123.3 | 223.1 | 132.0 | 1.33 | 0.45 |
| ucb1 | 104.2 | 20.8 | 422.2 | 523.8 | 271.3 | 1.33 | −0.24 |

**B: C0×20 → S3×20 → C0×20 (IPv6 slower but working).**

| Policy | Mean | p95 | Max | S3 IPv6 share | S3→IPv4 (saved each) | SYNs/conn |
|---|---|---|---|---|---|---|
| fixed 50 † | 37.9 | 72.7 | 73.3 | 0 | 20 (99.1 ms) | 1.33 |
| fixed 100 | 54.4 | 122.8 | 123.0 | 0 | 20 (49.0 ms) | 1.33 |
| fixed 150 | 70.8 | 171.5 | 172.3 | 1.00 | 0 | 1.33 |
| fixed 200 | 71.0 | 171.9 | 171.9 | 1.00 | 0 | 1.00 |
| fixed 500 | 70.7 | 171.6 | 172.2 | 1.00 | 0 | 1.00 |
| trivial | 71.0 | 171.9 | 171.9 | 1.00 | 0 | 1.00 |
| adaptive | 71.0 | 171.5 | 172.9 | 1.00 | 0 | 1.00 |
| adaptive-rtt | 66.6 [66.5, 66.7] | 171.7 | 171.9 | 0.75 | 5 (49.0 ms) | 1.08 |
| ucb1 | 68.3 | 171.5 | 172.9 | 0.85 | 3 (49.0 ms) | 1.10 |

**C: S1×20 → S3×20 → C0×20 (broken IPv6 recovers through a slow phase).**

| Policy | Mean | p95 | Max | S1 mean | S3 IPv6 share | S3→IPv4 | SYNs/conn |
|---|---|---|---|---|---|---|---|
| fixed 50 † | 54.8 | 72.7 | 73.3 | 71.6 | 0 | 20 | 1.67 |
| fixed 100 | 88.2 [88.0, 88.5] | 123.2 | 123.3 | 122.0 | 0 | 20 | 1.67 |
| fixed 150 | 121.3 | 173.1 | 173.5 | 172.0 | 1.00 | 0 | 1.67 |
| fixed 200 | 138.0 [137.7, 138.2] | 222.8 | 223.1 | 222.0 | 1.00 | 0 | 1.33 |
| trivial | 90.0 [89.7, 90.2] | 123.2 | 223.1 | 127.0 | 0 | 20 | 1.67 |
| adaptive | 100.7 [100.4, 100.9] | 171.9 | 223.1 | 137.0 | 0.45 | 11 | 1.52 |
| adaptive-rtt | 107.2 [107.0, 107.4] | 171.9 | 423.3 | 157.1 | 0.45 | 11 | 1.52 |
| ucb1 | 154.7 | 422.6 | 523.8 | 282.3 | 0.80 | 4 | 1.45 |

**D (mean dwell 10) and E (mean dwell 3).** Point estimates over all 1000 seeds.

| Policy | D mean | D S1 mean | D S3 IPv6 | D SYNs | E mean | E S1 mean | E S3 IPv6 | E SYNs |
|---|---|---|---|---|---|---|---|---|
| fixed 100 | 81.1 | 122.0 | 0 | 1.60 | 85.5 | 122.0 | 0 | 1.64 |
| fixed 150 | 110.8 | 172.0 | 1.00 | 1.60 | 117.2 | 172.0 | 1.00 | 1.64 |
| fixed 200 | 125.8 | 222.0 | 1.00 | 1.30 | 133.4 | 222.0 | 1.00 | 1.32 |
| trivial | 92.6 | 131.6 | 0.58 | 1.42 | 102.5 | 148.9 | 0.53 | 1.47 |
| adaptive | 100.4 | 145.6 | 0.82 | 1.35 | 108.7 | 160.7 | 0.68 | 1.42 |
| adaptive-rtt | 97.6 | 147.4 | 0.61 | 1.42 | 110.7 | 180.1 | 0.42 | 1.51 |
| ucb1 | 140.3 | 278.8 | 0.84 | 1.39 | 151.1 | 284.9 | 0.85 | 1.42 |

**Note on D and E.** In the Markov families, the condition path depends on the seed. The
registered bootstrap rescored seeds 1000–1199, so its intervals are centred on that sample of
paths, not on the 1000-seed point. For example, fixed 200's D mean is 125.8 over 1000 seeds,
while its registered interval is [122.8, 123.3].

The full-seed bootstrap fixes this. It was **corrected after scoring and is not pre-registered**.
In A, B and C it agrees with the registered mean intervals to within 0.03 ms, because the paths there do
not depend on the seed.

Mean TCP setup time (ms), point over 1000 seeds, then both 95 % intervals:

| Family | Policy | Point | Pre-registered (seeds 1000–1199) | Corrected after scoring, not pre-registered (seeds 1000–1999) |
|---|---|---|---|---|
| D | fixed 100 | 81.1 | [79.5, 80.0] | [80.9, 81.4] |
| D | fixed 200 | 125.8 | [122.8, 123.3] | [125.5, 126.0] |
| D | trivial | 92.6 | [91.3, 91.8] | [92.4, 92.9] |
| D | adaptive | 100.4 | [98.5, 99.0] | [100.1, 100.6] |
| D | adaptive-rtt | 97.6 | [96.0, 96.3] | [97.4, 97.8] |
| E | fixed 100 | 85.5 | [83.9, 84.4] | [85.3, 85.7] |
| E | fixed 200 | 133.4 | [130.9, 131.4] | [133.1, 133.6] |
| E | trivial | 102.5 | [101.2, 101.6] | [102.3, 102.7] |
| E | adaptive | 108.7 | [107.2, 107.6] | [108.5, 108.9] |
| E | adaptive-rtt | 110.7 | [107.9, 108.2] | [110.6, 110.9] |

Every policy, metric and family has both sets in the data file: `ci95` is the pre-registered set,
and `ci95_full_seeds_corrected_after_scoring_not_preregistered` the corrected one.

Both sets measure run-to-run variability only, which is small: within each cell, setup times vary
by a few ms. Sequence-to-sequence variability is not covered by either; see the per-block headline
values.

## Headline (pre-registered): does adaptive-rtt lie above the fixed-timeout frontier?

**The test:**
- **Frontier:** the lower convex hull of the fixed timeouts ≥ 100 ms, in (S3 IPv6 share, mean
  time).
- **Points between two fixed timeouts:** what a per-connection random mix of those two measured
  timeouts gets. No connection uses an unmeasured timeout.
- **"Above":** hull time − adaptive-rtt time > 0, with the 95 % bootstrap interval excluding 0.

| Family | S3 IPv6 share | adaptive-rtt (ms) | hull (ms) | hull − policy (ms) | 95 % interval, pre-registered | Above? | 95 % interval, corrected after scoring, not pre-registered (full seeds) | not pre-registered: on seeds 1000–1199; per 200-seed block |
|---|---|---|---|---|---|---|---|---|
| B | 0.75 | 66.63 | 66.38 | −0.25 | [−0.36, −0.14] | no | [−0.36, −0.14]: no | −0.25; −0.25 … −0.24 |
| C | 0.45 | 107.21 | 103.08 | −4.14 | [−4.28, −4.02] | no | [−4.28, −4.01]: no | −4.14; −4.14 … −4.14 |
| D | 0.61 | 97.60 | 99.12 | **+1.52** | [0.55, 0.88] | **yes** | [1.33, 1.68]: **yes** | +0.74; +0.74, +2.26, +1.12, +1.29, +2.13 |
| E | 0.42 | 110.75 | 98.91 | −11.84 | [−10.85, −10.62] | no | [−11.96, −11.74]: no | −10.73; −10.73 … −12.77 |

The corrected intervals give the same answer as the registered ones in every family.

**The answer, by the registered rule:**
- adaptive-rtt is **above the frontier only in D**, the Markov family with mean dwell 10.
- In D it lies above in all five 200-seed blocks, by 0.7–2.3 ms. That is 1–2 % of its 97.6 ms
  mean, and about the size of the spread between C0 cell medians at different timeouts (20.12 to
  20.89 ms).
- **B:** behind by 0.25 ms. That is within the same C0 cell-to-cell spread, so B is effectively on
  the hull, as expected.
- **C:** behind by 4.1 ms, as expected: with no history, probes wait 2 × 200 = 400 ms.
- **E:** behind by 11.8 ms. With a mean dwell of 3, detection and probes lag the condition.

**Interpretation:** history lets adaptive-rtt use the short wait mostly where IPv6 is broken and a
longer one mostly where IPv6 is slow. When a condition lasts about 10 connections, that targeting
is worth slightly more than the detection and probe costs. When conditions change every few
connections (E), or each phase is entered once with a cold or mismatched history (B, C), the costs
win. The margin in D is small, and the 95 % interval leaves out sequence-to-sequence variability,
so D's "yes" holds for these sequences rather than as a general result.

## Expected against measured

The pre-registered expectations were computed by hand from the cell medians:

- **Fixed-phase families A, B and C:** every expected value was met, to within rounding.
  - S1 means, expected / measured, for fixed 50, 100, 200 and 300, trivial, adaptive and
    adaptive-rtt in A:
    72/71.6, 122/122.0, 222/222.0, 323/322.9, 127/127.0, 137/137.0, 132/132.0.
  - In C: adaptive-rtt 157/157.1.
  - S3 IPv6 share in B and C: all as expected.
  - SYNs per connection: all as expected.
  - gap_closed_share: all within 0.01.
  - B undefined: as expected (denominator −0.03 ms; the expectation said about −0.2 ms).
- **D and E:** every measured value falls inside its registered range.
- **ucb1 S1 means:** inside the registered 250–300 (A, C) and 230–300 (D, E) ranges.
- **Headline:**
  - B: expected "on the hull"; measured 0.25 ms behind, within the C0 cell spread.
  - C: expected "behind", and it was.
  - D: expected "on or behind"; measured **above** (+1.52 ms). **This is the one miss.**
  - E: expected "on or behind", and it was.

Every line of this comparison is in the data file (`expected_vs_measured`).

## Sensitivity check

This grid is labelled a sensitivity check. It was not used to choose anything: the registered
values are K₀ = 4 and a 100 ms suspect wait.

Mean TCP setup time per family (ms), then S3 IPv6 share for B–E.

| Policy | K₀ | Suspect wait | A | B | C | D | E | S3 v6 B | C | D | E |
|---|---|---|---|---|---|---|---|---|---|---|---|
| adaptive | 1 | 100 | 63.0 | 71.0 | 99.9 | 105.3 | 117.3 | 1.00 | 0.20 | 0.88 | 0.85 |
| adaptive | 4 | 100 (registered) | 59.6 | 71.0 | 100.7 | 100.4 | 108.7 | 1.00 | 0.45 | 0.82 | 0.68 |
| adaptive | 8 | 100 | 58.0 | 71.0 | 103.1 | 98.0 | 105.2 | 1.00 | 0.70 | 0.78 | 0.59 |
| adaptive | 4 | 150 | 73.8 | 71.0 | 123.8 | 115.3 | 125.2 | 1.00 | 1.00 | 1.00 | 1.00 |
| adaptive | 4 | 50 † | 45.3 | 71.0 | 77.2 | 85.6 | 93.2 | 1.00 | 0.45 | 0.82 | 0.68 |
| adaptive-rtt | 1 | 100 | 61.1 | 69.1 | 113.1 | 108.4 | 139.1 | 0.90 | 0.20 | 0.79 | 0.73 |
| adaptive-rtt | 4 | 100 (registered) | 57.7 | 66.6 | 107.2 | 97.6 | 110.7 | 0.75 | 0.45 | 0.61 | 0.42 |
| adaptive-rtt | 8 | 100 | 56.1 | 63.4 | 106.3 | 91.9 | 98.4 | 0.55 | 0.70 | 0.45 | 0.22 |
| adaptive-rtt | 4 | 150 | 71.9 | 69.9 | 130.4 | 116.5 | 142.5 | 0.95 | 1.00 | 0.95 | 0.95 |
| adaptive-rtt | 4 | 50 † | 43.4 | 63.3 | 83.7 | 80.3 | 92.3 | 0.75 | 0.45 | 0.61 | 0.42 |

All 24 rows are in the data file.

**What the grid shows** (Derived (pcap − lab RTT)):
- A longer memory (larger K₀) lowers mean time and gives up S3 IPv6 share.
- A 150 ms suspect wait keeps every S3 connection on IPv6 for adaptive, and 95 % for adaptive-rtt,
  because 150 > 171 − 21. It costs about 50 ms on every suspect S1 connection.

## What this says, and what it does not

**Packet-level (pcap):**
- In the 240 runs used, the outcome of a connection depends only on the condition and the wait:
  - C0: IPv6 wins in about 20.6 ms at every wait.
  - S1: IPv4 wins at the wait plus about 22 ms, with 2 SYNs.
  - S3: IPv4 wins at waits of 50 and 100; IPv6 wins at 150 and above (at about 171 ms).

**Derived (pcap − lab RTT), over the sequences above:**
- **Against curl's default:** every history policy cuts mean TCP setup time against fixed 200 ms.
  It does so by 23–48 ms in A, C, D and E, and closes 35–72 % of the default-to-oracle gap where
  that gap is defined.
- **Against a short fixed wait:** none of them beats fixed 100 ms on mean time. Fixed 100 ms is
  also the best fixed timeout ≥ 100 ms in hindsight.
- **Against the 50 ms reference:** nothing beats fixed 50 ms, which is below the recommended
  minimum.
- **What the history policies buy:** IPv6 on S3 connections. Fixed 100 ms gives up every one of
  them and saves 49 ms on each.
- **adaptive** (EDS-style) keeps the most, or joint most, S3 connections on IPv6 among the history
  policies (0.45–1.00).
- **adaptive-rtt** is faster than adaptive in A, B and D, and slower in C and E.
- **Headline:** adaptive-rtt is above the frontier of fixed timeouts ≥ 100 ms only in D
  (+1.52 ms, 1–2 %). It is on the frontier in B, and behind it in C and E.
- **The value of history here** is IPv6 share, not speed.
- **ucb1** with this reward scale explores close to round-robin in 60 connections. It does worse
  than fixed 200 ms in A, C, D and E.
- **Load:** no history policy sends more SYNs per connection than fixed 100 ms. Against fixed
  200 ms, adaptive and adaptive-rtt add up to 0.18 SYNs per connection (C), and trivial up to 0.33
  (C). The extra SYNs are all on S3, where IPv4 is started before IPv6 completes.

**Interpretation:**
- On this lab's paths, a short wait costs nothing on healthy IPv6 at 20 ms RTT. That is why short
  fixed waits look so good.
- The lab has no healthy IPv6 path with an RTT between 50 and 170 ms. That is where a computed
  wait would matter most: there, a 100 ms wait would move working IPv6 to IPv4, while a wait
  derived from history could keep it.
- The data cannot show the network-level congestion effect that RFC 8305's 100 ms minimum guards
  against. One client's time and SYN counts are not that.

**Limitations:**
- Curl only, one network, three conditions, 10 runs per cell.
- Sequences are synthetic compositions of single-scenario sessions.
- adaptive-reorder and family F are designed, with pre-registered expectations, but unscored.
  There are no IPv4-first measurements (and no S4 cells), and they were deprioritised for the
  finals.

## Related work

Each item was checked on its primary source on 2026-12-06. Two items were verified by the
reviewer from source excerpts and are marked as such.

- **RFC 8305 §5:**
  - "If the client has historical RTT data gathered from other connections to the same host or
    prefix, it can use this information to influence its delay."
  - "The Connection Attempt Delay MUST have a lower bound, especially if it is computed using
    historical data."
  - Recommended minimum 100 ms, default 250 ms, maximum 2 s; nothing below 10 ms.
- **RFC 8305 §4:** historical data "MUST NOT be used across different network interfaces".
- **draft-ietf-happy-happyeyeballs-v3-06**, 27 November 2026 (Pauly, Schinazi, Jaju, Ishibashi).
  27 November is the document's own date; the Datatracker lists the revision as 26 November.
  <https://www.ietf.org/archive/id/draft-ietf-happy-happyeyeballs-v3-06.txt>
  - §6 repeats the history sentence, the 250 ms default and the lower-bound requirement, and says
    of the 100 ms minimum: "This minimum value is required to avoid congestion collapse in the
    presence of high packet-loss rates."
  - §5.3: stateful clients "SHOULD add a Destination Address Selection rule between rules 8 and 9
    that prefers addresses with lower RTTs", and "Implementations that use historical data MUST
    ensure that clients with different historical data will eventually converge toward the same
    behaviors."
  - §9: such data must not be used across Provisioning Domains and "SHOULD be flushed whenever a
    device changes the PvD". This is why every sequence here starts with empty history.
  - We found no sentence in -06 about remembering failed IPv6 attempts or failed address families.
- **draft-xiao-v6ops-eds-03** (X. Xiao, 15 November 2026, Informational, not IETF-endorsed):
  - a short-lived "Recent IPv6 Failure Table" of failed IPv6 connection attempts;
  - its 10-minute expiry is cited there from draft-martin-ipv6-addr-selection-updates;
  - a later success can clear the state;
  - it does no active probing.
  - adaptive is "in the spirit of" this proposal. It is not an implementation of it.
- **Piraux and Bonaventure**, "Adaptive Address Family Selection for Latency-Sensitive
  Applications on Dual-Stack Hosts", ACM SIGCOMM CCR 54(4):2–13, 2024,
  doi:10.1145/3717512.3717514; arXiv 2309.05369.
  - The authors use EXP3 (§4.2), implemented in a DNS proxy (§6).
  - They evaluate it in four access networks with Chrome.
  - It chooses the address family per destination for latency on working paths.
  - ucb1 here is an online-learning baseline in that spirit. It chooses a wait, not a family.
- **Apple, IETF v6ops mailing list, 2015**,
  <https://mailarchive.ietf.org/arch/msg/v6ops/DYiI9v_O66RNbMJsx0NsatFkubQ/>. *Verified by
  reviewer from the source excerpt.*
  - It describes sending the SYN to the first address.
  - Its timers are "based on average and variance of the historical TCP RTT".
  - It is a design description; we found no published evaluation of it on broken paths.
  - adaptive-rtt (mean + 4·sd of recent IPv6 wins) is "in the spirit of" this description. It is
    not an implementation of it.
- **Bajpai and Schönwälder**, "Measuring the Effects of Happy Eyeballs", ANRW '16, pp. 38–44,
  doi:10.1145/2959424.2959429, <https://irtf.org/anrw/2016/anrw16-final9.pdf>. *Verified by
  reviewer from the source excerpt.*
  - In their measurements, with a 300 ms timer, slower IPv6 was preferred in about 90 % of cases.
  - Lowering the timer to 150 ms gave about a 10 % margin benefit, with the same IPv6 preference.

**Our difference from this work:**
- a focus on broken and slow-but-working IPv6 rather than latency on healthy paths;
- ground truth measured at packet level;
- the oracle and the fixed-timeout frontier as yardsticks;
- the design and expectations committed before scoring.

## Figure

[`fig6_adaptive_timeout_full`](../figures/fig6_adaptive_timeout_full.svg) (report) and
[`slides/slide_adaptive_timeout`](../figures/slides/slide_adaptive_timeout.svg) (B and C only).

**Axes:** mean TCP setup time against the share of S3 connections won by IPv6.

**Marks:**
- the fixed-timeout curve, dashed;
- trivial, adaptive, adaptive-rtt and ucb1 as points;
- the oracle as a dashed horizontal line;
- all tagged Derived (pcap − lab RTT).

In B, trivial, adaptive and fixed 200 coincide at (1.00, 71.0 ms).
