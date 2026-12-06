# Adaptive Happy Eyeballs timeout: pre-registration (curl, offline)

Committed on 2026-12-06, before any scoring code exists. It fixes the policies, the evaluation
sequences, the metrics and the expected results. Once scoring starts, nothing in this file
changes. The results go in [`adaptive_timeout.md`](adaptive_timeout.md), which compares them
with what is written here.

**Scope.**
- No new measurement, and no dataset is created or changed.
- Every scored outcome is a run already recorded in [`he-sweep`](../datasets/he-sweep.md).
- Curl only: it is the only client in the lab with a Happy Eyeballs timeout setting.
- Nothing here says what curl, or any other client, implements or intends.
- This is not a new mechanism. The standards allow history-based connection attempt delays without
  saying how to compute them. The contribution is a pre-registered, packet-level evaluation on
  broken and slow-but-working IPv6, measured against fixed timeouts and the oracle.

## 1. Measured cells

- **Cells used:** the 24 `curl@heN` cells of he-sweep, which are 3 conditions × 8 timeouts × 10
  runs = 240 runs.
- **Grid:** N ∈ {50, 100, 150, 200, 250, 300, 400, 500} ms.
- **Not used:** plain `curl`, the 30 runs of the validation control. `curl@he200` stands for
  "fixed 200 ms, curl's documented default".
- **Effective sample:** 10 runs per cell.

Cell medians of TCP setup time in ms. Winner and SYNs per run were the same for all 10 runs of
each cell; no cell has a SYN retransmission.

| N | C0 | S1 | S3 |
|---|---|---|---|
| 50 | 20.89, v6, 1 SYN | 71.58, v4, 2 | 71.81, v4, 2 |
| 100 | 20.57, v6, 1 | 121.81, v4, 2 | 121.81, v4, 2 |
| 150 | 20.58, v6, 1 | 171.80, v4, 2 | 170.83, v6, 2 |
| 200 | 20.71, v6, 1 | 221.96, v4, 2 | 170.98, v6, 1 |
| 250 | 20.57, v6, 1 | 271.89, v4, 2 | 170.94, v6, 1 |
| 300 | 20.59, v6, 1 | 322.89, v4, 2 | 170.97, v6, 1 |
| 400 | 20.12, v6, 1 | 422.19, v4, 2 | 170.94, v6, 1 |
| 500 | 20.43, v6, 1 | 522.99, v4, 2 | 170.85, v6, 1 |

**Rules about timeouts.**
- **50 ms** is below RFC 8305's recommended minimum Connection Attempt Delay of 100 ms. HEv3 -06
  §6 has the same minimum. 50 ms appears only as a labelled reference and is never a policy
  choice.
- **Snap rule:** a wait that is not on the grid is rounded up to the next measured value. Above
  500 it becomes 500. Interpolating between timeouts is never allowed.

## 2. Evaluation sequences

- **What a sequence is:** one destination's connections, in order, 60 slots long.
- **What each slot holds:** a hidden condition (C0, S1, S3; S4 in family F).

| Family | Phases |
|---|---|
| A | C0×20 → S1×20 → C0×20 (IPv6 outage and recovery) |
| B | C0×20 → S3×20 → C0×20 (IPv6 slower but working) |
| C | S1×20 → S3×20 → C0×20 (broken IPv6 recovers through a slow phase) |
| D | Markov over {C0, S1, S3}, mean dwell 10 slots |
| E | Markov over {C0, S1, S3}, mean dwell 3 slots |
| F | C0×20 → S1×10 → S4×10 → C0×20 (IPv4 outage while a policy may be IPv4-first) |

**Markov families (D, E).**
- A sequence starts in C0.
- Before each later slot, the condition switches with probability 1/dwell.
- A switch goes to one of the other two conditions, uniformly.

**Seeds and draws.**
- **Seeds:** 1000–1999 for every family.
- **Condition path:** drawn from `random.Random(f"path:{family}:{seed}")`.
- **Run draws:** for every slot, a repetition index r ∈ 1..10 is drawn from
  `random.Random(f"rep:{family}:{seed}")`. It is drawn uniformly, with replacement, and
  independently of the policy.
- **Common random numbers:** every policy uses the same r in the same slot.
- **Slot outcome:** the measured run of cell (condition, the policy's wait and address order, r).
- **History:** cleared at the start of each sequence. The design rule is to clear history on a
  network change: HEv3 -06 §9 does not allow history to be used across provisioning domains. The
  lab has one network, so no change happens inside a sequence.

**When a family is scored.**
- **F:** needs S4 cells (in normal and IPv4-first order) that he-sweep lacks. It is scored only
  after the proposed `policy-cells` dataset exists.
- **adaptive-reorder:** needs IPv4-first cells, so it too is scored only then.

**Leakage.**
- **Order of calls:** the evaluator calls `policy.choose()`, then draws the run, then calls
  `policy.observe(obs)`.
- **What `obs` holds:**
  - the wait and address order used;
  - the winning family;
  - the TCP setup time;
  - `v6_lost`: an IPv6 attempt is in the pcap and IPv4 won;
  - the SYN count.
- **What never reaches the policy:** the condition label and the current slot's run. They have no
  field in the observation type.
- **Tests:**
  - changing slots i..59 never changes the decision at slot i;
  - the observation type has no condition or run field.

## 3. Policies (all parameters fixed here)

Every policy below orders IPv6 first, except adaptive-reorder in suspect mode. None ever uses
IPv4 only.

**Fixed timeouts.**
- **Grid curve:** every grid value, fixed for the whole sequence.
- **fixed 200:** curl's documented default.
- **fixed 300.**
- **Best fixed in hindsight, two versions.** Both are chosen per family on the test seeds:
  - over the whole grid (50 included, and labelled when chosen);
  - among timeouts ≥ 100 ms.

**trivial.** Wait 100 ms if the previous connection to this destination had `v6_lost`.
Otherwise, and with no history, wait 200 ms.

**adaptive** (EDS-style: an expiring IPv6 failure memory and an EWMA).

*State:*
- `ewma`, empty to start;
- K = 4;
- `suspect` = false;
- `left` = 0.

*Normal wait:*
- With an `ewma`: N = snap_up(max(200, 1.5·ewma)).
- With no `ewma`: N = 200.

*choose:*
- If `left` > 0: wait 100.
- Otherwise: wait N. In suspect mode, this connection is the probe.

*observe, in order:*
1. IPv6 won:
   - `ewma` ← setup if `ewma` is empty, else 0.3·setup + 0.7·ewma;
   - leave suspect mode: `suspect` = false, K = 4, `left` = 0.
2. `v6_lost` at a wait ≥ 200 ms (a failure):
   - if already suspect (a failed probe): K ← min(2K, 32); otherwise K = 4;
   - `suspect` = true, `left` = K.
3. Otherwise, if the wait was 100: `left` ← `left` − 1.

A loss at 100 ms is not a failure signal: it shows only that IPv6 was not ready in time.

**adaptive-rtt** (the headline candidate).

*State:*
- `H`: the setup times of the last 8 IPv6 wins;
- `suspect`, `left` and K, as in adaptive.

*Normal wait:*
- With 2 or more samples in `H`: W = snap_up(clamp(mean(H) + 4·sd(H), 100, 500)), where sd is
  the sample standard deviation (n − 1).
- With fewer than 2 samples: W = 200.
- There is no 200 floor.

*choose:*
- If `left` > 0: wait 100.
- Else, if `suspect`: probe in normal order with P = snap_up(max(200, 2·W)).
- Else: wait W.

*observe:*
- **IPv6 won** (in normal mode, on a probe or in a suspect slot):
  - if setup > W (W computed before this update): restart `H` = [setup], because the path got
    slower;
  - otherwise append setup to `H`;
  - leave suspect mode: `suspect` = false, K = 4, `left` = 0.
- **`v6_lost` at the normal wait W:** `suspect` = true, K = 4, `left` = 4.
- **`v6_lost` on a probe:** K ← min(2K, 32), `left` = K.
- **`v6_lost` in a suspect slot (100 ms):** `left` ← `left` − 1.

*Clarification:* an IPv6 win in a 100 ms suspect slot also leaves suspect mode, just as a probe
win does. That is the same rule adaptive uses.

*Guarantees, each with a test:*
- the wait is never below 100;
- the order is always IPv6 first, with IPv4 as fallback.

**adaptive-reorder** (comparison only, not the headline). Detection, history and probes are the
same as adaptive-rtt; only suspect mode differs:
- **Suspect slots:** IPv4 goes first, with IPv6 as the fallback after 200 ms.
- **Probes:** normal order (IPv6 first) at P.
- **Symmetric exit:** if IPv4 loses while it went first (IPv6 wins as the fallback), suspect mode
  ends at once.
- **Never IPv4 only.**

It breaks IPv6-first for a while, and that is stated wherever it appears. No IPv4-first runs
exist yet, so the expected result below is all there is until `policy-cells` is measured.

**ucb1** (optional online-learning baseline; compare the EXP3 bandit of Piraux & Bonaventure).
- **Arms:** {100, 150, 200, 250, 300, 400, 500} ms, per destination.
- **Reward:** −setup_ms / 1000.
- **Index:** mean reward + sqrt(2·ln t / n_arm).
- **Start:** each arm is played once, in ascending order.
- **Ties:** go to the smaller wait.

There is no offline or trained model: 3 conditions × 8 timeouts × 10 runs cannot support one.

**oracle.** The existing per-run metric, unchanged (`oracle_setup_ms`: the winning family's lab
RTT before the run). For a slot, it is the oracle of the `curl@he200` run with the slot's r.

**Sensitivity check, not used to pick anything.** The grid K₀ ∈ {1, 2, 4, 8} × suspect wait
∈ {50, 100, 150} ms, for adaptive and adaptive-rtt, on families A–E.

## 4. Metrics

**Per slot** (`Packet-level (pcap)`):
- TCP setup time, as defined in `docs/run_record_schema.md`;
- winning family;
- SYNs on both families, retransmissions included.

**Per policy and family** (`Derived (pcap − lab RTT)`), pooled over all slots of seeds
1000–1999:
- mean, median, p95 and max TCP setup time, overall and on S1 and S3 slots (p99 would only
  repeat the largest of a cell's 10 runs);
- IPv6 share: overall, and on S3 slots;
- SYNs per connection;
- the trade-off: S3 slots moved to IPv4, and the TCP setup time saved on them;
- `gap_closed_share` = (mean_fixed200 − mean_policy) / (mean_fixed200 − mean_oracle), over the
  same slots.
  - If |denominator| < 1 ms, the share is reported as "undefined".
  - A share that is above 1 or below 0 is reported as it is, never clipped.
  - In S3 the default's oracle is the IPv6 RTT (about 171 ms), because IPv6 wins. A policy that
    moves S3 to IPv4 can therefore beat the oracle. S3 is reported by time and IPv6 share instead.

**Uncertainty.**
- **Method:** bootstrap over the 10 runs within each cell, never over sequences.
- **Replicates:** 200, seed 20261206.
- **Each replicate:** resamples every cell's runs with replacement, then rescores seeds 1000–1199
  of each family.
- **Interval:** the 2.5–97.5 percentiles.
- **Point estimates:** use all 1000 seeds.

**Headline question** (pre-registered): does adaptive-rtt lie above the fixed-timeout frontier
among timeouts ≥ 100 ms? That is, does it have a lower mean time at the same S3 IPv6 share?
- **Families:** asked for B, C, D and E (A has no S3 slots).
- **Frontier:** the lower convex hull of the fixed ≥ 100 ms points (S3 IPv6 share, mean time).
- **Points on the hull:** a point between two fixed timeouts is what a per-connection random mix
  of those two measured timeouts would get. Every connection still uses a measured timeout, so
  this is not interpolation between timeouts.
- **"Above":** hull time − adaptive-rtt time > 0, with the bootstrap interval excluding 0.

**Limitations.**
- One client's time and packets only.
- The lab cannot show the network-level congestion effect that RFC 8305's minimum guards against.
- The lab has no healthy IPv6 path with an RTT between 50 and 170 ms. So the data cannot show a
  cost of short waits on such a path, except S3 at 171 ms.

## 5. Expected result

**Method.**
- Computed by hand from the cell medians in §1, before the scoring code existed.
- Families A, B, C and F are walked slot by slot, with every cell replaced by its median.
- D and E are given as ranges from reasoning.
- adaptive-reorder and every F number assume that the unmeasured cells mirror the measured ones:
  - an IPv4-first wait of 200 on a healthy IPv4 path gives about 21 ms, 1 SYN, IPv4 wins;
  - IPv4-first on S4 gives about 221 ms, 2 SYNs, IPv6 wins;
  - normal order on S4 gives about 21 ms, 1 SYN, IPv6 wins.
- These are expectations, not results.

### Mean TCP setup time on S1 slots (ms)

| Policy | A | C | D (range) | E (range) | F (unscored) |
|---|---|---|---|---|---|
| fixed 50 (below RFC min.) | 72 | 72 | 72 | 72 | 72 |
| fixed 100 | 122 | 122 | 122 | 122 | 122 |
| fixed 200 | 222 | 222 | 222 | 222 | 222 |
| fixed 300 | 323 | 323 | 323 | 323 | 323 |
| trivial | 127 | 127 | 125–140 | 135–170 | 132 |
| adaptive | 137 | 137 | 140–165 | 160–210 | 142 |
| adaptive-rtt | 132 | 157 | 135–180 | 140–200 | 132 |
| adaptive-reorder (unscored) | 46 | 71 | — | — | 51 |
| ucb1 | 250–300 | 250–300 | 230–300 | 230–300 | — |

**Where the A and C numbers come from.**
- **adaptive-rtt in A:** W = 100, because C0 history gives mean + 4·sd ≈ 23 → clamped to 100. The
  first S1 slot costs 122. The probes are at P = 200 and cost 222. That gives 18 × 122 + 2 × 222.
- **adaptive-rtt in C:** there is no history, so W = 200. The first slot costs 222. The probes are
  at P = 400 and cost 422 each. That gives 222 + 2 × 422 + 17 × 122.
- **adaptive:** 3 × 222 + 17 × 122. Its normal wait never goes below 200.
- **Bottom line:** adaptive-rtt pays for probes to tell broken from slow. Its S1 mean lies between
  fixed 100 and adaptive in A. In C it lies above adaptive, because its probes wait 2·W = 400.

### IPv6 share on S3 slots

| Policy | B | C | D (range) | E (range) |
|---|---|---|---|---|
| fixed 50 / 100 | 0 | 0 | 0 | 0 |
| fixed ≥ 150 | 1.00 | 1.00 | 1.00 | 1.00 |
| trivial | 1.00 | 0 | 0.3–0.8 | 0.3–0.8 |
| adaptive | 1.00 | 0.45 | 0.6–0.95 | 0.5–0.9 |
| adaptive-rtt | 0.75 | 0.45 | 0.4–0.8 | 0.3–0.7 |
| adaptive-reorder (unscored) | 0.75 | 0.45 | — | — |

**Why.**
- **adaptive-rtt in B:** C0 history gives W = 100. IPv6 loses the first 5 S3 slots: the first at
  W, then 4 suspect slots. The probe at 200 is won by IPv6 at 171 > W, so `H` restarts and W
  becomes 200.
- **C (adaptive and adaptive-rtt):** suspect mode carries over from S1 (K = 16), so 11 S3 slots
  run at 100. The probe then succeeds.
- **trivial in C:** stays at 100 through S3, because a loss at 100 is again `v6_lost`.

### SYNs per connection

| Policy | A | B | C |
|---|---|---|---|
| fixed 200 | 1.33 | 1.00 | 1.33 |
| fixed 100 | 1.33 | 1.33 | 1.67 |
| trivial | 1.33 | 1.00 | 1.67 |
| adaptive | 1.33 | 1.00 | 1.52 |
| adaptive-rtt | 1.33 | 1.08 | 1.52 |

- S1 always costs 2 SYNs, whatever the wait, because no S1 retransmission falls before 523 ms.
  The policies differ only on S3.
- adaptive-reorder (unscored): A 1.05, because IPv4-first suspect slots in S1 send 1 SYN.

### Gap closed and headline

**`gap_closed_share`:**

| Family | fixed 50 | fixed 100 | trivial | adaptive | adaptive-rtt | fixed 300 |
|---|---|---|---|---|---|---|
| A | 0.75 | 0.50 | 0.48 | 0.43 | 0.45 | −0.50 |
| B | undefined | undefined | undefined | undefined | undefined | undefined |
| C | 1.24 | 0.74 | 0.72 | 0.56 | 0.46 | — |

- In B the denominator is about −0.2 ms: C0 setup is slightly below the lab RTT, and S3 has no
  gap.
- In C, shares above 0.5 come partly from moving S3 to IPv4 below the S3 oracle.

**Best fixed in hindsight:**
- over the whole grid: 50 ms in every family (below RFC 8305's recommended minimum);
- among ≥ 100 ms: 100 ms in every family.
- No policy beats fixed 50 on mean time, because short waits cost nothing on C0 at 20 ms RTT.

**Headline (expected answer: no).**
- **B:** adaptive-rtt (0.75, 66.7 ms) lies on the 100–150 hull (66.6 ms at 0.75), not above it.
- **C:** adaptive-rtt (0.45, 107.2 ms) lies behind the hull (103.0 ms at 0.45), because of its
  400 ms probes.
- **D and E:** expected on or behind the hull.

**ucb1:** expected worst of the adaptive policies. With rewards on this scale, the exploration
bonus is larger than the reward gaps over 60 slots, so it plays close to round-robin.

**Interpretation, expected.** On this data, history keeps IPv6 on slow-but-working paths more
than a short fixed wait does, but it does not buy speed over one. The 100 ms minimum and the cost
of probing set the floor.

## 6. Related work (checked on primary sources)

**RFC 8305 §5:**
- "If the client has historical RTT data gathered from other connections to the same host or
  prefix, it can use this information to influence its delay."
- "The Connection Attempt Delay MUST have a lower bound, especially if it is computed using
  historical data."
- The recommended minimum is 100 ms, the default 250 ms, and the maximum 2 s.

**RFC 8305 §4:** history "MUST NOT be used across different network interfaces".

**draft-ietf-happy-happyeyeballs-v3-06** (Pauly, Schinazi, Jaju, Ishibashi). The text is dated
27 November 2026; the datatracker lists the revision as 26 November.
- **§6** repeats the history sentence, the 250 ms default, the 100 ms minimum and the lower-bound
  sentence. It adds: "This minimum value is required to avoid congestion collapse in the presence
  of high packet-loss rates." A subsequent attempt "MUST NOT be started within 10 milliseconds".
- **§5.3:** stateful clients "SHOULD add a Destination Address Selection rule between rules 8 and 9
  that prefers addresses with lower RTTs". "Implementations that use historical data MUST ensure
  that clients with different historical data will eventually converge toward the same behaviors."
- **§9:** historical data used for the Connection Attempt Delay must not be used across PvDs, and
  "SHOULD be flushed whenever a device changes the PvD".
- **Failed attempts:** no sentence in -06 asks a client to remember failed IPv6 attempts or failed
  address families.

**draft-xiao-v6ops-eds-03** (Xiao, 15 November 2026, Informational, not IETF-endorsed).
- Keeps a "Recent IPv6 Failure Table" that "is short-lived".
- Its 10-minute expiry is cited there from draft-martin-ipv6-addr-selection-updates.
- A later success can clear the state.
- No active probing.

**Piraux & Bonaventure**, "Adaptive Address Family Selection for Latency-Sensitive Applications on
Dual-Stack Hosts", ACM SIGCOMM CCR 54(4):2–13, 2024, doi:10.1145/3717512.3717514. Also on arXiv
as 2309.05369.
- Uses EXP3 (§4.2).
- Implemented in a DNS proxy (§6) and evaluated in four access networks with Chrome.
- Chooses the address family per destination, for latency on working paths.

**Not verified on the primary source.** We cite these only as background, without details:
- **Apple's 2015 v6ops-list description** of history-based timers. The list archive refused
  automated access.
- **Bajpai & Schönwälder**, "Measuring the Effects of Happy Eyeballs", ANRW '16, pp. 38–44,
  doi:10.1145/2959424.2959429. The bibliographic details are confirmed; the content (300 vs
  150 ms, home probes) is not.

The policies here are "in the spirit of" EDS and of history-based timers. They do not implement
either.
