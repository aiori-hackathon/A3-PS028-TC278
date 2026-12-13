# The race over a real 802.11 link (planned datasets `wifi-real` and `wifi-real-crossover`)

**Status: design and prediction only (11 Dec 2026). Nothing has been set up or run. No RTT, ping,
scan or client data from this testbed exist yet, and the machine check has not run.** The
[prediction](#prediction-committed-before-any-run) is frozen by the commit that adds this file; anything
learned later goes into dated addenda below it, never into the prediction itself.

**Label: "Real 802.11 radios (isolated lab BSS)".** Two real radios in one laptop, talking over the air
on a BSS that only the lab uses. It is not a real network: there is no ISP, no router and no home AP
in the path. The air is shared with whatever else is on the channel, which the lab neither controls
nor records beyond a count. These data are never pooled with, or certified like, the veth lab data or
the `wifi-sim` data, and are skipped by every lab total.

## Question

Does the Happy Eyeballs race change when the shared dual-stack link is a real radio link instead of a
simulated one (`wifi-sim`) or a veth pair (core)? Same cells as `wifi-sim`: C0 and S1–S6 × curl and
Chromium × 20 repetitions, plain HTTP. For each cell: winning family, inter-family attempt delay, TCP
setup time, DNS time, and the link's own contribution to each.

`wifi-sim` showed that the Linux 802.11 stack and a shared link changed nothing beyond 1 ms. What it
could not show, by construction, is the effect of a real medium: airtime, rate control, link-layer
retries, contention, USB and PCIe driver paths, and their jitter. This testbed adds exactly those, and
nothing else that the lab can avoid.

## What differs from `wifi-sim`

| | `wifi-sim` | `wifi-real` |
|---|---|---|
| Radios | two mac80211_hwsim radios, created by name | AP: TP-Link Archer T2U Plus (`rtw88_8821au`, USB); STA: the laptop's RTL8852BE (`rtw89_8852bte`, PCIe) |
| Medium | in-kernel frame delivery, no airtime, no loss | the air; 5 GHz channel 36 (5180 MHz), 20 MHz, or the 2.4 GHz fallback below |
| PHY | 802.11n configured, 1.0 Mbit/s reported | 802.11n, 20 MHz (both radios support more; 20 MHz 802.11n is common to both) |
| Retries, rate control | none | the drivers' own; recorded, not controlled |
| Other traffic on the channel | none | unknown; counted once per session (BSS count and strongest signal only) |
| Regulatory domain | world (`00`), never changed | set to `IN` at runtime for the session, restored to `00` |
| Host coupling | none (radios never in the host) | the host's own Wi-Fi card is moved out of the host for the session |
| Kernel | 7.0.0-43-generic | **7.0.0-43-generic**, the same, booted from GRUB; setup refuses any other |

Everything else is `wifi-sim`'s: one dual-stack BSS, the lab addresses on the shared link, static
`nud permanent` neighbours, per-family netem on the server side only (`src/lab/family_netem.sh` on the
AP interface and its ifb), the client interface left with its default qdisc and never shaped, DNS over
the ctl veth, nginx and the lab DNS server in hl-server, the scenario netem values, the capture point
in hl-client, the isolation and classification checks, the settle step, the per-run link checks and
the metric definitions.

## Set-up (chosen design)

Scripts (added with this document; **none has been run**): `src/lab/wifi_real_setup.sh`,
`wifi_real_teardown.sh`, `wifi_real_restore.sh`, `wifi_real_verify.sh` (up / down) and the sourced
`wifi_real.sh`; configuration in `src/lab/lab.env` (`WIFIR_*`). Their text parsers are tested in
`src/tests/test_wifi_real_lab.py`.

### Order of a campaign day

1. Boot 7.0.0-43-generic from GRUB.
2. **Machine check** on the veth lab, radios untouched (see [below](#machine-check-before-the-radios-move)).
   It must pass before step 3.
3. Move the host's internet to Ethernet or USB tethering.
4. `sudo src/lab/wifi_real_setup.sh` (radios moved, regulatory domain, channel, BSS, verify).
5. Characterisation, then the verify-only pilot, then one `make demo` run per client.
6. The `wifi-real` campaign (C0, S1–S6 × 2 × 20), then the `wifi-real-crossover` extension.
7. `sudo src/lab/wifi_real_teardown.sh` (restore first, then the namespaces, then both verify steps).

Steps 5 and 6 need orchestrator support (`--link wifi-real`), which is a later step.

### Hardware and identity

- **AP radio:** TP-Link Archer T2U Plus, driver `rtw88_8821au` (USB). Moved into **hl-server**.
- **STA radio:** the laptop's RTL8852BE, driver `rtw89_8852bte` (PCIe; the sysfs driver name, read on
  11 Dec 2026), host interface `wlp1s0`. Moved into **hl-client**.
- Both report `AP` among their interface modes and `set_wiphy_netns` among their commands (checked by
  Sam; for the RTL8852BE also seen read-only on 11 Dec 2026).
- **Each radio is identified by its driver, never by phy index or interface name** (`phyN` changes when
  the dongle is re-plugged). The two drivers differ; setup refuses unless exactly one phy has each.
- **No hardware address is kept in the repository.** Each radio's permanent MAC is read from its
  phy's own sysfs when needed (to restore it, and to derive the dongle's host interface name, which
  systemd builds from the MAC as `wlx<MAC>`). On air, in records and in captures the radios carry the
  lab's locally administered MACs.
- Physical placement, fixed for the whole campaign and recorded in the manifest: the dongle on a USB
  extension cable, about 1 m from the laptop, same position every session. A dongle plugged straight
  into the laptop sits centimetres from the internal antennas, where the receivers may saturate.

### Isolation from the host (the exception to the host Wi-Fi rule, and how it is bounded)

The lab safety rules say the host's Wi-Fi interface is never touched. This testbed needs the host's own
Wi-Fi card, so it is the one deliberate exception, made at Sam's request (Step 3, 11 Dec 2026; also
recorded in `CLAUDE.md`). It is bounded as follows:

- **Internet first.** Setup refuses to start while any host default route (IPv4 or IPv6) uses either
  radio's interface. No script adds or deletes a host route; it only refuses. (On 11 Dec 2026
  `ip -br link` showed no Ethernet interface, so USB tethering is the likely path.)
- **NetworkManager lets go first.** `nmcli device set <if> managed no` for both radio interfaces,
  runtime only: it does not survive a reboot or an NM restart and is never written to NM's
  configuration. The previous managed state is saved in the run directory for the restore.
- **Then the move.** Each phy moves with `iw phy <phy> set netns name <ns>`; its interface moves with
  it. Inside the namespace the phy is renamed (`hl-phyrap`, `hl-phyrsta`), the interface renamed
  (`hl-rap`, `hl-rsta`) and given the lab MAC. These names differ from `wifi-sim`'s (`hl-phyap`,
  `hl-wap`, ...), so neither variant's checks can mistake one for the other; `teardown.sh` and
  `verify.sh up` refuse while the testbed is up and point to the `wifi_real_*` scripts.
- **rfkill is global**, as in `wifi-sim`: no Wi-Fi, airplane-mode or rfkill toggling on the host while
  the testbed is up; verify checks both radios are unblocked (read in each phy's namespace).
- **Restore.** `src/lab/wifi_real_restore.sh` puts both radios back, wherever they are and whatever
  state they are in: it stops the lab daemons; finds each radio by driver in hl-client, hl-server or
  the host; sets its interface down; restores the permanent MAC, the interface name and the phy name
  (`phy<index>`, the kernel's own default); moves the phy to the host namespace
  (`iw phy <phy> set netns 1`); hands it back to NetworkManager; and sets the regulatory domain back to
  `00`. A radio already restored is left alone, so it is safe to run at any time. Setup runs it on any
  failure (an EXIT trap), and teardown runs it first. It ends with its own check: both radios in the
  host namespace under their original names, with their permanent MACs, NetworkManager's managed state
  as before setup, and the domain `00`.
- **Never rely on namespace deletion.** In the kernel source (`net/wireless/core.c`, the pernet exit
  hook), cfg80211 moves a real wiphy back to the initial namespace when its namespace is deleted (hwsim
  instead deletes the radio). This is read from the source, not tested here. Teardown restores both
  radios *before* any namespace goes, and stops if the restore fails. Were a namespace deleted first
  anyway, the radio would come back under its lab names; the restore finds it by driver in the host and
  renames it.
- **Last resort:** a reboot. Namespaces, `/run` and NM's runtime `managed no` do not survive it, and
  the regulatory domain is set at runtime only.

### Regulatory domain and channel

Seen read-only on 11 Dec 2026: the global domain was `00` (world), which lists 5170–5250 MHz as
PASSIVE-SCAN, while `iw phy phy0 channels` listed 5180 MHz without a no-IR flag. Why the two differ is
not established here (the driver's own regulatory data and cfg80211 beacon hints are both possible,
Interpretation). The AP dongle's flags could not be read (not plugged in).

- **`iw reg set IN`, at runtime only**, after both radios are in their namespaces. Never a hostapd
  `country_code`, never 802.11d or 802.11h, never persisted. The domain before and after is printed,
  saved in the run directory and recorded in the manifest. The restore sets `00` and checks it at once.
  (After the restore, NetworkManager may reconnect the host's Wi-Fi to the home network, whose country
  hints can change the domain again; `verify down` therefore records the domain and does not judge it.)
- **Then the channel flags of both radios** are read, each in its namespace. Channel 36 is used only if
  5180 MHz carries none of no-IR, radar detection, passive scan or disabled on **either** radio.
- **Otherwise the 2.4 GHz fallback**: whichever of channels 1, 6 and 11 the survey shows with the fewest
  BSSes (ties: the lowest channel number), chosen by setup before any run. The chosen channel must
  itself be usable on both radios, or setup stops. The choice, its reason and the survey are recorded.
- **The survey**: one scan from the station on 5180, 2412, 2437 and 2462 MHz, before the lab BSS
  exists (a busy scan is retried up to three times). Per frequency, only the number of BSSes heard and
  the strongest signal are kept. No SSID or BSSID is stored (they belong to neighbours). A frequency the
  station cannot scan (disabled or absent in its channel list) is recorded as not scanned and is never
  picked.

### The BSS

- hostapd in hl-server, wpa_supplicant (no `-u`, no D-Bus, own control directory) in hl-client, both
  under `env -i`, configs in `/run/hl-wifi-real/`.
- `hw_mode=a` on channel 36 (`g` on the fallback), `ieee80211n=1`, no `ht_capab` (so 20 MHz),
  `wmm_enabled=1`, WPA2-PSK/CCMP, no rekeying, no inactivity polling. SSID `hl-lab-real`, the lab's
  not-a-secret PSK.
- wpa_supplicant: `scan_freq` and `freq_list` set to the chosen frequency only, no bgscan,
  `p2p_disabled=1`.
- Station power save off (`iw dev hl-rsta set power_save off`), checked by verify.
- The client interface keeps the driver's default qdisc; verify accepts `noqueue`, `mq`, `fq_codel` or
  `pfifo_fast`, as in `wifi-sim`.
- Settle step (10 s quiet in every band, at most 60 s), then `wifi_real_verify.sh up`. Its RTT lines
  check reachability only; the point targets come with the characterisation (below).

### What each session records about the air (never used to adjust a result)

- **Per session:** regulatory domain before and after, channel flags of both radios, channel and the
  reason it was chosen, the survey, negotiated rates and flags (as `wifi-sim`), station signal, driver
  and firmware versions of both radios.
- **Per run** (orchestrator step, later): the AP's counters for the lab station before and after the
  capture (`tx retries`, `tx failed`, `rx drop misc`, beacon loss). Deltas go in the run's link block.
  A counter the driver does not report is `NA`, never 0.

### Capture point and what it means here

As in `wifi-sim`, tcpdump in hl-client taps `hl-rsta` at the hand-off to mac80211, before its queues,
the driver, the PCIe bus and the air. A SYN's timestamp is when it was handed to the 802.11 stack, not
when it went on air, and a SYN-ACK's is when the stack passed it up. All air time, retries and driver
time of a handshake therefore sit inside the measured handshake and inside the ping RTT, not before
the first SYN. This is why the inter-family attempt delay should not see the link (prediction D1).

## Machine check (before the radios move)

On 7.0.0-43-generic, with the veth lab and the radios untouched: C0 and S1 × curl and Chromium × 20,
plain HTTP, as dataset `machine-check-43` with its own manifest. It is compared with `veth-control-43`
(the same cells on the same kernel, 5–6 Dec 2026) by `src/analysis/machine_check.py`, using the
`wifi_vs_veth.EXPECT` rule unchanged (winning family: identical counts; inter-family attempt delay and
TCP setup time: a mismatch only if |median difference| > 1 ms **and** the 95 % bootstrap CIs do not
overlap).

**Pre-registered: 0 mismatches, and every record of both datasets on 7.0.0-43-generic.** Any mismatch
stops the wifi-real campaign; the check's numbers are reported and nothing is adjusted. The check shows
that the machine, the kernel and the veth lab still give the 5–6 Dec results, so a wifi-real − wifi-sim
difference is not a change of the machine since then.

## Scenarios

**`wifi-real`:** the lab's, unchanged: C0, S1–S6 (netem values and verify targets as in
`src/config/scenarios.yaml`, the S6 AAAA delay on the lab DNS server), 2 clients × 20 repetitions,
plain HTTP, `wifi-sim`'s run order. Nothing is compensated for the radio's own delay.

**`wifi-real-crossover` (extension, own manifest):** curl `Gv6d200` (IPv6 RTT 220 ms) and Chromium
`Gv6d300` (320 ms), **100 runs each**, over the same link and in the same session as `wifi-real`. On the
veth lab both cells sit about 1 ms on the IPv6 side of the client's measured T, and both went 5/5 to
IPv6 in the latency sweep. These are the only cells where the real link's own jitter can change the
outcome, so they are the real test of the jitter model here.

*Why 100 runs (basis recorded before any data):* at an IPv6 win fraction near 0.5 the Wilson 95 %
interval is about 0.40–0.60 with 100 runs (0.37–0.63 with 50, 0.30–0.70 with 20). A model 15 points
off is then caught about 87 % of the time with 100 runs, about 62 % with 50 and about 25 % with 20.
Those figures are exact binomial probabilities that a true fraction of 0.65 (or 0.35) gives a Wilson
interval excluding a predicted 0.50 (87.5 %, 62.2 %, 24.6 %). The other way round, a true 0.50 against a
predicted 0.65, they are 86.4 %, 55.6 % and 25.2 %. The figures are pinned in
`src/tests/test_wifi_real_lab.py`.

**Characterisation rule (pre-registered, replaces `wifi-sim`'s ≤ 0.5 ms rule for this link).** With
both families' netem at 0 ms: 500 pings per family every 0.02 s over the radio link, the same over the
ctl veth at the same time, then 10 pings each after 10 s idle. Per family:

- **Proceed unchanged** if the median excess over the ctl veth is ≤ 5 ms, ping loss ≤ 1 % and the
  95th percentile excess ≤ 20 ms. The netem values stay those of the veth lab.
- **Verify targets** then become nominal + E, where E is that family's median excess from this
  session's characterisation (each session characterises at its start). The ±2 ms tolerance on the
  10-ping median is unchanged. This changes what verify expects, never what netem applies; both E
  values go in every record.
- **Anything worse:** no campaign; the numbers go to review.

**Isolation check:** unchanged (50 pings, 1 ms, same-session C0 reference measured inside a C0
verify). Whether 1 ms is too tight for a real link is a prediction (I1), not a reason to widen it now.
If the pilot shows it is, it is revised after the pilot in its own commit, with the pilot numbers, as
`wifi-sim` did.

**Pilot before the campaign:** the `wifi-sim` sequence (setup, characterisation, three verifies per
scenario, restore verify), then one `make demo` run per client. No client runs before the
characterisation has passed.

## Comparison

`src/analysis/wifi_vs_veth.py` generalised to the real link, cell by cell, with its pre-registered
`EXPECT` rule unchanged:

1. **wifi-real − wifi-sim: the main comparison, and same-kernel.** Same topology, same checks, same
   code path, same kernel (7.0.0-43-generic). What remains is the real medium, the two drivers and the
   time between campaigns; the machine check covers the last.
2. **wifi-real − core (veth): for continuity only.** It still crosses a kernel change (7.0.0-38 →
   7.0.0-43), exactly as `wifi-sim`'s comparison with the core did, with the same known plain-HTTP
   cross-kernel shift (curl S1, −0.618 ms). `veth-control-43` is shown beside it for C0 and S1, as in
   `wifi-sim`.
3. **Derived (pcap − lab RTT)** for both: the setup-time difference minus the difference in the
   winning family's measured ping RTT. This separates "the link is slower" from "the race changed".

New metrics, with new names (no existing metric is redefined): `link_excess_ms` (characterised median
excess per family), `air_retries` and `air_failed` (per-run deltas of the AP's station counters).

## Prediction (committed before any run)

Each item is scored held / failed in the results section, against the numbers as measured. None is
edited after data exist. Ranges are wide where the hardware is unknown to us; that is stated, not
hidden.

**Machine check (Packet-level (pcap)).**
- **M1.** `machine-check-43` against `veth-control-43`: 0 mismatches in the 4 cells, all records on
  7.0.0-43-generic.

**Link (characterisation; ping RTTs, ICMP; Derived (pcap − lab RTT) where an excess is taken).**
- **L1.** Median excess over the ctl veth: 0.5–5 ms per family. (The AP is a USB device; its driver
  path adds latency that hwsim's did not have.)
- **L2.** IPv4 and IPv6 median excess within 0.5 ms of each other (same frames, same link).
- **L3.** Right-skewed RTT: the 99th percentile excess at least 3 times the median excess, in both
  families.
- **L4.** The idle-gap pings (after 10 s of silence) have a higher median than the steady pings, by
  0–5 ms.
- **L5.** Ping loss ≤ 0.5 % per family. The characterisation passes (proceed unchanged).
- **L6.** Channel 36 is usable on both radios after `iw reg set IN` (no 2.4 GHz fallback).

**Race outcomes (Packet-level (pcap)).**
- **W1.** Winning family: identical counts to `wifi-sim` in at least 12 of 14 cells, and no cell
  differs by more than 1 run. IPv6 wins C0, S3, S4, S5, S6; IPv4 wins S1, S2. A differing run, if any,
  has a lost or late SYN on air (`air_failed` > 0 or a SYN retransmission in the pcap).
- **W2.** S3 stays all-IPv6 for both clients: its IPv6 RTT (about 170 ms + E) is about 50 ms below
  curl's T and 150 ms below Chromium's, far more than the link's jitter.
- **D1.** Inter-family attempt delay (S1, S2 × both clients): 0 mismatches against `wifi-sim`. In the
  veth data this delay did not depend on the IPv6 RTT once no IPv6 handshake had completed, and the
  radio's time falls after the capture tap (above).
- **T1.** TCP setup time: wifi-real − wifi-sim positive in all 14 cells, between +0.5 and +6 ms. Under
  the 1 ms rule this gives mismatches in at least 10 of 14 cells. These are expected and are the link,
  not the race.
- **T2.** Derived (pcap − lab RTT): after subtracting the shift in the winning family's verify-ping
  median, |residual| ≤ 2 ms in at least 12 of 14 cells, and the residual is ≥ 0 in at least 10 of 14
  (a handshake is the first packet after seconds of idle; the verify pings are a steady stream, see
  L4).
- **T3.** Setup-time spread: each cell's IQR at least twice the `wifi-sim` cell's IQR.
- **N1.** DNS time (ctl veth, never on air): within 1 ms of `wifi-sim` in every cell; S6 medians
  300–303 ms. The AAAA delay shows in `dns_time_ms`, not in setup time, as before.

**Checks.**
- **I1.** Isolation: at least 95 % of the 200 isolation checks pass with the 1 ms tolerance. Any that
  fail sit in sessions with a large reference SD or a tail event in the 50 pings.
- **K1.** Per-run link checks: no reassociation, power save off and radios unblocked in every run.
  `default_band_quiet` passes in every run, as in `wifi-sim`.
- **K2.** `air_retries` is non-zero in at least some runs, and not associated with which family won
  (no outcome change in runs with retries, apart from any W1 exception).

**Interpretation, if all of the above hold:** a real, clean, close-range radio link adds a few
milliseconds and some spread to every handshake, and nothing to which family wins or when the second
family is tried, in any of the lab scenarios. That would be the expected result; the cells where a
real link could matter are the near-crossover ones, which only the extension tests.

### How the jitter model is scored on this path

The model is used exactly as committed in `src/analysis/jitter_model.py`:
**P(IPv6 wins) = Φ((T − μ) / σ)**, with the same definitions. Only where T comes from changes, because
this path has no no-jitter delay twins:

- **T is estimated from S2 only, and S2 is never scored.** Per client: the time from the run's first SYN
  to the first IPv4 SYN-ACK, median over this dataset's S2 runs where it appears. S2 always makes an
  IPv4 attempt, and its IPv4 link is the baseline (10 ms each way), as in every scored cell. Because S2
  supplies T, scoring the model on S2 would test T against itself.
- **μ, σ** (verify pings, ICMP; derived): per scored cell, from the pre-run verify pings of IPv6, mean of
  the per-run medians and mean of the per-run SDs, as now.
- **Cells scored: C0, S3, S5, S6, and the two extension cells** (curl `Gv6d200`, Chromium `Gv6d300`).
  S1 and S4 are not scored: a family is blackholed, so there is no race to model.
- **Verdict:** per cell, held if the predicted P lies inside the observed 95 % Wilson interval of the
  IPv6 win fraction; failed otherwise. Runs won by a later IPv6 attempt are counted and listed, as now.

**Predictions for the scoring:**
- **J1.** T from S2 on the real path: curl 222–229 ms, Chromium 322–329 ms (the veth values, 221.96 and
  322.47 ms, plus the IPv4 handshake's excess).
- **J2.** In C0, S3, S5 and S6 the model predicts 1.000 to three decimals, for both clients, and every
  one is held. This is a weak test: with T − μ ≥ 30 ms and σ of a few ms the model can only say "IPv6
  always", and so can anyone. It is reported as a consistency check, not as evidence for the model.
- **J3 (extension, 100 runs per cell).** Near the crossover the real link's jitter alone gives mixed
  outcomes: curl `Gv6d200` and Chromium `Gv6d300` each have an observed IPv6 win fraction strictly
  between 0.20 and 0.95 (on veth both went 5/5 to IPv6). In both cells the model's prediction lies
  inside the observed Wilson 95 % interval, which is at most about ±0.10 wide with 100 runs, so a
  prediction 15 points off would very probably show (see the basis above).
- **Known weaknesses, stated before the data:** the model treats T as fixed, but on this path the
  IPv4 handshake has jitter too; the ping RTT distribution is right-skewed (L3), not normal; and the
  verify pings are a steady stream while the SYN follows an idle period (L4). Two variants are reported
  **next to** the verdict, never instead of it, under their own names: `jitter model, two-family σ`
  (σ = √(σ4² + σ6²), σ4 from the IPv4 verify pings) and `jitter model, empirical CDF` (the share of IPv6
  verify-ping RTTs below T in place of Φ). Neither is the model, and neither can turn a failed verdict
  into a held one.

## Corrections before any data (12 Dec 2026)

Recorded after the prediction was frozen (commit `5560ca4`) and before any wifi-real run, pilot or machine
check. Nothing above this note is edited, and no prediction item changes.

1. **Pilot client runs.** The pilot's "one `make demo` run per client" (Scenarios, *Pilot before the
   campaign*) is replaced by one single-run pilot session per client:
   `orchestrate.py --link wifi-real --pilot --client CLIENT --scenario C0 --reps 1`. `make demo`
   (`scripts/demo.sh`) drives only the veth and wifi-hwsim labs: it calls `setup.sh` and `verify.sh`, which
   refuse while the wifi-real testbed is up, and it gives the run 90 s, while every wifi-real session first
   runs the characterisation (about 4 minutes). `orchestrate.py` refuses `--demo` with `--link wifi-real`.
   Pilot records are marked as pilot runs and are never part of a dataset.
2. **Verify tolerance.** Where this document says the verify keeps a "±2 ms" tolerance on the 10-ping
   median (Scenarios, *Characterisation rule*), the rule actually applied is the unchanged lab point
   check (`hl_rtt_check` in `src/lab/lib.sh`): the larger of 2 ms and 10 % of the target. Around the
   baseline (20 + E ms) that is ±2.2 ms or so; on S2 and S5 (620 + E ms) it is about ±62 ms. Only the
   target changes on this link (nominal + E); the tolerance rule is the lab's.
3. **Orchestrator support now exists** (commit `8ee2f25`): `orchestrate.py`, `run_matrix.py`,
   `check_batch.py` and `wifi_pilot.py` take `--link wifi-real` (characterisation at the start of each
   session, targets nominal + E, isolation reference, per-run air counters, schema 0.9 records). The
   dataset loader accepts the `wifi-real` and `wifi-real-crossover` manifests under their own label; they
   stay uncertified, out of every total, and refused by `happylab replay`. The "Not yet" list under
   *What this step adds* below is therefore out of date on these points.

## Diagnostic pilot plan (12 Dec 2026)

Recorded after the first pilot (code `237e439`) and before any diagnostic data. The prediction is not
edited. No campaign runs until this is settled.

**Why.** The pilot's characterisations passed, but the isolation reference did not: with netem at 10 ms
each way, the medians of its 50 pings were above the verify target (nominal + E) by 1.9–3.3 ms for IPv4 and
0.8–2.3 ms for IPv6. The check failed for IPv4 in all three attempts (in the two sessions because the C0
verify's own 10-ping median was out of tolerance, not the 50-ping one) and for IPv6 in one of three.
Client log (ping RTTs, ms):

| Characterisation (12 Dec, UTC) | E, IPv4 | E, IPv6 | Isolation reference, IPv4: median (target) | IPv6: median (target) |
|---|---|---|---|---|
| 15:27, pilot | 1.17 | 2.43 | 24.45 (21.17) | 23.25 (22.43) |
| 15:31, curl session | 2.38 | 2.38 | 24.35 (22.38) | 24.65 (22.38) |
| 15:35, Chromium session | 2.38 | 2.50 | 24.25 (22.38) | 24.70 (22.50) |

**E varied between sessions** under the same procedure: IPv4 1.17, 2.38 and 2.38 ms. This will be
reported, whatever the diagnostic shows.

The characterisation and the verify differ in ping interval (0.02 s against 0.2 s in the verify and 0.1 s
in the isolation reference) and in netem (0 against 10 ms each way) at the same time, so the pilot cannot
say which one matters.

**Tests** (`src/lab/diag/wifi_real_diag.sh`; pilot only, no clients, no run records, never part of a
dataset):

| Test (3 rounds) | What it separates |
|---|---|
| Netem 0 and 10 ms each way, each at 0.02, 0.1 and 0.2 s (IPv4; IPv6 at 0.1 s only) | Ping procedure from netem |
| Netem 10 ms on the ifb only, then on the AP's egress only (IPv4, 0.1 s) | Which side adds the delay |
| Netem 0, with a UDP server holding replies 0 or 20 ms (IPv4, 0.1 s) | Netem itself from the gap it creates |
| No qdisc on `hl-rap` (IPv4; once, at the end) | Any cost of the qdisc tree |
| Captures on `hl-rsta`, `hl-rap` and `hl-ifbr` throughout | Uplink, netem and downlink time per packet |

**Decision rule (fixed before the data):**

- **(a)** The extra delay follows the ping interval even at netem 0: match the ping procedure between the
  characterisation and the verify.
- **(b)** The 20 ms UDP hold adds the same ~2 ms without netem: it is a radio-path effect. Measure E under
  the C0 baseline (E_C0, bounded 0–5 ms) and use it for the verify targets, and record the radio-path
  effect as a finding.
- **(c)** The hold adds little and the captures show netem releasing packets late: move netem off the radio
  interface onto a veth hop.
- **(d)** None of these is clear: stop, and report the pilot as the result.

**Thresholds (added 12 Dec 2026, after the rule above and before any diagnostic data).** All are medians:

| Cause | Measure | Met | Not met |
|---|---|---|---|
| (a) | At netem 0: median added RTT at the 0.2 s interval minus that at 0.02 s | ≥ 1.5 ms | < 0.5 ms |
| (b) | Median RTT with the 20 ms UDP hold, minus 20 ms, minus the median with the 0 ms hold | ≥ 1.5 ms | < 0.5 ms: the hold "adds little" |
| (c) | The hold adds little **and** the captures show netem releasing packets later than configured | ≥ 1.0 ms late | hold does not add little, or < 1.0 ms late |

- For (a) and (b), a measure from 0.5 ms up to 1.5 ms is **unclear** for that cause. (c) has its own single
  limit for the lateness; if the hold measure is unclear, (c) is unclear too.
- **Overlap:** if two causes each meet their threshold, both fixes are applied, (a) first, then (b) or (c).
  (b) and (c) cannot both be met. If the fixes contradict each other, or no cause is met, the result is (d).

How the measures are computed, also fixed now: (a) uses the IPv4 arms, the only ones run at all three
intervals. (a) and (b) are taken in each round, and the median of the three rounds is used. For (c),
lateness is each packet's time in netem minus the configured 10 ms, for the IPv4 pings at 0.1 s with netem
10 ms each way, pooled over the rounds: client to server from `hl-rap` (in) to `hl-ifbr` (out), server to
client from `hl-ifbr` (request out) to `hl-rap` (reply out), which includes the kernel's echo reply time.
(c) is met if the median of either direction reaches the limit. The other arms are reported but decide
nothing.

**Known limits.** Each direction uses both radios, so the captures can place a delay on the uplink or the
downlink but cannot by themselves separate the USB dongle from the built-in card. The UDP hold includes
the server process's own timer and scheduling cost, so it is compared with the 0 ms hold. The
characterisation's parallel ctl pings are not repeated here.

## Diagnostic pilot result (13 Dec 2026)

**Outcome: (d).** None of the three causes is met, so the pilot is reported as the result. No campaign was
run. [Interpretation: the rule above, applied unchanged]

One run of `src/lab/diag/wifi_real_diag.sh`, 12 Dec 2026 18:23–18:36 UTC (13 Dec in India), code `ea636ee`
with a clean tree, kernel 7.0.0-43-generic, channel 36. It started after the thresholds were committed
(18:20:50 UTC). It ran no client and wrote no run record. [Client log] No ping or UDP exchange was lost, and
the AP driver reported 0 retries and 0 failed frames. [Client log] The captures dropped no packet.
[Packet-level (pcap)]

### Per-round numbers

Median RTT in ms. [Client log: ping and `hold.py` output]

| Test | Interval | Round 1 | Round 2 | Round 3 | Highest − lowest |
|---|---|---|---|---|---|
| Netem 0/0, IPv4 | 0.02 s | 1.320 | 2.375 | 1.100 | 1.28 |
| Netem 0/0, IPv4 | 0.1 s | 2.060 | 2.555 | 1.205 | 1.35 |
| Netem 0/0, IPv4 | 0.2 s | 2.485 | 1.610 | 1.370 | 1.12 |
| Netem 0/0, IPv6 | 0.1 s | 2.650 | 2.445 | 1.490 | 1.16 |
| Netem 10/10, IPv4 | 0.02 s | 22.70 | 21.70 | 22.30 | 1.00 |
| Netem 10/10, IPv4 | 0.1 s | 23.90 | 21.80 | 23.35 | 2.10 |
| Netem 10/10, IPv4 | 0.2 s | 23.20 | 21.50 | 23.50 | 2.00 |
| Netem 10/10, IPv6 | 0.1 s | 23.35 | 21.50 | 23.40 | 1.90 |
| Netem 10 on the ifb only, IPv4 | 0.1 s | 13.05 | 11.50 | 12.70 | 1.55 |
| Netem 10 on the AP egress only, IPv4 | 0.1 s | 13.10 | 11.50 | 12.55 | 1.60 |
| UDP hold 0 ms, IPv4 | 0.1 s | 2.77 | 1.56 | 1.85 | 1.21 |
| UDP hold 20 ms, IPv4 | 0.1 s | 23.58 | 21.65 | 23.28 | 1.93 |

With no qdisc on `hl-rap` (once, after round 3, IPv4): 1.425 ms at 0.02 s, 1.445 ms at 0.1 s, and 23.13 ms
with the 20 ms UDP hold. [Client log]

**IPv6 was tested at the 0.1 s interval only**, with netem 0/0 and 10/10. [Client log] The rule's measures
therefore say nothing about IPv6 at other intervals, or about IPv6 with the UDP hold. [Interpretation]

### The rule applied

| Cause | Round 1 | Round 2 | Round 3 | Median | Verdict [Interpretation] |
|---|---|---|---|---|---|
| (a) 0.2 s minus 0.02 s at netem 0 [Client log] | +1.165 | −0.765 | +0.270 | **0.27 ms** | Not met (< 0.5 ms) |
| (b) hold 20 minus hold 0, minus 20 ms [Client log] | +0.81 | +0.09 | +1.43 | **0.81 ms** | Unclear (0.5–1.5 ms) |

- **(c) is unclear**, because the hold measure is unclear. [Interpretation] The lateness itself was below its
  1.0 ms limit in both directions: median 0.11 ms client to server and 0.20 ms server to client (95th
  percentiles 1.21 and 1.26 ms, 600 packets each). [Packet-level (pcap)] So (c) would not have been met
  whatever the hold had shown. [Interpretation]
- No cause is met, so the result is (d). [Interpretation]

### What the pilot shows about the link

- **The median is not stable.** The same test gave medians 1.0–2.1 ms apart between rounds, typically about
  1.5 ms. With netem 0/0 the medians ranged from 1.10 to 2.65 ms, and with netem 10/10 from 21.5 to 23.9 ms.
  [Client log] E from one characterisation is therefore not a fixed property of this link to within the
  verify's tolerance of about 2 ms. [Interpretation]
- **Single packets spread widely.** With netem 0/0, single RTTs ran from about 1 ms to about 4.5 ms: the
  99th percentile of every ping test was 4.40 ms or less, and the highest single RTT was 9.24 ms.
  [Client log]
- **The spread is on both radio legs.** With netem 0/0, the median of each test was 0.45–1.63 ms from
  `hl-rsta` to `hl-rap` and 0.57–0.84 ms back, with 95th percentiles of 1.23–1.99 ms and 0.69–2.25 ms. With
  no qdisc on `hl-rap` the 95th percentiles were 1.94 and 2.17–2.19 ms for the pings. [Packet-level (pcap)]
  Removing the qdisc tree does not remove the spread. [Interpretation] The legs include each driver's and
  the USB path's time, so this does not say which radio causes it. [Interpretation]
- **Compared with `wifi-sim`.** In the isolation reference, the same 50 pings per family with netem 10/10,
  the median was 0.2–1.2 ms above 20 ms in the 14 `wifi-sim` sessions and 3.25–4.7 ms above it in the three
  attempts here. The spread within one reference (highest minus lowest RTT) was 0.2–3.8 ms there (median
  2.05 ms) and 3.7–4.2 ms here (median 3.8 ms). [Client log]

### Limits of this result

- One run of about 13 minutes, one position, one channel. [Interpretation]
- In every round the 0 ms hold ran before the 20 ms hold, and the intervals ran in the same order, so a
  drift during a round is mixed into (a) and (b). [Interpretation]
- The isolation checks and verify targets fixed above assume a steadier link than this one, so no campaign
  can run under them as they stand. Any change is a new, separately recorded design. [Interpretation]

The captures stay in the gitignored `captures/diag/20261212T182318Z_PILOT_wifi_real_diag/`.

## What this step adds (and what it does not)

Added: this document; the testbed scripts (setup, teardown, restore, verify up/down) and their
configuration; guards in `lib.sh`, `teardown.sh` and `verify.sh` so the veth and wifi-hwsim scripts
refuse to act on the real radios; `src/analysis/machine_check.py`; and parser and guard tests. **None of
the scripts has been run, and no radio has been moved.**

Not yet, each its own reviewed step: the orchestrator's `--link wifi-real` (schema bump, link block,
per-run air counters, characterisation and point targets); the loader's handling (a wifi-real manifest
is never certified like lab data and is skipped by every total, as realnet is); the machine check run;
the pilot; the campaigns.

## Limitations (known before any data)

- One AP, one station, one position, one channel, one session per campaign: not a survey of Wi-Fi.
- The channel is shared with unknown neighbours; the lab counts them but cannot keep them out.
- 20 MHz 802.11n only; the radios support wider channels and newer standards.
- DNS crosses the ctl veth, not the air.
- Power save is off; real clients usually have it on.
- The drivers' rate control and retry behaviour are recorded, not controlled or explained.
- The regulatory domain is `IN` for the session, not the world domain the other lab datasets ran under
  (it only affects which channels and powers the radios may use).
- The comparison with the core crosses a kernel change (see Comparison).
- Both radios are in one laptop: one CPU, one clock, one kernel on both ends of the air.
