---
title: Simulated 802.11 link (mac80211_hwsim), plain HTTP
description: C0 and S1-S6 x curl and Chromium x 20 reps over the wifi-hwsim lab variant (one dual-stack BSS)
clients: [curl, chromium]
scenarios: [C0, S1, S2, S3, S4, S5, S6]
reps: 20
link: wifi-hwsim
---
# Simulated 802.11 link (mac80211_hwsim), plain HTTP

The core scenarios run again with the client reaching the server over a simulated 802.11 link instead
of the veth pair: two mac80211_hwsim radios, hostapd (AP, in hl-server) and wpa_supplicant (station, in
hl-client), one dual-stack BSS, WPA2-PSK/CCMP, 2.4 GHz channel 1, 802.11n. Per-family netem sits on the
server side of that one shared link (`src/lab/family_netem.sh`). Method, checks and limitations:
[`docs/findings/wifi_sim.md`](../findings/wifi_sim.md).

**Label: "Simulated 802.11 (mac80211_hwsim)".** hwsim is an ideal medium without wmediumd: no
interference, fading, contention, retries, loss or airtime model. The data come from simulated
radios, not from a radio or a real network. It shows whether the Linux 802.11 stack and one shared
dual-stack link change the race, not how a real radio behaves. DNS goes over the ctl veth, not the
802.11 link. Station power save is off. A single 50-ping isolation reference varies by about ±0.4 ms
between sessions; isolation differences in the campaign reached −0.90 and +0.95 ms (tolerance 1 ms).

- **Run:** 2026-12-06, 07:45:53–09:14 UTC (88.2 min), `run_matrix.py --link wifi`, after
  `setup.sh --link wifi` (settle step and verify PASS).
- **Code version:** `429cde1` with a clean tree; schema 0.7 records (link block `wifi-hwsim`).
- **Host:** kernel 7.0.0-43-generic (the core ran on 7.0.0-38-generic: see the confound below).
  **Clients:** curl 8.5.0; Chromium 156.0.8078.4 through Playwright 1.64.1.
  **Lab:** hostapd v2.10, wpa_supplicant v2.10, iw 6.7, mac80211_hwsim of the running kernel.
- **Checks:** every batch check PASS. 280/280 cross-checks `agree`; lab verify passed before and after
  every run; all five per-run link checks passed in every run (`default_band_quiet`,
  `client_qdisc_clean`, `no_reassociation`, `power_save_off`, `rfkill_unblocked`). No packet entered
  the default band of `hl-wap` or `hl-ifbw` during any capture.
- **Isolation (every impaired verify, S1–S5):** 200 of 200 passed. Difference of the unimpaired
  family's 50-ping median from its own session reference: IPv4 −0.90 to +0.95 ms (120 checks, mean
  +0.13), IPv6 −0.80 to +0.40 ms (80 checks, mean −0.08); tolerance 1 ms. The largest, +0.95 ms
  (chromium S2), came in a session whose reference was low (20.20 ms). Session references ranged over
  20.20–21.20 ms (IPv4) and 20.20–21.10 ms (IPv6).
- **Operating rule kept during the run:** no Wi-Fi, airplane-mode or rfkill toggling on the host
  (rfkill is global; every run checks both radios are unblocked).

## Pre-registration

Committed before any wifi RTT or run data existed, in commit `7be3fd1`. Server-side record: branch
`wifi-sim` pushed with `7be3fd1` at 2026-12-05T15:56:31Z and draft PR #35 opened at
2026-12-05T15:56:44Z (GitHub times; commit dates come from the laptop clock and are not used).

- **Link characterisation rule** (`src/lab/wifi_char.sh`, `wifi_vs_veth.CHAR_RULE`): with both
  families' netem at 0 ms, per family the 802.11 median RTT minus the ctl-veth median RTT ≤ 0.5 ms,
  the 802.11 RTT sd ≤ 0.5 ms, and each of 10 pings after 10 s idle within 1 ms of the steady median.
  If all pass, the netem values and verify targets stay those of the veth lab.
- **Expectations per cell** (`wifi_vs_veth.EXPECT`): identical winning-family counts; for
  inter-family attempt delay and TCP setup time, a mismatch only if |median difference| > 1 ms and
  the 95% bootstrap CIs do not overlap.
- **Characterisation result** (pilot `20261205T175121Z`, recorded as it came): PASS. IPv4 excess
  0.122 ms, sd 0.030 ms, largest idle-gap deviation 0.116 ms; IPv6 excess 0.135 ms, sd 0.027 ms,
  largest idle-gap deviation 0.082 ms. The netem values and verify targets were not changed. Neither
  the rule, the expectations nor this verdict changed afterwards.

## Changed after the pilots (not pre-registered)

Each in its own commit, before the campaign; none changes the rule, the expectations or the
characterisation verdict.

- **Isolation gate, `1ba5adc`:** the committed gate compared the unimpaired family's 10-ping median
  with the nominal 20 ms (±1 ms) and failed 3 of 15 in the pilot of 5 Dec (all 21.20 ms). It now
  compares a 50-ping median with the family's own C0 reference measured at the start of the same
  session, within 1 ms (tolerance unchanged).
- **Isolation reference, `beef5f4`:** in the pilot of 6 Dec all 15 differences were positive (mean
  +0.42 ms): the reference had been pinged on its own, the check inside a verify. The reference is
  now measured inside a full C0 verify per family, at the isolation check's own place. The next
  pilot showed the signs then follow the reference; a single 50-ping reference varies by about
  ±0.4 ms between sessions (`429cde1`). It is measured once per session, so once per batch here.
- **Settle step, `5a56682`:** setup waits until no packet enters any band for 10 s. The packets after
  setup were identified by a diagnostic capture (MLDv2 reports, the AP's re-sent copies, the
  association's XID frame) and are not suppressed.
- **rfkill check, `5a56682` and `beef5f4`:** both radios must be unblocked in verify and in every run;
  the state is read from the phy's sysfs in its own namespace.

## Confound: kernel

The core ran on 7.0.0-38-generic, this dataset on 7.0.0-43-generic, so every wifi − core difference
mixes the link change with the kernel change and the time between campaigns. The known plain-HTTP
cross-kernel shift (curl S1, −0.618 ms, CIs not overlapping) is reported with the comparison.
Same-kernel veth references: [`veth-control-43`](veth-control-43.md) for C0 and S1 (both clients).
S2–S6 have no same-kernel veth reference.

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | C0 | `20261206T074553Z` | 20/20 good repetitions, batch check PASS |
| 2 | chromium | C0 | `20261206T075034Z` | 20/20 good repetitions, batch check PASS |
| 3 | curl | S1 | `20261206T075531Z` | 20/20 good repetitions, batch check PASS |
| 4 | chromium | S1 | `20261206T080237Z` | 20/20 good repetitions, batch check PASS |
| 5 | curl | S2 | `20261206T081002Z` | 20/20 good repetitions, batch check PASS |
| 6 | chromium | S2 | `20261206T081638Z` | 20/20 good repetitions, batch check PASS |
| 7 | curl | S3 | `20261206T082333Z` | 20/20 good repetitions, batch check PASS |
| 8 | chromium | S3 | `20261206T083000Z` | 20/20 good repetitions, batch check PASS |
| 9 | curl | S4 | `20261206T083644Z` | 20/20 good repetitions, batch check PASS |
| 10 | chromium | S4 | `20261206T084344Z` | 20/20 good repetitions, batch check PASS |
| 11 | curl | S5 | `20261206T085100Z` | 20/20 good repetitions, batch check PASS |
| 12 | chromium | S5 | `20261206T085732Z` | 20/20 good repetitions, batch check PASS |
| 13 | curl | S6 | `20261206T090421Z` | 20/20 good repetitions, batch check PASS |
| 14 | chromium | S6 | `20261206T090904Z` | 20/20 good repetitions, batch check PASS |

## Notes

- Used by `src/analysis/wifi_vs_veth.py`, which compares each cell with the frozen veth core and, for
  C0 and S1, with `veth-control-43`. The core dataset and every other manifest are unchanged.
