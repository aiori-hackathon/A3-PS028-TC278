# The race over a simulated 802.11 link (dataset `wifi-sim`)

**Status: method and pre-registration only. No wifi-sim run exists yet.** The results sections are
filled in after the campaign, from `src/analysis/wifi_vs_veth.py`. Nothing below is a result.

**Label: Simulated 802.11 (mac80211_hwsim).** This is not a Wi-Fi measurement. Its data is not a
real-network measurement, and it is never pooled with or certified as the veth lab data.

## Question

Does the Happy Eyeballs race change when the client reaches the server over an 802.11 link instead
of a veth pair? The comparison covers C0 and S1–S6 × curl and Chromium × 20 repetitions over plain
HTTP. For each cell it compares winning family, inter-family attempt delay and TCP setup time with
the frozen veth core dataset.

## What differs from the veth lab

The variant changes two things at once, and the findings name both:

1. **The 802.11 stack.** Packets go through mac80211 (its internal TX queues, the WMM access
   categories, WPA2/CCMP, BlockAck), the hwsim driver and the hwsim medium, in both directions.
2. **A shared link.** The veth lab gives IPv4 and IPv6 separate links. Here both families share one
   station interface and one AP interface, as on a real dual-stack Wi-Fi client. Each family still
   has its own server-side netem band (`src/lab/family_netem.sh`).

Everything else is the veth lab's: addresses, the lab DNS server on the ctl veth, nginx, gai.conf,
the scenario netem values, the verify targets and tolerances, the capture point in hl-client, and
the metric definitions.

## Set-up (chosen design)

- Two mac80211_hwsim radios, created by name over netlink inside hl-server (`hl-phyap`,
  `hl-physta`). The station radio is then moved to hl-client. No radio ever appears in the host
  namespace.
- hostapd in hl-server and wpa_supplicant in hl-client. One BSS on 2.4 GHz channel 1, 802.11n,
  WPA2-PSK/CCMP. No rekeying and no country code. Station power save off.
- Both families on the one link, with the veth lab's addresses and static `nud permanent`
  neighbours.
- Server-side impairment. A prio qdisc on the AP interface and on its ifb sends `protocol ip` to an
  IPv4 netem band and `protocol ipv6` to an IPv6 netem band. Everything else (ARP, EAPOL) goes to an
  unimpaired default band. IPv6 neighbour discovery is ICMPv6 and takes the IPv6 band, as it crosses
  the v6 netem on veth; with permanent neighbour entries none is needed. 802.11 management and
  control frames never pass a qdisc.
- The client interface keeps the kernel's default qdisc, which is `noqueue` for mac80211 devices on
  this host's kernel (seen on the host's own Wi-Fi interface; the pilot records what `hl-wsta` has).
  It is never shaped. Verify fails on anything but `noqueue`, `mq`, `fq_codel` or `pfifo_fast`, and
  each run records the client qdisc's drop counter (it must not change).
- What was negotiated is recorded once per session, next to what was configured (`configured_*` keys
  in the link block): the station's and the AP's reported bitrates, and the AP's flags for the station
  (for example `[HT]`). The pilot's station reported `tx bitrate: 1.0 MBit/s` for its last frames
  while 802.11n was configured. hwsim without wmediumd delivers frames in software with no airtime
  model, so the reported bitrate does not set frame timing (Interpretation, from the hwsim design). It
  fits the characterisation: at 0 ms netem, the 802.11 link's median RTT was 0.122 ms (IPv4) and
  0.135 ms (IPv6) above the ctl veth's (ping RTTs measured in the lab, not pcap evidence).
- After setup, a settle step waits until no packet has entered any band for 10 s (at most 60 s, or
  setup fails), then verify runs. Every counter change seen while waiting is printed. See
  [Pilot](#pilot-5-dec-2026).
- Teardown deletes both radios by name, then the namespaces. It does not rely on what hwsim does with
  a radio whose namespace is deleted; that is checked once, separately (`src/lab/hwsim_netns_check.sh`).
- Client timestamps mark the hand-off to mac80211, not the moment on air. mac80211's internal
  queues sit after tcpdump's tap, like a NIC ring. The 802.11 path's own time is therefore inside
  the ping RTT that verify measures.

## Checks on the shared link

- **Isolation** (revised after the pilot, see below). At the start of every session, with both
  families at C0, `src/lab/wifi_isoref.sh` measures each family's median RTT over 50 pings. In every
  scenario that impairs one family, verify then pings the other family 50 times. Its median must be
  within 1 ms of its own C0 median from the same session, or verify fails. The ±2 ms point check
  against the nominal 20 ms also still applies.
- **Classification.** Verify reads the per-band counters before and after each family's pings.
  During the IPv4 pings, the IPv6 band and the default band must not grow at all, and the ifb's IPv4
  band must take every echo request. The same applies the other way round for IPv6.
- **Per run.** Every record carries the per-band counter deltas over the capture window. A run in
  which anything entered the default band, the client qdisc dropped a packet, the station
  reassociated or power save was on fails its link check. The session stops, and the run is refused
  by the batch check and the dataset loader.

## Pre-registration (committed before any wifi RTT or run data)

- **Link characterisation rule** (`src/lab/wifi_char.sh`, `wifi_vs_veth.CHAR_RULE`). Both families'
  netem is set to 0 ms. Then, per family:
  - the median RTT over the 802.11 link minus the median RTT over the ctl veth (measured at the same
    time) must be ≤ 0.5 ms;
  - the 802.11 RTT standard deviation must be ≤ 0.5 ms;
  - each of 10 pings sent after 10 s of idle must be within 1 ms of the steady median.

  If all of these pass, the netem values and verify targets stay identical to the veth lab and
  nothing is compensated. If any fails, the campaign does not start until the numbers have been
  reviewed.
- **Expectations per cell** (`wifi_vs_veth.EXPECT`):
  - winning family: identical counts;
  - inter-family attempt delay: a mismatch only if |median difference| > 1 ms and the 95% bootstrap
    CIs of the medians do not overlap;
  - TCP setup time: the same rule.

  An inter-family delay observed in only one of the two datasets is a mismatch. Mismatches are
  reported, never adjusted. These windows are project choices, not standards.
- The commit hashes that fixed these are recorded in `docs/datasets/wifi-sim.md`.

## Confound: kernel

The frozen core ran on kernel 7.0.0-38-generic. This variant runs on 7.0.0-43-generic, so every
wifi − core difference mixes the link change with the kernel change (and the time between
campaigns). A known plain-HTTP cross-kernel shift exists: curl S1, −0.618 ms, CIs not overlapping
(`docs/report.md` L10, via `https_vs_http.KNOWN_KERNEL_SHIFT`). Same-kernel veth cells are shown
next to the core wherever they exist: `veth-control-43` (veth, plain HTTP, kernel 7.0.0-43) gives
C0 and S1 for both clients. Each cell has one same-kernel reference, never pooled. The
variant-control plain curl S1 cell is used only if `veth-control-43` lacks that cell. S2–S6 have no
same-kernel veth reference.

## Limitations

- hwsim is an ideal medium, with no interference, fading, contention or retries.
- hwsim runs without wmediumd, so there is no loss model and no airtime model.
- DNS goes over the ctl veth, not the 802.11 link. Real clients resolve over Wi-Fi too.
- Station power save is off. Real clients usually have it on.
- So this shows whether the Linux 802.11 stack and a shared dual-stack link change the race, not
  how a real radio behaves.

## Pilot (5 Dec 2026)

A verify-only pilot ran on kernel 7.0.0-43-generic, hostapd and wpa_supplicant v2.10, iw 6.7: setup,
the characterisation, then `wifi_pilot.py` (C0 and S1–S6, three verifies each). No client ran.

- **Characterisation: PASS**, as committed. IPv4: excess 0.122 ms, sd 0.030 ms, largest idle-gap
  deviation 0.116 ms. IPv6: excess 0.135 ms, sd 0.027 ms, largest idle-gap deviation 0.082 ms. 500
  pings per family, 0 % loss. The rule, the expectations and this verdict are unchanged; the netem
  values and verify targets stay those of the veth lab.
- **Radio driver check failed in every verify (a check bug).** `/sys/class/ieee80211` is tagged by
  network namespace, so the host's sysfs never lists a lab phy, and the check read the host's sysfs.
  The pilot's records would have carried a blank driver. Fixed: the driver is read in each phy's own
  namespace (`ip netns exec` mounts that namespace's sysfs), with ethtool on the phy's interface as a
  second source. A record whose link block does not name `mac80211_hwsim` for both phys is now
  invalid, and a session stops before its first run.
- **Classification right after setup.** The first verify (station connected for 1 s) counted 2
  packets in the ifb's IPv6 band and 2 in the AP's default band during its IPv4 window. Every later
  verify was clean. What those packets were is not known from the counters, which only count. A
  diagnostic capture (`src/lab/wifi_diag_capture.sh`) records them; its result goes here. Meanwhile
  setup ends with the settle step above. N = 10 s is provisional: the packets fell within the first
  few seconds after association, and the next verify, about 4 minutes later, was clean. It is set
  from the capture to at least twice the longest gap seen between such packets. The per-run band
  deltas stay strict: any packet in the default band during a capture fails that run.
- **Isolation: 3 of 15 isolation checks failed** (S1, S2 and S3, one verify each: the unimpaired IPv4
  median was 21.20 ms, 1.2 ms from the nominal 20 ms). See
  [Isolation check: revised after the pilot](#isolation-check-revised-after-the-pilot).
- **`verify down` skipped the wifi checks (a script bug).** They ran only if `lsmod | grep -q` found
  the module. Under `set -o pipefail` that pipeline fails (exit 141, measured on this host) when grep
  exits at its first match and lsmod is killed by SIGPIPE. The wifi checks now always run: no hwsim
  radio in any namespace, no `hl-phy*` phy, no `/run/hl-wifi`, no lab daemons, no hwsim phy in the
  host namespace, and the host's phys listed.

## Isolation check: revised after the pilot

The isolation gate committed in `7be3fd1` compared the unimpaired family's 10-ping median with the
nominal 20 ms, within 1 ms. It was changed after the pilot data had been seen, in its own commit. The
characterisation rule and the per-cell expectations were not changed.

**Pilot numbers** (ping RTTs, lab measurements):
- The 27 ten-ping medians at 20 ms target (every C0 and S6 family, and the unimpaired family of
  S1–S5) ran from 20.30 to 21.20 ms, mean 20.78 ms. Their sd was 0.19 ms. The per-verify sd of the
  pings was 0.21–0.55 ms (median 0.41 ms).
- The three failures were all 21.20 ms. That is 1.2 ms from the nominal 20 ms but 0.42 ms from the
  pilot's mean.
- With nothing impaired, IPv4 measured 20.50 ms in the verify after setup and 21.05 ms in the verify
  after the characterisation (10 pings each).
- With 10 pings, the expected sampling spread of a median is about 1.25 × 0.41 / √10 ≈ 0.16 ms, close
  to the 0.19 ms seen. So the spread fits sampling noise around a link baseline about 0.8 ms above
  the nominal 20 ms (Interpretation).

**Why the old gate was wrong for this question.** It tested two things at once: whether one family's
impairment moves the other family (the question), and how far this link's C0 sits from the nominal
value (not the question). It also used too few pings for a 1 ms window.

**Revised gate:**
- Reference: at the start of every session (orchestrator and pilot), at C0, 50 pings per family
  every 0.1 s (`wifi_isoref.sh`). Each family must pass the C0 point check, and the medians are
  recorded in the run's `link.static` (`isolation_ref_*`).
- Check: in every scenario that impairs one family, verify pings the other family 50 times. The
  median must be within 1 ms of that family's own reference. The tolerance is unchanged.
- Why 50 pings: with the pilot's largest per-verify sd, 0.55 ms, the standard error of a 50-ping
  median is about 1.25 × 0.55 / √50 ≈ 0.10 ms. The difference of two such medians then has about
  0.14 ms, so the 1 ms window is about seven standard errors wide. A shift of 1 ms is still caught.
  The 50 pings take 5 s per impaired verify.

The dataset manifest (`docs/datasets/wifi-sim.md`) repeats this: it was revised after the pilot, the
reasons, and these pilot numbers.

## Results

Pending the campaign.
