# The race over a simulated 802.11 link (dataset `wifi-sim`)

**Status: campaign done (2026-12-06, dataset [`wifi-sim`](../datasets/wifi-sim.md), 280 runs).**
Method and pre-registration first, then the pilots, then [Results](#results).

**Label: "Simulated 802.11 (mac80211_hwsim)".** The data come from two simulated radios in one
kernel, not from a radio or a real network. They are never pooled with, or certified as, the veth
lab data.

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
  setup fails), then verify runs. Every counter change seen while waiting is printed. The packets it
  waits out are part of the stack under test and are not suppressed. See
  [Packets after setup](#packets-after-setup-diagnostic-capture-6-dec-2026).
- Teardown deletes both radios by name, then the namespaces. It does not rely on what hwsim does with
  a radio whose namespace is deleted. A one-off check (`src/lab/hwsim_netns_check.sh`, 6 Dec 2026)
  found that a radio created in a namespace was gone 0.2 s after that namespace was deleted, and the
  host namespace never showed it or its interface.
- NetworkManager manages no lab interface: the radios' interfaces exist only in the lab namespaces.
  rfkill is not namespaced, though, so NetworkManager does see each lab radio's rfkill switch (it logged
  them in the one-off check), and a host-wide block (Wi-Fi off, airplane mode, a laptop wlan key) also
  blocks the lab radios. Verify and every run check that both radios' rfkill switches are soft- and
  hard-unblocked; a blocked radio fails the run and stops the session. The state is read from the
  phy's own sysfs node (`/sys/class/ieee80211/<phy>/rfkillN`: `name`, `soft`, `hard`) inside the
  phy's namespace. A state that cannot be read is a separate failure ("could not read rfkill state"),
  never reported as a block. **Operating rule: do not toggle Wi-Fi, airplane mode or any rfkill
  switch on the host while the wifi lab is up.**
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
  reassociated, power save was on or a radio was rfkill-blocked fails its link check. The session
  stops, and the run is refused by the batch check and the dataset loader.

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
- Both families share one link and one AP, unlike the veth lab's separate IPv4 and IPv6 links.
- Kernel confound: the core ran on 7.0.0-38, this dataset on 7.0.0-43 (see above). Only C0 and S1
  have a same-kernel veth reference.
- Isolation reference noise: a single 50-ping C0 reference varies by about ±0.4 ms between sessions.
  In the campaign the isolation differences reached −0.90 and +0.95 ms, all within the 1 ms
  tolerance, so the isolation check rules out leaks of about 1 ms or more, not smaller ones.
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
  verify was clean. The counters only count; a diagnostic capture identified the packets (next
  section), and setup now ends with a settle step. The per-run band deltas stay strict: any packet in
  the default band during a capture fails that run.
- **Isolation: 3 of 15 isolation checks failed** (S1, S2 and S3, one verify each: the unimpaired IPv4
  median was 21.20 ms, 1.2 ms from the nominal 20 ms). See
  [Isolation check: revised after the pilot](#isolation-check-revised-after-the-pilot).
- **`verify down` skipped the wifi checks (a script bug).** They ran only if `lsmod | grep -q` found
  the module. Under `set -o pipefail` that pipeline fails (exit 141, measured on this host) when grep
  exits at its first match and lsmod is killed by SIGPIPE. The wifi checks now always run: no hwsim
  radio in any namespace, no `hl-phy*` phy, no `/run/hl-wifi`, no lab daemons, no hwsim phy in the
  host namespace, and the host's phys listed.

## Packets after setup (diagnostic capture, 6 Dec 2026)

`src/lab/wifi_diag_capture.sh` (capture `20261206T061010Z`) ran setup with `--no-settle`, so its
first verify started straight after setup, as in the pilot. tcpdump ran on every interface of both
namespaces from the moment each namespace existed. The pcaps were decoded per interface with
`src/lab/sll2_table.py`, which names each SLL2 interface number from the namespace's own interface
map (tcpdump names them from the host, which is wrong here). Times are UTC.

**Packet-level (pcap):** apart from ICMP echo and ARP on the ctl link, the capture holds only these:
- `hl-wap`, outgoing: four MLDv2 reports from the AP's link-local address (fe80::68:6cff:fe0a:2) to
  ff02::16, at 06:10:10.933, 10.936, 11.119 and 11.777.
- `hl-wsta`, outgoing: four MLDv2 reports from the station's link-local address (fe80::68:6cff:fe0a:1)
  to ff02::16, at 06:10:11.126, 11.129, 11.472 and 11.832. `hl-wap` received three of them (11.129,
  11.472, 11.832); the first is not in the server-side capture.
- `hl-wap`, outgoing, within 30 µs of each of those three: a record whose SLL2 protocol field is
  0x0001 and whose payload is a complete Ethernet frame (destination 33:33:00:00:00:16, source the
  station's MAC, ethertype IPv6) carrying the same MLDv2 report. tcpdump decodes SLL2 protocol 0x0001
  as raw 802.3 (IPX) and prints these as "802.3 … (invalid)"; the bytes are an ordinary Ethernet frame.
- `hl-wap`, incoming broadcast at 06:10:11.118: an 802.2 LLC XID response frame from the station's
  MAC (SLL2 protocol 0x0004), at association.
- `hl-ifbw`, outgoing: the second and third received station reports, 10 ms after `hl-wap` received
  them (the IPv6 band's netem).
- Nothing else from 06:10:11.842 to the end of the second verify (06:10:23.40).

**Interpretation:** the 0x0001 records are the AP sending the station's group-addressed frame back out
to the BSS. The copy's skb protocol is 0x0001, so it matches neither `protocol ip` nor
`protocol ipv6` and goes to the AP's default band. The XID frame is consistent with the Layer 2 Update
frame sent on association.

**The counts match exactly.** The first verify's IPv4 window ran from 06:10:11.712 to 13.575. Three
of the packets above fall inside it:
- the AP's report at 11.777: AP IPv6 band +1;
- the station's report at 11.832: ifb IPv6 band +1;
- its 0x0001 copy at 11.832: AP default band +1.

That verify printed exactly these: ifb `v6_band_delta=1`, AP `v6_band_delta=1 default_band_delta=1`.
The counters before the second verify also close:
- AP default = 2: the two copies sent after the per-family tree existed;
- AP IPv6 = 11: 10 echo replies and one AP report;
- ifb IPv6 = 12: 10 echo requests and two station reports.

Everything earlier, the XID frame included, came before the tree and the ingress redirect existed
(06:10:11.31) and was counted in no band. So in this run the AP's default band held the re-sent MLDv2
copies, not the XID frame. The pilot's first verify (2 and 2) was not captured; the same kind of
packets would give those counts (Interpretation).

**Settle step, final: N = 10 s.** Every one of these packets fell within 0.91 s, the longest gap
between two of them was 0.34 s, and nothing followed for the next 11.5 s. 10 s is more than ten times
that span. A separate setup with the settle step (6 Dec 2026) printed its last counter change at
t = 1.0 s. MLD and the XID frame are part of the stack under test and are not suppressed.

**Consequence for runs (Interpretation):** the AP re-sends any group-addressed frame from the station
into its default band. A client that sends multicast during a capture (for example service discovery)
therefore fails that run's `default_band_quiet` check and stops the session. The veth captures cannot
show whether either client sends such traffic: the capture filter keeps only TCP 80/443, UDP 443/53,
ICMP, ICMPv6 and ARP. For what one run per client showed, see
[Smoke runs](#smoke-runs-make-demo-6-dec-2026).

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
  every 0.1 s (`wifi_isoref.sh`; since 6 Dec 2026 inside a C0 verify, see below). Each family must
  pass the C0 point check, and the medians are
  recorded in the run's `link.static` (`isolation_ref_*`).
- Check: in every scenario that impairs one family, verify pings the other family 50 times. The
  median must be within 1 ms of that family's own reference. The tolerance is unchanged.
- Why 50 pings: with the pilot's largest per-verify sd, 0.55 ms, the standard error of a 50-ping
  median is about 1.25 × 0.55 / √50 ≈ 0.10 ms. The difference of two such medians then has about
  0.14 ms, so the 1 ms window is about seven standard errors wide. A shift of 1 ms is still caught.
  The 50 pings take 5 s per impaired verify.

The dataset manifest (`docs/datasets/wifi-sim.md`) repeats this: it was revised after the pilot, the
reasons, and these pilot numbers.

## Pilot (6 Dec 2026)

`wifi_pilot.py` (`20261206T063407Z`) ran after the fixes above: setup with the settle step, the isolation
reference, then C0 and S1–S6 with three verifies each, then a restore verify. No client ran.

- **Every verify failed, on exactly two checks: the rfkill read** ("got soft=NA hard=NA" for both
  radios, 22 verifies × 2). Every other check passed in all 22. The link worked throughout, so this was
  the check failing to read the state, not a blocked radio. Cause: the check asked the rfkill command
  in the host namespace. Each lab radio's rfkill node sits under its phy's device
  (`/sys/devices/virtual/mac80211_hwsim/hwsimN/ieee80211/<phy>/rfkillN`), and the ieee80211 directory
  is namespace-tagged, so the host namespace cannot resolve `/sys/class/rfkill/rfkillN` for a lab
  radio. Fixed: the node is read in the phy's own namespace, as the driver is. A state that cannot be
  read now fails as "could not read rfkill state", apart from "rfkill blocked".
- **Classification:** clean in all 22 verifies (every band delta as required).
- **Settle step:** setup's last counter change was at t = 0.5 s (AP default band 1, both IPv6 bands 1),
  and it settled at t = 10.5 s.
- **Isolation: 15 of 15 passed, but every difference was positive.** See the next section.

## Isolation reference: bias found in the pilot of 6 Dec 2026

**Packet-level (ping RTTs):**
- Reference (`wifi_isoref.sh`, 50 pings per family at C0): IPv4 20.50 ms, IPv6 20.30 ms.
- Isolation medians, 50 pings each: IPv4 (S1–S3) 20.65–21.10 ms, mean 20.84 ms; IPv6 (S4, S5)
  20.80–21.00 ms, mean 20.84 ms.
- Differences from the reference: all 15 positive, +0.15 to +0.70 ms, mean +0.42 ms (IPv4 +0.34,
  IPv6 +0.54). All within the 1 ms tolerance.
- S1 (IPv6 blackholed, so no IPv6 packet was in flight during the IPv4 pings) gave +0.55, +0.30 and
  +0.35 ms, the same size as S2 and S3.
- The C0 verifies' 10-ping medians also sat mostly above the reference: IPv4 20.35–20.80 ms, IPv6
  20.65–21.10 ms.

**What was compared.** Both use the same ping: `hl_iso_ping`, 50 pings, every 0.1 s, the default size,
the same wait. Where they ran differed. The reference was pinged on its own, straight after the
session's static read of the link. The isolation pings ran inside a verify, after that verify's 30
RTT pings (IPv4, IPv6, ctl, every 0.2 s) and its counter reads.

**Interpretation:** the bias is in the reference, not in the impaired scenarios. The isolation
medians agree with each other across S1–S5, the blackhole included, and with the C0 verifies; the
reference is the low value. Why the reference's position lowers the RTT is not established here.

**Fix:** the reference is now measured where the check measures. `wifi_isoref.sh` runs a full C0 verify
per family (`verify.sh up 20 20 --isoref v4`, then `v6`), and verify pings that family at the isolation
check's own place, after the same RTT, ctl and counter reads. The reference and the check then differ
only in the other family's netem. The 1 ms tolerance is unchanged. The next pilot shows whether the
bias is gone; it is reported either way.

## Pilot (6 Dec 2026, second run): the reference varies

`wifi_pilot.py` (`20261206T072013Z`) ran with the reference measured inside C0 verifies.

- **Every verify passed:** 3 of 3 in C0 and in each of S1–S6, and the restore verify. Classification
  was clean in all 22. The rfkill state was read in every verify (for example `rfkill22`, `hl-phyap`,
  and `rfkill23`, `hl-physta`, both soft- and hard-unblocked).
- **Settle step:** last counter change at t = 1.0 s; settled at t = 11.0 s.

**Packet-level (ping RTTs):**
- Reference: IPv4 median 20.20 ms (sd 0.15 ms, max 20.90 ms); IPv6 median 21.10 ms (sd 0.71 ms, max
  23.00 ms).
- Isolation, IPv4 (S1–S3, 9 verifies): medians 20.20–20.70 ms; differences +0.00 to +0.50 ms, mean
  +0.19 ms.
- Isolation, IPv6 (S4, S5, 6 verifies): medians 20.70–20.80 ms; differences −0.30 to −0.40 ms, mean
  −0.37 ms.
- All 15 differences were within the 1 ms tolerance.
- References from three more sessions, measured the same way (each is the session start of a `make
  demo` run, not dataset data): IPv4 20.70 and 20.70 ms; IPv6 20.70 and 20.80 ms.

**Interpretation:** the signs of the differences now follow the reference, not the scenario. A low
reference (IPv4, 20.20 ms) gives positive differences, and a high one (IPv6, 21.10 ms, with the
largest sd and a 23.0 ms maximum) gives negative ones. The impaired-scenario medians themselves stay
in the same 20.20–20.80 ms range. A single 50-ping reference varies by about ±0.4 ms between sessions,
which is most of the spread in the differences. Every difference stayed within 1 ms, and the tolerance
is unchanged. Each dataset session (one per batch) measures its own reference, and the record keeps
it (`link.static.isolation_ref_*`), so every isolation verdict can be re-read against its own
reference.

## Smoke runs (make demo, 6 Dec 2026)

One `make demo` run per client at C0 over the wifi lab, through the same orchestrator code path and
per-run link checks as a campaign run (demo runs are not dataset data):

| Run | `hl-wap` bands (default / v4 / v6) | `hl-ifbw` bands (default / v4 / v6) | link checks |
|---|---|---|---|
| curl `20261206T072457Z` | 0 / 0 / 5 | 0 / 0 / 5 | all five true |
| Chromium `20261206T072543Z` | 0 / 0 / 5 | 0 / 0 / 5 | all five true |

**Packet-level (pcap):** in both client captures, `hl-wsta` carried only the IPv6 connection (5
packets each way); no multicast and no IPv4. Chromium's capture also held 146 IPv4 packets on the ctl
veth, all DNS: the run's own A, AAAA and HTTPS queries for www.hl.test, and queries for www.google.com,
accounts.google.com and update.googleapis.com, which the lab DNS refused (the same background lookups
as in the veth lab, `docs/findings/https_vs_http.md`). DNS goes over the ctl veth, so none of it
reaches the 802.11 link or its bands.

So the AP's default band stayed empty for both clients in this one run each. Whether a client ever
sends multicast during a run is not settled by one run; every campaign run keeps the strict
`default_band_quiet` check. The demo's clean-up left hostapd and wpa_supplicant running in both runs.

## Results

Dataset [`wifi-sim`](../datasets/wifi-sim.md): 14 sessions, 280 runs, 2026-12-06, code `429cde1`.
Every batch check passed; 280/280 cross-checks agree; every per-run link check passed; no packet
entered either default band during any capture; 200/200 isolation checks passed (largest difference
+0.95 ms, chromium S2, against a low session reference of 20.20 ms). Comparison:
`src/analysis/wifi_vs_veth.py`, data `docs/figures/wifi_vs_veth_data.json`, figures
`docs/figures/fig6_wifi_vs_veth_full.svg` and `docs/figures/slides/slide_wifi_vs_veth.svg`.

![wifi − veth, per cell](../figures/fig6_wifi_vs_veth_full.svg)

**Against the pre-registered expectations: 0 mismatches in 14 cells against the core, and 0 in the 4
cells with a same-kernel veth reference.**

**Packet-level (pcap):**
- **Winning family:** identical counts in all 14 cells (IPv6 won all 20 runs in C0, S3, S4, S5 and S6
  for both clients; IPv4 all 20 in S1 and S2).
- **Inter-family attempt delay** (S1 and S2, the only cells where it is observed, in both datasets):
  wifi − core −0.035 and −0.072 ms (curl), −0.116 and −0.048 ms (Chromium); CIs overlap in all four.
  Against `veth-control-43` (S1): +0.462 ms (curl), +0.083 ms (Chromium), CIs overlap.
- **TCP setup time**, wifi − core medians: curl −0.145 to −0.572 ms in every cell; Chromium −0.146 to
  −0.631 ms in S1, S2, S3 and S6 and +0.037 to +0.053 ms in C0, S4 and S5. All within ±1 ms. Against
  `veth-control-43`: curl C0 +0.058, curl S1 +0.710, Chromium C0 +0.034, Chromium S1 +0.209 ms.
- **CIs that do not overlap although |difference| < 1 ms** (so not a mismatch under the rule):
  against the core, curl C0, S4, S5 and S6 (−0.44 to −0.57 ms) and Chromium C0, S4 and S5 (+0.04 to
  +0.05 ms, where both datasets' CIs are under 0.03 ms wide); against `veth-control-43`, Chromium C0
  (+0.034 ms).
- **DNS time** (over the ctl veth in both labs): S6 medians 301.2 ms (curl) and 301.4 ms (Chromium)
  over wifi against 302.1 and 301.9 ms in the core; the 300 ms AAAA delay shows there, as in the
  core, and not in TCP setup time.

**Derived (pcap − lab RTT):** subtracting the shift in the winning family's measured ping RTT leaves
−0.63 to +0.56 ms of the setup difference per cell (column "−RTT" in the script's output).

**Interpretation:**
- Within this lab, the simulated 802.11 link and the one shared dual-stack link did not change which
  family won, when the second family's first SYN went out, or TCP setup time by more than the
  pre-registered 1 ms, for either client in any scenario.
- The curl shifts of about −0.5 ms against the core in the single-family cells are not seen against
  the same-kernel veth reference in C0 (+0.058 ms, CIs overlap). They are more likely the kernel
  change and the time between campaigns than the link; S3–S6 have no same-kernel reference to test
  that. curl's DNS time, which never crosses the 802.11 link, is also lower over wifi in every cell
  (medians −0.08 to −0.86 ms), and in C0 the setup shift matches the shift in measured ping RTT
  (derived residual +0.014 ms).
- This says nothing about a real radio: hwsim has no loss, contention, retries or airtime, power save
  was off, and DNS did not cross the 802.11 link. It is labelled "Simulated 802.11 (mac80211_hwsim)"
  and is not evidence about real radios or networks.
