<!-- DRAFT for happy@ietf.org. Sam posts it by hand; nothing here has been sent. Send as plain text. -->

**To:** happy@ietf.org
**Subject:** Lab measurements of curl and Chromium: delayed AAAA answers, history-based attempt delays, and more

Hello all,

We are a small team that built a lab to measure how two existing clients, curl and Chromium, behave
under controlled IPv4/IPv6 failures and delays. We are sharing the results in case they help the
working group. This message reports what we measured. It is not an evaluation of either client
against RFC 8305 or draft-ietf-happy-happyeyeballs-v3. Where we give a draft's recommended values
next to our results, they are for reference; we do not judge conformance.

We read draft-ietf-happy-happyeyeballs-v3-06 (dated 27 November 2026; the Datatracker lists it as
26 November) as background only. Our measurement design was pinned to -04.

**Setup**

- **Lab:** two Linux network namespaces on one host. IPv4 and IPv6 each have their own link, and DNS
  uses a third link that is never impaired. The baseline RTT is 20 ms. Impairments are applied with
  netem on the server side, and the real RTT is measured before every run.
- **Clients:** curl 8.5.0 and Chrome for Testing 156.0.8078.4, driven by Playwright 1.64.1. Each
  Chromium run uses a fresh browser and profile.
- **Scenarios:** a healthy baseline, an IPv6 blackhole, IPv6 at +600 ms and +150 ms RTT, an IPv4
  blackhole, IPv4 at +600 ms, and an AAAA answer delayed by 300 ms (the A answer is immediate).
- **Evidence:** every run has a client-side packet capture and a structured record. Each statement
  below carries one of four tags:
  - [Packet-level (pcap)]: read from the capture;
  - [Client log]: what the client reported, for example Chromium's NetLog;
  - [Derived (pcap − lab RTT)]: computed from capture times and the measured lab RTT;
  - [Interpretation]: our reading.
- **Datasets:** each one is named and has a manifest in the repository.

**1. AAAA answer delayed by 300 ms, A answer immediate: curl and Chromium over TCP, Chromium over QUIC**

**Recommended Resolution Delay, for reference:**
- RFC 8305 (Section 3): 50 ms.
- draft-ietf-happy-happyeyeballs-v3-04 (Section 4.2): 50 ms.
- -06 (Sections 4.2 and 10): 25 ms.

**Results:**
- **Over TCP, HTTP and HTTPS** (datasets core and https-core, 20 runs per client and scheme): curl
  and Chromium sent their first SYN over IPv6 0.32–1.12 ms after the AAAA answer, about 301 ms after
  the A answer. No run sent an IPv4 SYN. [Packet-level (pcap)]
- **Over QUIC, forced by a test flag, with HappyEyeballsV3 at its default (off)** (dataset quic,
  20 runs): the only Initial
  was IPv6, 1.3–2.4 ms after the AAAA answer. [Packet-level (pcap)]
- **Over QUIC, forced by a test flag, with HappyEyeballsV3 turned on** through `--enable-features`
  (dataset quic-hev3, 20 runs):
  - The first IPv4 Initial left a median of 52.2 ms (51.3–52.6 ms) after the A answer.
    [Packet-level (pcap)]
  - It was sent before the AAAA answer arrived, and IPv4 won 20/20. [Packet-level (pcap)]
- **Our reading:** the 52.2 ms gap is consistent with the 50 ms in RFC 8305 and -04, and longer than
  the 25 ms that -06 now recommends. The packets show the gap, not its cause. [Interpretation]

**Scope:**
- **How QUIC was used:** QUIC was forced by a test flag (`--origin-to-force-quic-on`). The lab DNS
  server answers the HTTPS (type 65) query with no records, so SVCB/HTTPS-based QUIC discovery was
  not tested.
- **Normal browsing is not covered:** there, Chromium learns of QUIC from Alt-Svc or DNS HTTPS
  records and TCP stays available. Nothing here describes that case.
- **Missing runs:** we have no TCP runs with HappyEyeballsV3 on.

**2. History-based Connection Attempt Delays for curl, scored offline: dataset he-sweep, 240 runs**

RFC 8305 Section 5 and Section 6 of the -06 draft allow historical data to influence the Connection
Attempt Delay without saying how to compute it. This is an evaluation of existing ideas, not a new
mechanism. We committed the policies, sequences and expected results before writing any scoring code.

- **Input:** measured curl runs with the timeout set to eight values from 50 to 500 ms. The conditions
  were a healthy baseline, an IPv6 blackhole and IPv6 at +150 ms RTT, with 10 runs per cell.
- **Sequences:** synthetic sequences of 60 connections, built from those runs.
- **Results:** [Derived (pcap − lab RTT)]
  - **Against curl's 200 ms default:** the history-based policies cut mean TCP setup time by 23–48 ms
    in four of the five scored sequence families.
  - **Against a fixed 100 ms wait:** none beat it on mean time.
  - **Frontier test:** the RTT-based policy lies above the frontier of fixed timeouts ≥ 100 ms in only
    one family, by 1.52 ms (1–2 %). This was the one miss against our registered expectations.
- **What history bought:** it kept slow-but-working IPv6 (about 171 ms RTT) on IPv6. It did not buy
  speed. [Interpretation]
- **Limit:** the lab has no healthy IPv6 path with an RTT between 50 and 170 ms. That is where a
  computed delay would matter most, so these results cannot speak to it. [Interpretation]

**3. Measured attempt delays against the 250 ms default: dataset jitter-loss, 558 runs**

These runs add IPv6 partial loss and jitter, with 20–50 runs per cell.
- **Delay to the second family's first SYN:** in every cell where we observed one, the median
  inter-family attempt delay was 200.4–200.9 ms for curl and 300.3–301.1 ms for Chromium.
  [Packet-level (pcap)]
- **A second IPv6 attempt from Chromium:** the captures show it on a new source port about 250 ms
  after the first. [Packet-level (pcap)]
- **Context:** RFC 8305 recommends 250 ms as the default Connection Attempt Delay, and we use it as a
  reference, not a threshold. [Interpretation]

**4. Two further datasets, one line each**

- **HTTPS against plain HTTP:** TLS 1.3 did not change the winning family in any of 14 cells
  (dataset https-core, 280 runs). Against a same-kernel plain-HTTP control, TLS moved TCP setup time
  by −0.12 to +0.16 ms. [Packet-level (pcap)]
- **Simulated 802.11:** a link of two mac80211_hwsim radios, labelled "Simulated 802.11
  (mac80211_hwsim)", gave 0 mismatches in 14 cells against the veth lab, in winning family,
  inter-family attempt delay and TCP setup time (dataset wifi-sim, 280 runs). It is not a real radio.
  [Packet-level (pcap)]

**5. IPv6 blackhole with QUIC forced by a test flag: datasets quic and quic-hev3, 40 runs**

- **Result:** with QUIC forced by a test flag, Chromium made one IPv6 attempt and gave up at about
  4 s. It made no IPv4 attempt, and 0/40 loads succeeded. [Packet-level (pcap)] [Client log]
- **Next step:** we have filed this with Chromium as a question, since it involves a test flag:
  https://issues.chromium.org/issues/596546635

**Related work**

We build on earlier work. Statements about what a client implements are
the authors' own.

- **Sattler et al., "Lazy Eye Inspection: Capturing the State of Happy Eyeballs Implementations"**
  (ACM IMC 2025). They published the Connection Attempt Delays of several clients, including
  300 ms for Chrome and Chromium and 200 ms for curl.
- **Bajpai and Schönwälder, "Measuring the Effects of Happy Eyeballs"** (ANRW 2016). They measured the
  effect of the timer value. They report that with a 300 ms timer, slower IPv6 was preferred in
  about 90 % of cases.
- **Apple, message to v6ops** (2015). It describes timers based on the average and variance of
  historical TCP RTT. One of our scored policies is in the spirit of that description. It is not an
  implementation of it.
- **draft-xiao-v6ops-eds-03.** It proposes a short-lived table of recent IPv6 connection failures.
  Another of our policies is in the spirit of that proposal. It is not an implementation of it.
- **Piraux and Bonaventure, "Adaptive Address Family Selection for Latency-Sensitive Applications on
  Dual-Stack Hosts"** (ACM SIGCOMM CCR, 2024). They use EXP3, prototyped inside a DNS resolver/proxy,
  and evaluate it in four access networks. It chooses the family for latency on working paths. Our
  focus is broken and slow-but-working IPv6.

**What we can offer**

- **Data and code:** the lab scripts, analysis code, dataset manifests and findings are at
  https://github.com/aiori-hackathon/A3-PS028-TC278. We can share per-run captures and records for
  any dataset above.
- **More runs:** we can run further conditions if they would help the group. Examples:
  - healthy IPv6 paths between 50 and 170 ms RTT;
  - HTTPS records that advertise h3, so QUIC is discovered rather than forced;
  - other DNS timings or client versions.
- **Feedback:** suggestions about what would be most useful, and corrections to the method, are
  welcome.

Regards,
[names], AIORI-3 hackathon team A3-PS028-TC278
