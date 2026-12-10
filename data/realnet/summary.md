# A2 real-network observation: summary

**Label: Real network, uncontrolled.** Not certified like lab data; excluded from every lab summary and the deck total.

- Sessions: realnet-20261209T184026Z
- Runs: 100 client runs, 100 reference probes
- Time (UTC): 2026-12-09T18:40:26.995+00:00 to 2026-12-09T18:57:02.252+00:00; local: 2026-12-10T00:10:26.995+05:30 to 2026-12-10T00:27:02.252+05:30

## Client runs [Packet-level (pcap)]

| Target | Client | Runs (complete) | Success | First family v6/v4 | Winner v6/v4 | TCP setup median (ms) | Inter-family delay: runs, median (ms) | Failed/abandoned attempts | UDP/443 packets | Cross-check agree |
|---|---|---|---|---|---|---|---|---|---|---|
| happy-eyeballs.net | curl | 10 (10) | 10 | 10/0 | 10/0 | 204.78 | 8, 200.94 | 8 | 0 | 10/10 |
| happy-eyeballs.net | chromium | 10 (10) | 10 | 10/0 | 10/0 | 203.52 | 0, – | 2 | 0 | 10/10 |
| www.google.com | curl | 10 (10) | 10 | 10/0 | 10/0 | 14.80 | 0, – | 0 | 0 | 10/10 |
| www.google.com | chromium | 10 (10) | 10 | 10/0 | 10/0 | 14.33 | 0, – | 0 | 2 | 10/10 |
| www.wikipedia.org | curl | 10 (10) | 10 | 10/0 | 10/0 | 124.16 | 0, – | 0 | 0 | 10/10 |
| www.wikipedia.org | chromium | 10 (10) | 10 | 10/0 | 10/0 | 46.87 | 0, – | 0 | 0 | 10/10 |
| www.cloudflare.com | curl | 10 (10) | 10 | 10/0 | 10/0 | 7.99 | 0, – | 0 | 0 | 10/10 |
| www.cloudflare.com | chromium | 10 (10) | 10 | 10/0 | 10/0 | 6.31 | 0, – | 0 | 0 | 10/10 |
| www.facebook.com | curl | 10 (10) | 10 | 10/0 | 10/0 | 10.26 | 0, – | 0 | 0 | 10/10 |
| www.facebook.com | chromium | 10 (10) | 10 | 10/0 | 10/0 | 8.48 | 0, – | 0 | 0 | 10/10 |

## Reference probes (curl -4 / curl -6) [Packet-level (pcap)]

| Target | SYN-to-SYN-ACK median v4 (ms) | v6 (ms) | v6 − v4 paired median (ms) | range (ms) | pairs |
|---|---|---|---|---|---|
| happy-eyeballs.net | 251.13 | 246.15 | -3.30 | -203.65 to 36.90 | 10 |
| www.google.com | 14.67 | 15.30 | 0.16 | -1.50 to 6.49 | 10 |
| www.wikipedia.org | 120.98 | 97.09 | -13.80 | -118.43 to 26.34 | 10 |
| www.cloudflare.com | 6.36 | 8.65 | 2.10 | -1.26 to 4.11 | 10 |
| www.facebook.com | 14.37 | 9.96 | -1.42 | -54.01 to 5.24 | 10 |

## Against the lab crossovers [Interpretation]

Lab T: curl 221.96 ms, Chromium 322.47 ms (attempt delay plus the lab's ~21 ms IPv4 handshake). The difference is set against ~200 / ~300 ms; "far below" = below 0.5 of that (pre-registered).

| Target | IPv6 RTT median (ms) | below curl T | below Chromium T | v6 − v4 median (ms) | far below ~200 | far below ~300 |
|---|---|---|---|---|---|---|
| happy-eyeballs.net | 246.15 | False | True | -3.30 | True | True |
| www.google.com | 15.30 | True | True | 0.16 | True | True |
| www.wikipedia.org | 97.09 | True | True | -13.80 | True | True |
| www.cloudflare.com | 8.65 | True | True | 2.10 | True | True |
| www.facebook.com | 9.96 | True | True | -1.42 | True | True |

Pre-registered expectation (on every target the median IPv6 - IPv4 SYN-to-SYN-ACK difference (reference probes, paired by round) is below half of ~200 ms (curl), and so below half of ~300 ms (Chromium)): **held**.
