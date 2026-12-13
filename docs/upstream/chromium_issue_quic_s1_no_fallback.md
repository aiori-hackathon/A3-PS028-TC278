<!-- Filed by Sam on the Chromium issue tracker, 14 Dec 2026: https://issues.chromium.org/issues/596546635 -->

**Title:** With QUIC forced by `--origin-to-force-quic-on`, an unreachable IPv6 address fails the load after about 4 s; no IPv4 attempt is made although an A record is available

**Component (suggested):** Internals>Network>QUIC

**Type:** Bug, or a question if this is intended. We do not know which.

---

### Summary

All of this is **with QUIC forced by a test flag** (`--origin-to-force-quic-on=www.hl.test:443`).
The test host has both an A and an AAAA record, and the server offers HTTP/3 only. Every packet to
the IPv6 address is silently dropped, and the IPv4 path works. The client-side packet capture
shows the same pattern in 20 of 20 runs [Packet-level (pcap)]:

1. One QUIC connection attempt to the IPv6 address: one source port and one original DCID.
2. The ClientHello is retransmitted at about 0.3, 0.9 and 2.1 s.
3. At about 4.0 s the client sends an Initial carrying CONNECTION_CLOSE, and the attempt ends.
4. **No Initial to the IPv4 address** is sent at any point, and no TCP SYN either.

The page load fails with `net::ERR_QUIC_PROTOCOL_ERROR`. [Client log]

The same client, over TCP + TLS in the same lab with the same IPv6 blackhole, sent an IPv4 SYN
about 301 ms after its first IPv6 SYN [Packet-level (pcap)] and loaded the page in 20 of 20 runs
[Client log].

We report only what the packets and the NetLog show. We make no claim about how Chromium is built
inside or what it is meant to do with this flag. We are asking whether the absence of an IPv4
attempt is intended when QUIC is forced.

### Version and configuration

- **Browser:** Google Chrome for Testing 156.0.8078.4 (official build),
  `f842f52ef39fd97b449eb27cff414bf05a98ddce-refs/branch-heads/8078@{#13}`, from NetLog
  `clientInfo`. Playwright 1.64.1 installs this build as `chromium-1248`.
- **Driver:** Playwright 1.64.1 (Python), `channel="chromium"`, new headless mode. Each run uses a
  fresh browser process and a fresh temporary profile.
- **OS:** Ubuntu, Linux 7.0.0-43-generic x86_64.
- **Field trials:** none. `--disable-field-trial-config` is present, and the NetLog lists no active
  field trials. [Client log]
- **HappyEyeballsV3:** left at its default. The NetLog has no `HTTP_STREAM_POOL_*` event in any of
  the 20 runs. [Client log]
- **Switches we set ourselves:**
  - `--origin-to-force-quic-on=www.hl.test:443`
  - `--disable-features=…,DnsOverHttps`: Playwright's own list with `DnsOverHttps` added
  - `--log-net-log=<path>` and `--net-log-capture-mode=Default`
  - Playwright's default `--disable-quic` was removed.
  - We did not pass `--ignore-certificate-errors` or any SPKI override. The lab CA is trusted
    through the NSS store of the browser's own `HOME`.
- **Full command line,** as Chromium recorded it in the NetLog of run 1. Only the NetLog and
  user-data-dir paths are shortened:

```
chrome --disable-field-trial-config --disable-background-networking --disable-background-timer-throttling
--disable-backgrounding-occluded-windows --disable-back-forward-cache --disable-breakpad
--disable-client-side-phishing-detection --disable-component-extensions-with-background-pages
--disable-component-update --no-default-browser-check --disable-default-apps --disable-dev-shm-usage
--disable-edgeupdater --disable-extensions --enable-features=CDPScreenshotNewSurface --allow-pre-commit-input
--disable-hang-monitor --disable-ipc-flooding-protection --disable-popup-blocking --disable-prompt-on-repost
--disable-renderer-backgrounding --disable-updater-scheduler --force-color-profile=srgb --metrics-recording-only
--no-first-run --password-store=basic --use-mock-keychain --no-service-autorun --export-tagged-pdf
--disable-search-engine-choice-screen --unsafely-disable-devtools-self-xss-warnings --edge-skip-compat-layer-relaunch
--disable-infobars --disable-search-engine-choice-screen --disable-sync --enable-unsafe-swiftshader --headless
--hide-scrollbars --mute-audio --blink-settings=primaryHoverType=2,availableHoverTypes=2,primaryPointerType=4,availablePointerTypes=4
--no-sandbox --origin-to-force-quic-on=www.hl.test:443
--disable-features=AvoidUnnecessaryBeforeUnloadCheckSync,DestroyProfileOnBrowserClose,DialMediaRouteProvider,GlobalMediaControls,HttpsUpgrades,LensOverlay,MediaRouter,PaintHolding,ThirdPartyStoragePartitioning,BlockOriginHeaderModificationOnRedirect,AvoidCorsURLLoaderRestartOnRedirect,Translate,AutoDeElevate,OptimizationHints,NetworkTimeServiceQuerying,AimEnabled,msForceBrowserSignIn,msEdgeUpdateLaunchServicesPreferredVersion,DnsOverHttps
--log-net-log=<path> --net-log-capture-mode=Default --user-data-dir=<tmp> --remote-debugging-pipe
--no-startup-window --noerrdialogs --ozone-platform=headless --ozone-override-screen-size=800,600
--use-angle=swiftshader-webgl --flag-switches-begin --flag-switches-end --enable-unsafe-swiftshader
```

### Lab setup

- **Hosts:** two Linux network namespaces on one host, a client and a server. IPv4 and IPv6 each
  have their own veth link, and DNS uses a third link that is never impaired.
- **Server:** Caddy v2.11.9 (quic-go v0.63.0), HTTP/3 only on UDP 443 of both families, with no TCP
  listener. TLS 1.3, x25519, session tickets disabled, 0-RTT refused.
- **URL:** `https://www.hl.test/chromium.html`.
- **DNS:** a local authoritative server. `www.hl.test` has A 192.0.2.2 and AAAA 2001:db8:28:6::2,
  TTL 0. It answers the HTTPS (type 65) query with NOERROR and no records.
- **Resolution:** the NetLog's DNS result for run 1 lists both addresses, IPv6 first. [Client log]
- **Baseline:** 10 ms one-way delay on each data link, so the RTT is about 20 ms.
- **Impairment:** 100 % loss on the IPv6 link in both directions, applied by netem on the server-side
  link ends. The client interface keeps its default qdisc, so the client-side capture records every
  packet when it is sent. Static permanent neighbour entries keep the drop silent: no ICMPv6 error
  reaches the client. [Packet-level (pcap)]
- **Capture:** `tcpdump -i any --immediate-mode` inside the client namespace.

### Steps to reproduce

**In our lab.** The scripts are public: https://github.com/aiori-hackathon/A3-PS028-TC278 (commit
`2e64e8b` was used for the runs below).

```
# as the user
src/lab/tls.sh setup
src/lab/quic_server.sh install
src/lab/quic_server.sh verify
# as root (plain sudo)
sudo src/lab/setup.sh
sudo .venv/bin/python src/runner/orchestrate.py --client chromium --scheme quic --scenario S1 --reps 3
sudo src/lab/teardown.sh
```

**Outside our lab,** the conditions are:
1. A hostname with both A and AAAA records.
2. An HTTP/3 server on UDP 443 of both addresses, with a certificate the browser trusts.
3. Every UDP packet to the IPv6 address silently dropped, with no ICMPv6 error, and a working IPv4
   path.
4. Chromium launched with `--origin-to-force-quic-on=<host>:443`, then a navigation to
   `https://<host>/`.

We have only observed this in our lab and have not reproduced it on another setup.

### Expected

We expected an IPv4 attempt after some delay, and a successful load over IPv4. The basis for that
expectation:
- Chromium's own behaviour over TCP in the same lab and scenario: an IPv4 SYN a median 300.949 ms
  after the first IPv6 SYN [Packet-level (pcap)], and 20 of 20 loads succeeded over IPv4 [Client log].
- RFC 8305 Section 5, which describes starting the next address after a Connection Attempt Delay.

We know the flag is a testing aid and that TCP is excluded by it. Our question is only about the
other address family over QUIC.

### Observed

**Packet-level (pcap),** 20 of 20 runs (dataset `quic`, session `20261206T195537Z`, 6 Dec 2026).
Times are medians from the run's first client Initial:
- **One attempt only:** one source port and one original DCID, to `[2001:db8:28:6::2]:443`. There was
  no second attempt and no new DCID.
- **ClientHello:** sent as a flight of two Initial datagrams.
- **Retransmissions** of the ClientHello at 301.2, 902.1 and 2,103.7 ms, so the gaps are about 301,
  601 and 1,201 ms.
- **CONNECTION_CLOSE:** the client's last packet is an Initial carrying CONNECTION_CLOSE. We decrypted
  it: error 0, reason `25:No recent network activity after …us. Timeout:4s`. It was sent at a median
  of 4,000.609 ms (range 3,999.857–4,001.878 ms).
- **Nothing else:** there was no server packet, no Initial to 192.0.2.2 and no TCP SYN.

**Client log:**
- **NetLog:** `QUIC_SESSION_CLOSED` with `quic_error` 25 and the same details.
- **Playwright:** `Page.goto: net::ERR_QUIC_PROTOCOL_ERROR at https://www.hl.test/chromium.html`
  in 20 of 20 runs.
- **Not a timeout:** the error arrived well inside the 60 s navigation limit.
- **Process time:** the client process ran 4.67–4.89 s, browser start and close included. This range
  covers the 40 runs of both settings: this one and the HappyEyeballsV3 one below.

**With `--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3`** (dataset `quic-hev3`, 20 runs):
- **Packet-level (pcap):** the same pattern. One IPv6 attempt, retransmissions at 301.0, 902.4 and
  2,104.1 ms, and CONNECTION_CLOSE at a median of 4,000.837 ms. There was no IPv4 Initial and no TCP
  SYN.
- **Client log:** the same error, in 20 of 20 runs.

**Over TCP + TLS 1.3 with QUIC disabled** (dataset `https-core`, 20 runs, the same scenario, kernel,
client and Playwright):
- **Packet-level (pcap):** a second IPv6 SYN at a median of 250.363 ms, then an IPv4 SYN at
  300.949 ms.
- **Client log:** all 20 loads succeeded.

### Question

1. When QUIC is forced for an origin, is it intended that only the first address is tried, with no
   attempt to the other address family?
2. If it is intended, is this documented anywhere? A pointer would help us describe the flag
   correctly.

If this is working as intended for a testing flag, please close the issue. We can attach a NetLog
and a pcap for any run on request.
