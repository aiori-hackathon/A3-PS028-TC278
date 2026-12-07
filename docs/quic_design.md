# Step 4 design: Happy Eyeballs over QUIC (Chromium only)

Status: **approved 6 Dec 2026, with the decisions below; implemented on branch `quic`. No lab run yet.**
Nothing here is a result. The proposal text after the decisions is kept as it was approved; where a
decision changes it, the decision wins.

## Decisions (Sam, 6 Dec 2026)

1. **Server**: Caddy v2.11.9, the official release binary, checked against a pinned SHA-512 and
   installed under `data/generated/quic/` by `src/lab/quic_server.sh install`, which Sam runs as the normal user (no sudo).
   Every record states when the server would send a Retry (address validation) packet, as an
   Interpretation of Caddy's source (`quic.server.retry`). The capture is the evidence: each record
   counts Retry packets (`quic.retry_packets`), and any Retry is a cross-check conflict.
2. **cryptography==50.0.2**: installed in the shared `.venv` and pinned in `requirements.txt` (with
   cffi 2.1.1 and pycparser 3.12). Its version is recorded in `environment.python_packages`.
3. **Expectations**: both hypotheses were committed before the pilot (`docs/findings/quic.md`,
   `src/analysis/quic_vs_tcp.py`, commit `e72aeff`):
   - (A) from the TCP results;
   - (B) from the source reading.

   For S1, B includes what a failed load looks like: IPv6 Initials and their retransmission timing
   (Packet-level), and Chromium's error (Client log). A failed load is a valid outcome: the runner
   writes a full record for it.
4. **Second setting**: the client variant `chromium@hev3` (`HappyEyeballsV3` added to the one merged
   `--enable-features` switch, everything else identical; changed after pilot 1, see
   `docs/findings/quic.md`). It is used only with `--scheme quic`. Its expectations are in the same
   pre-registration. Each record holds the feature state and the verbatim command line from the NetLog.
   - Pilot: both settings, one run per scenario each.
   - Campaign: the default setting first; HEv3 second, only if time allows inside the Wednesday time box.
5. **Framing everywhere**: "with QUIC forced by --origin-to-force-quic-on (a test flag)". We make no
   statement about normal browsing. Source readings appear only as Interpretation with file:line.
6. **Certificate**: no certificate-error override. If the pilot fails on the certificate, stop and ask
   Sam.

**Dataset proposal: two datasets, `quic` (chromium) and `quic-hev3` (chromium@hev3)**, each with its own
manifest under `docs/datasets/`. Reasons:

- The campaign order makes them independent. `quic` can be certified on its own if the HEv3 campaign
  does not fit in the time box.
- A manifest lists clients, so one dataset holding both labels would be incomplete until both
  campaigns finished.
- The comparison in `src/analysis/quic_vs_tcp.py` already keys on the client label.

Both datasets are compared with the same https-core TCP reference.

## Implementation (branch `quic`)

| Part | Where |
|---|---|
| Server install and verify | `src/lab/quic_server.sh` (as the user; refuses root) |
| Server config | `src/config/caddy_quic.json` |
| Server, as the runner uses it | `src/runner/quic_lab.py` |
| Parser | `src/analysis/quic_packets.py` |
| Metrics | `src/analysis/quic_metrics.py` |
| Chromium options | `src/runner/client_chromium.py --quic [--hev3]` |
| Clients | `src/runner/clients.py` (scheme `quic`) |
| Orchestrator | `src/runner/orchestrate.py --scheme quic [--pilot] [--qlog]`; HTTP and HTTPS behave exactly as before |
| UDP verify probe | `src/lab/quic_vn_probe.py`, `src/lab/verify.sh up ... --quic` (opt-in) |
| Schema 0.8 | `src/analysis/validate_record.py`, `docs/run_record_schema.md` |
| Tests | `test_quic_packets.py`, `test_quic_metrics.py`, `test_quic_runner.py` |

The navigation limit for QUIC runs is 60 s (`NAV_TIMEOUT_QUIC_MS`), and the runner kills the client
after 90 s.

Chromium source references are to the tag `156.0.8078.4`, commit `f842f52ef39fd97b449eb27cff414bf05a98ddce`.
That is the same `cl` that every Chromium NetLog in our datasets reports. They were read from the
GitHub mirror at that commit on 2026-12-06. A statement about Chromium below is either a source reading,
labelled `Interpretation (source reading)`, or something our own NetLogs or packets show, labelled with
the matching evidence tag. None of it says what Chromium "decides" or "intends".

Scope: Chromium only. Ubuntu's curl 8.5.0 has no HTTP/3: its `curl -V` feature list has no `HTTP3`
(docs/report.md). QUIC runs on the veth lab only. `--scheme quic --link wifi` is refused, as HTTPS over
wifi is.

---

## 1. Server

### Choice: Caddy v2.11.9 (quic-go v0.63.0), not aioquic

| | Caddy 2.11.9 | aioquic |
|---|---|---|
| Install | one static binary from the GitHub release, checked against the release's SHA-512 | pip wheels: aioquic, cryptography, pyopenssl, service-identity, certifi, pylsqpack |
| Touches | `data/generated/quic/` only | the shared `.venv` (Step 5 runs from it) or a second venv |
| Server time per handshake | native Go (quic-go) | Python; adds milliseconds to every QUIC setup time |
| h3 only, no TCP listener | yes: `protocols ["h3"]` creates no TCP listener (`modules/caddyhttp/app.go`, the `h1ok \|\| h2ok && useTLS \|\| h2cok` branch) | yes |
| 0-RTT off | `allow_0rtt: false` (`modules/caddyhttp/server.go`, `Allow0RTT`) | no ticket handler |
| Tickets off | `apps.tls.session_tickets.disabled: true` → `tls.Config.SessionTicketsDisabled` (`modules/caddytls/connpolicy.go:335`). Go's `QUICConn.SendSessionTicket` then returns without sending one (`crypto/tls/quic.go:325`, go1.26.0) | no ticket handler |
| Release history | steady, signed (sigstore); v2.11.9 is from 2026-11-05 | 11 releases since 2026-10-10, including 4 in the last 15 days (1.9.3 came out today). Not a finding against it, but a reason not to pin it this week |

**Pick: Caddy v2.11.9.** It answers like a production stack, as nginx does in `https-core`. That keeps the
QUIC setup times comparable with the `https-core` TLS times. It installs without touching the shared venv
or any system package.

**Pinned artefact:** `caddy_2.11.9_linux_amd64.tar.gz`, SHA-512
`0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75`
(from the release's `caddy_2.11.9_checksums.txt`).

### Install: `src/lab/quic_server.sh install | verify | teardown` (as the user, never with sudo, like `tls.sh`)

- `install` downloads the tarball into `data/generated/quic/` (gitignored). It refuses if the SHA-512 is
  not the pinned value, then extracts only `caddy` to `data/generated/quic/caddy-2.11.9/caddy`.
  No apt, no `/usr/local`, no PATH change. `cosign` is not installed, so the signature is not checked;
  the doc says so.
- `verify` checks the binary's SHA-256 and that `caddy version` reports v2.11.9. It also checks that
  `caddy build-info` lists `github.com/quic-go/quic-go v0.63.0` and a Go version. If that Go version is
  not 1.26.x, the `quic.go:325` reading above is checked again before the pilot.
- `teardown` removes `data/generated/quic/` and checks that nothing is left.

### Config: `src/config/caddy_quic.json` (a template, like `nginx_https.conf`)

- `@TLS_DIR@` is replaced with the absolute path of `data/generated/tls/`. The rendered file goes to
  `<prefix>/caddy_quic.json`, and its SHA-256 goes into every record.
- **Certificate:** the lab CA and the `www.hl.test` leaf from `src/lab/tls.sh`, loaded with `load_files`.
  No private key goes in git: `tls.sh verify` already checks that.
- **Listening:** `192.0.2.2:443` and `[2001:db8:28:6::2]:443`, with `protocols ["h3"]`, so UDP only.
  A TCP SYN to 443 gets a RST and shows in the capture as unexpected traffic.
- **TLS:** `protocol_min`/`protocol_max` `tls1.3` (QUIC requires TLS 1.3 anyway), session tickets
  disabled, `allow_0rtt: false`. `curves ["x25519"]` matches `https-core`, where x25519 was used in
  280/280 runs; Go would otherwise accept Chromium's X25519MLKEM768 share.
- **Caddy features off:**
  - `admin.disabled: true` and `admin.config.persist: false`
  - `automatic_https.disable: true`: no ACME, no HTTP→HTTPS redirect, no internal CA, no trust-store
    install
- **Caddy state:** `XDG_DATA_HOME` and `XDG_CONFIG_HOME` point under `data/generated/quic/state/`, so
  nothing goes into `~/.local/share/caddy`.
- **Content:** the same as nginx: `/` → `200 HappyLab\n` (`text/plain`); `/chromium.html` → the same
  HTML with a `data:` icon. Only the `Server` header differs (Caddy, not nginx).
- **Environment:**
  - `QUIC_GO_DISABLE_GSO=true`. Otherwise the server may hand veth a UDP GSO super-packet, which the
    client capture could record as one datagram holding several QUIC datagrams.
  - The environment comes from `child_env()`. What was stripped is recorded.
- **Startup:** started once per session in hl-server as the user. The orchestrator waits until
  `ss -Hlun` shows UDP 443 on both addresses.

### No resumption, no 0-RTT: how each side is prevented, and how it is checked

| Side | Prevention | Check |
|---|---|---|
| Server | tickets disabled (Go sends no NewSessionTicket), `allow_0rtt: false` | config SHA-256 in every record. Pilot only (optional): Caddy's `insecure_secrets_log` writes a key log under `data/generated/quic/pilot-keylog/`. We decrypt the pilot's 1-RTT packets once and confirm there is no NewSessionTicket. Never used in dataset sessions |
| Client | fresh browser process and fresh temporary `--user-data-dir` per run (already true: Playwright). So no Network Persistent State (Alt-Svc, QUIC server info, broken-alternative-service marks) and no in-memory ticket cache carry over. The trust `HOME` holds only the NSS store | **every run, Packet-level (pcap):** no client 0-RTT packet (long-header type visible without decryption). In the decrypted client Initial (see §3), the ClientHello has no `pre_shared_key` and no `early_data` extension; the ServerHello selects no PSK. The run's first client DCID was not seen in any earlier run of the session |

---

## 2. Chromium

### Launch

- `--disable-quic` is removed and `--origin-to-force-quic-on=www.hl.test:443` is added. Nothing else
  changes: the same merged `--disable-features` (DoH off, HTTPS-Upgrades off) and the same NetLog.
- `check_command_line` becomes per scheme. For QUIC it requires exactly one `--origin-to-force-quic-on=www.hl.test:443`,
  no `--disable-quic`, and exactly one `--enable-features` switch holding `CDPScreenshotNewSurface`, plus
  `HappyEyeballsV3` for chromium@hev3. Plain chromium keeps Playwright's own switch. chromium@hev3 removes
  it and passes the merged one (after pilots 1 and 2, see `docs/findings/quic.md`). The run fails
  otherwise, and the navigation's own error is kept next to the launch problem.
- `Interpretation (source reading)`: forcing removes the TCP job and the DNS-ALPN H3 job.
  - `http_stream_factory_job.cc:145-148`: the main job is QUIC when `ShouldForceQuic` holds.
  - `http_stream_factory_job_controller.cc:925-926`: the DNS-ALPN H3 job is off when forced.
  - `http_network_session.cc:389-403`: `ShouldForceQuic` needs QUIC enabled, which is the default once
    `--disable-quic` is gone.

  So there is no TCP/QUIC race.

### Trust: no certificate-error override is needed

- Trust works as in Step 1: `HOME=data/generated/tls/chromium-home`, whose NSS store trusts the lab CA (`C,,`).
- `Interpretation (source reading)`, to be confirmed by the pilot:
  - Normal certificate verification still runs.
  - After it passes, QUIC returns `ERR_QUIC_CERT_ROOT_NOT_KNOWN` when the chain does not end in a
    built-in root, unless the host is allowed (`proof_verifier_chromium.cc:427-430`).
  - The allowed hosts are exactly the hosts in `--origin-to-force-quic-on` (`quic_session_pool.cc:2877-2881`).
- So `--origin-to-force-quic-on=www.hl.test:443` also lets QUIC accept our locally trusted root for that
  host. No `--ignore-certificate-errors-spki-list` and no `--ignore-certificate-errors`.
- **Limitation, written into every record and every doc:**

  > QUIC is forced for www.hl.test:443. Per the Chromium source at this version, the same switch makes
  > QUIC accept a certificate chain to a locally trusted (non-built-in) root for that host. The chain is
  > still verified against the lab CA, and no certificate error is ignored. Without the switch the
  > source shows QUIC refusing such a root. A browser on the public web finds QUIC through Alt-Svc or
  > DNS HTTPS records and races it against TCP. We measure QUIC alone.

- **If the pilot shows a certificate failure anyway:** stop and report it. A fallback to
  `--ignore-certificate-errors-spki-list` would need your separate approval.

### HappyEyeballsV3 state

- **Source:** `net/base/features.cc:126` at `f842f52e` has `BASE_FEATURE(kHappyEyeballsV3, base::FEATURE_DISABLED_BY_DEFAULT);`.
  Line 116 has `kHappyEyeballsV2` `FEATURE_ENABLED_BY_DEFAULT` (non-Cronet). Both are recorded as
  states only, with no interpretation.
- **No field trials can switch it:**
  - Playwright passes `--disable-field-trial-config`.
  - Our NetLogs show `activeFieldTrialGroups: []` (Client log; checked on
    `20261206T091347Z_S6_chromium_r20`).
- **Client log, existing data:** that NetLog has socket-pool connect-job events
  (`SOCKET_POOL_CONNECT_JOB_CREATED`, `TCP_CONNECT_JOB_CONNECTOR_CONNECT_START`) and **zero**
  `HTTP_STREAM_POOL_*` events. `http_stream_factory_job_controller.cc:908` switches to the
  HttpStreamPool only when HEv3 is enabled. This fits the default being in effect. It is a client-log
  observation, not a claim about internals.
- **Per record:** `client.config.happy_eyeballs_v3`:
  - `{"state": "default (FEATURE_DISABLED_BY_DEFAULT)", "source": "net/base/features.cc:126 @ f842f52e"}`
  - `"overridden": false` (checked from the command line)
  - `"field_trials": <activeFieldTrialGroups>`
  - `"netlog_http_stream_pool_events": <count>`

  The full NetLog command line is stored verbatim as `outcome.client_report.command_line`.

### Source reading that matters for the expectations (§5)

- `Interpretation (source reading)`: with HEv3 off, the forced QUIC session comes from
  `QuicSessionPool::DirectJob`.
  - `DoAttemptSession` makes one `QuicSessionAttempt` to `endpoint_result.ip_endpoints.front()`
    (`quic_session_pool_direct_job.cc:190-229`). The source's own comment says: "This logic only knows
    how to try one endpoint result".
  - We found no second address and no TCP retry for a forced origin. `HandleIOError`'s QUIC retries need
    an alternative service, which a forced origin does not have (`http_network_transaction.cc:2292-2334`).
- **Pinned quiche** (`a1628192`): `kInitialIdleTimeoutSecs = 5`, `kMaxTimeForCryptoHandshakeSecs = 10`
  (`quic_constants.h:159,163`). These are background only. They are not pre-registered as timings.

---

## 3. Parser: QUIC from the client capture

The capture filter already includes `udp port 443` (`orchestrate.py:97`). `parse_pcap.analyse` already
collects non-DNS UDP in `Timeline.other_udp`. The new module is `src/analysis/quic_packets.py`.

### What is visible without decryption (RFC 9000 §17, RFC 9001 §5.4)

- **Long header** (first bit 1):
  - fixed bit
  - 2-bit type, version-dependent:
    - v1: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry
    - v2 (RFC 9369): 1 Initial, 2 0-RTT, 3 Handshake, 0 Retry
    - unknown version: type unknown
  - 32-bit version (0 = Version Negotiation)
  - DCID length and DCID, SCID length and SCID
  - Initial only: token length and token
  - the `Length` field, which covers the packet number and the payload
- **Short header** (first bit 0): fixed bit, spin bit, DCID. The DCID's length is not encoded, so it is
  matched against the SCIDs the server chose in its long-header packets.
- **Coalescing:** one datagram can hold Initial + Handshake + 1-RTT. The parser walks the datagram with
  `Length`; a short-header packet always runs to the end of the datagram. Every packet gets its
  datagram's capture time.
- **Hidden by header protection:**
  - long header: the low 4 bits of the first byte (reserved bits, packet-number length)
  - short header: the low 5 bits (reserved bits, key phase, packet-number length)
  - in both, the packet number itself

  So without decryption we cannot tell a retransmitted Initial from an ACK-only Initial.
- **Sanity checks, recorded as anomalies:** a datagram longer than the link MTU (GSO); trailing bytes
  that do not parse; a client datagram carrying an Initial below 1200 bytes (RFC 9000 §14.1).

### Initial decryption: used, only for Initial packets, and never for timings

- Initial keys come from a public salt and the client's first DCID (RFC 9001 §5.2). Anyone on the
  path can derive them. Decrypting them uses nothing secret, so it stays `Packet-level (pcap)`.
- **We will decrypt client and server Initial packets** for three reasons:
  1. **Retransmission counting.** Chromium's ClientHello was 1,914–2,010 bytes over TCP (`https-core`),
     so its first flight is likely two Initial packets, and the client also sends ACK-only Initials.
     Raw Initial counts would be wrong. With packet numbers and CRYPTO frame offsets, a retransmission
     is defined exactly: a client Initial whose CRYPTO frames repeat offsets already sent on that attempt.
  2. **Per-run no-resumption check:** ClientHello extensions (`pre_shared_key`, `early_data`, SNI, ALPN
     `h3`, offered groups) and ServerHello (cipher suite, group, no PSK).
  3. Seeing an Initial `CONNECTION_CLOSE` if one happens.
- **Not decrypted:** Handshake and 1-RTT packets. No key log in dataset runs.
- **Every timing metric uses only header fields and timestamps.** If decryption failed, the timings
  would not change; only the retransmission counts and checks would be `not_observed`.
- **Library:** `cryptography` (AES-128-GCM, AES-ECB for header protection, HKDF). Pinned to 50.0.2 (a
  wheel, no system package) in `requirements.txt`. **Install it only when no campaign is running from the
  shared `.venv`.** Tested against the RFC 9001 Appendix A vectors (client Initial, server Initial,
  Retry) and against v2 (RFC 9369 Appendix A).
  Alternative if you would rather not add it: pure-Python AES-GCM (about 150 lines, same vectors; every
  GCM tag check validates it).

### Definitions (new names; the TCP metrics are unchanged)

- **Attempt:** one client 4-tuple (family, client address and port, server address, 443) plus the
  client's original DCID of its first Initial. A new DCID or a new source port is a new attempt.
- **Per family:** `first_initial_ns` = the family's earliest client Initial.
- **`quic_inter_family_attempt_delay_ms`:** the second family's first client Initial minus the first
  family's. It is `not_observed` if only one family sent an Initial.
- **`quic_setup_time_ms`:** the run's first client Initial to the first client 1-RTT (short-header)
  packet on the winning attempt. DNS is separate. This ends at the client's first packet protected
  with application keys. Over TCP the nearest counterpart is `time_to_secure_connection_ms`, not
  `tcp_setup_time_ms`. The comparison uses that, and says so.
- **Winner:** the attempt carrying client 1-RTT packets; `winning_family` is its family. If two
  attempts carry client 1-RTT packets, the run is ambiguous and nothing is picked (as over TCP).
- **Attempt results:**
  - `won`
  - `failed`: ICMP unreachable for the attempt, or an Initial `CONNECTION_CLOSE` from the server
  - `abandoned`: any other attempt when a winner exists
  - `no_reply`: no server packet and no winner
- **Per attempt:**
  - client Initial times
  - `initial_retransmits` and their times (from CRYPTO offsets)
  - first server Initial, first server Handshake, first client Handshake, first client 1-RTT
  - server SCIDs
  - QUIC version
  - count of 0-RTT, Retry and Version Negotiation packets (expected 0)
- **Unexpected traffic in a QUIC run:** any TCP to 80 or 443, a 0-RTT, Retry or Version Negotiation
  packet, or QUIC to any address other than the two lab addresses.
- **Cross-checks (Client log vs pcap):**
  - Playwright's `server_addr()` family vs the pcap winner
  - the NetLog `QUIC_SESSION` peer address and version vs the pcap

### Schema 0.8

- A top-level `quic` block, required in 0.8 and only there, holding the attempts above, version,
  the Initial-decryption results and the server config.
- `metrics.quic_setup_time_ms` and `metrics.quic_inter_family_attempt_delay_ms`.
- In 0.8, `tcp_setup_time_ms` and `inter_family_attempt_delay_ms` are `not_applicable` ("QUIC run: no
  TCP"). There is no `tls` block and no `time_to_secure_connection_ms`.
- `packet_observations.winning_family` uses the QUIC rule above, with a `note`.
- `SUPPORTED_VERSIONS` gains `0.8`; every earlier record validates unchanged. A test re-validates every
  example record and fixture.
- The schema doc gets a "QUIC runs (0.8)" section.

---

## 4. Lab: UDP is impaired exactly as TCP is

- **Delay and loss:**
  - Both directions are protocol-agnostic. Server→client is the root netem qdisc on `hl-v4s`/`hl-v6s`
    egress. Client→server is a `protocol all … matchall` ingress filter redirecting every packet to the
    ifb, whose root qdisc is the same netem (`setup.sh`, `lib.sh:hl_set_link`).
  - No classifier looks at L4. UDP datagrams get the same delay and the same 100 % loss as SYNs and
    ICMP echoes.
- **Blackhole:** the static `nud permanent` neighbours are L2 entries for the address. They apply to
  every IP packet, whatever its protocol, so a UDP blackhole stays silent, with no ICMP errors.
- **How verify proves it (new, opt-in so existing output stays byte-identical):** `verify.sh up T4 T6 --quic`.
  - It adds a **QUIC Version Negotiation probe** per family: `src/lab/quic_vn_probe.py`, standard
    library only, run with `/usr/bin/python3 -I` and no ROS variables.
  - It sends 10 padded 1200-byte long-header datagrams with a reserved version (`0x?a?a?a?a`, RFC 9000
    §15) to `<server>:443/udp`. RFC 9000 §6.1 says the server should answer each with a Version
    Negotiation packet.
  - **Checks:**
    - The RTT probe→VN goes through the same target check as ping: within max(2 ms, 10 %), or a
      `blackhole` with 0 replies and no ICMP errors.
    - The VN packet lists version 1.
  - It runs on the real QUIC port, through the real server, on both families, before every run and
    after every restore. It proves the impairment and that the server answers on that family.
  - It runs before the capture starts, so its packets are outside the run window.
- **Session start:** `ss -Hlun` shows UDP 443 on both server addresses.

---

## 5. Expectations, to be committed before the pilot

They go in `src/analysis/quic_vs_tcp.py` as `EXPECT` (as `https_vs_http.py` did) and in
`docs/findings/quic.md`, in their own commit. The reference is Chromium in `https-core` (5 Dec, kernel
7.0.0-43, 20 runs per cell; medians from the records):

| Cell | Winner | TCP setup | TTSC | Inter-family (TCP) | DNS |
|---|---|---|---|---|---|
| C0 | v6 20/20 | 20.088 | 46.615 | not observed | 0.764 |
| S1 | v4 20/20 | 321.568 | 350.093 | 300.949 (300.197–303.167) | 0.839 |
| S2 | v4 20/20 | 321.162 | 348.763 | 300.853 (300.122–302.188) | 0.792 |
| S3 | v6 20/20 | 170.182 | 348.525 | not observed | 0.915 |
| S6 | v6 20/20 | 21.021 | 48.876 | not observed | 301.318 |

### H-tcp: what the TCP results lead us to expect (the pre-registered expectation)

QUIC folds the transport and TLS handshakes into one round trip. So the expected QUIC setup is the
`https-core` TTSC minus one round trip of the winning family:
**E = median TTSC(cell) − median pre-run ping RTT of the winning family.**

| Cell | Winner | `quic_inter_family_attempt_delay_ms` | Second same-family attempt | `quic_setup_time_ms` | Other |
|---|---|---|---|---|---|
| C0 | v6 20/20 | not observed | none | E ≈ 26.6 | — |
| S1 | v4 20/20 | 300.9 ± 10 | one more v6 attempt (new DCID and port) at 250 ± 10 ms | E ≈ 330.1 | v6 Initial retransmissions: recorded, no value expected |
| S2 | v4 20/20 | 300.9 ± 10 | as S1 | E ≈ 328.8 | late v6 server Initials after v4 won: recorded |
| S3 | v6 20/20 | not observed | none | E ≈ 177.4 | — |
| S6 | v6 20/20 | not observed (no v4 Initial) | none | E ≈ 28.9 | `dns_time_ms` ≈ 301; first Initial 0–5 ms after the AAAA answer |

**A cell is a mismatch when any of these holds:**
- the winner counts (v6 / v4 / none) differ from the table;
- the inter-family delay is observed where "not observed" is expected, or the reverse, or its median is
  outside ±10 ms;
- the second same-family attempt is absent, or extra, or its median is outside ±10 ms;
- |median `quic_setup_time_ms` − E| > 5 ms;
- in S6, any v4 Initial, or a first Initial before the AAAA answer or more than 5 ms after it.

The windows are project choices; no RFC defines QUIC timing. A mismatch is a finding to report, never
something to tune away. In particular, we will not enable HappyEyeballsV3 to make one go away.

### H-src: a second hypothesis from the source, registered in the same commit and labelled `Interpretation (source reading)`

From `DirectJob` trying only `ip_endpoints.front()`, with Chromium's address order v6 first (NetLog
`resolved`):
- **C0, S3, S6:** the same as H-tcp.
- **S1:** v6 Initials only, with retransmissions on one DCID and port. No v4 Initial. The navigation
  fails. No failure time is pre-registered.
- **S2:** v6 only. The handshake completes over the 620 ms link: setup ≈ 620 ms plus overhead, winner
  v6 20/20. That is a winner mismatch against H-tcp. Initial retransmissions are likely before the
  first server reply.

If H-src holds, S1 and S2 are H-tcp mismatches and are reported as such. The S1 failures are real
outcomes, kept in the dataset with `success: false` and counted. They are not reruns.

---

## 6. Pilot plan (after approval and after the implementation commits)

- One run each of C0, S1, S2, S3, S6, Chromium, `--scheme quic`, in one session marked
  `environment.purpose = "pilot: not part of any dataset"` (new `--pilot` flag).
- Pilot sessions are never listed in a manifest.

**As the user (no sudo), from the quic worktree on a clean, committed tree:**
```
src/lab/tls.sh verify
src/lab/quic_server.sh install
src/lab/quic_server.sh verify
.venv/bin/python src/runner/orchestrate.py --client chromium --scheme quic --scenario C0 S1 S2 S3 S6 --reps 1 --pilot --dry-run
```
**Sam, in a separate terminal (plain sudo, never `sudo -E`; the lab must be idle, with no Step 5 session):**
```
sudo src/lab/setup.sh
sudo .venv/bin/python src/runner/orchestrate.py --client chromium --scheme quic --scenario C0 S1 S2 S3 S6 --reps 1 --pilot
sudo src/lab/teardown.sh
sudo src/lab/verify.sh down
```
- The orchestrator starts DNS and Caddy, and runs `verify.sh up … --quic` before every run and after
  every restore.

**Time:**
- **Runs:** about 15 s each for C0, S3, S6 and (H-tcp) S2, from the current Chromium cadence of about
  14 s per run plus the VN probes.
- **S1, if it fails as H-src suggests:** up to about 25 s (the Playwright navigation limit is 15 s).
- **Pilot total:** about 2 min of runs, about 10 min with setup and teardown.
- **Campaign, after a good pilot and your go-ahead:** 5 cells × 20 runs, about 35–45 min in one exclusive
  lab slot.

**Pilot review:**
- the cert path worked, with no `ERR_QUIC_CERT_ROOT_NOT_KNOWN`;
- version 1 was used; there was no 0-RTT, no PSK, no Retry and no VN in the run window;
- each server address answered;
- the optional key-log check found no NewSessionTicket;
- each run's parsed timeline, checked by hand against the per-interface packet list from `sll2_table.py`.

## 7. Campaign and comparison (later, after your go-ahead)

- **Dataset:** `quic`, with its manifest `docs/datasets/quic.md` (sessions listed, 20 per cell; the
  certification rules unchanged).
- **Analysis:** `src/analysis/quic_vs_tcp.py` compares each cell with Chromium's `https-core` cell:
  - winner;
  - inter-family attempt delay (QUIC vs TCP);
  - whether a second v6 attempt appears (a new DCID and source port to the same address, like the
    second v6 SYN at about 250 ms);
  - Initial retransmission timing on the blackholed family;
  - setup vs TTSC;
  - S6 by packet timing only.
- **Before finishing the step:** `scripts/test.sh`, the figures/export_web `--check` and the deck test
  must all pass.
- **Existing datasets, manifests and summaries stay byte-identical.**

## Implementation increments (each one a reviewable commit, tests included)

1. Expectations (`EXPECT`, H-tcp and H-src) and this design: committed first.
2. `quic_packets.py`: header walk, coalescing, Initial decryption, RFC 9001/9369 vectors, synthetic
   pcaps from `pcapgen.py`.
3. QUIC metrics, schema 0.8, validator and schema doc, plus tests that old records still validate.
4. `quic_server.sh`, `caddy_quic.json` template, and render tests (no network).
5. `quic_vn_probe.py`, `verify.sh --quic`, and tests for its pure functions.
6. `client_chromium.py` and `clients.py` `--scheme quic`: launch args and checks, HEv3 record fields,
   NetLog QUIC extraction. Refusals for curl and for `--link wifi`.
7. Orchestrator wiring and `--pilot`, plus `--dry-run` tests.

**Time box:** if no working pilot is in place by the end of Wednesday 9 Dec, stop, document what works,
and report QUIC as in progress.
