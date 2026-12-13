# Run-record schema (version 0.10)

Version 0.10 comes after 0.9. It adds runs of the wifi-real-v2 design (`src/runner/wifi_real_v2.py`,
`docs/findings/wifi_real_v2.md`) over the same two radios: a `link` block of type `wifi-real-v2` that carries the
checks made from captures around each run instead of v1's excess E. A 0.10 run is plain HTTP; every 0.5 rule applies
to it and no metric is redefined. All other runs keep their versions.

Version 0.9 adds runs over the wifi-real testbed (`orchestrate.py --link wifi-real`: two real radios,
`docs/findings/wifi_real.md`): the `link` block of 0.7, required in 0.9 and only there, with type
`wifi-real` and two more keys, `link_excess_ms` and `air` (see [Runs over the wifi-real link](#runs-over-the-wifi-real-link-09)).
A 0.9 run is plain HTTP; every 0.5 rule applies to it. No metric is redefined; `air_retries` and
`air_failed` are new names. Records of every earlier version are written and validated exactly as before.
Version 0.8 adds QUIC runs (`orchestrate.py --scheme quic`, Chromium only, veth lab only): the top-level
`quic` block, required in 0.8 and only there, and two new metrics, `quic_setup_time_ms` and
`quic_inter_family_attempt_delay_ms` (see [QUIC runs](#quic-runs-08)). In a 0.8 record the TCP metrics
are `not_applicable`; none is redefined. Records of every earlier version are written and validated
exactly as before.
Version 0.7 adds runs over the wifi-hwsim lab variant (`orchestrate.py --link wifi`): the top-level
`link` block, required in 0.7 and only there (see [Runs over the wifi-hwsim link](#runs-over-the-wifi-hwsim-link-07)).
A 0.7 run is plain HTTP; every 0.5 rule applies to it. Veth runs are written exactly as before
(0.5 for plain HTTP, 0.6 for HTTPS), with no `link` block: a record without one is a veth record.
Version 0.6 adds HTTPS runs (`orchestrate.py --scheme https`): the top-level `tls` block and
`metrics.time_to_secure_connection_ms`, required together and only in a run whose URL is
`https://` (see [HTTPS runs](#https-runs-06)). Plain-HTTP runs are still written as 0.5, exactly as
before; every 0.5 rule also applies to 0.6. Earlier records remain valid and contain neither.
Version 0.5 adds `scenario.verify_observed` (what the pre-run verify measured, per family, in point
or band mode; see [Verify modes](#verify-modes-point-and-band)) and the optional win-fraction parts
of the `adaptive` block (`win_ci_width`, `after_this_run.win`). Earlier records remain valid and
contain neither.
Version 0.4 adds the optional `client.variant` (a curl configuration such as `he200`; see
[Client variants and file names](#client-variants-and-file-names)) and allows generated extension
scenario IDs such as `Gv6d200`. Earlier records remain valid and may contain neither.
Version 0.3 adds two optional blocks, `profile` (measurement cost) and `adaptive` (the
adaptive-repetition stopping rule's state). Records of earlier versions remain valid and may not
contain them; the core dataset's records are 0.2 and are not rewritten.
Version 0.2 adds the required `cross_checks` block. 0.1 records (the Milestone 1 harness
runs) remain valid and must not contain it.

One JSON file per run, written to `data/generated/runs/<run_id>.json`.
An illustrative example is in [`examples/run_record_example.json`](examples/run_record_example.json).
It was written by hand before any measurement ran, so it shows the field layout and the
`not_yet_computed` status, not real values; the validator tests use it as their base record.
Real records written by the orchestrator, with their packet captures, are in
[`../examples/`](../examples/).
The validator is `src/analysis/validate_record.py`:

```
.venv/bin/python -m analysis.validate_record <file.json> [...]   # run from src/, or with PYTHONPATH=src
```

## The `{value, status}` pattern

Every value that is derived from a capture or a measurement is wrapped:

```json
{ "value": null, "status": "not_yet_computed" }
```

| status | `value` must be | Meaning |
|---|---|---|
| `computed` | not null | Value was derived and is stored. |
| `not_yet_computed` | null | The derivation has not run yet (for example, the pcap has not been parsed). |
| `not_observed` | null | The derivation ran and the event was not in the evidence (for example, only one address family was tried). |
| `not_applicable` | null | The field does not apply to this record (for example, a per-scenario aggregate in a per-run record). |

A wrapped field may also carry an optional `"note"` string.
So a null always says *why* it is null, and "not observed" is never confused with "not computed".

## Evidence sources

- `packet_observations` and the packet-derived `metrics` come from the **packet capture**.
  These are packet-level evidence.
- `outcome` comes from the **client and runner logs**. It records what the client reported.
- `profile` and `adaptive` are **runner measurements and runner decisions**: what the run cost
  and whether the stopping rule asked for more runs. They are not evidence about client behaviour.
- Interpretations never go in a run record. They belong in the report and dashboard, labelled as interpretation.

## Fields

### Top level (all required, no other keys allowed)

| Key | Type | Notes |
|---|---|---|
| `schema_version` | string | `"0.5"` for plain-HTTP runs, `"0.6"` for HTTPS runs, `"0.7"` for runs over the wifi-hwsim link, `"0.8"` for QUIC runs, `"0.9"` for runs over the wifi-real link, `"0.10"` for wifi-real-v2 runs (`"0.4"`, `"0.3"`, `"0.2"` and `"0.1"` accepted for old records) |
| `run_id` | string | `<UTC yyyymmddThhmmssZ>_<scenario>_<client>_r<NN>`, e.g. `20261026T101500Z_C0_curl_r01`. `<client>` is the client label in its file-name form (`@` written as `-`), e.g. `20261121T101500Z_S1_curl-he200_r01` |
| `scenario` | object | see below |
| `client` | object | see below |
| `environment` | object | free-form strings: kernel, gai.conf in use, resolver, git commit, etc. |
| `timestamps` | object | see below |
| `outcome` | object | see below |
| `evidence` | object | see below |
| `packet_observations` | object | wrapped fields, see below |
| `metrics` | object | wrapped fields, see below |
| `cross_checks` | object | 0.2 and later: client/runner log versus pcap, see below |
| `profile` | object | 0.3 and later, optional: measurement cost of this run, see below |
| `adaptive` | object | 0.3 and later, optional: present only in adaptive sessions, see below |
| `tls` | object | 0.6 only, required for an `https://` run and absent otherwise, see [HTTPS runs](#https-runs-06) |
| `link` | object | 0.7, 0.9 and 0.10 only, required there: the lab link when it is not the veth pair, see [Runs over the wifi-hwsim link](#runs-over-the-wifi-hwsim-link-07) and [Runs over the wifi-real link](#runs-over-the-wifi-real-link-09) and [wifi-real-v2 runs](#wifi-real-v2-runs-010) |
| `quic` | object | 0.8 only, required there: QUIC packet-level facts and the run's QUIC settings, see [QUIC runs](#quic-runs-08) |

### `scenario`

| Key | Type | Notes |
|---|---|---|
| `id` | string | One of `C0`, `S1`–`S6`, `X1`, or `harness-test`; from 0.4 also a generated extension ID (`G<v4\|v6><d\|l\|j\|c><N>`, e.g. `Gv6d200`, `Gv6l10`, `Gv6j50`, `Gv6c30`, see below). `harness-test` marks runs that test the tooling (for example, the loopback curl run). They are never measurement data. |
| `label` | string | Human-readable name. |
| `repetition` | integer ≥ 1 | |
| `netem` | object or null | Configured impairment per link. Configuration only; it is **not** ground truth. null for `harness-test`. |
| `dns` | object or null | e.g. `{"aaaa_delay_ms": 300}`. |
| `measured_rtt_ms` | object | `{"v4": <wrapped>, "v6": <wrapped>}`. RTT measured before the scenario. |
| `verify_observed` | object | 0.5, written by the orchestrator from 0.5 on. Per family: `{mode, target, verify_arg, verdict, observed}`. `mode` is `point` or `band`; `target` is the scenario's verify target (a number, `"blackhole"`, or a band object); `verify_arg` the exact argument passed to `verify.sh`; `verdict` `PASS`/`FAIL`; `observed` `{median_ms, min_ms, max_ms, sd_ms, loss_pct, sent, received, errors}` from the ping summary (`sd_ms` only in band mode, else null). Packet-level (ICMP echo); records the measured values, not only pass/fail. |

### `client`

| Key | Type | Notes |
|---|---|---|
| `name` | string | The client **implementation**: `curl` or `chromium`. A variant never changes it. |
| `variant` | string | 0.4, optional, curl only: the configuration variant, e.g. `he200` for `--happy-eyeballs-timeout-ms 200`. Absent for plain curl and for Chromium. |
| `version` | string | Exact version string as reported by the client. |
| `argv` | list of strings | The exact command run (for Chromium: launch args). |
| `config` | object | Settings that affect connection behaviour, recorded even when left at default. For curl, `happy_eyeballs_timeout_ms` is `"default (not set)"` without a variant, and the value actually passed (an integer, e.g. `200`) with one. |

The validator checks that a variant is consistent: `argv` carries exactly one
`--happy-eyeballs-timeout-ms N` with the variant's N, `config.happy_eyeballs_timeout_ms` is that
N, and plain curl carries neither.

### Client variants and file names

A **client label** names what was run: `curl`, `chromium`, or a curl variant `curl@he<N>` (curl
with `--happy-eyeballs-timeout-ms N`, N a whole number 1–60000 written without a leading zero).
Chromium takes no variants. A variant is a configuration of curl, not another client: PS-028's
"2 client implementations or versions" are curl and Chromium. In records the label is split into
`client.name` (the implementation) and `client.variant`; summaries and the dashboard list a variant
under curl, beside plain curl, never as a further client.

**Sanitisation rule.** In every file name and path, a client label is written with `@` replaced by
`-`: `curl@he200` becomes `curl-he200`. The rule is applied once, in the run ID
(`orchestrate.make_run_id`, via `analysis.names.file_token`), and every per-run file is named after
the run ID: the record (`data/generated/runs/<run_id>.json`), the pcap (`captures/<run_id>.pcap`),
the client log and the Chromium NetLog. `run_matrix.py` batch logs use the same form. The mapping
is reversible (`analysis.names.label_from_file_token`) because implementation names contain no `-`.
Dataset manifests, CLI arguments and summaries use the label itself (`curl@he200`).

### Generated extension scenarios

C0 (baseline) and S1–S6 (PS-028's six required scenarios) are defined by hand in
`src/config/scenarios.yaml`. Further scenarios are generated from `src/config/scenario_grid.yaml`
by `src/runner/scenario_grid.py` into `src/config/scenarios_generated.yaml`, every one marked
`extension: true`. Their IDs are `G` + family + `d` (delay, "+N ms RTT"), `l` (loss, N % each way)
`j` (jitter, J ms each way) or `c` (compound: N % loss each way with the other family blackholed)
+ N, e.g. `Gv6d200`, `Gv6l10`, `Gv6j50`, `Gv6c30`. A jitter scenario's
`grid.delay_twin` names the delay-only scenario with the same mean RTT (`Gv6j50` → `Gv6d200`). A generated ID that equals or looks like a core ID (`C0`, `S1`–`S6`, `X1`, or any
`C`/`S`/`X` + digits) is rejected by the generator and by the loader.

### `timestamps`

| Key | Type | Notes |
|---|---|---|
| `run_start_utc` | string | ISO 8601 UTC, ending in `Z`. |
| `client_start_epoch_ns`, `client_end_epoch_ns` | integer | Wall clock (`time.time_ns()`) just before starting and just after the client exits. End ≥ start. |
| `capture_start_epoch_ns`, `capture_end_epoch_ns` | integer or null | null when no capture was taken. |

### `outcome` (from client and runner logs)

| Key | Type | Notes |
|---|---|---|
| `success` | boolean | Client completed the request and got an HTTP response. |
| `exit_code` | integer or null | Process exit code (null for clients without one). |
| `http_status` | integer or null | |
| `error` | string or null | Client error text if any. |
| `source` | string | Where the outcome came from, e.g. `"client/runner log"`. |
| `client_report` | object, optional | What the client printed about itself. Client-reported, not packet-level. curl (`-w`): `http_code`, `remote_ip`, `time_namelookup_s`, `time_connect_s`, `time_total_s`, `num_connects`. Chromium (`src/runner/client_chromium.py`, Playwright): `ok`, `error`, `http_status`, `remote_ip`, `remote_port`, `timing_ms` (Navigation Timing), `browser_version`, `playwright_version`, `launch_args`, `headless_mode`, `sandbox`, `url`, `netlog_path` (the run's NetLog, relative to the repo root), `launch_check` (`ok`, or why the command line Chromium received was not as intended), `connect_jobs` (every TCP connection start the NetLog records for the target host: `t_ms`, `epoch_ms`, `job`, `backup_job`, `connector`, `address`; see [findings/chromium_s1_second_v6_syn.md](findings/chromium_s1_second_v6_syn.md)), `resolved` (address order from Chromium's built-in DNS task for the target host: `addresses`, `families`, `resolver`). |

### `evidence`

| Key | Type | Notes |
|---|---|---|
| `pcap_path` | string or null | Relative to the repo root. null when no capture was taken. |
| `pcap_sha256` | string or null | Hash of the pcap as saved. Raw captures are never modified. |
| `client_log_path` | string or null | |
| `pre_verify_ok`, `post_restore_verify_ok` | boolean or null | Lab verify results. null when not run (e.g. harness tests). |

### `packet_observations` (wrapped, from the pcap)

| Key | `value` when computed |
|---|---|
| `winning_family` | `"v4"` or `"v6"` |
| `attempts` | list of attempt objects (below) |
| `failed_or_abandoned_attempts` | integer ≥ 0 |

Attempt object: `family` (`v4`/`v6`), `dst` (address), `src_port`, `first_syn_ns`, `syn_retransmits`,
`result` (`won`, `failed`, `abandoned` or `no_reply`).

### `metrics` (wrapped)

Fixed definitions (from CLAUDE.md; do not redefine):

| Key | Definition | Unit |
|---|---|---|
| `dns_time_ms` | DNS query to answer, recorded separately from TCP setup. | ms, ≥ 0 |
| `tcp_setup_time_ms` | First SYN to the ACK completing the winning handshake. | ms, ≥ 0 |
| `inter_family_attempt_delay_ms` | Second family's first SYN minus first family's first SYN. `not_observed` if only one family is tried. | ms, ≥ 0 |
| `scenario_penalty_ms` | Client's median setup time in a scenario minus its own C0 median. A per-scenario aggregate, so always `not_applicable` in a per-run record; it lives in the scenario summary. | ms |

### How attempts are classified (`src/analysis/metrics.py`)

These are project rules applied to packet-level facts from `src/analysis/parse_pcap.py`:

- An **attempt** is one client SYN (plus its retransmissions on the same 4-tuple) **to the target
  port (80; 443 in an HTTPS run)**. SYNs to any other port are not attempts; they are reported as
  unexpected traffic, as is any UDP on port 443 (QUIC).
- The **winning attempt** is the completed handshake on which the client sent data.
  If more than one connection carried data, the run is **ambiguous**: nothing is picked,
  winner-dependent fields stay `not_yet_computed` with a note, and `cross_checks` reports a conflict.
- Every other attempt is `failed` if the server answered with RST, otherwise `abandoned` when a
  winner exists, and `no_reply` when no attempt succeeded.
- **DNS time** (project definition, not one of the three fixed metrics): first DNS query to the
  last DNS answer, among queries **for the target name (`www.hl.test`)** sent before the first SYN.
  Queries for other names are listed in the notes and not counted.
- Each run is parsed within its own time window (client start to capture end), so stray packets
  from before or after the run are ignored.

### `cross_checks` (0.2, required)

Compares the client/runner log (outcome) with the capture (packet-level evidence).
Neither side is overwritten and nothing is chosen silently.

| Key | Type | Notes |
|---|---|---|
| `status` | string | `agree`, `conflict`, `not_yet_computed` or `not_applicable` |
| `conflicts` | list | Empty unless `status` is `conflict`. Each item: `field`, `log_value`, `pcap_value`, `note`. |

Checks, for every client:

| `field` | Conflict when |
|---|---|
| `winner` | more than one port-80 connection carried client data (ambiguous; nothing is picked) |
| `success` | the client's success/failure disagrees with whether the capture has a completed port-80 connection with an HTTP response |
| `http_status` | the client's HTTP status differs from the one in the captured response |
| `remote_ip` | the client's reported address differs from the winning handshake's destination (compared as canonical addresses), **or** the client reported success without any address, so the winning family could not be checked |
| `unexpected_traffic` | the capture has any TCP or UDP packet on port 443 (QUIC, HTTPS upgrade) or a TCP attempt to a port other than 80 |
| `capture` | tcpdump reports dropped packets or did not write every packet it matched |

A run with `status: conflict` needs a person to look at it before it is used in any summary.

#### Winning family for Chromium runs

curl prints the address it connected to (`%{remote_ip}`). Chromium does not print anything, so
the log side is defined explicitly for Chromium:

- **Log side (client-reported):** `client_report.remote_ip` is Playwright's
  `Response.server_addr()["ipAddress"]` for the **main document response**, which is the
  DevTools `Network.responseReceived` `remoteIPAddress`. It is normalised to the canonical form
  (DevTools may wrap IPv6 in `[...]`). Its family is `v6` if it parses as IPv6, otherwise `v4`.
  This is what the browser reports, not what was seen on the wire.
- **Packet side:** the same rule as curl: the completed handshake to port 80 that carried client data.
- They are compared by the `remote_ip` check above. If the browser reports success but no address,
  that is a conflict, not a silent pass.
- The Chromium page (`/chromium.html`) carries a `data:` icon so the browser does not open a second
  connection for `/favicon.ico`; with keep-alive off, that would make every run ambiguous.
- The run's NetLog is kept as raw client evidence but is **not** used in cross_checks yet.

### `profile` (0.3, optional; runner measurements)

| Key | Type | Notes |
|---|---|---|
| `wall_time_s` | number | From the start of the run (before the DNS and nginx checks) to the end of parsing the capture, before the record is written. Includes netem apply, both lab verifies, capture, client, restore and parsing. |
| `wall_time_scope` | string | That definition, stored with the value |
| `pcap_bytes` | integer | Size of this run's pcap file |
| `client_peak_rss_kib` | integer or null | `ru_maxrss` returned by `wait4` for the client command: the peak resident memory of the **largest single process** among the client command and its reaped descendants, in KiB. Not a sum over processes, so for Chromium it is not the browser's total memory. Nothing is sampled while the client runs, so the timed connection is not disturbed. |
| `client_peak_rss_scope` | string | That definition, stored with the value |

### Verify modes: point and band

`src/lab/verify.sh` checks each family's link before every run. The **point** check is the default
and is unchanged: an RTT target passes when there is no loss and the median of 10 pings is within
max(2 ms, 10 %) of it; `blackhole` passes on 100 % loss with no ICMP errors. A point check cannot
verify partial loss or jitter, so those scenarios declare a **band** in their `verify_target`
(computed by `src/runner/scenario_grid.py`, never hand-written):

| Band | Scenario fields | verify.sh argument | Passes when (over `pings` pings, 0.02 s apart) |
|---|---|---|---|
| loss | `expect_loss_pct`, `tolerance_pct`, `rtt_ms`, `pings` | `band:loss:E:T:R:N` | round-trip ping loss within E ± T percentage points, no ICMP errors, reply median within the point tolerance of R |
| jitter | `median_ms: [lo, hi]`, `sd_ms: [lo, hi]`, `pings` | `band:jitter:MLO:MHI:SLO:SHI:N` | no loss, median RTT and RTT standard deviation inside their bands |

E is 1 − (1 − p)² for per-direction loss p (a ping crosses the link twice). Bands are 4 standard
errors wide (binomial for loss; for jitter, median 1.2533·σ/√N, at least 2 ms, and SD σ/√(2(N−1))
with σ = J·√2, the RTT spread of two independent netem directions). A correct link should fail
about 1 check in 16 000. The observed values are kept in `scenario.verify_observed`.

### `adaptive` (0.3, optional; runner decision)

Written only when the orchestrator runs with `--reps-adaptive MIN MAX --ci-width-ms W`. Records
are written once, as each run finishes, so each record holds the rule's state **after that run**.
The final stopping reason and CI per scenario are in the last record of the session and in
`data/generated/lab/<session>_adaptive.json`.

| Key | Type | Notes |
|---|---|---|
| `min_reps`, `max_reps` | integer | `1 <= min_reps <= max_reps` |
| `ci_width_ms` | number | Stop once the CI is no wider than this |
| `metric` | string | Always `tcp_setup_time_ms` |
| `after_this_run.n_runs` | integer | Runs in this scenario so far, including this one |
| `after_this_run.n_values` | integer | Of those, runs with a TCP setup time (the CI uses only these) |
| `after_this_run.median_ms` | number or null | Median TCP setup time so far |
| `after_this_run.ci` | object or null | `{lo, hi, width, level, n, resamples, seed, method}`: 95% percentile bootstrap of the median, 10 000 resamples, seed 0 (`analysis.metrics.bootstrap_median_ci`). Null with fewer than 2 values. |
| `after_this_run.decision` | string | `continue` or `stop` |
| `after_this_run.reason` | string or null | On a stop: `ci_width_reached` or `max_reps_reached`. Null on `continue`. |

| `win_ci_width` | number | 0.5, optional (`--win-ci-width F`): also require the 95 % Wilson CI on the fraction of runs IPv6 won to be no wider than F |
| `after_this_run.win` | object | 0.5 (always written by 0.5 adaptive sessions): `{family: "v6", wins, n, fraction, ci, outcomes}`, `ci` = `{lo, hi, width, level, n, method}` (Wilson score). `outcomes` = `{v6, v4, none}`, each `{n, ci}`, summing to `n`: every run is counted, a run with no winner under `none`. Winning family is packet-level. Required when `win_ci_width` is set. |
| `failed_runs` | string | 0.5 (written by 0.5 sessions): `ranked_highest`. A run without a TCP setup time stays in the median and its CI, ranked above every observed value. Absent means `excluded` (the 0.3/0.4 rule: such runs dropped, which biases the median low). The same value is repeated in `after_this_run.failed_runs`. With `ranked_highest`, `after_this_run.median_ms` is null when half or more of the runs have no setup time, and the CI has `unbounded: true` with `hi` (and possibly `lo`) and `width` null when it reaches such runs; an unbounded CI never satisfies `ci_width_ms`. |

Without `win_ci_width` the rule decides on the median CI alone, and the win fraction is carried
for information only. When the fraction is then not settled (some runs won by each family), the
orchestrator prints a NOTE and writes it into the session's `_adaptive.json` entry, so a stop at
20 is never silent about it; `src/analysis/syn_retransmit.py` repeats it per cell.

The rule (`analysis.metrics.adaptive_decision`) never looks at the median's value or the win
fraction itself, only at interval widths and the run count. `summarise.py` recomputes it from the setup times and refuses a session
whose recorded decisions do not replay identically.

## HTTPS runs (0.6)

An HTTPS run fetches the same page as a plain-HTTP run, over TLS 1.3 on port 443
(`src/config/nginx_https.conf`; lab CA and certificate from `src/lab/tls.sh`). curl trusts the lab
CA with `--cacert`; Chromium trusts it through the NSS store under the `HOME` the runner gives its
browser process. Neither client is told to ignore certificate errors. Every fixed metric is computed
exactly as for HTTP, on port 443: **TCP setup time still ends at the ACK completing the winning TCP
handshake** and contains no TLS.

### What the capture shows of TLS 1.3, and what it hides

- **Visible (packet-level):** each record's 5-byte header (outer content type, legacy version,
  length), so record boundaries and sizes. The ClientHello and ServerHello in full: offered and
  selected version, cipher suite, key-exchange group, and a HelloRetryRequest. Plaintext alerts
  sent before encryption starts.
- **Hidden (encrypted):** everything after the ServerHello. That covers EncryptedExtensions (so the
  ALPN result), the server's Certificate, CertificateVerify and Finished, and the client's Finished.
  It also covers the HTTP request and response, so **the pcap cannot show the HTTP status**, plus
  post-handshake messages and alerts. TLS 1.3 sends all of these as records of outer type
  `application_data` (23), so their real types are hidden too.
- **Interpretation:** which encrypted record is which message, for example that the client's first
  encrypted record is its Finished. The pcap never states this.

Each direction's TCP payload is reassembled from its ISN + 1. A byte's time is the capture time of
the first segment that carried it, so a retransmission never moves a record later. Reassembly stops
at the first missing byte (`src/analysis/tls_records.py`).

### `metrics.time_to_secure_connection_ms` (project metric, new name)

**Time to secure connection** runs from the run's first SYN to the first byte of the first TLS
record that meets all of these conditions:
- its outer type is `application_data` (23);
- the client sent it on the winning connection;
- the client sent it after the server's (final) ServerHello.

It starts at the same point as TCP setup time. Both ends are packet-level, read from the record
headers.

- It is computed only when the ServerHello selects TLS 1.3 and the client sent no encrypted record
  before the ServerHello ended (no early data). Otherwise it is `not_observed`, with the reason. A
  HelloRetryRequest is noted, and its extra round trip is included.
- Without early data, a TLS 1.3 client cannot send an encrypted record until it has processed the
  server's whole first flight. That record is therefore the earliest packet-level sign, on the
  client side, that the handshake is complete (interpretation: it is the client's Finished).
- The client's ChangeCipherSpec (type 20, middlebox compatibility) is not counted.
- RFC 8446 defines the messages, not their timing. Nothing here claims a standard completion time.

### `tls` block

| Key | Type | Notes |
|---|---|---|
| `scheme`, `port` | string, int | `"https"`, `443` |
| `version` | wrapped string | selected version from the ServerHello (`supported_versions`), e.g. `"TLS 1.3"`. Packet-level |
| `cipher_suite`, `key_exchange_group` | wrapped string | from the ServerHello. Packet-level |
| `hello_retry_request` | wrapped bool | a HelloRetryRequest was seen on the winning connection |
| `client_hello_bytes`, `client_hello_segments` | wrapped int | size of the ClientHello message, and how many captured TCP segments first carried it. The count is as tcpdump saw it in hl-client: segmentation offload (GSO) on the veth can hand tcpdump one segment larger than the MSS (the pilot's ~1.9-2.0 kB Chromium ClientHellos were captured as one), so this is not the number of packets on a real wire |
| `connections_with_client_hello` | wrapped int | connections in the run on which the client sent a ClientHello |
| `winning_connection` | wrapped object | times (epoch ns) of the ClientHello, the ServerHello, the server's last byte before the client's first encrypted record, and that record; every record as `[type, length, start_ns]` per direction; offered key-share groups; SNI; plaintext alerts; reassembly problems |
| `evidence`, `hidden_by_encryption` | string | what is packet-level and what the capture cannot show |
| `trust` | object | `ca_sha256` and `server_cert_sha256` (DER SHA-256 of the lab CA and leaf the run used), `client_trust` (how this client trusted the CA) |
| `server_config` | object | the nginx template and the SHA-256 of the config rendered for the session |

### Winner, cross-checks and the client report

- **Winner:** the rule is unchanged (the completed handshake on which the client sent data). There
  is one addition. If several connections carried client data (each with a ClientHello, for
  example), the winner is the only one on which the client sent encrypted records after the
  ServerHello. If there is no single such connection, the run is ambiguous as before.
- **Cross-check of success:** the HTTP status is encrypted. So the pcap side of the success check
  is a completed TLS connection on which the server sent encrypted data after the client's second
  encrypted record (its request). The `http_status` comparison is skipped. The remote-address
  check is unchanged.
- **curl's report:** an HTTPS run also reports `time_appconnect_s` and `ssl_verify_result`
  (0 = certificate verified). Both are client-reported.

## Runs over the wifi-hwsim link (0.7)

`sudo src/lab/setup.sh --link wifi` replaces the v4 and v6 veths with one dual-stack 802.11 link
between two mac80211_hwsim radios: hostapd (AP, `hl-wap`) in hl-server, wpa_supplicant (station,
`hl-wsta`) in hl-client, 2.4 GHz channel 1, 802.11n, WPA2-PSK with CCMP, station power save off.
Addresses, DNS (on the ctl veth), nginx and the scenarios are those of the veth lab. Impairment
stays server-side: each family has its own netem band on `hl-wap` and on its ifb `hl-ifbw`
(`src/lab/family_netem.sh`). The client interface keeps the kernel's default qdisc and is never
shaped.

hwsim is an ideal medium (no wmediumd, so no interference, fading, contention, loss or airtime
model). These runs show whether the 802.11 stack and a shared dual-stack link change the race, not
how a real radio behaves. Their label is "Simulated 802.11 (mac80211_hwsim)".

### `link` block

| Key | Type | Notes |
|---|---|---|
| `type` | string | `"wifi-hwsim"` (a veth run has no `link` block) |
| `label`, `limitation` | string | how the link is named everywhere, and what it cannot show |
| `static` | object | read once per session by `src/lab/wifi_state.sh static`. Phys and their driver (`phy_ap_driver`, `phy_sta_driver`: read in each phy's own namespace, and must be `mac80211_hwsim`; `*_driver_ethtool` as a second source), interfaces, hostapd, wpa_supplicant and iw versions. Reported for the association: BSSID, frequency, WPA state and ciphers, `sta_link_*` and `ap_station_*` bitrates (rates of the last frames; hwsim has no airtime model, so they do not set timing), the AP's `ap_sta_flags` and `ap_sta_ht_negotiated`. Configured: `configured_channel`, `configured_standard`, `configured_security`. Power save |
| `pre_capture`, `post_capture` | object | `wifi_state.sh` just before the capture starts and just after it stops: per-band intake counters (sent + dropped + backlog) on `hl-wap` (`ap_counts`) and `hl-ifbw` (`ifb_counts`), the client interface's qdisc kinds and counters, the station dump, power save, `rfkill` (per phy: `rfkill` node, `name`, `soft`, `hard`, read from the phy's sysfs in its namespace; `NA` = could not be read) |
| `band_deltas` | object | per band (`default`, `v4`, `v6`) and device (`ap`, `ifb`): post minus pre, over the capture window |
| `checks` | object | five booleans, all must be true for the run to be used: `default_band_quiet` (no packet in the unimpaired default band during the capture, so every packet went to its family's band), `client_qdisc_clean` (the client qdisc dropped nothing: a drop there would be invisible to tcpdump), `no_reassociation` (one station, its connected time grew), `power_save_off`, `rfkill_unblocked` (both radios' rfkill switches soft- and hard-unblocked before and after; rfkill is global, so the host's Wi-Fi switch or airplane mode would block them; a state that could not be read fails it too, and the batch check names it "could not read rfkill state" apart from "blocked") |

A failed link check stops the session (the record is kept), and `check_batch.py --link wifi` and
the dataset loader refuse the run. The band counters and the station dump are kernel
counters, not captures; they are reported as lab state, like the ping RTTs.

`link.static` also holds the session's C0 reference for the isolation check (`isolation_ref_v4_*`,
`isolation_ref_v6_*`: median, sd, pings sent, loss; `isolation_ref_utc`), measured by
`src/lab/wifi_isoref.sh` at the start of the session.

The verify step for this link also prints, per scenario, an isolation line (while the other family is
impaired, the unimpaired family's 50-ping median within 1 ms of its own C0 reference from the same
session) and four
classification lines (during each family's pings, only that family's band grew). See
`src/lab/verify.sh`.

## Runs over the wifi-real link (0.9)

`sudo src/lab/wifi_real_setup.sh` builds the wifi-sim topology over two real radios: the USB dongle
(`rtw88_8821au`) as the AP `hl-rap` in hl-server and the laptop's own card (`rtw89_8852bte`) as the
station `hl-rsta` in hl-client, on 5 GHz channel 36 at 20 MHz or the 2.4 GHz fallback, with the
per-family netem bands on `hl-rap` and its ifb `hl-ifbr`. Kernel 7.0.0-43-generic only. Design, rules
and the prediction: `docs/findings/wifi_real.md`. Label: "Real 802.11 radios (isolated lab BSS)". These
records are real-Wi-Fi data: they carry their own label and are never certified like lab data.

Every session starts with `src/lab/wifi_real_char.sh` (both families at 0 ms netem; the session stops
unless the pre-registered characterisation rule passes). Each family's characterised median excess over
the ctl veth, E, raises that family's point verify targets: a run's targets are nominal + E (to 0.1 ms;
`blackhole` unchanged), checked by `src/lab/wifi_real_verify.sh` with the unchanged point tolerance.
netem is never compensated. `scenario.verify_observed.*.target` is the raised target.

### `link` block

As in 0.7, with these differences:

| Key | Type | Notes |
|---|---|---|
| `type` | string | `"wifi-real"` |
| `static` | object | read once per session by `src/lab/wifi_real_state.sh static`: phys and their drivers (`phy_ap_driver` must be `rtw88_8821au`, `phy_sta_driver` `rtw89_8852bte`, read in each phy's own namespace), driver, version and firmware from ethtool, kernel, the regulatory domain before and after setup and now, both radios' channel flags, the channel and why it was chosen, the survey (BSS count and strongest signal per frequency; no SSID or BSSID), the association and bitrates. Also the characterisation (`char_*`: the radio, ctl and idle-gap ping summaries and the rule's fields per family) and the isolation reference (`isolation_ref_*`, from `src/lab/wifi_real_isoref.sh`). No hardware address: the radios carry the lab's MACs |
| `link_excess_ms` | object | `v4`, `v6`: the session's E in ms (`link_excess_ms`, a new name), by which the verify targets were raised |
| `pre_capture`, `post_capture` | object | as in 0.7 (counters on `hl-rap` and `hl-ifbr`), plus `air`: the AP's counters for the lab station (`tx_retries`, `tx_failed`, `rx_drop_misc`, `beacon_loss` as integers, `signal_dbm`; null where the driver reports none, never 0) |
| `air` | object | per run, post minus pre over the capture window: `air_retries` (tx retries) and `air_failed` (tx failed), new names, plus `rx_drop_misc` and `beacon_loss`; null if either side is null or the counter went down. Recorded, never used to adjust a result |
| `checks` | object | the same five booleans as in 0.7, for the wifi-real phys `hl-phyrap` and `hl-phyrsta` |

A failed link check stops the session (the record is kept), and `check_batch.py --link wifi-real`
refuses the run. `happylab replay` refuses 0.9 records (happylab-probe/1 covers plain HTTP over veth only).

## wifi-real-v2 runs (0.10)

The testbed, the label and the kernel are those of 0.9. There is no characterisation and no E: netem is checked from
captures on the server side, and the link's own RTT is recorded and never used to adjust a target or a result. Rules:
`docs/findings/wifi_real_v2.md`. What reads differently from 0.9:

- `scenario.repetition` is the block or pair number (the pilot's block 0 is written as 1); `link.unit` has the exact place.
- `scenario.measured_rtt_ms` and `verify_observed` hold the 20 pings per family of the last check before the client, and
  `verify_observed.*.target` is nominal. The verdict there is that check's, not a comparison of the RTT with the target.
- `scenario.post_restore_verify_ok` is the result of the check after the run, **with the scenario still applied**. The
  baseline is then restored and read back from `tc`, and the whole testbed is verified after every block.

### `link` block

As in 0.9 without `link_excess_ms`, `static` without the `char_*` and `isolation_ref_*` keys, and with:

| Key | Type | Notes |
|---|---|---|
| `type` | string | `"wifi-real-v2"` |
| `unit` | object | `kind` (`block` or `pair`), `number`, `position` in the fixed order, `attempt` (1, or 2 and 3 for repeats of an invalid run) |
| `netem_checks` | object | `pre` (every check made before the client, up to three; the last one passed) and `post`. Each: `pass`, `problems`, `start_epoch_ns` and per family the configured netem, the ping summary (`ping`, Client log), the band counters' growth during its pings, and from the captures `median_ms` of each leg, every ping's `rtt_ms` and `link_radio_ms` |
| `captures` | object | `hl-rsta`, `hl-rap`, `hl-ifbr`: path, SHA-256 and tcpdump counters of the three extra captures. They cover the checks and the client's run and share the host's clock. The metrics still come from `evidence.pcap_path`, as in every other run |
| `attempt_legs` | array | per connection attempt: `family`, `src_port`, `first_syn_ns` and the legs of its first SYN and first SYN-ACK; a leg is null if a packet was not seen at that point |
| `winning_handshake` | object | `family`, `server_side_handshake_ms`, `radio_handshake_ms` (new names, below); null without a winner |
| `validity` | object | `valid` and `reasons`. Only lab faults make a run invalid (a failed check, an incomplete capture, a failed link check); never the winner, a lost SYN or a client error. Invalid runs are kept and left out of the analysis |

New names, all Packet-level (pcap), all between two captures on one clock:

| Name | From | To |
|---|---|---|
| `uplink_ms` | request leaves `hl-rsta` | it arrives at `hl-rap` |
| `netem_up_ms` | it arrives at `hl-rap` | it leaves `hl-ifbr` |
| `netem_down_ms` | it leaves `hl-ifbr` | the reply leaves `hl-rap` (includes the server's own reply time) |
| `downlink_ms` | the reply leaves `hl-rap` | it arrives at `hl-rsta` |
| `server_side_handshake_ms` (`server_side_ms` per attempt) | SYN arrives at `hl-rap` | SYN-ACK leaves `hl-rap` |
| `radio_handshake_ms`, `link_radio_ms` (`radio_ms` per attempt) | `uplink_ms` + `downlink_ms` | for the winning handshake, and for a ping |

`src/analysis/link_legs.py` computes them and `src/analysis/wifi_real_v2.py` scores the prediction. The campaign's
progress file (`data/generated/lab/wifi-real-v2_campaign.jsonl`) lists every attempt at a run, also those that ended
before a client ran and therefore have no record. `happylab replay` refuses 0.10 records.

## QUIC runs (0.8)

`orchestrate.py --client chromium|chromium@hev3 --scheme quic` fetches `https://www.hl.test/chromium.html`
over HTTP/3. All results are **with QUIC forced by --origin-to-force-quic-on (a test flag)**: the runner
passes `--origin-to-force-quic-on=www.hl.test:443` and not `--disable-quic`, and the lab server (Caddy
v2.11.9, `src/config/caddy_quic.json`, installed by `src/lab/quic_server.sh`) offers HTTP/3 only, with no
TCP listener. These runs say nothing about normal browsing, where Chromium learns HTTP/3 from Alt-Svc
or an HTTPS DNS record and TCP stays available. Chromium uses only one `--enable-features` switch, and
Chromium receives exactly one in every QUIC run. Plain chromium keeps Playwright's own
`--enable-features=CDPScreenshotNewSurface` and the runner passes none. That is the same switch every
earlier Chromium run (all datasets) had. `chromium@hev3` removes Playwright's switch and passes
`--enable-features=CDPScreenshotNewSurface,HappyEyeballsV3`; it is otherwise identical. Playwright also
drops a switch of the caller's that equals an ignored default, so the runner never passes one. Only C0, S1, S2, S3 and S6 are run (pre-registered in `docs/findings/quic.md`),
on the veth lab only.

A load that never connects is a valid outcome. Chromium's error goes to `outcome.error` (Client log),
`outcome.success` is false, and the record is written and validated like any other run.

### What the capture shows of QUIC, and what it hides

Packet-level (pcap): the QUIC headers of every UDP 443 datagram (long or short form, version, packet
type, connection IDs, and the Length field that separates coalesced packets).

The client's and server's Initial packets are protected with keys derived from a public salt and the
client's first Destination Connection ID (RFC 9001 section 5.2). The parser therefore decrypts them
(`src/analysis/quic_packets.py`, `cryptography`): packet numbers, CRYPTO offsets, the ClientHello and
ServerHello, and any Initial CONNECTION_CLOSE.

Header protection hides the packet number and the low bits of the first byte. Handshake and 1-RTT
packets cannot be decrypted from the capture, so the certificate, the Finished messages, any session
ticket, the HTTP request, the response and its status are not visible. Which 1-RTT packet carries
what is interpretation.

### Attempts, winner and results (`src/analysis/quic_metrics.py`)

- **Attempt**: one client 4-tuple plus the client's original DCID (the DCID of its first Initial).
- **Initial retransmission**: a client Initial whose CRYPTO data had all been sent before on that
  attempt (`initial_retransmits`; `null` if no client Initial could be decrypted).
- **Winner**: the attempt that carries client 1-RTT (short-header) packets. If two attempts carry
  them, the run is ambiguous, and `winning_family` and `quic_setup_time_ms` are `not_yet_computed`.
- **Result**:
  - `won`: the winning attempt.
  - `failed`: an ICMP error came from the attempt's server address, or the server sent an Initial
    CONNECTION_CLOSE.
  - `abandoned`: any other attempt, when there is a winner.
  - `no_reply`: otherwise.
- **Unexpected traffic** (a cross-check conflict): any TCP; UDP that is neither DNS nor QUIC to port
  443; QUIC to an address that is not a lab server address; any Retry, Version Negotiation or 0-RTT
  packet.

In 0.8, `packet_observations.attempts` holds QUIC attempts, each with `family`, `dst`, `src_port`,
`original_dcid` (hex), `first_initial_ns`, `initial_retransmits` and `result`.

### New metrics (project metrics, new names)

| Key | Definition |
|---|---|
| `quic_setup_time_ms` | From the run's first client Initial to the first client 1-RTT packet on the winning attempt. `not_observed` when no attempt won. DNS is separate: `dns_time_ms` is measured as for TCP, with the first Initial in place of the first SYN |
| `quic_inter_family_attempt_delay_ms` | The second family's first client Initial minus the first family's first client Initial. `not_observed` if only one family sent an Initial |

In 0.8, `tcp_setup_time_ms` and `inter_family_attempt_delay_ms` are `not_applicable`; their definitions
are unchanged.

`quic_setup_time_ms` ends at the client's first 1-RTT packet, which the client sends after the server's
first flight (Initial and Handshake). With no loss it is about one RTT plus the client's processing.
It does not compare one-to-one with TCP setup time, which ends at the ACK of a TCP handshake and
includes no TLS.

### `quic` block

| Key | Type | Notes |
|---|---|---|
| `port` | int | 443 |
| `framing` | string | Exactly `with QUIC forced by --origin-to-force-quic-on (a test flag)` |
| `limitation` | string | What these runs cannot show (normal browsing, Alt-Svc, TCP fallback) |
| `evidence`, `hidden_by_protection` | string | What the capture shows and what it hides (see above) |
| `version` | wrapped string | QUIC version(s) in the client Initials, e.g. `QUIC v1 (RFC 9000)` |
| `attempts_detail` | wrapped list | One entry per attempt; contents listed below the table |
| `retry_packets`, `version_negotiation_packets`, `zero_rtt_packets` | int | Counted in the capture; all must be 0 |
| `resumption_checks` | object of wrapped booleans | Packet-level; checks listed below the table |
| `datagram_anomalies` | list of strings | E.g. a client Initial datagram under 1200 bytes, a datagram larger than the link MTU (GSO), an undecodable header |
| `notes` | list of strings | E.g. why a run is ambiguous |
| `server` | object | The Caddy server and its configuration; contents listed below the table |
| `client_settings` | object | What the runner asked Chromium for and what its NetLog recorded; contents listed below the table |
| `verify_udp` | object | The pre-run UDP 443 probe per family (`verify.sh --quic`, `src/lab/quic_vn_probe.py`). It sends 1200-byte QUIC packets with a reserved version and times the server's Version Negotiation reply. The result is checked against the same targets as the ICMP RTT |
| `capture_stop` | object, optional | How the capture was stopped after the client exited (records from 7 Dec 2026 on). The capture stops once the pcap has not grown for `quiet_rtts` (1.5) × the RTT of the winning family (pre-run ping median), at least `min_s` (0.5 s) and at most `cap_s` (3 s) after the exit. With no winner in the capture yet, the largest measured RTT is used (`rtt_basis` says which). Also: `rule`, `rtt_family`, `rtt_ms`, `quiet_s`, `ended_by` (`quiet` or `cap`), `waited_s`, `quiet_at_stop_s`. Absent from the `quic` and `quic-hev3` datasets, which were captured with the fixed 0.5 s tail wait |

Each `attempts_detail` entry holds:

- everything in `packet_observations.attempts`, plus the QUIC version, the server SCIDs and the
  datagram counts;
- times in ms after the run's first client Initial: each client Initial datagram, each retransmission,
  the first server packet, Initial and Handshake, the first client Handshake, the first client and
  server 1-RTT packets, and the last client packet;
- the decrypted Initial packets (packet number and frame summary);
- the ClientHello (size, SNI, ALPN, offered versions, key-share groups, `pre_shared_key`,
  `early_data`, extensions) and the ServerHello;
- any Initial CONNECTION_CLOSE, the 0-RTT, Retry and Version Negotiation counts, and any decryption
  errors.

`resumption_checks` holds five booleans:

- `no_client_0rtt_packets`
- `client_hello_without_pre_shared_key`
- `client_hello_without_early_data`
- `server_hello_without_pre_shared_key`
- `original_dcids_new_in_session`: no original DCID repeats one from an earlier run in the session.

`server` holds:

- the Caddy version, the binary's SHA-256 and `build_info` (Go, Caddy and quic-go versions);
- the rendered config and its SHA-256;
- the settings: h3 only, TLS 1.3, x25519, session tickets disabled, 0-RTT refused, GSO off;
- the lab certificate fingerprints;
- `qlog` (pilot only);
- `retry`: when the server would send a Retry, given as an Interpretation from Caddy's source
  (`listeners.go:474-480`). The packet-level evidence is `retry_packets`.

`client_settings` holds:

- the forced origin and the switch that forces it;
- the HappyEyeballsV3 setting (`enabled (...)` for chromium@hev3, `default (...)` otherwise) and the one
  merged `enable_features_switch`;
- `happy_eyeballs_v3_netlog` (Client log): the count of `HTTP_STREAM_POOL_*` events in the run's NetLog,
  the expectation (`present` for chromium@hev3, `absent` otherwise) and `consistent`. This is how the
  record shows the feature state: from the NetLog, not from argv. When `consistent` is false (or there is
  no readable NetLog), `cross_checks` gets a `happy_eyeballs_v3_state` conflict;
- `playwright_args_removed` (Playwright's default `--disable-features`, and for chromium@hev3 also its
  `--enable-features`)
  and `playwright_injected_args` (Client log: the switches on the NetLog command line the runner did
  not pass);
- the navigation limit (60 s);
- from the run's NetLog (Client log): the verbatim command line and the active field trials.

`client.config.happy_eyeballs_v3.setting` starts with `enabled` for chromium@hev3 and with `default`
for plain chromium. The validator checks both against the runner arguments (`--hev3`).

### Winner, cross-checks and the client report

The HTTP status is encrypted, so on the capture side a run succeeded when the winning attempt's client
1-RTT packets are followed by server 1-RTT packets. Each of these is a conflict:

- the client reports success, but the capture shows no such exchange;
- the client reports failure, but the capture shows one;
- the connected address the client reports (`remote_ip`) is not the winning attempt's destination;
- the capture contains unexpected traffic.

In 0.8 only, the client report has a `quic` key with the NetLog summary (`client_chromium.netlog_quic`):
the command line, the field trials, the QUIC and stream-pool event counts, and the parameters of any
QUIC session close. It is a Client log, never packet-level evidence.
