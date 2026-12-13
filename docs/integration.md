# Feeding HappyLab records into another system

This note is for anyone loading HappyLab results into another tool: a database, a notebook, a
monitoring system or another team's analysis. It covers what a run record contains, how to export
records as CSV, the one-command probe and its JSON Lines output (`happylab-probe/1`), and what each
evidence tag means. The full field reference is
[`run_record_schema.md`](run_record_schema.md); this page does not replace it.

## What there is to load

| Artefact | Where | One per | Notes |
|---|---|---|---|
| Run record (JSON) | `data/generated/runs/<run_id>.json` | run | The unit of exchange. Schema versions 0.1–0.10 exist (0.8 is the QUIC records, 0.9 and 0.10 the real-radio records); the core dataset's records are 0.2. |
| Packet capture | `captures/<run_id>.pcap` | run | The packet-level evidence itself. The record holds its path and SHA-256. |
| Client log | `data/generated/logs/<run_id>.log` | run | What the runner saw and ran. Chromium runs also keep a NetLog. |
| Dataset manifest | `docs/dataset.md`, `docs/datasets/<name>.md` | dataset | Which sessions make up a dataset. |
| CSV export | wherever `--out` points | run | One flat row per run, made by `src/analysis/export_csv.py` (below). |
| Probe output (JSON Lines) | stdout of `scripts/happylab` | run | One `happylab-probe/1` object per run, re-parsed from the capture, each value with its evidence tag ([below](#the-probe-happylab-probe1)). Schema: [`schemas/happylab-probe-1.schema.json`](../schemas/happylab-probe-1.schema.json). |
| Summary | `data/generated/summary/summary.json` | dataset | Per-cell statistics, including the scenario penalty, from `src/analysis/summarise.py`. |

`data/generated/` and `captures/` are not in Git. Three real records with their captures and
SHA-256 sums are committed in [`../examples/`](../examples/) and make a good first test of an
importer.

## Which records to take

A folder of records is not a dataset. It also holds pilots, aborted sessions and test runs. Take
either:

- **A certified dataset**: exactly the sessions a manifest lists. `summarise.py`, `oracle.py` and
  `export_csv.py` (by default) all load records through `summarise.load_runs`, which refuses the
  whole dataset if any listed session has the wrong number of runs, repetitions that are not
  exactly 1..N, a run of another client or scenario, a `cross_checks` status other than `agree`,
  a failed lab verify before or after the run, or a record whose code version
  (`environment.git_commit`) ends in `-dirty` (made from uncommitted changes, so not reproducible).
- **Individual records**, for pilots or examples, by passing their files or folders to
  `export_csv.py`. These are schema-validated but not certified; treat them as such downstream.

Do not load a record with `cross_checks.status` of `conflict` without a person looking at it first:
the client's own report and the capture disagree about it.

## The run record

One JSON object per run. Top-level blocks and where their contents come from:

| Block | Contents | Source |
|---|---|---|
| `run_id`, `schema_version` | Identity: `<UTC yyyymmddThhmmssZ>_<scenario>_<client>_r<NN>`; in file names a client label's `@` is written `-` (`curl@he200` → `curl-he200`) | metadata |
| `scenario` | ID, label, repetition, configured netem and DNS delay, the RTT measured before the run (`measured_rtt_ms`), and from 0.5 the full verify result (`verify_observed`) | configuration (netem is **not** ground truth); `measured_rtt_ms` is the lab verify |
| `client` | Implementation (`curl`/`chromium`), optional curl `variant`, exact version string, exact argv, connection-relevant config | metadata |
| `environment` | Kernel, Python, `git_commit`, `session_id`, resolver, `gai.conf`, server, what was stripped from the child environment, the capture's interface-number map | metadata |
| `timestamps` | Run start (ISO 8601 UTC) and client and capture start/end (epoch ns, wall clock) | runner |
| `outcome` | Success, exit code, HTTP status, error, and `client_report` (curl `-w` output; Chromium's Playwright and NetLog fields) | client/runner logs |
| `evidence` | Capture path and SHA-256, client log path, lab verify results | runner |
| `packet_observations` | Winning family, every connection attempt, failed or abandoned attempts | packet capture |
| `metrics` | TCP setup time, inter-family attempt delay, DNS time, scenario penalty (always `not_applicable` per run) | packet capture |
| `cross_checks` | Client log against capture: `agree` or `conflict`, with both values of each conflict | comparison of the two |
| `profile`, `adaptive` | 0.3+, optional: measurement cost, and the adaptive stopping rule's state after this run | runner measurements and decisions |

Rules an importer should keep:

- **Wrapped values.** Every derived value is `{"value": ..., "status": ...}`, with an optional
  `note`. `value` is non-null only when `status` is `computed`. The other statuses say why it is
  null: `not_observed` (the event was not in the evidence, for example only one family was
  tried), `not_applicable` and `not_yet_computed`. Keep the status; do not turn a null into 0.
- **Fixed metric definitions.** Do not recompute these with other definitions under the same
  name. TCP setup time is first SYN to the ACK completing the winning handshake, and excludes
  DNS. Inter-family attempt delay is the second family's first SYN minus the first family's first
  SYN, and is `not_observed` when only one family was tried. Scenario penalty is the client's
  median setup time minus its own C0 median: a per-cell value, so take it from `summary.json`
  rather than from any one record.
- **S6 needs both times.** The AAAA delay shows in `dns_time_ms`, not in `tcp_setup_time_ms`.
  Report both for S6.
- **Measured, not configured.** Use `scenario.measured_rtt_ms`, not `scenario.netem`, for the
  RTT a run actually had.
- **Integrity.** Check the capture against `evidence.pcap_sha256` before trusting anything
  re-derived from it.
- **Interface names.** Captures use `tcpdump -i any`, which stores interface numbers. Map them
  with `environment.capture_interfaces`, not with names shown when the pcap is read elsewhere.
- **Join keys.** `run_id` is unique per run. `session_id` groups the runs of one batch, and a
  manifest maps sessions to client × scenario cells.

## CSV export

```bash
.venv/bin/python src/analysis/export_csv.py                          # core dataset, CSV to stdout
.venv/bin/python src/analysis/export_csv.py --out runs.csv           # ... to a file
.venv/bin/python src/analysis/export_csv.py --dataset NAME --out runs.csv
.venv/bin/python src/analysis/export_csv.py examples/                # any record files or folders
.venv/bin/python src/analysis/export_csv.py --columns                # print the column table below
```

The script only reads records. It writes the one file given with `--out`, or nothing (stdout).

Format:

- UTF-8, comma-separated, one header row, one row per run, sorted by `run_id`.
- Booleans are `true`/`false`. A missing value is an empty cell.
- A wrapped field becomes two columns, `NAME` and `NAME_status`. `NAME` is empty unless the status
  is `computed`, so an empty cell always has its reason beside it. The derived columns can also
  have the status `not_available`, when the winning family's RTT was not measured.
- Fields that are lists in the record are summarised (`attempts`, `attempt_shape`,
  `syn_retransmits`). The full attempt list, the client report and the configuration stay in the
  JSON record; load that when you need them.
- No column is an interpretation.

Every column has a **source** (provenance) value. Three of them correspond to evidence tags; the
others are not evidence about client behaviour (see the next section).

| Source | Evidence tag |
|---|---|
| `packet` | Packet-level (pcap) |
| `client` | Client log |
| `derived` | Derived (pcap − lab RTT) |
| `lab verify` | none: the lab's ping check before the run, an input to the derived columns |
| `cross-check` | none: the record's comparison of the client log with the capture |
| `metadata` | none: identity, versions, configuration and file references |

<!-- columns: generated by `export_csv.py --columns`; src/tests/test_export_csv.py checks this table -->

| Column | Source | Meaning |
|---|---|---|
| `run_id` | metadata | `<UTC>_<scenario>_<client>_r<NN>`; the record's file name |
| `schema_version` | metadata | run record schema version |
| `session_id` | metadata | orchestrator session (one batch) |
| `scenario` | metadata | scenario ID (C0, S1-S6, or a generated extension ID) |
| `scenario_label` | metadata | scenario name |
| `repetition` | metadata | repetition number within the session, from 1 |
| `client` | metadata | client label, e.g. `curl`, `chromium`, `curl@he200` |
| `client_name` | metadata | client implementation: `curl` or `chromium` |
| `client_variant` | metadata | curl configuration variant, e.g. `he200`; empty for none |
| `client_version` | metadata | version string as the client reported it |
| `git_commit` | metadata | code version that made the record (`-dirty` = uncommitted changes) |
| `kernel` | metadata | lab host kernel |
| `run_start_utc` | metadata | run start, ISO 8601 UTC |
| `measured_rtt_v4_ms` | lab verify | IPv4 RTT measured by ping before the run (median); not_observed for a blackhole |
| `measured_rtt_v4_ms_status` | lab verify | status of measured_rtt_v4_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `measured_rtt_v6_ms` | lab verify | IPv6 RTT measured by ping before the run (median); not_observed for a blackhole |
| `measured_rtt_v6_ms_status` | lab verify | status of measured_rtt_v6_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `pre_verify_ok` | lab verify | lab verify passed before the run |
| `post_restore_verify_ok` | lab verify | lab verify passed after restoring the baseline |
| `success` | client | client completed the request and got an HTTP response |
| `exit_code` | client | process exit code (empty for clients without one) |
| `http_status` | client | HTTP status the client reported |
| `error` | client | client error text, if any |
| `client_remote_ip` | client | address the client says it connected to |
| `winning_family` | packet | `v4` or `v6`: family of the completed handshake that carried data |
| `winning_family_status` | packet | status of winning_family: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `tcp_setup_time_ms` | packet | first SYN to the ACK completing the winning handshake; excludes DNS |
| `tcp_setup_time_ms_status` | packet | status of tcp_setup_time_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `inter_family_attempt_delay_ms` | packet | second family's first SYN minus first family's first SYN; not_observed if only one family was tried |
| `inter_family_attempt_delay_ms_status` | packet | status of inter_family_attempt_delay_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `dns_time_ms` | packet | first DNS query to last DNS answer for the target name, before the first SYN |
| `dns_time_ms_status` | packet | status of dns_time_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `failed_or_abandoned_attempts` | packet | attempts that did not win |
| `failed_or_abandoned_attempts_status` | packet | status of failed_or_abandoned_attempts: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `attempts` | packet | number of connection attempts (SYNs to port 80 on distinct 4-tuples) |
| `attempt_shape` | packet | families of the attempts in SYN order, e.g. `v6>v6>v4` |
| `syn_retransmits` | packet | kernel SYN retransmissions, summed over attempts (not attempts) |
| `oracle_setup_ms` | derived | the winning family's pre-run ping RTT (`metrics.oracle_baseline`) |
| `oracle_setup_ms_status` | derived | status of oracle_setup_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `cost_of_racing_ms` | derived | tcp_setup_time_ms minus oracle_setup_ms; not clamped, may be negative |
| `cost_of_racing_ms_status` | derived | status of cost_of_racing_ms: computed, not_observed, not_applicable, not_yet_computed (or not_available for derived columns) |
| `cross_checks_status` | cross-check | `agree`, `conflict`, `not_yet_computed` or `not_applicable` |
| `cross_check_conflicts` | cross-check | conflicting fields, `;`-separated; empty when they agree |
| `pcap_path` | metadata | packet capture, relative to the repo root |
| `pcap_sha256` | metadata | SHA-256 of the capture as saved |

## The probe (`happylab-probe/1`)

`scripts/happylab` packages HappyLab as one command whose output another measurement pipeline can
ingest. It prints JSON Lines on stdout: one object per run, one run per line, UTF-8, and nothing else.
Every message goes to stderr. The format is
[`schemas/happylab-probe-1.schema.json`](../schemas/happylab-probe-1.schema.json) (JSON Schema draft
2020-12), and every object names its version in `"schema": "happylab-probe/1"`. This is a separate
format from the run record. Its version is not one of the record's 0.x versions.

### Which records replay

happylab-probe/1 replays **only plain-HTTP records over the veth lab from the five original
datasets**, the five the deck counts:

| Dataset | Manifest |
|---|---|
| `core` | [`dataset.md`](dataset.md) |
| `variant-control` | [`datasets/variant-control.md`](datasets/variant-control.md) |
| `jitter-loss` | [`datasets/jitter-loss.md`](datasets/jitter-loss.md) |
| `latency-sweep` | [`datasets/latency-sweep.md`](datasets/latency-sweep.md) |
| `he-sweep` | [`datasets/he-sweep.md`](datasets/he-sweep.md) |

**Not supported in happylab-probe/1**, and refused with a message that says so:

- **HTTPS** records (schema 0.6, scheme https), which includes the `https-core` dataset;
- **QUIC** records (schema 0.8, scheme quic), which includes the `quic` and `quic-hev3` datasets;
- **wifi-sim** records (schema 0.7, link wifi-hwsim), which includes the `wifi-sim` dataset;
- **wifi-real** records (schema 0.9 and 0.10, links wifi-real and wifi-real-v2: two real radios), which includes the
  `wifi-real-v2` and `wifi-real-v2-crossover` datasets;
- **realnet** records, and any other dataset added after the original five, including
  `veth-control-43`, which is plain HTTP over veth but a later dataset;
- pilots, aborted and test sessions, demo runs (except through `happylab run`, below), and a capture
  without its run record.

Replay decides this only from fields the record already has, never from where the file lies:

1. `quic` block, `environment.scheme`, `schema_version` 0.8: QUIC;
2. `tls` block, `environment.scheme`, `schema_version` 0.6: HTTPS;
3. `link` block of type `wifi-real` or `wifi-real-v2`, `schema_version` 0.9 or 0.10: wifi-real;
   then a `link` block of any other type but `veth`, `schema_version` 0.7: wifi-sim;
4. `environment.session_id`, the client label (`client.name`, plus `@` and `client.variant` if
   there is one) and `scenario.id` must be a row of one of the five manifests. This is the same
   lookup `summarise.load_runs` makes. In these five, no session ID is listed twice, and every session
   is exactly one client × scenario cell, so a record has at most one place. (The two `wifi-real-v2`
   manifests share one shuffled session; their records are already refused by rule 3.) A session in no
   manifest is refused, whatever it is. A session in a later manifest is refused and that
   dataset is named. A session whose row names another client or scenario than the record does is
   refused.

The refusals read, for example:

```text
happylab replay: refused: R.json: HTTPS records (schema 0.6, scheme https) are not supported in happylab-probe/1; use the record itself (docs/run_record_schema.md)
happylab replay: refused: R.json: session 20261208T120000Z is in none of the replayable datasets (core, variant-control, jitter-loss, latency-sweep, he-sweep); pilots, other sessions and later datasets (realnet included) are not supported in happylab-probe/1
```

A replayed object names the manifest in `provenance.dataset`. That says only which manifest lists
the session. It does not certify the run (`certified` is always `false`; see below).

### Replay: no sudo, no lab

```bash
scripts/happylab replay RECORD.json|RUN.pcap|DIR ...
```

Replay only reads files. For each run it:

1. reads the run record, refuses it if it is outside the scope above, and checks it with the record
   validator (`src/analysis/validate_record.py`);
2. finds the capture, first beside the record (`<run_id>.pcap`), then at `evidence.pcap_path` from the
   repository root, and refuses it if its SHA-256 is not the record's `evidence.pcap_sha256`;
3. re-parses the capture over the run's window (client start to capture end), with the same calls the
   orchestrator made when it wrote the record (`parse_pcap.parse`, `metrics.compute`,
   `metrics.record_fields`);
4. compares what it re-derived with the record's `packet_observations` and `metrics` blocks, in
   `record_check`.

The numbers in the output always come from the capture. Where a record disagrees with its capture,
`record_check.status` is `differs`, the fields are listed, and the exit status is 1.

| Input | What replay does |
|---|---|
| a run record (`.json`) | as above |
| a capture with `<stem>.json` beside it | as for that record |
| a capture on its own | **refused**: nothing in a capture places it in a dataset |
| a directory | its records, then its captures that have no record (each refused) |
| anything outside the scope above | **refused**, with the reason |

Exit status: 0 when every input was replayed and matched its record; 1 when an input was refused or
differed from its record (the other inputs are still written); 2 for a usage error.

### The replayable set

The three runs committed in [`../examples/`](../examples/) are core-dataset runs. They replay
anywhere the repository is checked out, with nothing but `.venv` (`scripts/install.sh`). Each
replays identical to its record (`record_check.status` `identical`), with `provenance.dataset`
`core`:

<!-- replayable: src/tests/test_probe_schema.py checks this table against the replay output -->

| Run | Command | Winning family | TCP setup time | Inter-family attempt delay | Cost of racing |
|---|---|---|---|---|---|
| C0 healthy, curl | `scripts/happylab replay examples/20261026T192159Z_C0_curl_r07.json` | v6 | 20.695 ms | not observed | −0.405 ms |
| S1 IPv6 blackhole, curl | `scripts/happylab replay examples/20261026T193106Z_S1_curl_r08.json` | v4 | 222.254 ms | 200.976 ms | 201.104 ms |
| S1 IPv6 blackhole, Chromium | `scripts/happylab replay examples/20261026T193420Z_S1_chromium_r01.json` | v4 | 324.766 ms | 301.266 ms | 303.566 ms |

`scripts/happylab replay examples/` replays all three. The winning family, TCP setup time and
inter-family attempt delay are Packet-level (pcap). The cost of racing is Derived (pcap − lab RTT).
In the C0 run only IPv6 was tried, so no race took place there and its cost of racing is only the
handshake time minus the pre-run ping RTT. The object's note says so.

Any other record of the five datasets replays the same way if its capture is present. On the lab
machine they are in `data/generated/runs/`, with their captures in `captures/`.

### Fields

| Field | Evidence tag | Meaning |
|---|---|---|
| `schema`, `mode` | none | `happylab-probe/1`; `replay`, or `live` for `happylab run` |
| `run_id`, `session_id`, `scenario`, `client`, `scheme` | none (metadata) | from the record: identity, scenario ID, label and repetition, client name, variant and exact version string. `scheme` is always `http`. |
| `source` | none | record path and schema version (0.1–0.5), capture path, and the capture's SHA-256 as computed by the replay |
| `provenance` | none | `kind`: `record` with `dataset` one of the five names above, or `demo` (`happylab run` only) with `dataset` `null`. `certified` is always `false` (see below). |
| `record_check` | none | `identical`, or `differs` with the fields |
| `cross_checks_status` | none | the record's own comparison of client log and capture (`agree`, `conflict`, …) |
| `measurements.winning_family` | Packet-level (pcap) | family of the completed handshake that carried data |
| `measurements.first_syn_ms_by_family` | Packet-level (pcap) | each family's first SYN, ms after the run's first SYN, e.g. `{"v6": 0.0, "v4": 200.976}` |
| `measurements.first_syn_epoch_ns_by_family` | Packet-level (pcap) | the same SYNs as capture timestamps (epoch ns) |
| `measurements.inter_family_attempt_delay_ms` | Packet-level (pcap) | second family's first SYN minus first family's first SYN; `not_observed` if only one family was tried |
| `measurements.tcp_setup_time_ms` | Packet-level (pcap) | first SYN to the ACK completing the winning handshake; excludes DNS |
| `measurements.dns_time_ms` | Packet-level (pcap) | first DNS query to last DNS answer for the target name, before the first SYN |
| `measurements.attempts` | Packet-level (pcap) | every attempt: family, destination, source port, first SYN (epoch ns), SYN retransmissions, result |
| `measurements.failed_or_abandoned_attempts` | Packet-level (pcap) | attempts that did not win |
| `measurements.success`, `measurements.http_status` | Client log | the client's outcome, from the record |
| `measurements.oracle_setup_ms` | Derived (pcap − lab RTT) | the winning family's RTT, measured by the lab's ping check before the run |
| `measurements.cost_of_racing_ms` | Derived (pcap − lab RTT) | TCP setup time minus the oracle setup time; not clamped, may be negative |

Each `measurements` value is `{"value", "status", "note"?, "evidence"}`. The record's rules apply
unchanged: `value` is non-null exactly when `status` is `computed`, and a null is never a zero.
Besides the record's statuses there is `not_available`, which the derived fields take when the
winning family's RTT was not measured.
`evidence` is one of three tags, worded exactly as in the next section. Interpretation is never in a
probe object.

Rules an importer should keep, in addition to those for the run record above:

- **Not certified.** `provenance.dataset` names the manifest that lists the run's session, but a
  probe object never certifies the run. Certification is per dataset, through `summarise.load_runs`
  (see [Which records to take](#which-records-to-take)), which also checks every other run of the
  dataset. Demo runs are never part of a dataset.
- **No scenario penalty.** It is a per-cell value (median against the same client's C0 median), so
  it is not in a per-run object. Take it from `summary.json`.
- **S6.** The AAAA delay shows in `dns_time_ms`, not in `tcp_setup_time_ms`. Report both.
- **Large integers.** `first_syn_epoch_ns_by_family` and each attempt's `first_syn_ns` are epoch
  nanoseconds (about 1.8 × 10¹⁸), above 2⁵³. A JSON reader that turns every number into a double
  (JavaScript's `JSON.parse`, for example) rounds them silently. Read them as 64-bit integers, or use
  the `_ms` fields, which are relative to the run's first SYN. The run record has the same property.
- **Versioning.** The schema forbids unknown fields, so any change to the fields will be a new
  version, `happylab-probe/2`, in a new file. `happylab-probe-1.schema.json` will not change meaning.

### Live: one demo run

```bash
scripts/happylab run --scenario S1 --client curl --json
scripts/happylab run --scenario S4 --client chromium --json
```

`happylab run` does not duplicate the orchestrator. It runs [`scripts/demo.sh`](../scripts/demo.sh), the
script behind `make demo`, with `SCENARIO`, `CLIENT`, `LINK=veth` and `DEMO_OPEN=0`, and without
`PYTHONPATH` and `LD_LIBRARY_PATH`. Then it replays the record demo.sh wrote, so the object is
`mode: live` with exactly the fields of a replay. The scope is the same as replay's, plain HTTP over
veth, so there is no `--link`: demo.sh's wifi variant writes wifi-sim records, which are not
supported in happylab-probe/1. A demo record is in no dataset, so `happylab replay` refuses it.
`happylab run` accepts only the demo record that demo.sh has just written. Everything about the lab
is demo.sh's:

- Run it as your normal user, never with sudo. demo.sh asks for the sudo password once, then uses
  `sudo -n` only.
- demo.sh brings the lab up, or verifies it if it is already up. It runs one repetition of one
  scenario (`orchestrate.py --demo`), then restores the baseline and verifies it. On any error it
  restores, converges or removes the lab.
- **Live runs are demo runs.** They are written only under `data/demo/` (gitignored), with a `demo-`
  session ID that no dataset manifest can list. The probe emits an object only for such a record,
  and labels it `provenance.kind: demo`. A live run never enters a certified dataset.
- It needs the lab host: the kernel's netem, ifb and network namespaces. See `scripts/install.sh`
  and `make demo-check`.

With `--json`, demo.sh's progress goes to stderr and stdout holds the one object. Without it,
demo.sh's output goes to stdout as with `make demo`, and the record's path is printed to stderr.

Exit status: demo.sh's own. On 0 the object is written. On 3 the run finished and the lab is back
at baseline, but the client log and the capture disagree or a lab verify failed. The object is still
written, and its numbers must not be quoted. On any other status nothing is written.

### Validating the output with a standard validator

The schema is plain JSON Schema draft 2020-12, so any standard validator can check the output.
[check-jsonschema](https://github.com/python-jsonschema/check-jsonschema) reads one JSON document per
file, so split the JSON Lines first:

```bash
pip install check-jsonschema                     # or: pipx install check-jsonschema
scripts/happylab replay examples/ > runs.jsonl
mkdir -p probe-out
n=0; while IFS= read -r line; do n=$((n+1)); printf '%s\n' "$line" > "probe-out/$n.json"; done < runs.jsonl
check-jsonschema --check-metaschema schemas/happylab-probe-1.schema.json
check-jsonschema --schemafile schemas/happylab-probe-1.schema.json probe-out/*.json
```

Or in Python, with the `jsonschema` package, line by line:

```python
import json, jsonschema
schema = json.load(open("schemas/happylab-probe-1.schema.json", encoding="utf-8"))
validator = jsonschema.Draft202012Validator(schema)
for line in open("runs.jsonl", encoding="utf-8"):
    validator.validate(json.loads(line))
```

The project's own tests use a small validator (`src/probe/schema_lite.py`) that covers only the
keywords this schema uses, so they need no extra package. It is not a general validator.

### Replay in a container (optional)

[`docker/replay/Dockerfile`](../docker/replay/Dockerfile) builds an image that does one thing:
`happylab replay`, for the same records as above. It needs no lab, no sudo and no network at run
time. Build it from the repository root:

```bash
docker build -f docker/replay/Dockerfile -t happylab-replay .
```

Replay the three committed examples, which are inside the image:

```bash
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    happylab-replay examples/
```

To replay records of the five datasets on the lab machine, mount them read-only where the
repository keeps them. The paths in the output are then the same as without the container:

```bash
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$PWD/data/generated/runs:/opt/happylab/data/generated/runs:ro" \
    -v "$PWD/captures:/opt/happylab/captures:ro" \
    happylab-replay data/generated/runs/<run_id>.json
```

What is in the image, and what is not:

- **Base and packages:** `python:3.12-slim`, pinned by digest (Python 3.12.16). The five Python
  packages replay imports are pinned in [`docker/replay/requirements.txt`](../docker/replay/requirements.txt),
  installed with `--no-deps`, so that list is the complete set. It runs as an unprivileged user (uid 10001).
- **Files:** only what replay reads: `src/analysis/`, `src/probe/`, `src/runner/child_env.py`,
  `src/config/`, the schema, the five manifests (with the other manifests in `docs/datasets/`, which
  name a later dataset in a refusal) and `examples/`. The build context is an allowlist
  (`docker/replay/Dockerfile.dockerignore`), so `data/`, `captures/` and `.venv` never enter it.
- **Same output:** on 11 Dec 2026 the image replayed the three examples byte for byte identical to
  `scripts/happylab replay examples/` on the host (Python 3.12.3), with `--network none` and a
  read-only filesystem. `src/tests/test_probe_docker.py` checks the Dockerfile statically: the digest
  pin, the package pins against `requirements.txt`, the replay-only entry point, the allowlist,
  and that every module replay imports is copied in.
- **No live mode.** `happylab run` and the lab need the host kernel's netem, ifb and network
  namespaces, and sudo. A container would need `--privileged`, or at least NET_ADMIN and SYS_ADMIN,
  and would still use the host's kernel. This image is not built for that and does not try. The
  container complements [`scripts/install.sh`](../scripts/install.sh); it does not replace it.

## Evidence tags

The report, dashboard and summaries label every statement with one of four evidence tags, the
same four in the report's Conventions section ([`report.md`](report.md)), the dashboard
(`src/analysis/dashboard.py`), the [README](../README.md) and [`pseudocode.md`](pseudocode.md).
Derived is the tag of the oracle baseline and the cost of racing (`src/analysis/oracle.py`).

| Tag | Meaning | Where it lives | In the CSV |
|---|---|---|---|
| **[Packet-level (pcap)]** | From the packet capture taken inside the client namespace (`hl-client`). Packet-level evidence: all timings, the winning family, attempts and DNS times. | `packet_observations`, `metrics`, and the pcap itself | `packet` |
| **[Client log]** | What a client reported about itself, or what the runner recorded: curl's `-w` output, Chromium's NetLog and Playwright fields, exit codes, HTTP status. These are outcomes, not packet-level evidence. | `outcome`, `outcome.client_report`, the client log and NetLog | `client` |
| **[Derived (pcap − lab RTT)]** | Packet-level TCP setup time combined with the winning family's RTT measured by the lab's ping check before the run (`metrics.oracle_baseline`). It is computed, not seen on the wire, and is never shown as packet-level or client log. | not stored; computed from `metrics` and `scenario.measured_rtt_ms` | `derived` |
| **[Interpretation]** | Our reading of the evidence above. It is never a measurement. | the report, dashboard and `summary.json` only; never in a run record | never |

Keep the tags with the values when you load them. A system that merges them, for example by
storing a client-reported `remote_ip` next to the packet-level `winning_family` without saying
which is which, loses the distinction the measurements depend on. Where client log and capture
disagree, the record keeps both in `cross_checks.conflicts`; neither is overwritten.

Wording that applies to anything built on these records: RFC 8305's 250 ms is a reference, not a
threshold, and the records support no claim of conformance to RFC 8305 or the Happy Eyeballs v3
draft (pinned at draft-ietf-happy-happyeyeballs-v3-04; its status is in the
[report's references](report.md#47-references)). The latency scenarios are mobile-inspired latency conditions, not carrier measurements.
