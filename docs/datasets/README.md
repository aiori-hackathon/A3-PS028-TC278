# Dataset manifests

[`docs/dataset.md`](../dataset.md) is the **core dataset**, the 14 sessions (2 clients × C0–S6 ×
20 repetitions, 2026-10-26) that the report, dashboard and website are built from. It is frozen: it
has no header, and its shape is fixed in `src/analysis/summarise.py` (`CORE_SHAPE`).

Any further dataset, for example one with a new scenario added to `src/config/scenarios.yaml`, gets
its own manifest here as `docs/datasets/<name>.md`. Names use lower-case letters, digits, `-` and `_`.
A manifest is added only when its sessions have been run and checked.

## Format

A YAML header declaring the shape, then the same session table as the core dataset:

```markdown
---
title: Example extra scenario          # optional
description: what this dataset is for  # optional
clients: [curl, chromium]              # required: curl, chromium, or a curl variant such as curl@he200
scenarios: [C0, X1]                    # required, each defined in scenarios.yaml or scenarios_generated.yaml
reps: 20                               # required, repetitions per session (at least 1)
# or, for sessions run with --reps-adaptive MIN MAX --ci-width-ms W:
# reps: {min: 10, max: 20, ci_width_ms: 0.5}
# absent_cells: [chromium:X1]          # optional: client x scenario cells deliberately not run
# scheme: https                         # optional: http (default) or https; every run must be that scheme
# link: wifi-hwsim                      # optional: veth (default), wifi-hwsim, wifi-real or wifi-real-v2; every run must be over that link
---
# Example extra scenario

## Sessions in the dataset

| # | Client | Scenario | Session | Note |
|---|---|---|---|---|
| 1 | curl | C0 | `20261201T100000Z` | ... |
| 2 | chromium | C0 | `20261201T100500Z` | ... |
| 3 | curl | X1 | `20261201T101000Z` | ... |
| 4 | chromium | X1 | `20261201T101500Z` | ... |
```

(The session IDs above are placeholders that show the format; they are not real sessions.)

## What is checked (`summarise.load_manifest` and `load_runs`)

The manifest is checked against its own declared shape, and its runs against the manifest:

- The header must exist and have `clients`, `scenarios` and `reps`, with no other keys apart from
  `title`, `description`, `absent_cells`, `scheme` and `link`.
- `scheme` (optional, default `http`): `https` for a dataset of HTTPS runs (`--scheme https`,
  schema 0.6). Every record must be of that scheme: an HTTPS record never enters an HTTP dataset,
  and the other way round. Curl variants are measured over plain HTTP only.
- `link` (optional, default `veth`): `wifi-hwsim` for a dataset run over the simulated 802.11 lab
  variant (`setup.sh --link wifi`, `run_matrix.py --link wifi`, schema 0.7). Every record must be over
  that link, and each wifi-hwsim record's per-run link checks must all have passed: a veth record
  never enters a wifi-hwsim dataset, and the other way round. A wifi-hwsim dataset is plain HTTP only.
  Its data is simulated 802.11, always labelled "Simulated 802.11 (mac80211_hwsim)", never presented as
  data from a real radio or network.
  `wifi-real` is for the real-radio datasets `wifi-real` and `wifi-real-crossover` only (and they must
  declare it): runs over two real radios (`wifi_real_setup.sh`, `run_matrix.py --link wifi-real`, schema
  0.9; `docs/findings/wifi_real.md`). Their records get every wifi-hwsim check, and their summaries carry
  the label "Real 802.11 radios (isolated lab BSS)", `certified: false` and `counted_in_totals: false`.
  Real-Wi-Fi data is never certified like lab data, never counted in any total, and refused by
  `happylab replay`.
  `wifi-real-v2` is for [`wifi-real-v2`](wifi-real-v2.md) and [`wifi-real-v2-crossover`](wifi-real-v2-crossover.md)
  only (schema 0.10; `docs/findings/wifi_real_v2.md`), under the same label and the same exclusions. Their runs were
  shuffled, so every row names the one session of the campaign. `summarise.py` refuses them;
  `src/analysis/wifi_real_v2_results.py` checks their records and captures and writes `docs/figures/wifi_real_v2_data.json`.
- Every client must be one the analysis knows: `curl`, `chromium`, or a curl variant `curl@he<N>`
  (`analysis.names.parse_client`). A variant is listed as its own client column in the table, but
  summaries and the dashboard group it under curl; its scenario penalty uses its own C0.
- Every scenario must be defined in `scenarios.yaml` or the generated `scenarios_generated.yaml`
  (`src/analysis/scenario_config.py` reads both).
- The table must have exactly one session per declared client × scenario. A missing, duplicated
  or undeclared cell, or a row that cannot be read, is refused.
- `absent_cells` (optional) lists `client:scenario` cells of that grid that were deliberately not
  run, for example the latency sweep's fine steps, which run for one client only. Each must name a
  declared client and scenario, once, and every client and every scenario keeps at least one cell.
  A listed absent cell that also appears in the table is refused, like any undeclared cell.
  Summaries skip absent cells; nothing is filled in for them.
- With adaptive `reps`, each session must hold between `min` and `max` records, repetitions 1..n,
  each with an `adaptive` block whose settings match the header, `continue` on every run but the
  last and `stop` on the last. The stopping rule is recomputed from the setup times and must give
  the same decisions; a session that ran past its stop, or was edited afterwards, is refused.
- Otherwise each session must have exactly `reps` records, repetitions 1..`reps` each once, the right client
  and scenario, cross-checks `agree`, and lab verify passed before and after every run. For S6, the
  pcap hash must also match the record.

Any failure stops the run with an error. Nothing is skipped or filled in.

## Using a manifest

```
.venv/bin/python src/analysis/summarise.py --dataset <name>    # data/generated/summary/<name>/
.venv/bin/python src/analysis/dashboard.py --dataset <name>    # data/generated/summary/<name>/dashboard.html
.venv/bin/python src/analysis/export_web.py --dataset <name> --page <copy of web/index.html>
```

- **Without `--dataset`:** every command uses the core dataset and writes where it always has.
- **Output folder:** a named dataset writes to its own folder and never overwrites the core output.
- **`export_web.py`:** never writes a named dataset into `web/index.html`, which shows the core
  dataset only. Every scenario in the dataset must already exist on the page given with `--page`.
- **Scenario penalty:** it is the client's median minus its own C0 median *in the same dataset*.
  If a manifest has no C0, the penalty is reported as not available ("no C0 in this dataset"). It
  is never borrowed from the core dataset. To compare against the core baseline, list the core C0
  session in the manifest.
- **Interpretation statements:** those in `summarise.interpretations()` are written for the core
  scenarios. Each one appears only when the scenarios it rests on are in the dataset for both clients.

## Certified and core totals

Decided 2026-12-13: two totals are reported.
- **Certified: 2,248 runs in 11 datasets.** A dataset is certified when it is listed in a manifest and
  every one of its records passes the checks (the definition in [`pseudocode.md`](../pseudocode.md), 4.2).
- **Core: 1,328 runs in 5 datasets.** These are the five original datasets. The name "core dataset" on
  its own still means only [`docs/dataset.md`](../dataset.md) (280 runs), the first of the five.

Real-network and real-radio datasets (`realnet`, `wifi-real*`) are never certified and never counted.
`src/tests/test_deck.py` derives both totals from this table and checks each row against its manifest
(and against the run records, on a machine that has them). It fails if a manifest has no row here.

| Dataset | Runs | Certified | Core | Label |
|---|---|---|---|---|
| `core` | 280 | yes | yes | Plain HTTP over veth (the frozen core dataset, `docs/dataset.md`) |
| `variant-control` | 40 | yes | yes | Plain HTTP over veth |
| `jitter-loss` | 558 | yes | yes | Plain HTTP over veth |
| `latency-sweep` | 180 | yes | yes | Plain HTTP over veth |
| `he-sweep` | 270 | yes | yes | Plain HTTP over veth |
| `https-core` | 280 | yes | no | HTTPS (TLS 1.3) over veth |
| `veth-control-43` | 80 | yes | no | Plain HTTP over veth (same-kernel control) |
| `wifi-sim` | 280 | yes | no | Simulated 802.11 (mac80211_hwsim) |
| `quic` | 100 | yes | no | QUIC forced by a test flag, over veth |
| `quic-hev3` | 100 | yes | no | QUIC forced by a test flag, over veth, HappyEyeballsV3 on |
| `machine-check-43` | 80 | yes | no | Plain HTTP over veth (machine check) |
| `realnet` | 100 | no | no | Real network, uncontrolled (plus 100 reference probes) |
| `wifi-real` | 0 | no | no | Real 802.11 radios (isolated lab BSS); campaign never run, no manifest |
| `wifi-real-crossover` | 0 | no | no | Real 802.11 radios (isolated lab BSS); campaign never run, no manifest |
| `wifi-real-v2` | 280 | no | no | Real 802.11 radios (isolated lab BSS) |
| `wifi-real-v2-crossover` | 200 | no | no | Real 802.11 radios (isolated lab BSS) |

## Records outside the certified datasets

On 2026-12-05, after the HTTPS campaign, `data/generated/runs/` holds 1,803 run records:
- 1,328 belong to the five original datasets that the deck, README and web page count (core 280,
  variant-control 40, jitter-loss 558, latency-sweep 180, he-sweep 270). That is the total reported
  in those places.
- 360 belong to the two datasets added on 2026-12-05: https-core (280) and veth-control-43 (80).
  Decided 2026-12-13: both totals are reported, certified (2,248) and core (1,328); see
  [Certified and core totals](#certified-and-core-totals). The README, deck and web texts are updated
  once, in Step 7; until then they give 1,328 only.
- The other 115 are kept on disk, are in no manifest, and are never summarised or counted.
- Added 2026-12-07, after the QUIC campaign (schema 0.8): 200 records belong to the datasets `quic` and
  `quic-hev3`, and 26 more QUIC records are outside them (the last two rows of the table, 25 pilot
  records and one replaced run). With them the table lists 141 records.

| Records | Sessions | What they are | Documented in |
|---|---|---|---|
| 17 | curl `20261026T064544Z` (2), `20261026T074423Z` (15) | pilots, 1–3 reps, `-dirty` code | `docs/dataset.md` |
| 26 | Chromium `20261026T123827Z` (5), `20261026T125239Z` (6), `20261026T181302Z` (6), `20261026T182411Z` (9) | pilots, 1–3 reps, `-dirty` code; `123827Z` had a known-bad launch config | `docs/dataset.md` |
| 20 | curl C0 `20261026T190919Z` | standalone batch, repeatability check only, never pooled | `docs/dataset.md` |
| 10 | curl `20261031T165945Z`, `170041Z`, `170758Z`, `171612Z`, `182612Z` (C0 plus S1 or S2, 1 rep each) | single-run curl sessions at `ea3a016`, the day of the web packet-trace work; their purpose is not recorded (interpretation: pipeline checks) | here only |
| 7 | Chromium Gv6d200 `20261121T204637Z` | excluded: stopped after r07 | `docs/datasets/jitter-loss.md` |
| 9 | curl@he400 C0 `20261122T083500Z` | excluded: host suspended mid-session | `docs/datasets/he-sweep.md` |
| 2 | none (`harness-test`, schema 0.1) | Milestone 1 harness records, no pcap | here only |
| 24 | 2026-12-05: curl HTTPS `20261205T073652Z` (9), Chromium HTTPS `20261205T073856Z` (9), Chromium HTTP `20261205T074109Z` (6); C0, S1, S6 (HTTP: C0, S6), 3 reps | pilots for https-core at `894a681`, checked with `src/analysis/https_pilot.py` | here only |
| 25 | 2026-12-06: QUIC Chromium pilots, 5 sessions of 5 runs (C0, S1, S2, S3, S6, 1 rep each): chromium `20261206T180136Z` (`5d27c5f`), `20261206T184232Z` (`68a4739`), `20261206T194057Z` (`2e64e8b`); chromium@hev3 `20261206T180416Z` (`5d27c5f`), `20261206T184454Z` (`68a4739`) | pilots for `quic` and `quic-hev3`, `environment.purpose` = pilot, which `check_batch` refuses | `docs/datasets/quic.md`, `docs/datasets/quic-hev3.md`, `docs/findings/quic.md` |
| 1 | `20261206T205627Z_S2_chromium-hev3_r02` (session `20261206T205559Z`) | replaced run: stopped by the capture cross-check (captured 245 / received 246); re-run as r02 in `20261207T044721Z`; named in `replaced_runs` | `docs/datasets/quic-hev3.md` |

The 11 `make demo` records live in `data/demo/runs/`, outside `data/generated/`, and are not part of
these counts either.

## Not a lab dataset: realnet (A2)

[`realnet.md`](realnet.md) is the manifest of the A2 real-network observation, labelled "Real network,
uncontrolled".
- **Format:** its header is deliberately not in the format above, so `summarise.load_manifest`
  refuses it. `summary_fingerprint` lists it in `NOT_LAB_DATASETS` and never rebuilds it.
- **Where its data live:** records in `data/realnet/runs/` (schema `realnet-0.1`, not
  `data/generated/runs/`), and its own summary from `src/analysis/realnet.py`.
- **Counts:** it is never certified and never counted in any total.
