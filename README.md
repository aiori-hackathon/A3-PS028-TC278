# HappyLab: measuring Happy Eyeballs IPv4/IPv6 fallback

HappyLab is an isolated Linux network lab that measures how two real clients, **curl** and
**Chromium**, recover when one address family is broken or slow. We break the IPv6 path, the IPv4
path or the DNS answer under seven controlled conditions and run each client 20 times per condition,
280 runs in all. Each run is captured with tcpdump, and the result is computed from the packets on
the wire, not from the client's own report. Four further certified campaigns on the same lab extend
that core (a latency sweep, a sweep of curl's timeout, jitter and partial loss, and a variant control):
1,328 runs in five certified datasets. Built by team NetDefenders for AIORI-3 problem statement PS-028.

**[Website: live demo (AIORI-3 Step 10)](https://happylab-aiori-ps-028.vercel.app)** ·
**[Demo video](https://youtu.be/DnplR7TfhMs)** ·
**[Technical report](docs/report.md)** ·
**[Presentation (PDF)](deck/HappyLab_PS028_TC278.pdf)** ·
**[Project proposal (PDF)](A3-PS028-HappyLab-Project-Proposal.pdf)** ·
[PS-028 problem statement (PDF)](PS-028.pdf) ·
[Team intro](https://youtu.be/TA8UYlIY-GY) ·
[Licence: MIT](LICENSE)

## What this measures and why

A host with both IPv4 and IPv6 can reach most servers either way. If it always tried IPv6 first and
the IPv6 path were silently broken, the user would wait for a full TCP connect timeout before
anything happened. **Happy Eyeballs** avoids that: the client starts with the preferred family and,
if that hasn't connected after a short delay, starts a parallel attempt over the other family.
The first handshake to complete wins.

[RFC 8305](https://www.rfc-editor.org/rfc/rfc8305) describes the design. We use it as a reference,
not as a predictor of exact timings. It recommends 250 ms as the Connection Attempt Delay. That is
one recommended value, not a threshold a client must meet, and curl's documented default is 200 ms.

HappyLab asks a practical question: under each condition, which family wins, how long does the TCP
connection take, and when does the client start the other family? The answers are measured, not
inferred from client documentation.

## Headline findings

Medians over 20 runs per client and condition, from `src/analysis/summarise.py` over the 14
sessions listed in [`docs/dataset.md`](docs/dataset.md). Timings are packet-level, from the
capture. "Setup" is TCP setup time, from the first SYN to the ACK that completes the winning
handshake (DNS time excluded).

| Condition | curl | Chromium |
|---|---|---|
| C0 healthy baseline | IPv6 wins 20/20, setup 20.697 ms | IPv6 wins 20/20, setup 20.135 ms |
| S1 IPv6 blackhole | IPv4 wins 20/20, IPv4 started 200.956 ms after the first IPv6 SYN, setup 222.221 ms | IPv4 wins 20/20, IPv4 started 301.067 ms after the first IPv6 SYN, setup 322.392 ms |
| S2 IPv6 +600 ms RTT | IPv4 wins 20/20, IPv4 at 200.956 ms, setup 222.188 ms | IPv4 wins 20/20, IPv4 at 301.12 ms, setup 321.986 ms |
| S3 IPv6 +150 ms RTT | IPv6 wins 20/20, setup 171.171 ms, IPv4 never tried | IPv6 wins 20/20, setup 171.109 ms, IPv4 never tried |
| S4 IPv4 blackhole | IPv6 wins 20/20, setup 20.715 ms, no IPv4 SYN in any run | IPv6 wins 20/20, setup 20.139 ms, no IPv4 SYN in any run |
| S5 IPv4 +600 ms RTT | IPv6 wins 20/20, setup 20.697 ms, no IPv4 SYN in any run | IPv6 wins 20/20, setup 20.139 ms, no IPv4 SYN in any run |
| S6 AAAA answer delayed 300 ms | DNS time 302.07 ms, setup 20.812 ms | DNS time 301.851 ms, setup 21.317 ms |

- **curl falls back to IPv4 about 200 ms after its first IPv6 SYN** in S1 and S2, with one
  abandoned IPv6 attempt per run.
- **Chromium falls back about 100 ms later than curl.** In every S1 and S2 run it sends a second
  IPv6 SYN from a new socket, a median 250.625 ms (S1) after the first, before starting IPv4 at
  about 301 ms. Pcap and NetLog evidence traced that second SYN to Chromium's own backup attempt to
  the same IPv6 address, not to a TCP retransmission. This is an observation in this set-up (one
  Chromium version, headless, under Playwright), not a statement about Chromium's documented
  behaviour. See [`docs/findings/chromium_s1_second_v6_syn.md`](docs/findings/chromium_s1_second_v6_syn.md).
- **A slower but working IPv6 path still wins.** At +150 ms (S3), IPv6 connected in about 171 ms
  and neither client tried IPv4.
- **IPv4 faults went unnoticed (S4, S5).** Both clients preferred IPv6 and never sent an IPv4
  SYN. This result is scoped to this lab's resolver configuration, where curl uses glibc's default
  address selection in the namespace and Chromium's own resolver also ordered IPv6 first. It is not
  a universal result.
- **In S6 both clients sent their first SYN only after the AAAA answer.** In 20/20 runs per client
  the first SYN came after the AAAA answer (at about 302 ms), although the A answer arrived in about
  1 ms, and no IPv4 SYN was sent in any S6 run. The delay shows in DNS time, not in TCP setup time,
  so S6 is always reported with both.
- **Every run succeeded with HTTP 200 (280/280), and every log-versus-capture cross-check agreed.**

The technical report has the full tables (interquartile ranges, scenario penalties, abandoned
attempts) and the reasoning behind each statement: [`docs/report.md`](docs/report.md).

## Beyond the core: extension campaigns

Four more certified datasets, each listed in a manifest under [`docs/datasets/`](docs/datasets/). The numbers
below are quoted from the findings docs. The figures are in [`docs/figures/`](docs/figures/).

- **The cost of racing** (*Derived (pcap − lab RTT)*; latency-sweep, 180 runs). The oracle is a hindsight
  reference: the setup time of connecting straight to the family that won, at that family's measured ping
  RTT. The cost of racing is TCP setup minus that oracle.
  - Where IPv4 won, it was 200.76–201.48 ms for curl and 300.43–302.17 ms for Chromium (cell medians).
  - Where IPv6 won, every cell median was within ±0.9 ms of zero. That is inside the 1 ms resolution of the
    ping behind the oracle, so it is below what we can resolve, not zero.
  - Source: [`docs/findings/latency_and_he_sweeps.md`](docs/findings/latency_and_he_sweeps.md).
- **How slow IPv6 can get before IPv4 wins** (*Packet-level*; latency-sweep). IPv6 was slowed in 5 ms
  steps, with 5 runs per cell, and every cell was unanimous.
  - The outcome flips between 221–226 ms of IPv6 RTT for curl and 321–326 ms for Chromium.
  - T, the time from the first SYN to the IPv4 SYN-ACK, is 221.84 and 321.99 ms in this campaign. Each T
    falls inside its client's bracket.
- **curl's timeout** (*Packet-level*; he-sweep, 270 runs). With IPv6 blackholed and
  `--happy-eyeballs-timeout-ms` set to eight values from 50 to 500 ms, T tracks timeout + IPv4 handshake.
  - It does not equal that line: T runs +0.69 to +1.99 ms late in every variant.
  - The lateness falls in two groups, with a step between 250 and 300 ms that we do not explain.
- **Jitter: the winner becomes a probability** (jitter-loss, 558 runs). The model P(IPv6 wins) =
  Φ((T − μ)/σ) is an *Interpretation*.
  - All four IPv6 jitter cells fall inside their 95% Wilson intervals. For example, curl at ±50 ms each way
    won 17/39 = 0.44 [0.29, 0.59], against a model value of 0.50.
  - The model's inputs were measured separately from the outcomes: T from the no-jitter twins (221.96 /
    322.47 ms), and μ and σ from the verify pings.
  - It was written up together with the results, so it is not a pre-registered prediction.
  - Source: [`docs/findings/syn_retransmission_partial_loss.md`](docs/findings/syn_retransmission_partial_loss.md).
- **What the packets corrected** (*Packet-level*; jitter-loss, Gv6c30). We predicted a doubling SYN timer
  and committed that prediction before the campaign ran.
  - The captures showed about 1 s between every SYN, up to the fifth, for both clients.
  - Our reading (*Interpretation*): this matches `net.ipv4.tcp_syn_linear_timeouts`, which reads 4 inside
    hl-client.
- **Prior work.** Sattler et al. (IMC 2025, §5.1) report a 300 ms Connection Attempt Delay for Chrome and
  Chromium (all Chromium-based browsers) and 200 ms for curl. Our measured median inter-family attempt
  delay was 300.3–301.1 ms for Chromium and 200.4–200.9 ms for curl (*Packet-level*; jitter-loss,
  [`syn_retransmission_partial_loss.md`](docs/findings/syn_retransmission_partial_loss.md)). They published
  these values first; we did not discover them.

## Lab architecture

Everything runs on one Ubuntu machine in two Linux network namespaces. The host's own network
configuration is never touched.

```mermaid
flowchart LR
  subgraph C["hl-client namespace"]
    curl["curl / Chromium<br/>(Playwright)"]
    td["tcpdump -i any<br/>(capture point)"]
  end
  subgraph S["hl-server namespace"]
    ng["nginx :80<br/>www.hl.test"]
    dns["hl_dns.py :53<br/>(dnslib)"]
    q6["netem on hl-v6s<br/>+ hl-ifb6"]
    q4["netem on hl-v4s<br/>+ hl-ifb4"]
  end
  curl -- "IPv6 link<br/>2001:db8:28:6::/64" --> q6 --> ng
  curl -- "IPv4 link<br/>192.0.2.0/24" --> q4 --> ng
  curl -- "control link<br/>198.51.100.0/24 (never impaired)" --> dns
```

- **Namespace isolation.** `hl-client` and `hl-server` are joined by three veth links: IPv6, IPv4
  and a control link that carries only DNS. All addresses are documentation prefixes and never
  leave the namespaces. Names and addresses live in [`src/lab/lab.env`](src/lab/lab.env).
- **Server-side netem plus an ifb redirect.** Impairments are applied only on the server side:
  netem on the server end of each link (server to client), and netem on an ifb device that receives
  the server end's redirected ingress (client to server). The client interfaces carry no qdisc, so
  tcpdump in `hl-client` sees every packet at the moment the client sends it. Dropped SYNs still
  appear in the capture, with true timestamps.
- **Static neighbour entries for blackholes.** A blackhole is 100% netem loss. Permanent ARP/ND
  neighbour entries keep it a silent drop, so the client sees no "host unreachable" error.
- **Controlled DNS.** [`src/dns/hl_dns.py`](src/dns/hl_dns.py) is a small authoritative server
  (Python, dnslib) for `www.hl.test`, with TTL 0 and an optional per-record-type delay (S6 holds the
  AAAA answer for 300 ms). `hl-client` gets its own `resolv.conf` and `gai.conf` from
  `/etc/netns/hl-client/`.
- **nginx inside the server namespace.** The orchestrator starts nginx in `hl-server` as the normal
  user, with [`src/config/nginx.conf`](src/config/nginx.conf) (HTTP/1.1, keep-alive off). The host's
  nginx service is not used.
- **Measured, not assumed.** Before every run, `verify.sh` measures the real RTT with ping. A run goes
  ahead only if the median is within max(2 ms, 10%) of target, or, for a blackhole, if there is 100%
  loss with no ICMP errors. The measured value is stored in the run record.

## Scenarios

The baseline is 10 ms each way on both data links, a 20 ms RTT. "+N ms RTT" is added to that 20 ms
baseline and split across the two directions. For example, "+600 ms" means a 620 ms target, or
310 ms each way. The latency scenarios are **mobile-inspired latency conditions**, not carrier
measurements. The netem values were validated by pilot runs and are specific to this lab.

| ID | Condition | What it does | Verify target (v4 / v6) |
|---|---|---|---|
| C0 | Healthy baseline | No impairment | 20 / 20 ms |
| S1 | IPv6 blackhole | 100% loss on the IPv6 link | 20 ms / blackhole |
| S2 | IPv6 +600 ms RTT | 310 ms each way on IPv6 | 20 / 620 ms |
| S3 | IPv6 +150 ms RTT | 85 ms each way on IPv6 | 20 / 170 ms |
| S4 | IPv4 blackhole | 100% loss on the IPv4 link | blackhole / 20 ms |
| S5 | IPv4 +600 ms RTT | 310 ms each way on IPv4 | 620 / 20 ms |
| S6 | AAAA delayed | The DNS server holds the AAAA answer for 300 ms; A is immediate | 20 / 20 ms |
| X1 | Compound stress (optional in our proposal) | **Not run.** PS-028 asks for six scenarios and does not mention X1; our proposal listed it as an optional extra, to run only if time allowed. It was never configured in `scenarios.yaml`, and the orchestrator does not accept it. | — |

Definitions are in [`src/config/scenarios.yaml`](src/config/scenarios.yaml). Extension scenarios (an IPv6
latency sweep, partial loss and jitter, IDs such as `Gv6d200`, `Gv6l10`, `Gv6j50`) are generated separately and are not part of the core dataset; see
[`docs/client_variants.md`](docs/client_variants.md), which also covers curl variants such as `curl@he200`.
The RTTs measured
before the dataset's runs were 20.35–21.4 ms on baseline links, 171.0 ms for S3 and 621.0 ms for
S2/S5. Both blackholes were confirmed at 100% loss.

## Clients and versions

Read from the run records of the dataset (code version `ecba28c`, 2026-10-26):

| Client | Version | Configuration |
|---|---|---|
| curl | curl 8.5.0 (libcurl 8.5.0, OpenSSL 3.0.13) | `curl -q -sS --noproxy '*' --max-time 10 -o /dev/null -w … http://www.hl.test/`; Happy Eyeballs timeout left at its default; resolves through glibc |
| Chromium | Chromium 156.0.8078.4 via Playwright 1.64.1 | New headless mode, fresh browser and profile per run, Playwright's default of no sandbox. QUIC, DNS-over-HTTPS and HTTPS-Upgrades are disabled, and a NetLog is written per run. Loads `http://www.hl.test/chromium.html`. |

Lab host: Ubuntu 24.04, kernel 7.0.0-38-generic, Python 3.12.3, nginx 1.24.0, tcpdump 4.99.4.

## Method and evidence labels

Every statement in the results carries one of four evidence labels, the same four in the summary,
the dashboard and the report:

- **Packet-level (pcap)**: from the packet capture taken inside `hl-client`. All timings, winning
  family, attempts and DNS times come from here.
- **Client log**: what a client reported about itself, such as curl's `-w` output, Chromium's NetLog
  and exit codes. These are outcomes, not packet-level evidence.
- **Derived (pcap − lab RTT)**: packet-level TCP setup time combined with the winning family's RTT
  from the lab's ping check before the run (the oracle baseline and cost of racing). It is computed,
  not seen on the wire.
- **Interpretation**: our reading of the evidence above. It is never a measurement.

Fixed metric definitions:
- **TCP setup time:** first SYN to the ACK completing the winning handshake. DNS time is separate.
- **Inter-family attempt delay:** the second family's first SYN minus the first family's first SYN. It is "not observed" when only one family was tried.
- **Scenario penalty:** the client's median setup time minus its own C0 median.

Every record also stores the winning family, success or failure, and failed or abandoned attempts.

## Run record schema (core dataset: v0.2; current: v0.5)

One JSON file per run. Versions 0.3 to 0.5 add optional blocks for the extension campaigns, and older
records stay valid; see the schema doc. Every derived field is a `{value, status}` pair, never a bare number. The status is
`computed`, `not_observed` or `not_applicable` (plus `not_yet_computed` before parsing). A
`cross_checks` block compares six things between the client's report and the capture:
- winning family
- success
- HTTP status
- connected address
- unexpected traffic (port 443, QUIC, other ports)
- capture completeness

Any disagreement is stored as a conflict with both values. The dataset has none.

```json
"tcp_setup_time_ms": { "value": 222.254, "status": "computed" },
"inter_family_attempt_delay_ms": { "value": 200.976, "status": "computed" },
"cross_checks": { "status": "agree", "conflicts": [] }
```

Full schema: [`docs/run_record_schema.md`](docs/run_record_schema.md). Two real records with
their captures and SHA-256 sums are in [`examples/`](examples/).

## Reproducing the measurements

> The lab needs root, because it creates namespaces and qdiscs and captures packets. Every command
> that needs it says `sudo`. Read the lab scripts before running them; they touch only the `hl-`
> namespaces and `/etc/netns/hl-client/`.

### Requirements

- Ubuntu 24.04 (the version the dataset was measured on), with root via `sudo`.
- Kernel modules `sch_netem`, `ifb`, `act_mirred` and `cls_matchall`. They are part of the standard
  `linux-modules` package, and `setup.sh` loads `sch_netem` and `ifb` itself.
- System packages: `iproute2` (ip, tc, ss), `iputils-ping`, `tcpdump`, `nginx`, `curl`, `kmod`,
  `python3.12-venv`.
- Python 3.12 and the pinned packages in [`requirements.txt`](requirements.txt), including
  Playwright 1.64.1 and its Chromium build.

### Set up

```bash
sudo apt install iproute2 iputils-ping tcpdump nginx curl kmod python3.12-venv
sudo systemctl disable --now nginx        # nginx runs only inside hl-server; keep the host service off

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m playwright install chromium   # Chromium 156.0.8078.4 for Playwright 1.64.1

scripts/test.sh                           # the full test suite; no root needed (or: make test)

sudo src/lab/setup.sh                     # build the lab, then verify it (prints PASS/FAIL per check)
sudo src/lab/verify.sh up                 # re-check at any time: real RTT on target
```

`make help` lists shortcuts for these scripts: `make check` and `make setup` (`scripts/install.sh`),
`make test`, `make lab-up`, `make lab-down`, `make run`, `make report`, `make dashboard` and `make csv`.
Each target only calls the script named here.

### Live demo (one run, under a minute)

```bash
make demo-check                           # venue pre-flight: kernel modules, sudo, client versions, disk; changes nothing
sudo src/lab/setup.sh                     # build the lab before the talk
make demo                                 # verify, run curl once in S1, re-read the capture, open the race timeline
make demo SCENARIO=S4 CLIENT=chromium     # any other cell
make demo-isolation-check                 # two demo runs leave every dataset summary byte-identical
```

A demo run is written to `data/demo/` (gitignored) under a `demo-` session ID, which no manifest can list,
so it never joins a dataset. If anything fails, `make demo` prints FAIL and restores the verified baseline.

### Run one scenario

```bash
.venv/bin/python src/runner/orchestrate.py --scenario S1 --reps 1 --dry-run     # print every command, run nothing
sudo .venv/bin/python src/runner/orchestrate.py --scenario S1 --reps 1           # curl
sudo .venv/bin/python src/runner/orchestrate.py --client chromium --scenario S1 --reps 1
sudo .venv/bin/python src/runner/orchestrate.py --scenario S3 --reps-adaptive 10 20 --ci-width-ms 0.5   # adaptive; see docs/measurement_cost.md
```

Each run writes `captures/<run_id>.pcap`, `data/generated/runs/<run_id>.json` and a log under
`data/generated/logs/`. The run ID has the form `<UTC time>_<scenario>_<client>_r<NN>`. The
orchestrator prints a one-line summary per run and the session log path.

### Run the full matrix

```bash
.venv/bin/python src/runner/run_matrix.py --dry-run     # the 14 batches, in order
sudo .venv/bin/python src/runner/run_matrix.py          # 7 scenarios × 2 clients × 20 repetitions
sudo .venv/bin/python src/runner/run_matrix.py --from 5           # resume at batch 5
sudo .venv/bin/python src/runner/run_matrix.py --only S3:chromium # one batch
```

- **Batch checks:** after every batch, `run_matrix.py` runs the read-only batch check. It stops on a failed
  verify, an incomplete capture, a cross-check conflict or a failed check, and never retries on its own.
  Output goes to `data/generated/lab/<UTC>_matrix/`.
- **Runtime:** the dataset's full matrix took 64.6 minutes on our machine. That is one observed run, not a guarantee.
- **Re-checking a batch:** to re-run the check for one batch, use its session ID from `matrix.log`:

```bash
.venv/bin/python src/analysis/check_batch.py --client curl --scenario S1 --expect 20 --session <session_id>
```

### Summarise, dashboard and website data

By default `summarise.py`, `dashboard.py` and `export_web.py` read **only** the 14 sessions listed in
the "Sessions in the dataset" table of [`docs/dataset.md`](docs/dataset.md), the frozen core dataset.
For your own sessions (a re-run of the matrix, or a new scenario added to `src/config/scenarios.yaml`),
write a manifest `docs/datasets/<name>.md` that declares its clients, scenarios and repetitions, and
pass `--dataset <name>`; see [`docs/datasets/README.md`](docs/datasets/README.md). Each script refuses
an incomplete or unclean session, and a manifest whose table or runs do not match its declared shape.

The dashboard opens with the **connection race timeline** (`src/analysis/race.py`): one run at a time,
chosen by scenario, client and repetition, defaulting to the representative S1 run (link to one run with
`dashboard.html#run=<run_id>`). DNS, IPv6 and IPv4 lanes show packet-level events; a separate oracle lane
shows the derived oracle setup and cost of racing. Each run's capture is re-read when it is present, and it
must match its record's SHA-256 and every value they share, or the build stops. Without a capture, the run
is drawn from its record alone and the page says so. The three runs in `examples/` also list their packet
rows.

```bash
.venv/bin/python src/analysis/summarise.py          # tables + labelled interpretation; writes data/generated/summary/summary.json
.venv/bin/python src/analysis/dashboard.py          # data/generated/summary/dashboard.html (Plotly, works offline)
.venv/bin/python src/analysis/export_web.py --check # exit 1 if web/index.html or web/figures/ would change, or the page diverges from the docs
.venv/bin/python src/analysis/export_web.py         # rewrite only the two generated blocks in web/index.html, and web/figures/
.venv/bin/python src/analysis/summarise.py --dataset <name>   # a manifest in docs/datasets/; writes data/generated/summary/<name>/
.venv/bin/python src/analysis/oracle.py [--dataset <name>] [--csv FILE]   # oracle baseline per cell (and per run)
.venv/bin/python src/analysis/summarise.py --cost   # measurement cost per cell: runs, wall time, pcap bytes
.venv/bin/python src/analysis/adaptive_replay.py   # replay the adaptive stopping rule on recorded runs (read-only)
```

### Tear down

```bash
sudo src/lab/teardown.sh                  # removes both namespaces and the lab files, then verifies nothing is left
```

### Known gotchas

- **`PYTHONPATH` and `LD_LIBRARY_PATH`.** Shells that set these, such as a ROS shell, must not
  pass them to the lab. Use plain `sudo`, never `sudo -E`: the orchestrator refuses to run if either
  variable is set. It also starts every client, server and tcpdump with both variables removed, and
  records that in the run record.
- **pytest plugins.** Run the tests with `scripts/test.sh`. It unsets `PYTHONPATH` and sets
  `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, so plugins from other environments are not loaded.
- **File ownership.** The orchestrator runs as root but starts the clients, nginx and the DNS server
  as the user who called `sudo`. It chowns every file it creates (captures, records, logs) back to
  that user, and `run_matrix.py` does the same for its output folder. It refuses to start without
  `SUDO_USER`.
- **Re-measure netem every run.** The configured delays are not ground truth. Each run re-measures
  the RTT before it starts and stores the measurement. Use the measured value, not the configured
  one.
- **Host `gai.conf`.** The lab machine's own `/etc/gai.conf` prefers IPv4, and the lab never edits it.
  Processes in `hl-client` see the lab's comment-only file instead, so glibc's built-in default
  policy applies.
- **Reading captures on the host.** The captures use `tcpdump -i any`, which stores interface numbers,
  not names. The record's `environment.capture_interfaces` maps them.

## Repository layout

```
├── README.md                 this file
├── LICENSE                   MIT
├── A3-PS028-HappyLab-Project-Proposal.pdf
├── Proposed-structure-hackathon.pdf   the organisers' presentation template (not our project)
├── PS-028.pdf                         the organisers' PS-028 problem statement, as issued (not our project)
├── CLAUDE.md                 project rules: metric definitions, wording, lab safety
├── Makefile                  shortcuts for the scripts below (make help)
├── deck/                     presentation deck (.pptx and .pdf), its build script and number sources
├── docs/
│   ├── report.md             technical report (methodology, results, limitations)
│   ├── dataset.md            the 14 sessions / 280 runs that make up the core dataset (frozen)
│   ├── datasets/             manifests of the four extension datasets, and the manifest format (--dataset <name>)
│   ├── figures/              report and deck figures (figures.py), with the data they plot
│   ├── run_record_schema.md  run record schema v0.1-0.5
│   ├── findings/             Chromium's second IPv6 SYN; latency and timeout sweeps; SYN retransmission, loss and jitter
│   └── examples/             hand-written schema example (used by the validator tests)
├── examples/                 three real runs (C0 curl, S1 curl, S1 Chromium): record + pcap + SHA256SUMS
├── requirements.txt          pinned Python dependencies
├── pyproject.toml
├── scripts/                  test.sh (clean test runner), install.sh, demo.sh and demo_check.sh (make demo)
├── src/
│   ├── lab/                  setup.sh, teardown.sh, verify.sh, netem.sh, lib.sh, lab.env
│   ├── config/               scenarios.yaml, scenario_grid.yaml, scenarios_generated.yaml, nginx.conf
│   ├── dns/                  hl_dns.py: test-zone DNS server with per-type delay
│   ├── runner/               orchestrate.py, run_matrix.py, client runners, child_env.py
│   ├── analysis/             parse_pcap.py, metrics.py, summarise.py, dashboard.py, race.py, export_web.py, web_extensions.py, web_check.py, oracle.py, adaptive_replay.py, check_batch.py, validators
│   └── tests/                pytest tests and two small fixture pcaps
└── web/index.html            the website: one static file, data generated by export_web.py (figures in web/figures/)
```

`captures/` and `data/generated/` hold the full dataset on the lab machine and are not in Git.

## Limitations and scope

- **One lab, one version of each client.** curl 8.5.0 and Chromium 156.0.8078.4 (headless, under
  Playwright) were measured on one Ubuntu host. Other versions, platforms or browser modes may behave
  differently.
- **Lab-specific address preference.** The IPv6-first behaviour in S4/S5 comes from this lab's
  resolver set-up: glibc defaults inside the namespace for curl, and Chromium's own resolver for
  Chromium. An IPv4-first policy was not tested.
- **Simplified conditions.** These are mobile-inspired latency conditions, not carrier measurements.
  - The core dataset uses fixed symmetric delay, no jitter, and loss of either 0% or 100%.
  - Only the jitter-loss campaign adds jitter and partial loss.
  - One family is impaired at a time, apart from the compound control Gv6c30.
  - All traffic is plain HTTP (no TLS, QUIC disabled).
- **Lab-specific netem values.** They were pilot-validated for this lab. The measured RTT is what we
  report.
- **Observed, not documented.** Chromium's ~250 ms and ~301 ms points are observed delays in this
  set-up. We make no claim about Chromium's internal timers, and no claim of conformance to
  RFC 8305 or the Happy Eyeballs v3 draft (pinned at draft-ietf-happy-happyeyeballs-v3-04; see
  [Credits and prior work](#credits-and-prior-work)).
- **Sample size.** 20 runs per core cell, and 5 to 50 per cell in the extension campaigns. We report medians and interquartile
  ranges, and 95% Wilson intervals for win fractions, with no significance tests.
- **One host, one kernel.** All 1,328 runs come from one machine. Repeating T across four campaigns
  shows repeatability, not generality.
- **X1 not run.** The compound-stress scenario was an optional extra in our proposal, not one of the six scenarios PS-028 asks for. It was never configured or measured.

The full list is in section 3 of the [technical report](docs/report.md).

## Website and demo video

- **Website (live demo for AIORI-3 Step 10):** <https://happylab-aiori-ps-028.vercel.app>. It is a
  static page ([`web/index.html`](web/index.html)) plus the SVG figures it shows (`web/figures/`, byte-for-byte
  copies of `docs/figures/`). It explains the method and shows the measured results. The Results and
  Evidence pages draw on the core dataset, which `export_web.py` bakes into the page.
- **Extensions page:** the four extension datasets (variant-control, jitter-loss, latency-sweep,
  he-sweep) and related work: the IPv6 latency budget and outcome flip, the cost of racing against
  an oracle baseline, the curl timeout sweep, the jitter model, the SYN retransmission finding,
  plain curl's T across campaigns, Sattler et al., and the claims table. Its numbers come from a
  second generated block that `export_web.py` writes only from certified manifests.
- **Playground:** an interactive model that runs in your browser. You can cut a cable, add latency
  or delay the AAAA answer, and it animates the race using model settings, not lab data. It does
  NOT run live measurements and makes no network calls. Its three **measured runs** replay the
  committed captures in [`examples/`](examples/): every time shown there is read from the capture.
- **Network requests:** none. The page uses no web fonts or remote scripts, so it renders offline.
- **Consistency check:** `src/analysis/web_check.py` (run by `export_web.py` and by
  `scripts/test.sh`) fails if any number on the page diverges from `docs/report.md`, the findings
  docs or `deck/deck_numbers.json`. It also fails on wrong evidence tags, banned wording, figures
  that differ from `docs/figures/`, or any external request.
- **Demo video:** <https://youtu.be/DnplR7TfhMs>
- **Team intro video:** <https://youtu.be/TA8UYlIY-GY>

## Team and mentor

Team **NetDefenders**, AIORI-3 problem statement **PS-028** (team code A3-PS028-TC278).

- **Sam Rajeev**: backend and measurement
- **Pranav Murali**: frontend and testing
- **Mentor:** Dr. Monika Puttaramaiah

## Credits and prior work

- **Reference design:** D. Schinazi and T. Pauly, "Happy Eyeballs Version 2: Better Connectivity Using
  Concurrency", [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305), IETF, December 2017.
- **Background only:** T. Pauly, D. Schinazi, N. Jaju and K. Ishibashi, "Happy Eyeballs Version 3:
  Better Connectivity Using Concurrency",
  [draft-ietf-happy-happyeyeballs-v3-04](https://datatracker.ietf.org/doc/draft-ietf-happy-happyeyeballs-v3/04/)
  (work in progress, pinned at version 04). We make no conformance claims against it.
  Status checked on IETF Datatracker on 2026-11-24: the current revision is -05, dated 2026-11-02,
  and it is still an Internet-Draft of the HAPPY working group, not an RFC. It began as the
  individual draft `draft-pauly-v6ops-happy-eyeballs-v3`, was renamed
  `draft-pauly-happy-happyeyeballs-v3`, and was adopted by the HAPPY working group in April 2025.
  [PS-028](PS-028.pdf) asks for v3 to be treated as pinned "unless its publication status is confirmed at
  launch". We confirmed it is unpublished, so the pin stands.
- P. Sattler, M. Kirstein, L. Wüstrich, J. Zirngibl and G. Carle, "Lazy Eye Inspection: Capturing
  the State of Happy Eyeballs Implementations", ACM IMC 2025,
  doi:[10.1145/3730567.3732925](https://doi.org/10.1145/3730567.3732925); preprint
  [arXiv:2412.00263](https://arxiv.org/abs/2412.00263). They report a Connection Attempt Delay of 200 ms
  for curl and 300 ms for Chromium-based browsers (their section 5.1). Our core S1 medians are 200.956 ms
  (curl) and 301.067 ms (Chromium) (`summarise.py` on the frozen core dataset, [`docs/dataset.md`](docs/dataset.md));
  see [Related work](docs/report.md#4-related-work) in the report.
- Happy Eyeballs Webtester, [happy-eyeballs.net](https://happy-eyeballs.net), source at
  [github.com/happy-eyeballs/he-webtester](https://github.com/happy-eyeballs/he-webtester).
- V. Bajpai and J. Schönwälder, "Measuring the Effects of Happy Eyeballs", ACM/IRTF/ISOC ANRW 2016,
  doi:[10.1145/2959424.2959429](https://doi.org/10.1145/2959424.2959429).
- curl's documented Happy Eyeballs default (200 ms):
  [`--happy-eyeballs-timeout-ms`](https://curl.se/docs/manpage.html#--happy-eyeballs-timeout-ms).

## Licence

[MIT](LICENSE) © 2026 Sam Rajeev and Pranav Murali (Team NetDefenders).
