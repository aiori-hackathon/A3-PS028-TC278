# HappyLab — Project Instructions

## Project
AIORI-3 PS-028:
Happy Eyeballs IPv4/IPv6 Fallback Measurement.

## Team
- Sam: Backend, network lab, orchestration and data collection.
- Pranav: Frontend, browser automation and testing.

## Required scope
- Two existing clients: curl and Chromium via Playwright.
- Six controlled failure/delay scenarios.
- At least 20 repetitions per client per scenario.
- A separate healthy baseline.
- Controlled DNS and network impairments.
- Connection timelines, packet captures and structured results.
- An explanatory dashboard and technical report.

## Measurement integrity
- Never invent experimental results.
- Distinguish packet-level observations from interpretations.
- Record client versions and configuration.
- Do not claim standards conformance from undocumented internals.

## Safety
- Use an isolated Linux network lab.
- Review all network-changing commands before execution.
- Do not modify the host's normal routes or physical-interface rules.
- Every impairment must have a cleanup and verification step.

## Development
- Inspect the repository before editing.
- Plan before making multi-file changes.
- Work in small, reviewable increments.
- Add tests for parsing and metric calculations.

## Fixed metric definitions (do not redefine)
- TCP setup time = first SYN to the ACK completing the winning handshake. DNS time is separate.
- Inter-family attempt delay = second family's first SYN minus first family's first SYN ("not observed" if only one family).
- Scenario penalty = client's median setup time minus its own median in C0.
- Always also record: winning family, success/failure, failed or abandoned attempts.

## Scenarios (values are provisional until pilots confirm them)
C0 healthy; S1 IPv6 blackhole; S2 IPv6 +600 ms RTT; S3 IPv6 +150 ms; S4 IPv4 blackhole;
S5 IPv4 +600 ms; S6 AAAA answer delayed 300 ms; X1 optional compound stress.
Baseline 10 ms each way. Measure the real RTT before every scenario; netem config is not ground truth.
"+N ms RTT" is added to the 20 ms baseline, split per direction on that family's link:
each way = 10 + N/2 ms, verify target = 20 + N ms (S2/S5: 310 ms each way, 620 ms target).
TCP setup time excludes DNS, so S6's delay shows only in dns_time_ms; always report both for S6.

## Wording rules
- Packet captures = packet-level evidence. Client/runner logs = outcomes. Anything else is interpretation, labelled as such.
- Never say RFC 8305 predicts an exact completion time. 250 ms is a reference, not a threshold.
- HE v3 draft is background only. No conformance claims from undocumented client internals.
- Mobile scenarios are "mobile-inspired latency conditions", never carrier measurements.
- British spelling in code comments, docs and report text.

## Lab safety
- All impairments live in namespaces prefixed `hl-`. Never touch the host's default namespace, Wi-Fi interface, routes or firewall.
- Every setup script has a matching teardown and a verify step. Scripts use `set -euo pipefail`.
- Claude writes network/sudo scripts; Sam reviews and runs them in a separate terminal and pastes the output back.
- Step 3 exception (wifi-real only, approved by Sam on 2026-12-11): `src/lab/wifi_real_setup.sh` moves the
  host's Wi-Fi card (`wlp1s0`, driver `rtw89_8852bte`) into hl-client and the USB dongle into hl-server, sets
  NetworkManager `managed no` and `iw reg set IN` at runtime only, and refuses while a host default route uses
  either radio; `wifi_real_restore.sh` (run by teardown and on any setup failure) puts both back and restores
  domain `00`. Kernel 7.0.0-43-generic only. No other script or step may use this exception.
- A2 exception (realnet only, approved by Sam on 2026-12-09): `src/runner/realnet_run.py` captures on
  `wlp1s0` read-only (`tcpdump -p`, filtered to port 443 of the A2 targets' addresses) and runs clients
  in the host namespace. Each client gets a private mount namespace with an empty run-local gai.conf
  bind-mounted over `/etc/gai.conf`; the host file is never edited. It changes no route, address, qdisc,
  firewall rule or interface setting. No other script or step may use this exception.
- A2 data are labelled "Real network, uncontrolled". They stay in `data/realnet/` with session prefix
  `realnet-`, are never certified, and are excluded from every lab summary and from every total,
  Step 7 included. Raw pcaps are never committed and are deleted with `realnet_run.py purge` after parsing.

## Gotchas
- The dev shell sources ROS (`/opt/ros/jazzy/setup.bash`), which sets `PYTHONPATH` and `LD_LIBRARY_PATH`. Never let them reach tests, clients or lab services.
- Run tests with `scripts/test.sh`, never bare `pytest` (ROS pytest plugins fail to import and abort the run).
- Start every subprocess (curl, Chromium/Playwright, DNS server, nginx, tcpdump) with `env=child_env()` from `src/runner/child_env.py`, and record what was stripped in the run record.
- Never run the orchestrator with `sudo -E`; it would pass the ROS variables through.
- Host `/etc/gai.conf` prefers IPv4. The lab uses its own default `gai.conf` via `/etc/netns/hl-client/` only; never edit the host file.
- Apply netem only on the server-side link ends (egress, plus an ifb for ingress). netem on the
  client's egress acts before tcpdump's tap, so the client capture would miss dropped SYNs and
  timestamp delayed ones late.
- Keep the static `nud permanent` neighbour entries. Without them, a 100% loss blackhole turns into
  ARP/ND failure and "host unreachable" errors instead of a silent drop.
- tcpdump must use `--immediate-mode`. Without it, a capture shorter than about 1 s can be written
  empty ("0 packets captured, N received by filter"). The orchestrator stops on an incomplete capture.
- `tcpdump -i any` (SLL2) stores interface numbers, not names, so the run record keeps the
  hl-client interface map. Don't trust interface names shown when reading the pcap on the host.
- Test fixture pcaps live only in `src/tests/fixtures/` (small, lab-only traffic). `captures/` and
  `data/generated/` are gitignored and are never committed.
- HTTPS runs (`--scheme https`) need `src/lab/tls.sh setup` first, run as the user and never with
  sudo (it refuses root, so the keys and Chromium's NSS store stay the user's). Keys live only in
  `data/generated/tls/`. Chromium trusts the lab CA through `HOME=data/generated/tls/chromium-home`
  for the browser process only. Never use `--ignore-certificate-errors`, `ignoreHTTPSErrors` or
  `curl -k`. Plain-HTTP records stay schema 0.5; HTTPS records are 0.6.
- wifi-hwsim lab variant (`setup.sh --link wifi`): radios are created by name over netlink inside
  hl-server (`src/lab/hwsim_radio.py`), never with `modprobe mac80211_hwsim radios=N` (those appear in
  the host namespace, where NetworkManager takes them). Teardown deletes radios by name before the
  namespaces; never rely on namespace deletion to remove a radio. `/sys/class/ieee80211` is
  namespace-tagged: read a lab phy's sysfs through `ip netns exec` (the host's /sys never lists it).
  Never end a pipeline with `grep -q` under `pipefail` (SIGPIPE makes it fail; use `grep ... >/dev/null`).
  The module is loaded with `radios=0`. Address phys only by their `hl-phy*` names, never by index.
  rfkill is global: NetworkManager sees the lab radios' rfkill switches (it manages no lab interface),
  and Wi-Fi off or airplane mode on the host blocks them. Never toggle either while the wifi lab is up;
  every run checks both radios are unblocked. Read a lab radio's rfkill state from
  `/sys/class/ieee80211/<phy>/rfkillN` in its namespace: the `rfkill` CLI in the host namespace cannot
  name it. `make demo` stops only its own run's client processes, never hostapd, wpa_supplicant, nginx
  or the DNS server (`scripts/demo_procs.sh`). Decode lab pcaps per interface with
  `src/lab/sll2_table.py` (it names interfaces from the namespace's ifmap).
  Never set a `country_code` or 802.11d in hostapd: the regulatory domain is global and would change
  the host's own Wi-Fi. wpa_supplicant runs without `-u` (no D-Bus). Per-family netem on the shared
  link lives in `src/lab/family_netem.sh`; the client interface keeps its default qdisc.
- `gh pr edit` fails on this repo (classic Projects deprecation error). Edit PR bodies with
  `gh api -X PATCH repos/aiori-hackathon/A3-PS028-TC278/pulls/<n> -F body=@file`.

## Finals work rules (from 5 Dec 2026; every session follows these)

### Datasets
- The frozen core dataset (`docs/dataset.md`, 14 sessions, 280 runs) and every existing manifest
  under `docs/datasets/` stay untouched. Summaries of existing datasets stay byte-identical.
- New work goes in as a new dataset with its own manifest, `docs/datasets/<name>.md`
  (format in `docs/datasets/README.md`).
- Required PS-028 scenarios (C0, S1–S6) keep at least 20 reps per client. Extension sweeps may use
  fewer only if their manifest says so.
- No raw pcaps of personal or real-network traffic are committed.

### Evidence and claims
- Packet-level claims only. Use exactly four evidence tags, with the same wording everywhere
  (as in `dashboard.TAG_LABEL`; the minus is U+2212):
  `Packet-level (pcap)`, `Client log`, `Derived (pcap − lab RTT)`, `Interpretation`.
- Real-network or real-Wi-Fi data gets its own label and is never certified like lab data.
- Never state what a client implements, decides or intends. Where prior work makes such a claim,
  attribute it to its authors.
- Do not redefine existing metrics: TCP setup time, inter-family attempt delay, scenario penalty,
  oracle, cost of racing, time to secure connection (docs/run_record_schema.md, 0.6).
  New metrics get new names.

### Wording traps
- The jitter model was committed together with its results. It was not "predicted before the data".
- The he sweep "tracks" timeout plus handshake (0.69–1.99 ms late). Never say it "equals" it.
- "Within 0.9 ms of zero" holds for the latency-sweep campaign only.
- Our measured inter-family attempt delays (200.956 ms for curl, 301.067 ms for Chromium) match the values they published first.
  ("They" is Sattler et al. These are attempt delays, not crossovers: the crossover T adds the IPv4
  handshake, so T never matches 200/300 ms.)
- The kernel's connect give-up (~131 s with `tcp_syn_retries=6`, `tcp_syn_linear_timeouts=4`) is
  documented, not measured.

### TODO
- Step 7: restore the deck test to derive the total from all certified manifests (it was pinned to
  the five original datasets in PR #36). Step 7 also updates the README, deck and web totals once,
  after wifi-sim, to count all certified datasets.
- Step 8 audit: also run `env -u PYTHONPATH -u LD_LIBRARY_PATH .venv/bin/python
  src/analysis/adaptive_timeout.py --check`. It re-scores every policy and both bootstraps from the
  he-sweep runs and must report `docs/figures/adaptive_timeout_data.json` up to date. It takes about
  15 minutes on 16 cores, so it is not one of the routine checks below (its unit tests, ~1 s, are in
  `scripts/test.sh`). Run it in the background, never during a lab campaign.

### Git and lab process
- Commit before any lab run, so no record is `-dirty`. Push the branch and merge with merge commits,
  not squash.
- Claude never runs sudo. Give Sam the commands to run.
- The lab is exclusive: one measurement session at a time. Never edit a checkout while a campaign
  runs from it.
- Before finishing any step, all of these must pass: `scripts/test.sh`,
  `.venv/bin/python src/analysis/figures.py --check`,
  `.venv/bin/python src/analysis/export_web.py --check` and `scripts/test.sh src/tests/test_deck.py`
  (run the Python ones with `env -u PYTHONPATH -u LD_LIBRARY_PATH`).
