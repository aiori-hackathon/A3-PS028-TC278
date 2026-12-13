# Step 7 checklist: what the deck, report, README and web page must catch up with

The staleness report of 2026-12-13, saved as it was made. Line numbers are those of commit `8f32ed9`.
Nothing listed here has been fixed yet. Only the notes marked **[Decided 2026-12-13]** were added
afterwards.

**[Decided 2026-12-13] Both totals are reported:** certified, 2,248 runs in 11 datasets, and core,
1,328 runs in the five original datasets. Real-network and real-radio datasets are never certified and
never counted. The table is in
[`datasets/README.md`](datasets/README.md#certified-and-core-totals).

**[Done 2026-12-14, Step 7b]** Every deck item below is fixed: the deck was rebuilt (20 talk slides, 11 backup
slides), gives both totals and covers the results it did not mention. Deck line numbers below are the old ones.

**[Done 2026-12-13, Step 7a]** Every `docs/report.md` item below is fixed, and the report now covers the
results it did not mention. The README and web items are still open.

## Staleness report

The core results table in the report matches a fresh recomputation. The figures and web `--check` runs and the deck, figure and web tests also pass, run in a scratch copy. I did not run the full test suite, or check the quoted Sattler values against the paper.

**Contradicted by the source**

| Where | Text | Source |
|---|---|---|
| `README.md:432` | "One host, one kernel" for all 1,328 runs | Two kernels: core on 7.0.0-38, the other four on 7.0.0-43 (run records) |
| `deck/build_deck.js:507`, `:522` | "one lab, one host, one kernel" | Same |
| `README.md:237` | "Two real records" in `examples/` | Three; `README.md:395` says three |
| `docs/report.md:5` | Every number is from the 280-run dataset, except section 4 | L10 (`:342-343`) uses variant-control |
| `docs/report.md:343` | Core S4–S6 penalties 0.001–0.115 ms, racing costs −0.30 to −0.48 ms | curl only; Chromium's S6 penalty is 1.182 ms, its costs −0.99 to +0.17 ms |
| `web/index.html:1142` | `./scripts/setup.sh`, `verify.sh`, `teardown.sh` | They are in `src/lab/` |
| `web/index.html:1539` | "Both clients wait for the slow AAAA answer" | Report 2.5: captures show when packets were sent, not why |
| `web/index.html:1537` | "before the fallback timer fires", untagged | Report 2.3 labels this Interpretation |

**Overtaken by newer work**

| Where | Text | Now |
|---|---|---|
| `README.md:423` | "All traffic is plain HTTP" | True of the counted five only; https-core and the QUIC datasets exist |
| `docs/report.md:314` | "TLS and QUIC were not measured" | Same |
| `deck/build_deck.js:509`, `:522` | "plain HTTP: no TLS, QUIC or SVCB" | Same |
| `deck/build_deck.js:518`, `:523` | TLS and QUIC as future work | Both measured; SVCB is not |
| `deck/build_deck.js:515`, `:523` | Repeat on a second kernel | Partly done (veth-control-43); a second host is not |
| `README.md:216`, `:392` | Schema "current: v0.5", "v0.1-0.5" | Up to 0.10 |
| `README.md:390`, `:393` | Four extension datasets; three findings topics | 13 manifests; 11 findings files |
| `README.md:477`, `docs/report.md:496` | HEv3 draft "current revision is -05" (checked 24 Nov) | -06, 27 Nov (`adaptive_timeout.md:380`) |
| `docs/report.md:479`, `web/index.html:1312`, deck notes `:497` | Whether Chromium's HEv3 behaviour is on by default is open | `quic.md` records it as off by default; tested on and off, over QUIC only |
| `docs/report.md:110` | "All 166 Chromium NetLogs on the lab machine" | Many more now |
| `deck/build_deck.js:229`, `:238` | 709 tests (dated on the slide, undated in the notes) | pytest collects 1,504 |

The "five certified datasets" and "four more" wording depends on your decision: `README.md:9`, `:78`, `:444`; deck `:229`, `:238`; web `:1197`, `:1201`.

**[Decided 2026-12-13]** All seven of these follow the decision above:

| Where | Text now | Follows the decision |
|---|---|---|
| `README.md:9` | "1,328 runs in five certified datasets" | yes: give both totals |
| `README.md:78` | "Four more certified datasets" | yes: four more core datasets |
| `README.md:444` | "the four extension datasets" | yes: four more core datasets |
| `deck/build_deck.js:229` | "1,328 runs, all certified", "5 certified datasets" | yes: give both totals |
| `deck/build_deck.js:238` | "1,328 runs in total across five certified datasets" | yes: give both totals |
| `web/index.html:1197` | "Four extension datasets" | yes: four more core datasets |
| `web/index.html:1201` | "Five certified datasets" | yes: the five core datasets |

**Results not mentioned yet**

| Result | Deck | Report | README | Web |
|---|---|---|---|---|
| A2 realnet | slide 15 | no | no | no |
| Real Wi-Fi v1 pilot (no campaign followed) | no | no | no | no |
| Real Wi-Fi v2 (480 runs, 20 of 24 predictions held) | no | no | no | no |
| https-core, wifi-sim, QUIC, adaptive timeout | no | no | no | no |

"Probably a quirk of the flag" appears nowhere: not in the repo, the built slides or the notes.
