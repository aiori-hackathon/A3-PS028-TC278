# Presentation deck

`HappyLab_PS028_TC278.pptx` and the same deck as `HappyLab_PS028_TC278.pdf`. Present from the
PDF on an unfamiliar laptop: PowerPoint substitutes fonts between machines, and a PDF cannot be
changed that way. The speaker notes, with a time budget for each slide, are in the .pptx only.

**20 talk slides, 14 min 30 s** in a 15 min slot, including the 3 min 40 s demo, then **11 backup slides**
(B1–B11) after "Thank you". The backups are untimed and for questions only.

| # | Slide | Time (s) | Ends |
|---|---|---|---|
| 1 | Title | 15 | 0:15 |
| 2 | The problem | 30 | 0:45 |
| 3 | What PS-028 asked for, and what we built | 35 | 1:20 |
| 4 | What the jury asked, what we did | 40 | 2:00 |
| 5 | Architecture | 40 | 2:40 |
| 6 | Why the numbers can be trusted | 30 | 3:10 |
| 7 | Live demo | 220 | 6:50 |
| 8 | Core results | 40 | 7:30 |
| 9 | The cost of racing | 45 | 8:15 |
| 10 | How slow can IPv6 get? | 35 | 8:50 |
| 11 | HTTPS | 40 | 9:30 |
| 12 | Simulated 802.11 | 25 | 9:55 |
| 13 | Real 802.11 radios | 60 | 10:55 |
| 14 | QUIC forced by a test flag | 55 | 11:50 |
| 15 | Real network, uncontrolled | 25 | 12:15 |
| 16 | Adaptive timeout | 45 | 13:00 |
| 17 | Integration | 25 | 13:25 |
| 18 | Upstream | 35 | 14:00 |
| 19 | Limitations and next | 25 | 14:25 |
| 20 | Thank you | 5 | 14:30 |

**If the demo overruns:** skip slide 12 (25 s), then slide 10 (35 s).

Backup: B1 references, B2 prior work, B3 curl's timeout, B4 jitter, B5 SYN timer, B6 real radios (all 24
predictions), B7 real radios (near-ties), B8 HTTPS detail, B9 QUIC detail, B10 adaptive timeout (all families),
B11 datasets. The notes of slide 20 say which backup answers which question, and the notes of each talk slide name
its own backup.

**Labels.** Slides 12, 13, 14 and 15 keep their labels ("Simulated 802.11", "Real 802.11 radios", "QUIC forced by a
test flag", "Real network, uncontrolled"). Real-radio and real-network data are in neither run total.

**Slide 18** links the filed Chromium issue (596546635) and says "drafted" for the HAPPY list post. Change the second,
and the notes, when it is posted.

## Design

The style follows our project proposal, `A3-PS028-HappyLab-Project-Proposal.pdf` at the repository root.
- **Page and colours.** A white 13.33 × 7.5 in page with ink text (`#1B1F2A`) and grey secondary text
  (`#5A6275`). Slide titles are bold, top left, in the proposal's blue (`#1226C8`). Panels are light blue
  (`#EEF1FF`) with bold blue panel titles, and lists use blue filled circles.
- **Type sizes.** Titles 32 pt, panel titles 18 pt bold, body 20 pt, secondary text 16 pt, figure captions
  13 pt, header and footer 11 pt.
- **Header and footer.** A small centred header reads "AIORI 3" and the section name. A small grey footer
  carries the team code, the date and "n / 20", or "Backup B1" to "Backup B11".
- **Title, references (B1) and closing slides.** These are laid out like the proposal's title, bibliography and
  closing pages. The title and closing slides carry the AIORI logo and the race illustration.
- **Logo.** `assets/aiori_logo.png` is the organisers' own image, taken out unchanged (see
  `assets/README.md`).
- **Typeface.** Calibri, as in the proposal.

## Figures

The deck uses seven slide figures in `docs/figures/slides/`. Three are slide versions of report figures, written by
`src/analysis/slide_figures.py` and described below. The other four are written by the analysis script of their own
dataset: `slide_https_vs_http` (slide 11, `https_vs_http.py`), `slide_wifi_vs_veth` (12, `wifi_vs_veth.py`),
`slide_quic_vs_tcp` (14, `quic_vs_tcp.py`) and `slide_adaptive_timeout` (16, `adaptive_timeout.py`).
- **Separate from the report.** The report figures in `docs/figures/` are not used here and are not changed.
- **Same data.** The slide figures read the same `docs/figures/figures_data.json` that
  `figures.py --check` verifies against the datasets.
- **Drawn for the slide.** Each figure is drawn at the size it is placed on the slide, so the type in a
  chart is the size the audience sees: 14 pt ticks and 15 pt axis titles.
- **Simplified.**
  - Slide 9 (`slide8_…`) is one panel: setup against the oracle for both clients.
  - Slide 10 (`slide9_…`) keeps both rows: the sweep points, the flip bracket, T, and the jitter cells as small unlabelled
    diamonds. It has no model curves and no σ labels.
  - B3 (`slide10_…`) shows all eight residuals as dots inside two labelled bands, as measured.
  - Lines are labelled directly, with no legend boxes.

```
.venv/bin/python src/analysis/slide_figures.py     # rewrites docs/figures/slides/
```

## Rebuild

```
cd deck
npm ci                                  # pptxgenjs, pinned in package-lock.json
node build_deck.js                      # writes HappyLab_PS028_TC278.pptx
soffice --headless --convert-to pdf HappyLab_PS028_TC278.pptx
```

`soffice` is LibreOffice (`sudo apt install libreoffice-impress`).
- **Typeface.** The .pptx names Calibri, which ships with Office. LibreOffice renders it with Carlito,
  Calibri's metric twin (`sudo apt install fonts-crosextra-carlito`). Carlito has the same character widths,
  so the line breaks match, and the PDF embeds it.
- **Check before presenting.** Run `pdffonts HappyLab_PS028_TC278.pdf`. All text should be Carlito. The
  only other fonts are OpenSymbol (list bullets), DejaVu Sans Bold (the ✓ ticks on slide 3, a glyph
  Carlito lacks) and Liberation Mono (the JSON excerpt on slide 17, Courier New in the .pptx). Noto Sans or any other text font means Carlito was missing when the PDF was exported.

## Where the content comes from

- **Numbers:** every measured number on a slide is read from `deck_numbers.json`. Each entry names
  the doc it comes from (`docs/report.md` or a findings doc) and the exact text it quotes.
- **Figures:** the slide versions in `docs/figures/slides/` (see Figures above), embedded as exported.
- **Checks:** `src/tests/test_deck.py`, run by `scripts/test.sh`, fails in any of these cases:
  - a figure the deck names is missing from `docs/figures/slides/`;
  - a slide figure is placed at a size other than the one it was drawn for;
  - a number's text no longer appears in its source doc;
  - the committed .pptx lacks a number or an unchanged figure;
  - T appears rounded to one decimal;
  - a slide lacks speaker notes with a time budget;
  - the slide clock has a gap or overlap, does not end at 14:30, or differs from a slide's beats;
  - a backup slide is missing from the map in slide 20's notes;
  - a dataset label is missing from its slide;
  - slide 3's test count differs from its notes;
  - the prior-work citation number (B2) differs from the References slide (B1);
  - the title-slide logo differs from the organisers' file;
  - the PDF is missing.
- **Totals:** "2,248 certified runs in 11 datasets, including 1,328 in the five original datasets" is checked against the
  table in `docs/datasets/README.md`, which B11 shows. The test count on slide 3 is the `scripts/test.sh` count on
  the date the slide gives.

## Live demo (slide 7)

1. **At the venue:** run `make demo-check`. It is a read-only pre-flight covering kernel modules, namespaces,
   sudo, curl 8.5.0, the Chromium build and disk space.
2. **Before the talk:** build the lab with `sudo src/lab/setup.sh`.
3. **On stage:** run `make demo`. It verifies the lab, runs curl once in S1, re-reads the capture against the
   record, opens the connection race timeline and prints the numbers in large type, all in under a minute of
   machine time. The lab stays up, so `make demo SCENARIO=S4 CLIENT=chromium` can follow if a judge asks.
4. **If anything fails live,** `make demo` prints FAIL and puts the lab back to a verified baseline. Use the
   committed runs in `examples/` instead.
5. **Afterwards:** run `sudo src/lab/teardown.sh`.

A live run is a demonstration only and joins no dataset. It is written to `data/demo/` (gitignored) under a
`demo-` session ID that no manifest can list. `make demo-isolation-check` checks that two demo runs leave
every summary byte-identical.
