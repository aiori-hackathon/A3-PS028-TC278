# AIORI-3 finals pitch deck

`HappyLab_AIORI3_Finals.pptx` and `.pdf`: a 5-minute pitch (4 min 45 s spoken) in the four slides of the
official AIORI-3 template (`deck/template/AIORI3_Finals_PPT_Template.pptx`), filled by `build_finals.py`.
No slide is added, removed or reordered; the section titles, the logo, the footer and the slide numbers are
the template's. The title slide carries only template text, plus the team line and the mentor line.

Slides 2-4 replace the body placeholder with native, editable shapes, at most three elements each: a
headline, one visual (a race timeline, three number tiles, a three-step roadmap) and one line. Everything
shares one left margin, the template title's text edge. No screenshots, gradients or shadows. What was cut
from the slides is kept in each slide's notes, under "Moved off the slide".
Colours come from the AIORI logo (navy, saffron, green) plus greys, with red only for a dropped packet.

Shape names say what a shape is (`HL text`, `HL num`, `HL diag`, `HL note`, `HL axis`, `HL box`), and
`src/tests/test_finals_deck.py` checks each kind: text lines at least 24 pt and at most 3 per slide, big
numbers 48-60 pt, diagram and note text at least 14 pt, one left margin, nothing on the logo or the
footer, and nothing within 0.3 in of the slide-number box.
Every number shown is traced: `SHOWN` maps it to a key in `deck/deck_numbers.json` and a derivation rule,
and the test checks both. The speaker notes are a word-for-word script, 15 / 45 / 150 / 75 s.

## Build

```sh
cd deck/finals && env -u PYTHONPATH -u LD_LIBRARY_PATH python3 -m venv .venv \
  && .venv/bin/pip install -r requirements.txt && cd ../..
env -u PYTHONPATH -u LD_LIBRARY_PATH deck/finals/.venv/bin/python deck/finals/build_finals.py
soffice -env:UserInstallation=file:///tmp/hl-lo-profile --headless \
  --convert-to 'pdf:impress_pdf_Export:{"EmbedStandardFonts":{"type":"boolean","value":"true"}}' \
  --outdir deck/finals deck/finals/HappyLab_AIORI3_Finals.pptx
```

Fonts: Carlito (Calibri's metric match) and Poppins (the footer) must be installed. The separate LibreOffice
profile matters: a LibreOffice window already open from before a font was installed keeps its old font list,
and a plain `soffice --headless` hands the job to it. Calibri Light (the titles) has no metric match on Linux,
so the PDF shows Noto Sans there; PowerPoint shows Calibri Light.
