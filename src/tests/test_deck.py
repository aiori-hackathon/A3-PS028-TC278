"""The presentation deck (deck/): figures exist, numbers match their source docs, the committed .pptx matches both."""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

import pytest

from analysis import quic_vs_tcp as qt
from analysis import summarise as sm

REAL_RADIO_DATASETS = sm.REAL_RADIO_DATASETS + sm.REAL_RADIO_V2_DATASETS

REPO = Path(__file__).resolve().parents[2]
DECK = REPO / "deck"
BUILD = DECK / "build_deck.js"
NUMBERS = DECK / "deck_numbers.json"
PPTX = DECK / "HappyLab_PS028_TC278.pptx"
PDF = DECK / "HappyLab_PS028_TC278.pdf"


def _numbers() -> dict[str, dict]:
    return {k: v for k, v in json.loads(NUMBERS.read_text(encoding="utf-8")).items() if not k.startswith("_")}


def _figure_paths() -> list[str]:
    block = re.search(r"const FIGURES = \{(.*?)\};", BUILD.read_text(encoding="utf-8"), re.S).group(1)
    return sorted(set(re.findall(r'"(docs/figures/[\w./-]+\.png)"', block)))


def test_every_figure_the_deck_references_exists():
    paths = _figure_paths()
    assert paths, "build_deck.js names no figures"
    missing = [p for p in paths if not (REPO / p).is_file()]
    assert not missing, f"figures referenced by the deck but missing from docs/figures/: {missing}"


def test_every_deck_number_appears_verbatim_in_its_source():
    for key, v in _numbers().items():
        src = REPO / v["src"]
        assert src.is_file(), f"{key}: source {v['src']} does not exist"
        assert v["text"] in src.read_text(encoding="utf-8"), f"{key}: {v['text']!r} not found in {v['src']}"


def test_every_number_key_used_by_the_deck_is_defined():
    used = set(re.findall(r"""\bn\("(\w+)"\)|\bg\("(\w+)"\)""", BUILD.read_text(encoding="utf-8")))
    used = {a or b for a, b in used}
    assert used, "build_deck.js reads no numbers"
    assert used <= set(_numbers()), f"undefined keys: {sorted(used - set(_numbers()))}"


def test_T_is_never_rounded_to_one_decimal():
    text = BUILD.read_text(encoding="utf-8")
    for bad in ("222.0 ", "222.0)", "322.5"):
        assert bad not in text, f"T must be given to two decimals with its campaign, found {bad!r}"


# --- run totals: certified and core ----------------------------------------------------------
# Both come from the table in docs/datasets/README.md (decided 2026-12-13), each row checked against its manifest
# and, where the run records are present, against the project's own certification checks.

DATASETS_README = sm.DATASETS_DIR / "README.md"
CORE_FIVE = {"core", "variant-control", "jitter-loss", "latency-sweep", "he-sweep"}
QUIC = set(qt.QUIC_DATASETS.values())
_ROW = re.compile(r"^\| `([a-z0-9_-]+)` \| ([\d,]+) \| (yes|no) \| (yes|no) \| (.+?) \|$")


def _dataset_table(text: str) -> dict[str, dict]:
    section = text.split("## Certified and core totals\n", 1)[1].split("\n## ", 1)[0]
    body = [ln for ln in section.splitlines() if ln.startswith("|")][2:]   # less the header and its rule
    rows = {}
    for ln in body:
        m = _ROW.match(ln)
        assert m, f"cannot read dataset row: {ln}"
        name, runs, cert, core, label = m.groups()
        assert name not in rows, f"{name} is listed twice"
        rows[name] = {"runs": int(runs.replace(",", "")), "certified": cert == "yes", "core": core == "yes", "label": label}
    return rows


def _manifests() -> dict[str, Path]:
    return {"core": sm.DATASET_DOC, **{p.stem: p for p in sm.DATASETS_DIR.glob("*.md") if p.name != "README.md"}}


def _never_certified(name: str, manifest: Path | None) -> bool:
    """Real-network and real-radio data, by name or by what the manifest's own header says."""
    if name.startswith(("realnet", "wifi-real")) or name in REAL_RADIO_DATASETS:
        return True
    header = sm._front_matter(manifest, manifest.read_text(encoding="utf-8"))[0] if manifest else None
    return bool(header) and (header.get("certified") is False or str(header.get("link", "")).startswith("wifi-real"))


def _table_problems(rows: dict[str, dict], manifests: dict[str, Path]) -> list[str]:
    out = [f"{n}: has a manifest but no row in the table" for n in sorted(manifests.keys() - rows.keys())]
    for n, r in rows.items():
        never = _never_certified(n, manifests.get(n))
        if never and (r["certified"] or r["core"]):
            out.append(f"{n}: real-network or real-radio data is never certified and never counted")
        if not never and n in manifests and not r["certified"]:
            out.append(f"{n}: has a lab manifest but is marked not certified")
        if n not in manifests and (r["certified"] or r["core"] or r["runs"]):
            out.append(f"{n}: has no manifest, so it can have no runs and count nowhere")
        if r["core"] != (n in CORE_FIVE):
            out.append(f"{n}: core means the five original datasets only")
    return out


def _totals(rows: dict[str, dict], manifests: dict[str, Path]) -> dict[str, tuple[int, int]]:
    """{"certified": (runs, datasets), "core": (runs, datasets)}; refuses a table with any problem."""
    problems = _table_problems(rows, manifests)
    assert not problems, "; ".join(problems)
    return {k: (sum(r["runs"] for r in rows.values() if r[k]), sum(r[k] for r in rows.values()))
            for k in ("certified", "core")}


def _declared_runs(name: str) -> int:
    """The runs a certified dataset's manifest declares, read with the loader that certifies it."""
    if name in QUIC:
        m = qt.load_manifest(name)
        return len(m["cells"]) * m["reps"]
    m = sm.load_dataset(name)
    if not m.shape.adaptive:
        return len(m.sessions) * m.shape.reps
    notes = re.findall(r"^\| \d+ \|.*\| (\d+) runs, ", m.path.read_text(encoding="utf-8"), re.MULTILINE)
    assert len(notes) == len(m.sessions), f"{name}: a session row does not give its run count"
    return sum(map(int, notes))


def _certified_runs(name: str) -> int:
    """The runs that pass the project's certification checks; the loaders refuse the dataset otherwise."""
    if name in QUIC:
        return sum(len(recs) for recs in qt.certified_records(qt.load_manifest(name)).values())
    m = sm.load_dataset(name)
    s = m.shape
    return len(sm.load_runs(m.sessions, expected=s.reps, adaptive=s.adaptive, scheme=s.scheme, link=s.link))


def _rows() -> dict[str, dict]:
    return _dataset_table(DATASETS_README.read_text(encoding="utf-8"))


CERTIFIED = sorted(n for n, r in _rows().items() if r["certified"])
HAS_RECORDS = sm.RUNS_DIR.is_dir() and any(sm.RUNS_DIR.glob("20261026T*_C0_*.json"))


def test_every_manifest_is_in_the_dataset_table():
    assert not _table_problems(_rows(), _manifests())


def test_both_run_totals_come_from_the_dataset_table():
    totals = _totals(_rows(), _manifests())
    stated = DATASETS_README.read_text(encoding="utf-8")
    for key, (runs, datasets) in totals.items():
        assert f"**{key.capitalize()}: {runs:,} runs in {datasets} datasets.**" in stated, f"{key}: {runs:,} in {datasets}"
    # The deck gives the core total only until Step 7.
    assert f'"{totals["core"][0]:,}"' in BUILD.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", CERTIFIED)
def test_table_run_count_matches_the_manifest(name):
    assert _rows()[name]["runs"] == _declared_runs(name)


@pytest.mark.skipif(not HAS_RECORDS, reason="run records are not on this machine (data/generated/ is not committed)")
@pytest.mark.parametrize("name", CERTIFIED)
def test_certified_dataset_passes_the_certification_checks(name):
    assert _rows()[name]["runs"] == _certified_runs(name)


@pytest.mark.parametrize("flag", ["certified", "core"])
@pytest.mark.parametrize("name", ["realnet", *REAL_RADIO_DATASETS])
def test_a_never_certified_dataset_cannot_be_counted(name, flag):
    rows = _rows()
    assert not rows[name]["certified"] and not rows[name]["core"]
    rows[name][flag] = True
    with pytest.raises(AssertionError, match=f"{name}: real-network or real-radio data is never certified"):
        _totals(rows, _manifests())


@pytest.mark.parametrize("header", ["link: wifi-real-v2", "certified: false"])
def test_a_renamed_never_certified_dataset_cannot_be_counted(tmp_path, header):
    doc = tmp_path / "new-data.md"
    doc.write_text(f"---\n{header}\n---\n# New\n", encoding="utf-8")
    rows = _rows() | {"new-data": {"runs": 10, "certified": True, "core": False, "label": "x"}}
    with pytest.raises(AssertionError, match="new-data: real-network or real-radio data"):
        _totals(rows, _manifests() | {"new-data": doc})


def test_a_manifest_missing_from_the_table_fails():
    rows = _rows()
    del rows["quic"]
    with pytest.raises(AssertionError, match="quic: has a manifest but no row"):
        _totals(rows, _manifests())


def test_a_later_dataset_cannot_join_the_core_total():
    rows = _rows()
    rows["https-core"]["core"] = True
    with pytest.raises(AssertionError, match="https-core: core means the five original datasets only"):
        _totals(rows, _manifests())


def test_real_radio_datasets_are_never_in_the_deck_total():
    text = BUILD.read_text(encoding="utf-8")
    assert not any(name in text for name in REAL_RADIO_DATASETS)


def _pptx_text() -> str:
    with zipfile.ZipFile(PPTX) as z:
        return "\n".join(z.read(n).decode("utf-8") for n in z.namelist()
                         if re.match(r"ppt/(slides|notesSlides)/\w+\.xml$", n))


@pytest.mark.skipif(not PPTX.exists(), reason="deck not built (cd deck && npm ci && node build_deck.js)")
def test_committed_pptx_carries_the_current_numbers():
    text = _pptx_text().replace("&amp;", "&")
    for key, v in _numbers().items():
        token = re.search(r"[−+]?\d[\d,.]*", v["text"])
        if token and f'"{key}"' in BUILD.read_text(encoding="utf-8"):
            assert token.group(0) in text, f"{key}: {token.group(0)} is not in the committed .pptx; rebuild the deck"


@pytest.mark.skipif(not PPTX.exists(), reason="deck not built (cd deck && npm ci && node build_deck.js)")
def test_committed_pptx_embeds_the_exported_figures_unchanged():
    with zipfile.ZipFile(PPTX) as z:
        media = {hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.startswith("ppt/media/")}
    for p in _figure_paths():
        digest = hashlib.sha256((REPO / p).read_bytes()).hexdigest()
        assert digest in media, f"{p} differs from the image in the .pptx; rebuild the deck"


@pytest.mark.skipif(not PPTX.exists(), reason="deck not built")
def test_every_slide_has_speaker_notes_with_a_time_budget():
    with zipfile.ZipFile(PPTX) as z:
        slides = [n for n in z.namelist() if re.match(r"ppt/slides/slide\d+\.xml$", n)]
        notes = [z.read(n).decode("utf-8") for n in z.namelist() if re.match(r"ppt/notesSlides/notesSlide\d+\.xml$", n)]
    total = int(re.search(r"const TOTAL = (\d+);", BUILD.read_text(encoding="utf-8")).group(1))
    assert len(notes) == len(slides) == total == 17   # 15 talk slides (15: real network) + References + Thank You
    assert all("TIME: " in x and "NUMBER NOT TO FORGET" in x for x in notes)


def test_pdf_is_committed_next_to_the_pptx():
    if PPTX.exists():
        assert PDF.exists(), "export the deck to PDF too (see deck/README.md)"


def _demo_slide_source() -> str:
    text = BUILD.read_text(encoding="utf-8")
    return text[text.index("// 6. Demo"):text.index("// 7. ")]


def test_demo_slide_notes_drive_the_demo_with_make_demo():
    block = _demo_slide_source()
    notes = block[block.index("notes(s,"):]
    assert "make demo" in notes and "make demo SCENARIO=" in notes and "make demo-check" in notes
    for old in ("verify.sh up", "orchestrate.py", "summarise_session.py", "tcpdump -n -tt -r"):
        assert old not in notes, f"slide 6 notes still spell out {old}; make demo replaces it"
    assert "sudo src/lab/setup.sh" in notes and "sudo src/lab/teardown.sh" in notes   # before and after the talk
    assert "examples/" in notes   # the stated fallback


def test_demo_slide_beats_fill_its_three_minutes_forty():
    block = _demo_slide_source()
    assert 'notes(s, "3m40s (20s slide + 3m20s terminal)", "3:40-7:20"' in block
    beats = [int(x) for x in re.findall(r'^\s*\["(\d+)s", "', block, re.MULTILINE)]
    assert sum(beats) == 220, beats


@pytest.mark.skipif(not PPTX.exists(), reason="deck not built")
def test_committed_pptx_carries_the_make_demo_notes():
    text = _pptx_text()
    assert "make demo SCENARIO=S4 CLIENT=chromium" in text and "summarise_session.py" not in text


def test_clock_times_run_on_without_gaps():
    clocks = re.findall(r'^notes\(s, "[^"]*", "(\d+):(\d\d)-(\d+):(\d\d)"', BUILD.read_text(encoding="utf-8"), re.MULTILINE)
    spans = [(int(a) * 60 + int(b), int(c) * 60 + int(d)) for a, b, c, d in clocks]
    assert len(spans) == 17 and spans[0][0] == 0
    for (_, end), (start, _) in zip(spans, spans[1:]):
        assert start == end, f"clock gap or overlap at {start // 60}:{start % 60:02d}"


def test_test_count_on_slide_3_matches_its_notes():
    text = BUILD.read_text(encoding="utf-8")
    block = text[text.index("// 3. "):text.index("// 4. ")]
    count = re.search(r'\["(\d[\d,]*)", "tests, ', block).group(1)
    assert f"and {count} automated tests" in block, "slide 3 shows one test count and its notes say another"


def test_prior_work_citation_number_matches_the_references_slide():
    text = BUILD.read_text(encoding="utf-8")
    refs = re.findall(r'^  "(.+)",$', text[text.index("const refs = ["):text.index("];", text.index("const refs = ["))],
                      re.MULTILINE)
    k = next(i for i, r in enumerate(refs, 1) if r.startswith("P. Sattler"))
    block = text[text.index("// 13. "):text.index("// 14. ")]
    assert f"Published CAD [{k}]" in block and f'"[{k}] P. Sattler' in block


@pytest.mark.skipif(not PPTX.exists(), reason="deck not built")
def test_title_slide_logo_is_the_templates_file_unchanged():
    logo = DECK / "assets" / "aiori_logo.png"
    with zipfile.ZipFile(PPTX) as z:
        media = {hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.startswith("ppt/media/")}
    assert hashlib.sha256(logo.read_bytes()).hexdigest() in media
    assert "Proposed-structure-hackathon.pdf" in (DECK / "assets" / "README.md").read_text(encoding="utf-8")


def test_slide_figures_are_placed_at_the_size_they_were_drawn_for():
    # slide_figures.py draws each chart at its size on the slide (1 px = 1 pt), so its type sizes are the
    # sizes the audience sees. That only holds while the deck places each figure at exactly that size.
    from analysis.slide_figures import SIZES
    text = BUILD.read_text(encoding="utf-8")
    keys = dict(re.findall(r'(\w+): "docs/figures/slides/(\w+)\.png"', re.search(r"const FIGURES = \{(.*?)\};", text, re.S).group(1)))
    placed = {k: (float(w), float(h)) for k, w, h in re.findall(r"(\w+): \[([\d.]+), ([\d.]+)\]",
                                                                re.search(r"const FIG_SIZE = \{(.*?)\};", text).group(1))}
    assert keys and set(keys) == set(placed)
    for k, name in keys.items():
        assert placed[k] == SIZES[name], f"{name}: placed at {placed[k]} in, drawn for {SIZES[name]} in"
