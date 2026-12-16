"""Checks for the AIORI-3 finals pitch deck (deck/finals/), built from the official template.

The deck is built by deck/finals/build_finals.py with its own venv (python-pptx), so these tests read the
committed .pptx as a zip and the build script as source, without importing either. Shape names say what a
shape is (see the build script's docstring); the size and tracing rules are checked per kind.
"""
from __future__ import annotations

import ast
import json
import re
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FIN = REPO / "deck/finals"
BUILD = FIN / "build_finals.py"
PPTX = FIN / "HappyLab_AIORI3_Finals.pptx"
TEMPLATE = REPO / "deck/template/AIORI3_Finals_PPT_Template.pptx"
NUMBERS = json.loads((REPO / "deck/deck_numbers.json").read_text(encoding="utf-8"))
EMU = 914400


def _const(name: str):
    tree = ast.parse(BUILD.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not defined in {BUILD.name}")


def _slides(path: Path) -> list[str]:
    with zipfile.ZipFile(path) as z:
        names = sorted((n for n in z.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)),
                       key=lambda n: int(re.search(r"\d+", n).group()))
        return [z.read(n).decode("utf-8") for n in names]


def _shapes(xml: str) -> list[tuple[str, str]]:
    """(name, xml) of every top-level sp, pic and connector."""
    out = []
    for m in re.finditer(r"<p:(sp|pic|cxnSp)>.*?</p:\1>", xml, re.S):
        name = re.search(r'<p:cNvPr id="\d+" name="([^"]*)"', m.group(0)).group(1)
        out.append((name, m.group(0).replace("&#xA;", "&#10;")))   # same character, re-serialised
    return out


def _named(xml: str, name: str) -> str:
    hits = [x for n, x in _shapes(xml) if n == name]
    assert len(hits) == 1, f"{name!r}: {len(hits)} shapes"
    return hits[0]


def _box(x: str) -> tuple[float, float, float, float]:
    off = re.search(r'<a:off x="(-?\d+)" y="(-?\d+)"/><a:ext cx="(\d+)" cy="(\d+)"/>', x)
    l, t, w, h = (int(v) / EMU for v in off.groups())
    return l, t, l + w, t + h


def _sizes(x: str) -> list[int]:
    return [int(s) / 100 for s in re.findall(r'<a:rPr[^>]*\bsz="(\d+)"', x)]


def _text(x: str) -> str:
    paras = re.findall(r"<a:p>.*?</a:p>", x, re.S) or [x]
    return " ".join("".join(re.findall(r"<a:t>(.*?)</a:t>", p)) for p in paras).replace("&amp;", "&")


def _ours(k: int) -> list[tuple[str, str]]:
    return [(n, x) for n, x in _shapes(_slides(PPTX)[k - 1]) if n.startswith("HL ")]


def test_outputs_are_committed():
    assert PPTX.is_file() and PPTX.with_suffix(".pdf").is_file()


def test_the_templates_four_slides_in_order_with_their_titles():
    got, tpl = _slides(PPTX), _slides(TEMPLATE)
    assert len(got) == len(tpl) == 4
    for k in (2, 3, 4):
        assert _named(got[k - 1], "Title 1") == _named(tpl[k - 1], "Title 1")


@pytest.mark.parametrize("k", [2, 3, 4])
def test_logo_footer_and_slide_number_are_the_templates_unchanged(k):
    got, tpl = _slides(PPTX)[k - 1], _slides(TEMPLATE)[k - 1]
    for name, x in _shapes(tpl):
        if name.startswith(("Picture", "TextBox", "Slide Number")):
            assert _named(got, name) == x, f"slide {k}: {name} changed"


def test_title_slide_keeps_the_template_text():
    got, tpl = _slides(PPTX)[0], _slides(TEMPLATE)[0]
    assert _named(got, "Subtitle 2") == _named(tpl, "Subtitle 2")
    assert not _ours(1), "the title slide carries only template text"
    assert _named(got, "Picture 2") == _named(tpl, "Picture 2")
    title = _text(_named(got, "Title 1"))
    assert title.startswith("AIORI Standards Hackathon")
    assert _const("TEAM") in title and "<Team" not in title
    assert _const("MENTOR") in title and "HappyLab" not in title


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_nothing_of_ours_touches_the_logo_footer_or_slide_number(k):
    keep = [_const("LOGO"), _const("FOOTER"), _const("SLIDE_NO")]
    for name, x in _ours(k):
        l, t, r, b = _box(x)
        assert l >= 0 and t >= 0 and r <= 13.334 and b <= 7.5, name
        for kl, kt, kr, kb in keep:
            assert not (l < kr and r > kl and t < kb and b > kt), f"slide {k}: {name} overlaps a kept area"
        sl, st, sr, sb = _const("SLIDE_NO")
        m = 0.3   # nothing even near the slide-number box
        assert not (l < sr + m and r > sl - m and t < sb + m and b > st - m), f"slide {k}: {name} near slide number"


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_text_sizes(k):
    for name, x in _ours(k):
        sizes = _sizes(x)
        if name.startswith("HL text"):
            assert sizes and min(sizes) >= 24, name
        elif name.startswith("HL num"):
            assert 48 <= max(sizes) <= 60 and min(sizes) >= 24, name
        elif name.startswith(("HL diag", "HL axis", "HL note")):
            assert sizes and min(sizes) >= 14, name
        else:
            assert name.startswith("HL box") and not _text(x), name


@pytest.mark.parametrize("k", [2, 3, 4])
def test_one_shared_left_margin(k):
    edges = {round(_box(x)[0] + (0.06 if n.startswith(("HL text", "HL note")) else 0), 2)
             for n, x in _ours(k) if n.startswith(("HL text", "HL note"))}
    assert edges <= {_const("L"), round(_const("L") + 1.25, 2)}, edges


def test_moved_content_is_kept_in_the_notes():
    with zipfile.ZipFile(PPTX) as z:
        notes = " ".join(z.read(n).decode("utf-8") for n in z.namelist()
                         if re.fullmatch(r"ppt/notesSlides/notesSlide\d+\.xml", n))
    for must in ("Hook (said", "Chromium's second IPv6 SYN", "Cost of racing", "Lab: hl-client",
                 "Real 802.11 radios", "QUIC forced by a test flag", "Now, in full"):
        assert must in notes, must


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_at_most_three_text_lines_outside_diagrams_and_tiles(k):
    lines = sum(len(re.findall(r"<a:p>", x)) for n, x in _ours(k) if n.startswith("HL text"))
    assert lines <= 3


@pytest.mark.parametrize("k", [2, 3, 4])
def test_each_content_slide_has_one_headline_and_no_screenshot(k):
    assert sum(n == "HL text headline" for n, _ in _ours(k)) == 1
    assert _slides(PPTX)[k - 1].count("<p:pic>") == _slides(TEMPLATE)[k - 1].count("<p:pic>")


def test_no_shadows_or_gradients():
    for xml in _slides(PPTX):
        for n, x in _shapes(xml):
            if n.startswith("HL "):
                assert "<p:style>" not in x and "gradFill" not in x and "outerShdw" not in x, n


TOKEN = re.compile(r"(?<![\w.\-/~])~?\d[\d,]*(?:\.\d+)?(?:–\d+)?(?![\w.])|(?<=/)~?\d[\d,]*(?![\w.])")


def test_every_number_shown_is_traced():
    shown, not_measured = _const("SHOWN"), _const("NOT_MEASURED")
    found = set()
    for k in (1, 2, 3, 4):
        for name, x in _ours(k):
            if name.startswith("HL axis"):
                continue
            for tok in TOKEN.findall(_text(x)):
                found.add(tok)
                assert tok in shown or tok in not_measured, f"slide {k} {name}: {tok!r} not traced in SHOWN"
    assert found


def _mid(text: str) -> float:
    vals = [float(v.replace(",", "")) for v in re.findall(r"\d[\d,]*(?:\.\d+)?", text)]
    return sum(vals) / len(vals)


@pytest.mark.parametrize("shown", list(_const("SHOWN")))
def test_shown_number_derives_from_its_source(shown):
    keys, rule = _const("SHOWN")[shown]
    keys = keys if isinstance(keys, list) else [keys]
    for key in keys:
        v = NUMBERS[key]
        assert v["text"] in (REPO / v["src"]).read_text(encoding="utf-8"), key
    texts = [NUMBERS[k]["text"] for k in keys]
    if rule == "exact":
        assert shown in texts[0]
    elif rule == "round":
        assert round(sum(_mid(t) for t in texts) / len(texts)) == int(shown.lstrip("~"))
    else:
        raise AssertionError(f"unknown rule {rule}")


def test_notes_are_scripts_timed_to_four_forty_five():
    budget, pitch = _const("BUDGET"), _const("PITCH_S")
    assert budget == {1: 15, 2: 45, 3: 150, 4: 75} and sum(budget.values()) == pitch == 285
    with zipfile.ZipFile(PPTX) as z:
        notes = {int(re.search(r"\d+", n).group()): z.read(n).decode("utf-8")
                 for n in z.namelist() if re.fullmatch(r"ppt/notesSlides/notesSlide\d+\.xml", n)}
    assert len(notes) == 4
    for x in notes.values():
        k = int(re.search(r"Time: (\d+) s", x).group(1))
        said = " ".join(re.findall(r"<a:t>(.*?)</a:t>", x)).split("Say:", 1)[1].split("Moved off the slide", 1)[0]
        words = len(re.findall(r"\S+", said))
        assert 1.8 <= words / k <= 2.6, f"{words} words in {k} s"


def test_wording_limits():
    slides = " ".join(_text(x) for xml in _slides(PPTX) for n, x in _shapes(xml) if n.startswith("HL "))
    script = " ".join(_const("SCRIPT").values())
    both = (slides + " " + script).lower()
    assert "forced by a test flag" in slides and "forced by a test flag" in script
    assert "Real 802.11 radios" in slides and "Real network, uncontrolled" in slides
    assert "match Sattler" in slides and "match the values" in script
    for bad in ("equals", "pre-registered", "predicted before", "implements", "decides", "intends",
                "we discovered", "novel", "first to", "never lies"):
        assert bad not in both, bad
