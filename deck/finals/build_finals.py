"""Build the AIORI-3 finals pitch deck (5-minute slot) from the official template.

Fills the template's own four slides: no slide is added, removed or reordered, and the section titles, the
logo, the footer and the slide numbers are the template's. The body placeholders of slides 2-4 are replaced
by native, editable shapes: a headline, number tiles and diagrams. Nothing is a screenshot.

Shape names say what a shape is, and src/tests/test_finals_deck.py checks each kind:
    HL text ...  a text line outside diagrams and tiles: at least 24 pt, at most 3 per slide
    HL note ...  small grey label text (evidence tags, data labels): at least 14 pt
    HL num ...   a big number: 48-60 pt (its unit may be 24 pt)
    HL diag ...  diagram or tile text: at least 14 pt
    HL axis ...  axis tick labels: at least 14 pt, not measurements
    HL box ...   shapes with no text

Every number printed in an HL shape (axis ticks aside) is in SHOWN, which names its key in
deck/deck_numbers.json and how it is derived from that key's text. The test checks both.

Run from the repository root with the build's own venv (see deck/finals/README.md):
    env -u PYTHONPATH -u LD_LIBRARY_PATH deck/finals/.venv/bin/python deck/finals/build_finals.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "deck/template/AIORI3_Finals_PPT_Template.pptx"
OUT = REPO / "deck/finals/HappyLab_AIORI3_Finals.pptx"
NUMBERS = json.loads((REPO / "deck/deck_numbers.json").read_text(encoding="utf-8"))

# Spoken time per slide, in seconds: 4 min 45 s in a 5-minute slot.
BUDGET = {1: 15, 2: 45, 3: 150, 4: 75}
PITCH_S = 285
assert sum(BUDGET.values()) == PITCH_S

TEAM = "Team NetDefenders – A3-PS028-TC278 – Sam Rajeev, Pranav Murali"
PROJECT = "HappyLab: Happy Eyeballs IPv4/IPv6 Fallback Measurement"   # notes only
MENTOR = "Mentor: Dr. Monika Puttaramaiah"   # as on the regionals deck (deck/HappyLab_PS028_TC278.pdf, slide 1)

# Palette from the AIORI logo, plus greys. Colour carries meaning only.
NAVY = RGBColor(0x05, 0x22, 0x7A)      # headings, numbers, neutral structure
SAFFRON = RGBColor(0xDE, 0x7A, 0x00)   # impairment (netem), "next"
GREEN = RGBColor(0x00, 0x75, 0x3B)     # the winning handshake, done
RED = RGBColor(0xC6, 0x28, 0x28)       # a dropped packet
INK = RGBColor(0x1B, 0x1F, 0x2A)
GREY = RGBColor(0x5A, 0x62, 0x75)
LIGHT = RGBColor(0xEE, 0xF1, 0xF6)     # tile fill
RULE = RGBColor(0xC9, 0xCF, 0xDB)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

# Areas the template keeps for itself, in inches (left, top, right, bottom). Nothing may touch them.
LOGO = (11.92, 0.28, 12.93, 1.28)
FOOTER = (5.13, 6.77, 13.30, 7.52)
SLIDE_NO = (9.21, 5.22, 9.50, 5.51)
SLIDE_W = 13.333

# Each number shown -> (deck_numbers.json key(s), rule). Rules, checked by the test:
#   exact: the shown text appears in the key's text
#   round: the shown integer is the rounded value (or midpoint of a range) in the key's text; with several
#          keys, the rounded mean of their values
SHOWN = {
    "201": ("curl_ifd_S1", "round"),
    "301": ("chr_ifd_S1", "round"),
    "222": ("curl_S1", "round"),
    "~201": ("curl_cost_v4", "round"),
    "~301": ("chr_cost_v4", "round"),
    "322": ("chr_S1", "round"),
    "~20": (["curl_C0", "chr_C0"], "round"),
    "2,248": ("cert_runs", "exact"),
    "14": ("hh_same", "exact"),
    "100": ("rn_v6_won", "exact"),
}
# Numbers that are names or the time origin, not measurements.
NOT_MEASURED = {"0", "2025", "802.11", "1.3"}   # 0 ms is the time origin


def n(key: str) -> str:
    return NUMBERS[key]["text"]


# --- shape helpers --------------------------------------------------------------------------------------

ADDED: list[tuple[int, str, tuple[float, float, float, float]]] = []


def _check(slide_no: int, name: str, x: float, y: float, w: float, h: float) -> None:
    box = (x, y, x + w, y + h)
    if box[0] < 0 or box[1] < 0 or box[2] > SLIDE_W or box[3] > 7.5:
        raise SystemExit(f"slide {slide_no}: {name} {box} leaves the slide")
    for area, (l, t, r, b) in {"logo": LOGO, "footer": FOOTER, "slide number": SLIDE_NO}.items():
        if box[0] < r and box[2] > l and box[1] < b and box[3] > t:
            raise SystemExit(f"slide {slide_no}: {name} {box} overlaps the {area}")
    ADDED.append((slide_no, name, box))


def _plain(shape) -> None:
    """No theme style: no shadow, no gradient, no effects."""
    style = shape._element.find(qn("p:style"))
    if style is not None:
        shape._element.remove(style)


def box(slide, k, name, x, y, w, h, fill=None, line=None, line_w=1.0, shape=MSO_SHAPE.RECTANGLE, dash=False):
    _check(k, name, x, y, w, h)
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    _plain(s)
    s.name = name
    if fill is None:
        s.fill.background()
    else:
        s.fill.solid()
        s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(line_w)
        if dash:
            s.line.dash_style = 4  # MSO_LINE_DASH_STYLE.DASH
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = 0.08
    return s


def text(slide, k, name, x, y, w, h, paras, size, colour=INK, bold=False, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, fill=None, line=None, space=0):
    """paras: list of paragraphs; each a string or a list of (text, {size, colour, bold}) runs."""
    s = box(slide, k, name, x, y, w, h, fill=fill, line=line)
    tf = s.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    tf.vertical_anchor = anchor
    for side in ("margin_left", "margin_right"):
        setattr(tf, side, Inches(0.06))
    tf.margin_top = tf.margin_bottom = Inches(0.03)
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        if i and space:
            p.space_before = Pt(space)
        runs = [(para, {})] if isinstance(para, str) else para
        for t, o in runs:
            r = p.add_run()
            r.text = t
            r.font.size = Pt(o.get("size", size))
            r.font.bold = o.get("bold", bold)
            r.font.color.rgb = o.get("colour", colour)
    return s


def line(slide, k, name, x1, y1, x2, y2, colour=GREY, width=2.0, dash=False, arrow=False):
    _check(k, name, min(x1, x2), min(y1, y2), abs(x2 - x1) or 0.01, abs(y2 - y1) or 0.01)
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    _plain(c)
    c.name = name
    c.line.color.rgb = colour
    c.line.width = Pt(width)
    if dash:
        c.line.dash_style = 3  # MSO_LINE_DASH_STYLE.ROUND_DOT
    if arrow:
        ln = c.line._get_or_add_ln()
        ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"}))
    return c


def headline(slide, k, words):
    text(slide, k, "HL text headline", 1.02 - 0.06, 1.50, 11.0, 0.55, [words], 28, NAVY, bold=True)


def tag(slide, k, name, x, y, w, words):
    """An evidence tag or a data label: outlined, never filled."""
    text(slide, k, name, x, y, w, 0.36, [words], 14, INK, bold=True, align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE, line=INK)


def _drop_body(slide) -> None:
    for ph in list(slide.placeholders):
        if ph.placeholder_format.idx == 1:
            ph._element.getparent().remove(ph._element)


# --- layout: one left margin for every slide ------------------------------------------------------------

L = 1.02           # the template title's text edge (placeholder 0.92 + its 0.10 inset); every slide aligns here
R = SLIDE_W - L     # right edge, symmetric
INSET = 0.06        # our text boxes' inset, so their text starts at L too


# --- slide 1: title -------------------------------------------------------------------------------------

def slide1(prs) -> None:
    import copy
    s = prs.slides[0]
    title = s.shapes.title.text_frame
    p_team = title.paragraphs[1]
    for r in p_team.runs[1:]:
        r._r.getparent().remove(r._r)
    p_team.runs[0].text = TEAM
    p_team.runs[0].font.size = Pt(22)
    p_team.runs[0].font.bold = False
    p_mentor = copy.deepcopy(p_team._p)
    p_team._p.addnext(p_mentor)
    title.paragraphs[2].runs[0].text = MENTOR
    # One empty line between "AIORI Standards Hackathon" and the team line, at the team line's size.
    p_gap = copy.deepcopy(p_team._p)
    p_team._p.addprevious(p_gap)
    title.paragraphs[1].runs[0].text = ""
    # The title grows upwards from its bottom edge, so the gap would push it into the logo: move the title
    # block down 0.25 in instead (its bottom stays above the subtitle's top, 4.68 in).
    s.shapes.title.top = s.shapes.title.top + Inches(0.25)


# --- slide 2: the problem -------------------------------------------------------------------------------

def slide2(prs) -> None:
    k, s = 2, prs.slides[1]
    _drop_body(s)
    headline(s, k, "When IPv6 fails silently, users just wait.")

    x0, x1, t1 = L + 1.25, R - 0.2, 400.0        # 0 ms at x0, 400 ms at x1
    X = lambda ms: x0 + (x1 - x0) * ms / t1
    rows = {"v6": 2.85, "curl": 3.65, "chr": 4.40}
    for key, y in rows.items():
        text(s, k, f"HL diag row {key}", L - INSET, y - 0.22, 1.15, 0.44, ["IPv6" if key == "v6" else "IPv4"],
             20, INK, bold=True, anchor=MSO_ANCHOR.MIDDLE)
    y = rows["v6"]
    line(s, k, "HL box lane v6", x0, y, x1, y, RULE, 1.0)
    box(s, k, "HL box drop", X(0) - 0.17, y - 0.17, 0.34, 0.34, fill=RED, shape=MSO_SHAPE.MATH_MULTIPLY)
    text(s, k, "HL diag drop", X(0) + 0.25, y - 0.45, 4.0, 0.38, [[("SYN at 0 ms, no reply", {"bold": True})]],
         18, RED)
    for key, who, syn, done in (("curl", "curl", 200.956, 222.221), ("chr", "Chromium", 301.067, 322.392)):
        y = rows[key]
        line(s, k, f"HL box wait {key}", X(0), y, X(syn), y, GREY, 2.5, dash=True)
        box(s, k, f"HL box win {key}", X(syn), y - 0.11, X(done) - X(syn), 0.22, fill=GREEN)
        text(s, k, f"HL diag {key}", X(0) - INSET, y - 0.47, 7.0, 0.38,
             [[(f"{who}: IPv4 at {round(syn)} ms, ", {}),
               (f"connected {round(done)} ms", {"bold": True, "colour": GREEN})]], 18, INK)
    ya = 4.85
    line(s, k, "HL box axis", x0, ya, x1, ya, GREY, 1.0)
    for ms in (0, 200, 400):
        line(s, k, f"HL box tick {ms}", X(ms), ya, X(ms), ya + 0.07, GREY, 1.0)
        al = PP_ALIGN.LEFT if ms == 0 else PP_ALIGN.RIGHT if ms == 400 else PP_ALIGN.CENTER
        xl = X(ms) - (INSET if ms == 0 else 0.9 - INSET if ms == 400 else 0.45)
        text(s, k, f"HL axis {ms}", xl, ya + 0.06, 0.9, 0.3, [f"{ms} ms"], 14, GREY, align=al)
    text(s, k, "HL note tag", x0 - INSET, ya + 0.36, 3.0, 0.3, ["Packet-level (pcap)"], 14, GREY)

    text(s, k, "HL text ps028", L - INSET, 5.85, R - L + 2 * INSET, 0.45,
         ["PS-028: measure two real clients, from packets, without guessing their internals."], 24, INK)
    text(s, k, "HL text question", L - INSET, 6.28, R - L + 2 * INSET, 0.45,
         ["Our question: what does racing cost, measured from the packets?"], 24, NAVY, bold=True)


# --- slide 3: what we built and found -------------------------------------------------------------------

def slide3(prs) -> None:
    k, s = 3, prs.slides[2]
    _drop_body(s)
    headline(s, k, "Measured, not assumed: 2,248 certified runs.")
    tiles = [("222 / 322", " ms", "setup when IPv6 silently fails (normally ~20 ms)"),
             ("14 / 14", "", "HTTPS cells, same winner as HTTP"),
             ("100 / 100", "", "real-network runs, IPv6 won")]
    gap = 0.3
    w, y, h = (R - L - 2 * gap) / 3, 2.2, 1.7
    for i, (num, unit, cap) in enumerate(tiles):
        x = L + i * (w + gap)
        box(s, k, f"HL box tile {i}", x, y, w, h, fill=LIGHT)
        runs = [(num, {"size": 48, "bold": True, "colour": NAVY})]
        if unit:
            runs.append((unit, {"size": 28, "bold": True, "colour": NAVY}))
        text(s, k, f"HL num tile {i}", x + 0.15 - INSET, y + 0.18, w - 0.3 + 2 * INSET, 0.85, [runs], 48, NAVY)
        text(s, k, f"HL diag tile {i}", x + 0.15 - INSET, y + 1.02, w - 0.3 + 2 * INSET, 0.62, [cap], 16, INK)
    text(s, k, "HL text jury", L - INSET, 4.2, R - L + 2 * INSET, 0.5,
         [[("Jury asks, done:   ", {"bold": True, "colour": NAVY}),
           ("✓", {"colour": GREEN, "bold": True}), (" Wi-Fi (simulated + real)     ", {}),
           ("✓", {"colour": GREEN, "bold": True}), (" TLS     ", {}),
           ("✓", {"colour": GREEN, "bold": True}), (" QUIC", {})]], 24, INK)
    text(s, k, "HL text cost", L - INSET, 5.02, 7.6, 0.5,
         [[("Cost of racing: ", {"bold": True, "colour": NAVY}), ("~201 / ~301 ms", {"bold": True, "colour": NAVY}),
           (" lost per connection", {})]], 24, INK)
    text(s, k, "HL note labels", L - INSET, 5.9, R - L + 2 * INSET, 0.62,
         ["Pairs are curl / Chromium. Packet-level (pcap) unless marked. Cost of racing: Derived (pcap − lab RTT). 100 / 100: Real network, "
          "uncontrolled. Real Wi-Fi: Real 802.11 radios, not certified. QUIC forced by a test flag. Our delays "
          "match Sattler et al. (IMC 2025)."],
         14, GREY)


# --- slide 4: what next ---------------------------------------------------------------------------------

def slide4(prs) -> None:
    k, s = 4, prs.slides[3]
    _drop_body(s)
    headline(s, k, "From a lab result to the Internet.")
    steps = [("Now ✓", GREEN, ["2,248 certified runs", "Wi-Fi · TLS · QUIC · real network",
                               "Probe: one JSON record per run"]),
             ("Next", SAFFRON, ["QUIC as browsers find it", "More hosts, live adaptive timeout",
                                "Multi-address names, delayed A"]),
             ("Out there", NAVY, ["AIORI anchors, real Indian paths", "IETF HAPPY working group",
                                  "Chromium issue filed (QUIC, S1)"])]
    gap = 0.3
    w, y, h = (R - L - 2 * gap) / 3, 2.4, 1.85
    for i, (head, colour, items) in enumerate(steps):
        x = L + i * (w + gap)
        box(s, k, f"HL box step {i}", x, y, w, h, fill=None, line=colour, line_w=2.25)
        text(s, k, f"HL diag step {i}", x + 0.12 - INSET, y + 0.15, w - 0.24 + 2 * INSET, h - 0.3,
             [[(head, {"size": 26, "bold": True, "colour": colour})], *items], 16, INK, space=6)
        if i < 2:
            line(s, k, f"HL box arrow {i}", x + w + 0.05, y + h / 2, x + w + gap - 0.05, y + h / 2, GREY, 2.5,
                 arrow=True)
    text(s, k, "HL text close", L - INSET, 5.9, R - L + 2 * INSET, 0.62,
         ["Happy Eyeballs hides the failure. We measure its cost."], 32, NAVY, bold=True)


# --- speaker notes: what to say, then what moved off the slides -----------------------------------------

SCRIPT = {
    1: "We are Team NetDefenders: Sam Rajeev and Pranav Murali. "
       "When IPv6 silently breaks, each new connection in our lab waits about 200 to 300 milliseconds longer. "
       "No error appears. We measured exactly how much.",
    2: "This is one connection with the IPv6 path blackholed, as the packet capture records it. "
       "At zero milliseconds the client sends an IPv6 SYN. No reply comes back, and nothing on screen says "
       "anything is wrong. "
       "Curl's first IPv4 SYN leaves at 201 milliseconds; Chromium's at 301. Chromium's capture also shows a "
       "second IPv6 SYN at about 251 milliseconds, again with no reply. "
       "The IPv4 handshake completes at 222 milliseconds for curl and 322 for Chromium. Those are medians "
       "of 20 runs each. "
       "PS-028 asked us to measure two real clients exactly like this: from the packets, without guessing "
       "at their internals. So our question: what does racing cost, measured from the packets?",
    3: "So we built a lab that measures it. "
       "Two network namespaces on one host: a client with curl and Chromium, and a server with nginx and our "
       "own DNS. Every impairment is applied on the server side, so the capture on the client sees every "
       "SYN as it was sent. "
       "Every timing here comes from those captures, and every run is certified: verified before and after, "
       "its capture hashed, and listed in a dataset manifest. That is 2,248 certified runs in 11 datasets. "
       "First tile. With IPv6 silently broken, setup takes 222 milliseconds for curl and 322 for Chromium, "
       "against about 20 on a healthy path. "
       "Subtract the ping time of the path that won, and you get the cost of racing: about 201 milliseconds "
       "for curl and 301 for Chromium. That is the time lost to the race itself. "
       "Second tile. Over HTTPS the winning family was the same as over plain HTTP in all 14 cells. "
       "Third tile, labelled real network, uncontrolled: one session on a home network, outside the lab. "
       "In all 100 client runs the first SYN was IPv6 and IPv6 won. These runs are not certified and not "
       "counted. "
       "The jury asked for three things. Wi-Fi: over simulated 802.11 and over two real radios, the "
       "attempt delays stayed at about 201 and 301 milliseconds. The real-radio data carry their own label "
       "and are not certified. TLS: the same winner in 14 of 14 cells. QUIC, forced by a test flag: every "
       "one of 200 runs made one attempt, to one address, in one family. "
       "Our attempt delays, 200.956 milliseconds for curl and 301.067 for Chromium, match the values "
       "Sattler and colleagues published first at IMC 2025. We confirm them. "
       "And we wrote our expectations down before the runs. Where they missed, we say so: Chromium's HTTPS "
       "timing fell outside our window in all 7 cells, and 4 of our 24 real-radio predictions failed. "
       "Those misses are in the report.",
    4: "Where next. "
       "Now: the lab, simulated and real Wi-Fi, HTTPS, QUIC forced by a test flag, and one real-network "
       "session. Done, and in the report. "
       "Next: QUIC found the way browsers find it, through DNS records, with TCP still available. A second "
       "host and more kernels. And an adaptive connection timeout run live. Offline, on 240 recorded runs, "
       "a timeout that learns from history kept more connections on IPv6, but it was not faster than a "
       "fixed 100 millisecond wait. That is an offline result, and we want to see it on a real client. "
       "Out there: AIORI measurement anchors on real Indian paths. Our probe already writes one JSON record "
       "per run, ready to ingest. And our results go to the IETF HAPPY working group: the post is drafted, "
       "to go out during the last call of the Happy Eyeballs version 3 draft, which ends on 23 December. "
       "And we have already filed one question with Chromium, about the forced-QUIC result. "
       "Happy Eyeballs hides the failure. We measure its cost. Thank you.",
}

# What came off each slide in the decluttering, kept here for questions (not timed, not read out).
MOVED = {
    1: [f"Hook (said, no longer on the slide): When IPv6 silently breaks, each new connection in our lab waits "
        f"~200–300 ms longer (cost of racing {n('curl_cost_v4')} curl, {n('chr_cost_v4')} Chromium). No error "
        "appears. We measured exactly how much.",
        f"Project title (no longer on the slide): {PROJECT}."],
    2: [f"Chromium's second IPv6 SYN, same address, new source port: median {n('chr_2nd_v6_S1')} ms after the "
        "first (S1), no reply. Packet-level (pcap).",
        f"Exact medians, S1: attempt delay {n('curl_ifd_S1')} / {n('chr_ifd_S1')} ms; TCP setup {n('curl_S1')} / "
        f"{n('chr_S1')} ms (curl / Chromium)."],
    3: [f"Cost of racing, exact (Derived (pcap − lab RTT)): {n('curl_cost_v4')} (curl) and {n('chr_cost_v4')} "
        "(Chromium), cell medians where IPv4 won in the latency sweep.",
        "Lab: hl-client (curl, Chromium, the capture) and hl-server (nginx, DNS, netem + ifb), joined by one IPv6 "
        "and one IPv4 link. All impairment is server-side, so the client capture sees every SYN as sent.",
        f"Healthy setup (C0): {n('curl_C0')} / {n('chr_C0')} ms. HTTPS: winning family {n('hh_same')}.",
        f"Wi-Fi: simulated 802.11, {n('ws_zero')}. Real 802.11 radios: {n('wr_winners')}; attempt delays curl "
        f"{n('wr_d1')}. Not certified, not counted.",
        f"QUIC forced by a test flag: {n('q_one')} attempt, to one address. S1: {n('q_fail')}.",
        f"Real network, uncontrolled: {n('rn_v6_won')} and IPv6 completed the winning handshake. One session, "
        "not certified, not counted.",
        f"Sattler et al.: our inter-family attempt delays ({n('curl_ifd_S1')} ms curl, {n('chr_ifd_S1')} ms "
        "Chromium) match the values they published first."],
    4: ["Now, in full: lab (2,248 certified runs in 11 datasets), simulated + real Wi-Fi, HTTPS (TLS 1.3), QUIC "
        "forced by a test flag, one real-network session.",
        f"Adaptive timeout, offline over {n('at_runs')}: history-based policies cut mean TCP setup by "
        f"{n('at_gain')}; none beats fixed 100 ms on mean time. History buys IPv6 share, not speed "
        "(Interpretation).",
        f"HAPPY list post: drafted, to go out in the HEv3 -06 last call, which {n('happy_wglc')}. The probe "
        "writes one JSON record per run (happylab-probe/1)."],
}


def notes_text(k: int) -> str:
    start = sum(BUDGET[i] for i in range(1, k))
    end = start + BUDGET[k]
    head = (f"Time: {BUDGET[k]} s (clock {start // 60}:{start % 60:02d}–{end // 60}:{end % 60:02d} "
            f"of {PITCH_S // 60}:{PITCH_S % 60:02d}).")
    moved = "\n".join(f"- {m}" for m in MOVED[k])
    return f"{head}\n\nSay:\n{SCRIPT[k]}\n\nMoved off the slide (for questions, not read out):\n{moved}"


def build() -> Path:
    prs = Presentation(TEMPLATE)
    slide1(prs)
    slide2(prs)
    slide3(prs)
    slide4(prs)
    for k in (1, 2, 3, 4):
        prs.slides[k - 1].notes_slide.notes_text_frame.text = notes_text(k)
    prs.save(OUT)
    return OUT


if __name__ == "__main__":
    print(f"wrote {build().relative_to(REPO)}")
    words = {k: len(re.findall(r"\S+", v)) for k, v in SCRIPT.items()}
    print("script words / s:", {k: f"{words[k]} / {BUDGET[k]} = {words[k] / BUDGET[k]:.2f}" for k in words})
    sys.exit(0)
