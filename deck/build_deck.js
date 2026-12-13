// HappyLab presentation deck (AIORI-3 PS-028, team NetDefenders, A3-PS028-TC278).
//
//   cd deck && npm ci && node build_deck.js       # writes HappyLab_PS028_TC278.pptx
//
// Every measured number comes from deck_numbers.json (each one is checked verbatim against its
// source doc by src/tests/test_deck.py). The charts are the slide versions in docs/figures/slides/
// (src/analysis/slide_figures.py): simpler drawings of the same figures_data.json as the report figures,
// which stay unchanged in docs/figures/. The test also fails if a figure named in FIGURES is missing.

const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const REPO = path.resolve(__dirname, "..");
const N = Object.fromEntries(
  Object.entries(require("./deck_numbers.json"))
    .filter(([k]) => !k.startsWith("_"))
    .map(([k, v]) => [k, v.text]));
const n = (k) => { if (!(k in N)) throw new Error(`deck_numbers.json has no ${k}`); return N[k]; };
// One part of a quoted text, or the cells of a quoted table row: still the source's own characters.
const pick = (k, re) => { const m = n(k).match(re); if (!m) throw new Error(`${k}: no ${re} in ${n(k)}`); return m[1] ?? m[0]; };
const row = (k) => n(k).split("|").slice(1, -1).map((c) => c.trim().replace(/\*\*/g, ""));

// The dataset table (docs/datasets/README.md), which the run totals are derived from: slide 4 and B11.
const ds = fs.readFileSync(path.join(REPO, "docs/datasets/README.md"), "utf8").split("## Certified and core totals")[1].split("\n## ")[0]
  .split("\n").filter((l) => l.startsWith("| `")).map((l) => l.split("|").slice(1, -1).map((c) => c.trim().replace(/`/g, "")));
const runsOf = (name) => { const r = ds.find((x) => x[0] === name); if (!r) throw new Error(`no dataset ${name}`); return r[1]; };

// Figures used by the deck. src/tests/test_deck.py reads this list.
const FIGURES = {
  oracle: "docs/figures/slides/slide8_setup_vs_oracle.png",
  budget: "docs/figures/slides/slide9_latency_budget.png",
  he: "docs/figures/slides/slide10_he_linearity.png",
  https: "docs/figures/slides/slide_https_vs_http.png",
  wifi: "docs/figures/slides/slide_wifi_vs_veth.png",
  quic: "docs/figures/slides/slide_quic_vs_tcp.png",
  adaptive: "docs/figures/slides/slide_adaptive_timeout.png",
};
// Placed size in inches; slide_figures.py renders each figure at exactly this size (its SIZES), so
// the type in a chart is the size the audience sees.
const FIG_SIZE = { oracle: [6.4, 5.3], budget: [9.4, 5.3], he: [9.4, 5.3], https: [9.4, 5.3], wifi: [9.4, 5.3], quic: [9.4, 5.3], adaptive: [9.4, 5.3] };
const fig = (k) => path.join(REPO, FIGURES[k]);

// ---- theme ---------------------------------------------------------------------------------
// The style of the project proposal (A3-PS028-HappyLab-Project-Proposal.pdf, repository root): white
// pages, a bold blue title at top left, light blue panels with bold blue panel titles, blue numbered
// circles, a small centred "AIORI 3  <section>" header and a small footer with "n / total".
// Colours are the proposal's own.
const BLUE = "1226C8";     // titles, panel titles, header, numbered circles, table headers
const INK = "1B1F2A";      // body text
const MUTED = "5A6275";    // secondary text and footer (6:1 on white)
const PANEL = "EEF1FF";    // panel fill
const ORANGE = "E8710A";   // the one highlighted stat, as in the proposal (large bold text only)
const GREEN = "138808";    // the race illustration: the connection that wins
const RED = "B3261E";      // the race illustration: the attempt that gets no answer
const LINE = "5A6275";     // borders and diagram lines
const CURL = "1F66B8";     // matches the figures' curl blue (always with a circle)
const CHR = "B4461C";      // darker than the figures' orange so text passes contrast (always with a triangle)
// Calibri, as in the proposal; ships with Office. The PDF is exported with Carlito, Calibri's metric
// twin, embedded (same widths, so the same line breaks). Present from the PDF.
const FONT = "Calibri";
// Type sizes in points: title, subtitle and panel titles, body, secondary, captions, header and footer.
const PT = { title: 32, sub: 18, body: 20, second: 16, caption: 13, chrome: 11 };
const TALK = 20;           // talk slides; their footer reads "n / 20"
const BACKUP = 11;         // backup slides after "Thank you"; their footer reads "Backup B1" and so on
const DATE = "17 December 2026";
const Y0 = 1.5;            // top of the content area, below the title

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5 in, the proposal's page size
pres.title = "HappyLab: Happy Eyeballs IPv4/IPv6 fallback measurement (PS-028)";
pres.author = "Team NetDefenders";
pres.theme = { headFontFace: FONT, bodyFontFace: FONT };
const W = 13.333;

// One layout per section: the header names the section, so it lives on the layout.
// (Layout text objects take plain strings only, not styled runs.)
const chrome = (section) => [
  { text: { text: `AIORI 3     ${section}`,
            options: { x: 0, y: 0.16, w: W, h: 0.26, fontFace: FONT, fontSize: PT.chrome, bold: true, color: BLUE,
                       align: "center", margin: 0 } } },
  { text: { text: `Team NetDefenders  •  A3-PS028-TC278  •  ${DATE}`,
            options: { x: 0.6, y: 7.05, w: 8, h: 0.26, fontFace: FONT, fontSize: PT.chrome, color: MUTED, margin: 0 } } },
];
const LAYOUTS = {};
for (const section of ["Problem", "Approach", "Architecture", "Implementation", "Impact", "Backup"]) {
  LAYOUTS[section] = `CONTENT ${section}`;
  pres.defineSlideMaster({ title: LAYOUTS[section], background: { color: "FFFFFF" }, objects: chrome(section), placeholders: [] });
}
pres.defineSlideMaster({ title: "TITLE", background: { color: "FFFFFF" }, objects: [] });
// A content slide in the current section, with "n / total" (or the backup number) at bottom right.
const content = () => {
  const sl = pres.addSlide({ masterName: LAYOUTS[S], sectionTitle: S });
  const k = pres.slides.length;
  sl.addText(k > TALK ? `Backup B${k - TALK}` : `${k} / ${TALK}`, { x: 11.15, y: 7.05, w: 1.6, h: 0.26, fontFace: FONT, fontSize: PT.chrome,
                                                    color: MUTED, align: "right", margin: 0, isTextBox: true });
  return sl;
};

// ---- helpers -------------------------------------------------------------------------------
function title(s, t) {
  s.addText(t, { x: 0.6, y: 0.58, w: W - 1.2, h: 0.62, fontFace: FONT, fontSize: PT.title, bold: true,
                 color: BLUE, valign: "middle", margin: 0, isTextBox: true });
}
function text(s, t, o) {
  s.addText(t, Object.assign({ fontFace: FONT, fontSize: PT.body, color: INK, valign: "top", margin: 0,
                               isTextBox: true }, o));
}
// Bold blue title inside a panel, as in the proposal.
function panelTitle(s, t, x, y, w) {
  text(s, t, { x, y, w, h: 0.4, fontSize: PT.sub, bold: true, color: BLUE });
}
// Evidence tag chip: the label is always written out, so no tag relies on colour.
function tag(s, label, x, y, w) {
  s.addText(label, { shape: pres.ShapeType.roundRect, rectRadius: 0.06, x, y, w: w || 3.6, h: 0.42,
                     fill: { color: "FFFFFF" }, line: { color: INK, width: 1 }, fontFace: FONT,
                     fontSize: PT.second, bold: true, color: INK, align: "center", valign: "middle", margin: 0 });
}
function card(s, x, y, w, h) {
  s.addShape(pres.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.08, fill: { color: PANEL },
                                         line: { color: PANEL } });
}
// Blue filled circle with a white label: the proposal's numbered list marker.
function dot(s, label, x, y, d, font) {
  s.addText(label, { shape: pres.ShapeType.ellipse, x, y, w: d, h: d, fill: { color: BLUE }, line: { color: BLUE },
                     fontFace: font || FONT, fontSize: PT.second, bold: true, color: "FFFFFF",
                     align: "center", valign: "middle", margin: 0 });
}
// Client markers repeat the figures' encoding: curl = circle, Chromium = triangle.
function curlMark(s, x, y, d = 0.26) {
  s.addShape(pres.ShapeType.ellipse, { x, y, w: d, h: d, fill: { color: CURL }, line: { color: CURL, width: 1 } });
}
function chrMark(s, x, y, d = 0.28) {
  s.addShape(pres.ShapeType.triangle, { x, y, w: d, h: d * 0.9, fill: { color: CHR }, line: { color: CHR, width: 1 } });
}
function table(s, rows, o) {
  s.addTable(rows, Object.assign({ x: 0.6, y: Y0, w: 12.15, rowH: 0.52, fontFace: FONT, fontSize: PT.body, color: INK,
                                   border: { type: "solid", pt: 0.75, color: "C9CEDD" }, valign: "middle",
                                   margin: [0, 0.12, 0, 0.12] }, o));
}
// The proposal's race illustration panel (title and closing slides): IPv6 gets no answer, IPv4 connects
// after the attempt delay. Labels are the deck's own.
function race(s) {
  const px = 8.1, py = 1.75, pw = 4.65, ph = 3.6;
  card(s, px, py, pw, ph);
  const y6 = py + 1.15, y4 = py + 2.45, x6 = px + 1.15, x4 = px + 1.95, xe = px + pw - 0.45;
  text(s, "IPv6", { x: px + 0.3, y: y6 - 0.2, w: 0.8, h: 0.4, fontSize: PT.sub, bold: true });
  text(s, "IPv4", { x: px + 0.3, y: y4 - 0.2, w: 0.8, h: 0.4, fontSize: PT.sub, bold: true });
  s.addShape(pres.ShapeType.line, { x: x6, y: y6, w: xe - x6, h: 0, line: { color: RED, width: 2, dashType: "dash" } });
  s.addShape(pres.ShapeType.mathMultiply, { x: xe - 0.14, y: y6 - 0.16, w: 0.32, h: 0.32, fill: { color: RED }, line: { color: RED } });
  text(s, "SYN … no answer", { x: x6 + 0.6, y: y6 - 0.52, w: 2.4, h: 0.32, fontSize: PT.second, italic: true, color: RED, align: "right" });
  s.addShape(pres.ShapeType.line, { x: x4, y: y4, w: xe - x4, h: 0, line: { color: GREEN, width: 2.5 } });
  s.addShape(pres.ShapeType.ellipse, { x: xe - 0.14, y: y4 - 0.14, w: 0.28, h: 0.28, fill: { color: GREEN }, line: { color: GREEN } });
  text(s, "connected", { x: xe - 1.6, y: y4 + 0.2, w: 1.75, h: 0.32, fontSize: PT.second, bold: true, color: GREEN, align: "right" });
  for (const [x, y] of [[x6, y6], [x4, y4]]) {
    s.addShape(pres.ShapeType.line, { x, y, w: 0, h: y4 + 0.6 - y, line: { color: LINE, width: 0.75, dashType: "sysDot" } });
    s.addShape(pres.ShapeType.ellipse, { x: x - 0.11, y: y - 0.11, w: 0.22, h: 0.22, fill: { color: BLUE }, line: { color: BLUE } });
  }
  s.addShape(pres.ShapeType.line, { x: x6, y: y4 + 0.5, w: x4 - x6, h: 0,
                                    line: { color: LINE, width: 1, beginArrowType: "triangle", endArrowType: "triangle" } });
}
function notes(s, budget, clock, beats, remember, backup) {
  const lines = [`TIME: ${budget} (clock ${clock})`, ""];
  for (const [t, say] of beats) lines.push(`[${t}] ${say}`, "");
  if (backup) lines.push(`BACKUP: ${backup}`, "");
  lines.push(`NUMBER NOT TO FORGET: ${remember}`);
  s.addNotes(lines.join("\n"));
}
// Backup slides are untimed: what question they answer, then what to say.
function backupNotes(s, asked, say, remember) {
  s.addNotes([`TIME: backup, untimed. Q&A only.`, "", `SHOW IF ASKED: ${asked}`, "", ...say.flatMap((t) => [t, ""]),
              `NUMBER NOT TO FORGET: ${remember}`].join("\n"));
}
const bullets = (items) => items.map((t, i) => ({ text: t, options: { bullet: true, breakLine: i < items.length - 1 } }));
function sec(name) { pres.addSection({ title: name }); return name; }
function img(s, key, x, y, alt) {
  const [w, h] = FIG_SIZE[key];
  s.addImage({ path: fig(key), x, y, w, h, altText: alt });
}

const hdr = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: BLUE } } });
const bold = (t) => ({ text: t, options: { bold: true } });
// =============================================================================================

// 1. Title (Problem)
let S = sec("Problem");
let s = pres.addSlide({ masterName: "TITLE", sectionTitle: S });
// The proposal's title page: logo top left, the big blue name, the subtitle, the people, the event line;
// the race illustration on the right.
s.addImage({ path: path.join(__dirname, "assets", "aiori_logo.png"), x: 0.6, y: 0.45, w: 1.2, h: 1.2 * 119 / 120,
             altText: "AIORI logo" });
text(s, "HappyLab", { x: 0.6, y: 1.9, w: 7.0, h: 0.95, fontSize: 52, bold: true, color: BLUE });
text(s, "Happy Eyeballs IPv4/IPv6 Fallback Measurement", { x: 0.6, y: 2.9, w: 7.0, h: 1.1, fontSize: 30 });
text(s, "A controlled dual-stack lab that measures, from packet captures, how curl and Chromium race IPv6 against IPv4 when one path fails or slows.",
     { x: 0.6, y: 4.1, w: 7.0, h: 0.62, fontSize: PT.second, color: MUTED });
text(s, [
  { text: "Sam Rajeev · Pranav Murali", options: { bold: true, fontSize: PT.body, breakLine: true } },
  { text: "Mentor: Dr. Monika Puttaramaiah", options: { fontSize: PT.second, color: MUTED } },
], { x: 0.6, y: 5.1, w: 7.0, h: 0.75 });
text(s, "AIORI-3 · PS-028 · Team NetDefenders · A3-PS028-TC278", { x: 0.6, y: 6.1, w: 7.0, h: 0.35, fontSize: PT.second });
race(s);
notes(s, "15s", "0:00-0:15", [
  ["15s", "We are NetDefenders, problem statement PS-028. HappyLab is a lab that measures, from the packets, how two real clients - curl and Chromium - race IPv6 against IPv4 when one path is broken or slow."],
], "none yet - just the name: HappyLab, PS-028.");

// 2. The problem
s = content();
title(s, "A broken IPv6 path makes every connection wait");
text(s, [
  { text: "Dual-stack hosts get an AAAA and an A answer, and usually try IPv6 first.", options: { bullet: true, breakLine: true } },
  { text: "If the IPv6 path is broken or slow, that first SYN goes unanswered.", options: { bullet: true, breakLine: true } },
  { text: "Happy Eyeballs (RFC 8305) bounds the wait: after a short delay, also try IPv4, and keep whichever handshake completes first.", options: { bullet: true } },
], { x: 0.6, y: Y0 + 0.1, w: 6.5, h: 3.5, paraSpaceAfter: 14 });
// diagram: what the client does while it waits
card(s, 7.6, Y0, 5.15, 3.7);
panelTitle(s, "While the client waits", 7.9, Y0 + 0.2, 4.6);
const dy = [2.45, 3.4, 4.35];
text(s, "IPv6 SYN", { x: 7.9, y: dy[0], w: 1.6, h: 0.4, bold: true });
s.addShape(pres.ShapeType.line, { x: 9.55, y: dy[0] + 0.2, w: 2.85, h: 0, line: { color: RED, width: 2, dashType: "dash" } });
text(s, "no reply", { x: 10.4, y: dy[0] + 0.3, w: 2.0, h: 0.35, fontSize: PT.second, italic: true, color: RED, align: "right" });
text(s, "wait", { x: 7.9, y: dy[1], w: 1.6, h: 0.4, bold: true });
s.addShape(pres.ShapeType.line, { x: 9.55, y: dy[1] + 0.2, w: 2.85, h: 0, line: { color: LINE, width: 1.5, beginArrowType: "triangle", endArrowType: "triangle" } });
text(s, "how long?", { x: 10.4, y: dy[1] + 0.3, w: 2.0, h: 0.35, fontSize: PT.second, color: MUTED, align: "right" });
text(s, "IPv4 SYN", { x: 7.9, y: dy[2], w: 1.6, h: 0.4, bold: true });
s.addShape(pres.ShapeType.line, { x: 9.55, y: dy[2] + 0.2, w: 2.85, h: 0, line: { color: GREEN, width: 2.5, endArrowType: "triangle" } });
text(s, "wins", { x: 10.4, y: dy[2] + 0.3, w: 2.0, h: 0.35, fontSize: PT.second, bold: true, color: GREEN, align: "right" });
s.addText("What does racing actually cost, measured from the packets?", {
  shape: pres.ShapeType.roundRect, rectRadius: 0.08, x: 0.6, y: 5.6, w: 12.15, h: 0.9, fill: { color: BLUE },
  line: { color: BLUE }, fontFace: FONT, fontSize: 24, bold: true, color: "FFFFFF", align: "center", valign: "middle" });
notes(s, "30s", "0:15-0:45", [
  ["15s", "A dual-stack host gets an IPv6 and an IPv4 address and usually tries IPv6. If that path is broken, the SYN just goes unanswered, and the user waits."],
  ["15s", "Happy Eyeballs, RFC 8305, limits that: after a short delay, also try IPv4, and keep whichever completes. So what does racing actually cost, measured from the packets?"],
], "no number - the question: what does racing actually cost?");

// 3. What PS-028 asked for, and what we built (Approach)
S = sec("Approach");
s = content();
title(s, "What PS-028 asked for, and what we built");
const reqs = [
  ["2 client implementations", "curl 8.5.0 · Chromium 156.0.8078.4"],
  ["6 failure/delay scenarios", "S1–S6, plus a healthy baseline C0"],
  ["Controlled DNS", "own authoritative DNS, delay per record type"],
  ["Pinned specification", "RFC 8305; HEv3 draft pinned at revision -04"],
  ["≥ 20 repetitions", "20 per client per scenario: 280-run core"],
  ["Packet captures", "one pcap per run, SHA-256 in its record"],
];
reqs.forEach(([a, b], i) => {
  const y = Y0 + i * 0.6;
  dot(s, "✓", 0.6, y + 0.04, 0.4, "Segoe UI Symbol");
  text(s, a, { x: 1.2, y, w: 4.1, h: 0.48, bold: true, valign: "middle" });
  text(s, b, { x: 5.4, y, w: 7.35, h: 0.48, valign: "middle" });
});
card(s, 0.6, 5.3, 8.0, 1.45);
text(s, pick("cert_runs", /^[\d,]+/), { x: 0.85, y: 5.3, w: 2.15, h: 1.45, fontSize: 44, bold: true, color: ORANGE, valign: "middle" });
text(s, `certified runs in ${pick("cert_runs", /in (\d+) datasets/)} datasets, including ${pick("core5_runs", /^[\d,]+/)} in the five original datasets`,
     { x: 3.1, y: 5.3, w: 5.3, h: 1.45, valign: "middle" });
const stats = [["1,566", "tests, 14 Dec 2026"]];
card(s, 8.9, 5.3, 3.85, 1.45);
text(s, stats[0][0], { x: 9.15, y: 5.3, w: 1.75, h: 1.45, fontSize: 36, bold: true, color: BLUE, valign: "middle" });
text(s, stats[0][1], { x: 11.0, y: 5.3, w: 1.6, h: 1.45, fontSize: PT.second, valign: "middle" });
notes(s, "35s", "0:45-1:20", [
  ["20s", "The ticks are the PS-028 requirements: two existing clients, six scenarios and a healthy baseline, our own DNS, a pinned specification, twenty runs per cell, and a packet capture for every run."],
  ["15s", "In total: 2,248 certified runs in 11 datasets, including 1,328 in the five original datasets, and 1,566 automated tests."],
], "2,248 certified runs in 11 datasets, including 1,328 in the five original datasets.",
"B11, the dataset table, if asked what counts and what does not.");

// 4. What the jury asked, what we did
s = content();
title(s, "What the jury asked, what we did");
const jury = [
  [hdr("You asked about"), hdr("We ran"), hdr("How it is labelled"), hdr("Slide")],
  [bold("Wireless"), `all seven conditions over a simulated Wi-Fi link: ${runsOf("wifi-sim")} runs`, "Simulated 802.11, certified", "12"],
  ["", `two real radios in an isolated network: ${pick("wr_runs", /^\d+ runs/)}`, "Real 802.11 radios, not certified, not counted", "13"],
  [bold("TLS"), `all seven conditions over HTTPS (TLS 1.3): ${runsOf("https-core")} runs`, "certified", "11"],
  [bold("QUIC"), `Chromium over HTTP/3, five conditions: ${pick("q_runs", /^\d+/)} runs`, "QUIC forced by a test flag, certified", "14"],
];
table(s, jury, { colW: [2.2, 5.2, 3.75, 1.0], rowH: [0.5, 0.82, 0.82, 0.82, 0.82] });
text(s, "Each reused the lab's scenarios and capture method, and each expectation was committed before its campaign ran.",
     { x: 0.6, y: 5.75, w: 12.15, h: 0.8, bold: true });
notes(s, "40s", "1:20-2:00", [
  ["10s", "You asked us about two things: wireless, and TLS and QUIC. We measured both."],
  ["15s", "For wireless we ran the whole matrix over a simulated 802.11 link, then again over two real radios. The real-radio data keep their own label: never certified, never in our totals."],
  ["15s", "For TLS, the whole matrix again over HTTPS. For QUIC, five conditions with Chromium, where QUIC is forced by a test flag. I will show each result, including where our expectations were wrong."],
], "280 HTTPS runs, 280 simulated Wi-Fi runs, 480 real-radio runs, 200 QUIC runs.",
"B11 for which of these are certified; B6, B8 and B9 for the details.");

// 5. Architecture
S = sec("Architecture");
s = content();
title(s, "Architecture: two namespaces, three links");
// diagram
const cx = 0.6, cw = 2.35, sx = 5.0, sw = 2.35, top = Y0, bh = 5.2;
card(s, cx, top, cw, bh);
card(s, sx, top, sw, bh);
panelTitle(s, "hl-client", cx + 0.2, top + 0.15, cw - 0.4);
panelTitle(s, "hl-server", sx + 0.2, top + 0.15, sw - 0.4);
text(s, "curl / Chromium\ntcpdump\nlab gai.conf", { x: cx + 0.2, y: top + 0.65, w: cw - 0.4, h: 1.1, fontSize: PT.second });
text(s, "nginx\nDNS, per-type delay", { x: sx + 0.2, y: top + 0.65, w: sw - 0.4, h: 0.8, fontSize: PT.second });
const links = [["v6 veth", 3.55], ["v4 veth", 4.75], ["ctl veth (DNS)", 5.95]];
links.forEach(([lab, y], i) => {
  s.addShape(pres.ShapeType.line, { x: cx + cw, y, w: sx - cx - cw, h: 0, line: { color: INK, width: 2 } });
  text(s, lab, { x: cx + cw + 0.05, y: y - 0.4, w: sx - cx - cw - 0.1, h: 0.34, fontSize: PT.second, align: "center" });
  if (i < 2) {
    s.addText("netem + ifb", { shape: pres.ShapeType.roundRect, rectRadius: 0.05, x: sx + 0.2, y: y - 0.24, w: 1.95, h: 0.48,
                               fill: { color: "FFFFFF" }, line: { color: BLUE, width: 1.25 }, fontFace: FONT,
                               fontSize: PT.second, bold: true, color: BLUE, align: "center", valign: "middle", margin: 0 });
    text(s, "no qdisc", { x: cx + 0.2, y: y - 0.17, w: cw - 0.4, h: 0.34, fontSize: PT.second, color: MUTED });
  } else {
    text(s, "never impaired", { x: sx + 0.2, y: y - 0.17, w: sw - 0.4, h: 0.34, fontSize: PT.second, color: MUTED });
  }
});
// why
const why = [
  ["Server-side netem + ifb", "capture sees every SYN as sent"],
  ["One veth link per family", "impair IPv4 or IPv6 alone"],
  ["Own DNS, delay per type", "S6 delays only the AAAA answer"],
  ["Static neighbour entries", "silent drop, not “unreachable”"],
  ["gai.conf per namespace", "lab address order; host untouched"],
];
why.forEach(([a, b], i) => {
  const y = Y0 + i * 0.83;
  dot(s, "", 7.82, y + 0.1, 0.24);
  text(s, a, { x: 8.35, y, w: 4.4, h: 0.4, bold: true });
  text(s, b, { x: 8.35, y: y + 0.38, w: 4.4, h: 0.4, color: MUTED });
});
card(s, 7.7, 5.72, 5.05, 0.98);
text(s, "Swapped for the new datasets", { x: 7.9, y: 5.8, w: 4.7, h: 0.32, fontSize: PT.second, bold: true, color: BLUE });
text(s, "link: simulated or real 802.11 · server: TLS, HTTP/3", { x: 7.9, y: 6.17, w: 4.7, h: 0.4, fontSize: PT.second });
notes(s, "40s", "2:00-2:40", [
  ["20s", "Two network namespaces on one host: the client with its capture, and the server with our own DNS. IPv6 and IPv4 each have their own link, so we can break one without touching the other. DNS has a third link that is never impaired."],
  ["20s", "Impairments sit only on the server side, so the capture sees every SYN at the moment it is sent. A blackhole is a silent drop, as on a real broken path. For the new datasets we swapped the link or the server and kept the rest."],
], "baseline is 10 ms each way: 20 ms RTT, measured before every run.");

// 6. Method and evidence discipline (Implementation)
S = sec("Implementation");
s = content();
title(s, "Why the numbers can be trusted");
const tags = [
  ["Packet-level (pcap)", "seen on the wire in the client namespace"],
  ["Client log", "what curl -w or the NetLog reported"],
  ["Derived (pcap − lab RTT)", "packets combined with the pre-run ping"],
  ["Interpretation", "our reading; never a measurement"],
];
tags.forEach(([a, b], i) => {
  const y = Y0 + 0.05 + i * 0.98;
  tag(s, a, 0.6, y, 3.3);
  text(s, b, { x: 4.15, y: y - 0.02, w: 3.8, h: 0.8 });
});
text(s, "On these slides, an untagged result is packet-level.", { x: 0.6, y: 5.65, w: 7.3, h: 0.8, bold: true });
card(s, 8.3, Y0, 4.45, 5.2);
panelTitle(s, "A certified dataset", 8.6, Y0 + 0.2, 3.9);
text(s, [
  { text: "lists its exact sessions in a manifest", options: { bullet: true, breakLine: true } },
  { text: "verify passed before and after every run", options: { bullet: true, breakLine: true } },
  { text: "every capture complete, hash in its record", options: { bullet: true, breakLine: true } },
  { text: "zero cross-check conflicts", options: { bullet: true } },
], { x: 8.6, y: Y0 + 0.75, w: 3.95, h: 2.9, paraSpaceAfter: 8 });
text(s, "Real-network and real-radio data are never certified and never counted.", { x: 8.6, y: 5.2, w: 3.95, h: 1.2, bold: true });
notes(s, "30s", "2:40-3:10", [
  ["15s", "Every claim carries one of four tags: seen on the wire, reported by the client, derived from packets and our ping, or our interpretation. Untagged numbers are packet-level."],
  ["15s", "A certified dataset is an exact list of sessions where every run passed verification and client and capture agree. The analysis refuses anything else. Real-network and real-radio data are never certified."],
], "zero cross-check conflicts in the 280-run core.",
"B11 for the list of datasets and which count.");

// 7. Demo
s = content();
title(s, "Live demo: one IPv6-blackhole run, start to finish");
const steps = [
  ["1", "Verify the lab", "real RTT on both links; PASS or FAIL"],
  ["2", "Run curl once in S1", "IPv6 blackholed; capture running"],
  ["3", "See the race", "race timeline, then large numbers"],
];
steps.forEach(([k, a, b], i) => {
  const y = Y0 + 0.05 + i * 1.2;
  dot(s, k, 0.6, y, 0.5);
  text(s, a, { x: 1.35, y: y - 0.04, w: 5.8, h: 0.4, bold: true });
  text(s, b, { x: 1.35, y: y + 0.36, w: 5.8, h: 0.4, color: MUTED });
});
card(s, 7.6, Y0, 5.15, 3.65);
panelTitle(s, "Watch for", 7.9, Y0 + 0.2, 4.6);
text(s, [
  { text: "the IPv6 SYN that gets no answer", options: { bullet: true, breakLine: true } },
  { text: "the IPv4 SYN about 200 ms later", options: { bullet: true, breakLine: true } },
  { text: "IPv4 winning the race", options: { bullet: true, breakLine: true } },
  { text: "verify passing again afterwards", options: { bullet: true } },
], { x: 7.9, y: Y0 + 0.75, w: 4.7, h: 2.7, paraSpaceAfter: 6 });
text(s, "A live run is a demonstration. It is not part of any dataset, and its numbers will differ slightly from the report.",
     { x: 0.6, y: 5.6, w: 12.15, h: 0.7, fontSize: PT.second, color: MUTED });
notes(s, "3m40s (20s slide + 3m20s terminal)", "3:10-6:50", [
  ["20s", "Set it up from the slide: three steps, and four things to watch. Then switch to the terminal. The lab is already built (sudo src/lab/setup.sh, run before the talk), and make demo-check passed on this machine at the venue."],
  ["60s", "Type make demo. One command, under a minute of machine time; talk over it. Step 1 verifies the lab: point at the measured RTT on each link - about 21 ms - and the PASS. Say: we measure the real RTT; netem settings are not ground truth. Step 2 runs curl once in S1; read the progress lines as they appear: it applies the blackhole, verifies it is 100% loss with no ICMP errors, captures, runs curl, restores the baseline and verifies again."],
  ["60s", "Step 3 re-reads the capture and checks it against the run record; step 4 opens the connection race timeline in the browser. Point at the IPv6 SYN with no reply, the IPv4 SYN about 200 ms later, the inter-family delay arrow between them, and IPv4 winning."],
  ["60s", "Back to the terminal for the large numbers: winning family, each family's first SYN, the inter-family attempt delay, TCP setup time (around 222 ms), the oracle and the cost of racing. Say which are packet-level and which are derived. The lab stays up at baseline, so if a judge asks for another cell: make demo SCENARIO=S4 CLIENT=chromium."],
  ["20s", "Back to the slides. If anything fails live, make demo prints FAIL, puts the lab back to its baseline and verifies it. Fallback: the committed example runs in examples/ show the same thing. After the talk: sudo src/lab/teardown.sh, then verify the teardown."],
], "about 201 ms from the first IPv6 SYN to the IPv4 SYN (200.956 ms median in the core).",
"if the demo overruns, skip slide 12, then slide 10.");

// 8. Core results (Impact)
S = sec("Impact");
s = content();
title(s, "Core results: winner and median TCP setup");
const win = (fam, v) => ({ text: `${fam} · ${v} ms`, options: { bold: fam === "IPv4" } });
const rows = [
  [hdr("Cell"), hdr("Condition"), hdr("curl"), hdr("Chromium")],
  ["C0", "healthy baseline", win("IPv6", n("curl_C0")), win("IPv6", n("chr_C0"))],
  ["S1", "IPv6 blackhole", win("IPv4", n("curl_S1")), win("IPv4", n("chr_S1"))],
  ["S2", "IPv6 +600 ms RTT", win("IPv4", n("curl_S2")), win("IPv4", n("chr_S2"))],
  ["S3", "IPv6 +150 ms RTT", win("IPv6", n("curl_S3")), win("IPv6", n("chr_S3"))],
  ["S4", "IPv4 blackhole", win("IPv6", n("curl_S4")), win("IPv6", n("chr_S4"))],
  ["S5", "IPv4 +600 ms RTT", win("IPv6", n("curl_S5")), win("IPv6", n("chr_S5"))],
  ["S6", "AAAA answer +300 ms", win("IPv6", n("curl_S6")), win("IPv6", n("chr_S6"))],
];
table(s, rows, { colW: [1.15, 3.6, 3.7, 3.7] });
text(s, `20 runs per cell; HTTP 200 in ${n("http_ok")} (client log). S6's 300 ms is in DNS time (${n("curl_S6_dns")} / ${n("chr_S6_dns")} ms), not in TCP setup.`,
     { x: 0.6, y: 5.8, w: 12.15, h: 0.35, fontSize: PT.second });
text(s, "Sattler et al. (ACM IMC 2025) published the 200 ms (curl) and 300 ms (Chromium) attempt delays before us: see B2.",
     { x: 0.6, y: 6.25, w: 12.15, h: 0.35, fontSize: PT.second, color: MUTED });
notes(s, "40s", "6:50-7:30", [
  ["25s", "The core: seven conditions, two clients, twenty runs each. When IPv6 is blackholed or 600 milliseconds slower, IPv4 wins every run: about 222 milliseconds for curl, 322 for Chromium. When IPv6 is only 150 slower, it still wins."],
  ["15s", "Impairing IPv4 changes nothing, and the delayed AAAA answer appears in DNS time, not in setup. The 200 and 300 millisecond delays were published before us, by Sattler and colleagues."],
], `curl S1 ${n("curl_S1")} ms against Chromium S1 ${n("chr_S1")} ms - about 100 ms apart.`,
"B2 for prior work beside ours; B5 for what the packets corrected.");

// 9. Cost of racing (headline)
s = content();
title(s, "Headline: the cost of racing");
img(s, "oracle", 0.45, Y0, "TCP setup against the oracle: median per cell against IPv6 RTT, both clients, latency-sweep");
const sx2 = 7.25;
tag(s, "Derived (pcap − lab RTT)", sx2, Y0 + 0.05, 3.3);
text(s, "When IPv6 fails, IPv4 wins; racing costs", { x: sx2, y: 2.15, w: 5.5, h: 0.4, bold: true });
curlMark(s, sx2, 2.95);
text(s, "≈ 201 ms", { x: sx2 + 0.42, y: 2.7, w: 3.0, h: 0.75, fontSize: 40, bold: true, color: CURL });
text(s, `curl, cell medians ${n("curl_cost_v4")}`, { x: sx2 + 0.42, y: 3.42, w: 5.1, h: 0.35, fontSize: PT.second });
chrMark(s, sx2, 4.15);
text(s, "≈ 301 ms", { x: sx2 + 0.42, y: 3.9, w: 3.0, h: 0.75, fontSize: 40, bold: true, color: CHR });
text(s, `Chromium, cell medians ${n("chr_cost_v4")}`, { x: sx2 + 0.42, y: 4.62, w: 5.1, h: 0.35, fontSize: PT.second });
card(s, sx2, 5.2, 5.5, 1.6);
text(s, `When IPv6 wins: within ${n("cost_v6_bound")} of zero`, { x: sx2 + 0.25, y: 5.33, w: 5.0, h: 0.4, fontSize: PT.sub, bold: true, color: BLUE });
text(s, "Below the 1 ms resolution of the ping behind the oracle: below what we can resolve, not zero.",
     { x: sx2 + 0.25, y: 5.78, w: 5.0, h: 0.9, fontSize: PT.second });
notes(s, "45s", "7:30-8:15", [
  ["15s", "The headline. The oracle is hindsight: the setup time if the client had gone straight to the family that won. Cost of racing is our setup time minus that: packets minus ping."],
  ["15s", "When IPv6 fails, racing costs about 201 milliseconds for curl and about 301 for Chromium. That is the price of waiting before trying IPv4."],
  ["15s", "When IPv6 wins, the cost is within 0.9 milliseconds of zero in the latency sweep. That is below what our ping can resolve, so we do not call it zero."],
], "about 201 ms (curl) and 301 ms (Chromium) when IPv6 fails; below what we can resolve when IPv6 wins.",
"B3 for what happens when curl's timeout is changed.");

// 10. IPv6 latency budget
s = content();
title(s, "How slow can IPv6 get before IPv4 wins?");
img(s, "budget", 0.45, Y0, "IPv6 win fraction and TCP setup against IPv6 RTT for curl and Chromium, latency-sweep and jitter cells");
const bx = 10.2;
curlMark(s, bx, Y0 + 0.17);
text(s, "curl", { x: bx + 0.38, y: Y0 + 0.07, w: 2.0, h: 0.45, bold: true });
text(s, `flip\n${n("curl_flip")}\nT = ${n("curl_T_ls")} ms`, { x: bx, y: Y0 + 0.6, w: 2.6, h: 1.2 });
chrMark(s, bx, 3.85);
text(s, "Chromium", { x: bx + 0.38, y: 3.75, w: 2.2, h: 0.45, bold: true });
text(s, `flip\n${n("chr_flip")}\nT = ${n("chr_T_ls")} ms`, { x: bx, y: 4.28, w: 2.6, h: 1.2 });
text(s, "latency-sweep, 5 ms steps, n = 5 per cell", { x: bx, y: 6.2, w: 2.6, h: 0.55, fontSize: PT.caption, color: MUTED });
notes(s, "35s", "8:15-8:50", [
  ["20s", "Here we slowed IPv6 in 5 millisecond steps with IPv4 healthy. The winner flips between 221 and 226 milliseconds of IPv6 round-trip time for curl, and between 321 and 326 for Chromium."],
  ["15s", "T, the time from the first SYN to the IPv4 SYN-ACK, comes straight from the packets and lands inside each bracket. Remember this point: we return to it on real radios."],
], `T = ${n("curl_T_ls")} ms (curl) and ${n("chr_T_ls")} ms (Chromium), latency-sweep - always say the campaign.`,
"B4 for the jitter cells (the diamonds). SKIP SECOND if the demo overran: this slide, after slide 12.");

// 11. HTTPS against plain HTTP
s = content();
title(s, "HTTPS: same winner in every cell, one wrong expectation");
img(s, "https", 0.45, Y0, "HTTPS minus HTTP TCP setup, and time to secure connection minus setup minus RTT, per scenario and client");
const c3 = 10.1, w3 = 2.7;   // the text column beside a full-width figure
text(s, `Winning family ${n("hh_same")}`, { x: c3, y: Y0, w: w3, h: 0.95, fontSize: 18, bold: true });
text(s, `TLS itself moves TCP setup by ${n("hh_tls_step")} (same-kernel control, C0 and S1)`, { x: c3, y: 2.6, w: w3, h: 1.15, fontSize: PT.second });
text(s, "We were wrong for Chromium", { x: c3, y: 3.95, w: w3, h: 0.65, fontSize: 18, bold: true, color: CHR });
text(s, `Expected ${n("hh_window")} beyond setup plus one RTT; Chromium took ${n("hh_chr_excess")}, outside in 7 of 7 cells. curl: ${n("hh_curl_excess")}, inside.`,
     { x: c3, y: 4.65, w: w3, h: 1.75, fontSize: PT.second });
text(s, "https-core, n = 20 per cell", { x: c3, y: 6.5, w: w3, h: 0.3, fontSize: PT.caption, color: MUTED });
notes(s, "40s", "8:50-9:30", [
  ["15s", "You asked about TLS. Over HTTPS the winning family is the same in all 14 cells, and against a control on the same kernel TLS moves TCP setup by less than 0.2 milliseconds."],
  ["25s", "On the right is the time until the connection is secure. We expected setup plus one round trip, give or take. curl fits. Chromium took about 6 to 8 milliseconds more, outside our window in all seven cells. We left the window alone and report the miss. Its log shows certificate verification in that interval."],
], `Chromium's excess ${n("hh_chr_excess")}, against a window of ${n("hh_window")}.`,
"B8 for the same-kernel control and where Chromium's extra time sits.");

// 12. Simulated 802.11
s = content();
title(s, "Simulated 802.11: the race does not change");
img(s, "wifi", 0.45, Y0, "Simulated Wi-Fi minus veth: inter-family attempt delay and TCP setup per scenario and client");
tag(s, "Simulated 802.11", c3, Y0, w3);
text(s, pick("ws_zero", /^\d+/), { x: c3, y: 2.15, w: 0.75, h: 0.9, fontSize: 48, bold: true, color: BLUE });
text(s, "mismatches in 14 cells against the cabled lab", { x: c3 + 0.75, y: 2.2, w: w3 - 0.75, h: 1.1, fontSize: PT.second, valign: "middle" });
text(s, "Same winner, attempt delay and setup time, within the 1 ms set before the runs", { x: c3, y: 3.5, w: w3, h: 1.2, fontSize: PT.second });
text(s, "An ideal medium: no loss, no interference. It is not evidence about real radios.", { x: c3, y: 4.85, w: w3, h: 1.2, fontSize: PT.second, bold: true });
text(s, "wifi-sim, n = 20 per cell; mac80211_hwsim", { x: c3, y: 6.3, w: w3, h: 0.5, fontSize: PT.caption, color: MUTED });
notes(s, "25s", "9:30-9:55", [
  ["25s", "Wireless, step one: the same matrix over a simulated 802.11 link, the kernel's own Wi-Fi stack with two virtual radios. No mismatches in 14 cells. But a simulated medium has no interference and no loss, so this says nothing about a real radio. So we used real ones."],
], "0 mismatches in 14 cells.",
"B11 for the dataset. SKIP FIRST if the demo overran: this slide (slide 4 already names the run).");

// 13. Real 802.11 radios
s = content();
title(s, "Real 802.11 radios: 20 of 24 predictions held");
tag(s, "Real 802.11 radios", 0.6, Y0 - 0.1, 2.6);
text(s, "Design shaped by the v1 pilot, so not an independent test of v1. Not certified, not in either total.",
     { x: 3.4, y: Y0 - 0.1, w: 9.35, h: 0.42, fontSize: PT.second, valign: "middle", color: MUTED });
card(s, 0.6, 2.0, 5.2, 2.75);
panelTitle(s, "The seven lab conditions", 0.85, 2.1, 4.7);
text(s, bullets([
  `all ${pick("wr_winners", /of (\d+) runs/)} block runs had the predicted winner`,
  `TCP setup ${pick("wr_shift", /[\d.]+ to [\d.]+ ms/)} above simulated 802.11 (cell medians)`,
  `v1 pilot pings: the real radio added ${pick("wr_ping_v1", /^[\d.–]+ ms/)} above the lab delay; simulated 802.11, ${pick("wr_ping_sim", /^[\d.–]+ ms/)} (client log)`,
]), { x: 0.85, y: 2.52, w: 4.8, h: 2.15, fontSize: PT.second, paraSpaceAfter: 5 });
text(s, "Near the crossover: how often IPv6 won, 100 runs each", { x: 6.1, y: 2.0, w: 6.65, h: 0.4, fontSize: PT.sub, bold: true, color: BLUE });
const xc = (k) => [pick(k, /predicted ([\d.]+)/), `${pick(k, /won \**(\d+ of 100)/)} ${pick(k, /\[.*?\]/)}`];
table(s, [
  [hdr("Client, IPv6 RTT"), hdr("Predicted"), hdr("Observed, 95% Wilson"), hdr("")],
  ["curl, 220 ms", xc("wr_x_curl")[0], xc("wr_x_curl")[1], { text: "failed", options: { bold: true, color: RED } }],
  ["Chromium, 320 ms", xc("wr_x_chr")[0], xc("wr_x_chr")[1], "held"],
], { x: 6.1, y: 2.5, w: 6.65, colW: [2.1, 1.25, 2.4, 0.9], rowH: 0.48, fontSize: PT.second });
text(s, "The same model failed for curl, so Chromium's match does not support it. The captures do not show why the clients differ.",
     { x: 6.1, y: 4.08, w: 6.65, h: 0.65, fontSize: PT.second });
card(s, 0.6, 4.95, 12.15, 1.85);
panelTitle(s, "The four predictions that failed", 0.85, 5.02, 11.5);
text(s, bullets([
  `curl's win rate near the crossover: predicted ${xc("wr_x_curl")[0]}, IPv6 won every run`,
  "mixed winners for both clients: only Chromium's were mixed",
  `spread: an ${pick("wr_t6", /IQR of at least 1.0 ms in 10 of 14 cells/)}, where 12 were predicted`,
  `curl S2's server-side handshake: median ${pick("wr_l4", /S2 ([\d.]+ ms)/)}, against a limit of ${pick("wr_l4", /–([\d.]+ ms)/)}`,
]), { x: 0.85, y: 5.42, w: 11.7, h: 1.3, fontSize: PT.second, paraSpaceAfter: 1 });
notes(s, "60s", "9:55-10:55", [
  ["15s", "Two real radios in an isolated network. A first design stopped at its pilot, because the link drifted too much, and that pilot shaped this second design and its predictions."],
  ["15s", "Away from the crossover, nothing surprising: all 280 runs had the predicted winner, and setup was one to three milliseconds above the simulated link."],
  ["20s", "Near the crossover we predicted IPv6 would win about three times in four. Chromium: 75 of 100, as predicted. curl: 100 of 100, so our prediction was wrong. The same model fails for curl, so we do not trust it for Chromium either, and the captures do not show why the two differ."],
  ["10s", "In all, 20 of 24 predictions held. The four that failed are on the slide."],
], "curl 100 of 100 against a predicted 0.76; Chromium 75 of 100 against 0.78.",
"B6 for all 24 predictions and v1's status; B7 for the packet order in near-ties. TIMING ACCURACY, if asked: the inter-family attempt delay and the DNS timings are intervals between packets on the client's own clock, so radio jitter does not enter them. Anything with a radio round trip in it (setup time, penalties, the winner near the crossover) carries the radio's time: in the v1 pilot, single round trips ran from about 1 to about 4.5 ms (highest 9.24 ms, client log). The 3.25-4.7 ms on the slide is also v1 pilot ping data, not the v2 campaign.");

// 14. QUIC
s = content();
title(s, "QUIC forced by a test flag: one attempt, one address");
img(s, "quic", 0.45, Y0, "QUIC setup against TCP plus TLS time to secure connection for Chromium, with winners, five scenarios");
text(s, "IPv6 blackholed (S1)", { x: c3, y: Y0, w: w3, h: 0.35, fontSize: 18, bold: true });
text(s, pick("q_fail", /^\d+\/\d+/), { x: c3, y: 1.88, w: w3, h: 0.7, fontSize: 40, bold: true, color: RED });
text(s, `loads succeeded: one IPv6 attempt, no IPv4 attempt, closed at ${pick("q_close", /about [\d.]+ s/)}`, { x: c3, y: 2.6, w: w3, h: 1.1, fontSize: PT.second });
text(s, `Over TCP: IPv4 tried after ${pick("q_s1", /IPv4 after ([\d.]+)/)} ms, ${pick("q_tcp_ok", /^\d+\/\d+/)} loaded`, { x: c3, y: 3.8, w: w3, h: 0.6, fontSize: PT.second });
text(s, "Lab only: in normal browsing TCP stays available.", { x: c3, y: 4.6, w: w3, h: 0.85, fontSize: PT.second, bold: true });
text(s, "QUIC setup and TCP+TLS end at different packets: compare the pattern, not the milliseconds (B9). hev3: HappyEyeballsV3 on.",
     { x: c3, y: 5.55, w: w3, h: 1.25, fontSize: PT.caption, color: MUTED });
notes(s, "55s", "10:55-11:50", [
  ["15s", "QUIC. One caveat before the numbers: QUIC is forced by a test flag here. In normal browsing TCP stays available, and nothing on this slide describes that."],
  ["25s", "Over TCP, with IPv6 blackholed, Chromium tried IPv4 after about 301 milliseconds and every page loaded. With QUIC forced, we saw one IPv6 attempt, no IPv4 attempt, and a close after about four seconds. None of 40 loads succeeded. We report what the packets show, and we have filed it as a question with Chromium."],
  ["15s", "With IPv6 600 milliseconds slower, QUIC stayed on IPv6 and took about 630 milliseconds. On healthy paths it was about one round trip shorter than TCP plus TLS."],
], "0 of 40 loads with QUIC forced and IPv6 blackholed; 20 of 20 over TCP.",
"B9 for the end points, HappyEyeballsV3 on and off, and our missed expectations. If asked why there was no IPv4 attempt: the packets do not show it, and we make no claim.");

// 15. Real network, uncontrolled (A2: one session on home Wi-Fi; never certified, never counted)
s = content();
title(s, "Real network, uncontrolled: one session on home Wi-Fi");
tag(s, "Real network, uncontrolled", 0.6, Y0, 4.2);
text(s, "Not certified like the lab data, and not in either run total.", { x: 5.05, y: Y0, w: 7.7, h: 0.42, valign: "middle",
     color: MUTED, fontSize: PT.second });
card(s, 0.6, Y0 + 0.7, 5.3, 3.85);
card(s, 6.2, Y0 + 0.7, 6.55, 3.85);
panelTitle(s, "What we ran", 0.9, Y0 + 0.9, 4.8);
text(s, [
  { text: "curl and Chromium, lab settings, HTTPS, QUIC off", options: { bullet: true, breakLine: true } },
  { text: "happy-eyeballs.net [6] and four large sites", options: { bullet: true, breakLine: true } },
  { text: `${n("rn_runs")}`, options: { bullet: true, breakLine: true } },
  { text: `one session, ${n("rn_minutes")}, after midnight local time`, options: { bullet: true } },
], { x: 0.9, y: Y0 + 1.45, w: 4.8, h: 3.6, fontSize: PT.second, paraSpaceAfter: 8 });
panelTitle(s, "What the packets showed", 6.5, Y0 + 0.9, 6.0);
text(s, [
  { text: `${n("rn_v6_all")}: first SYN IPv6, IPv6 won`, options: { bullet: true, breakLine: true } },
  { text: `happy-eyeballs.net, curl ${n("rn_ifd_runs")}: IPv4 SYN at ${n("rn_ifd_range")}; IPv6 still won (IPv4 path ${n("rn_he_v4")})`,
    options: { bullet: true, breakLine: true } },
  { text: `median IPv6 − IPv4 SYN-to-SYN-ACK per target (forced-family probes): ${n("rn_diff")}`, options: { bullet: true } },
], { x: 6.5, y: Y0 + 1.45, w: 6.0, h: 2.7, fontSize: PT.second, paraSpaceAfter: 8 });
tag(s, "Packet-level (pcap)", 6.5, Y0 + 3.85, 2.8);
text(s, "Run-local gai.conf applies to curl only; Chromium used its built-in DNS, so its IPv6-first order is its own.",
     { x: 0.6, y: 6.25, w: 12.15, h: 0.4, fontSize: PT.caption, color: MUTED });
notes(s, "25s", "11:50-12:15", [
  ["25s", "One step outside the lab, labelled real network, uncontrolled: one session on home Wi-Fi. In all 100 client runs IPv6 won. Only happy-eyeballs.net, about 250 milliseconds away, showed a race: curl's IPv4 SYN came about 200 milliseconds after IPv6 in 8 of 10 runs. One session, one network, no wider claim."],
], "8 of 10 curl runs to happy-eyeballs.net: IPv4 SYN at about 200 ms, IPv6 still won.");

// 16. Adaptive timeout (offline)
s = content();
title(s, "Could curl's wait adapt? An offline evaluation");
img(s, "adaptive", 0.45, Y0, "Mean TCP setup against the share of slow-IPv6 connections won by IPv6, fixed timeouts and history-based policies, families B and C");
text(s, `${pick("at_gain", /^[\d–]+ ms/)} faster`, { x: c3, y: Y0, w: w3, h: 0.45, fontSize: 24, bold: true, color: BLUE });
text(s, "on mean setup than curl's 200 ms default, in 4 of 5 sequence families (A, C, D, E)", { x: c3, y: 1.98, w: w3, h: 1.1, fontSize: PT.second });
text(s, "None beats a fixed 100 ms wait on mean time, in any family", { x: c3, y: 3.2, w: w3, h: 0.9, fontSize: PT.second, bold: true });
text(s, `One win over the frontier (the best mixes of fixed waits ≥ 100 ms): adaptive-rtt in D, by ${pick("at_front", /[\d.]+ ms/)}. D is not drawn here (B10).`,
     { x: c3, y: 4.2, w: w3, h: 1.45, fontSize: PT.second });
text(s, `Existing ideas, scored on ${pick("at_runs", /^\d+/)} recorded he-sweep runs; policies committed before scoring`, { x: c3, y: 5.9, w: w3, h: 0.9, fontSize: PT.caption, color: MUTED });
notes(s, "45s", "12:15-13:00", [
  ["15s", "Could the wait adapt? RFC 8305 allows using history but does not say how. We scored three simple history-based policies offline, on curl runs we had already recorded. These are existing ideas, not a new mechanism."],
  ["15s", "Against curl's 200 millisecond default they cut mean setup by 23 to 48 milliseconds in four of five sequence families."],
  ["15s", "But none of them beats a plain fixed 100 milliseconds on mean time. Against the best mixes of fixed waits there is one win, 1.5 milliseconds in one family. What history buys is keeping slow but working IPv6, not speed."],
], "23-48 ms faster than the default; none faster than a fixed 100 ms wait.",
"B10 for all five families and the one 1.52 ms win over the frontier (family D; we had expected none).");

// 17. Integration
s = content();
title(s, "Integration: one command, a published format");
const flow = [["Run record\n+ capture", "hash checked"], ["happylab replay", "re-parses the packets"], ["JSON Lines", "one object per run"], ["Your pipeline", "database, notebook, …"]];
flow.forEach(([a, b], i) => {
  const x = 0.6 + i * 3.15;
  s.addText(a, { shape: pres.ShapeType.roundRect, rectRadius: 0.08, x, y: Y0, w: 2.7, h: 0.95, fill: { color: i === 1 ? BLUE : PANEL },
                 line: { color: i === 1 ? BLUE : PANEL }, fontFace: FONT, fontSize: PT.sub, bold: true, color: i === 1 ? "FFFFFF" : INK,
                 align: "center", valign: "middle", margin: 0 });
  text(s, b, { x, y: Y0 + 1.0, w: 2.7, h: 0.35, fontSize: PT.second, color: MUTED, align: "center" });
  if (i < 3) s.addShape(pres.ShapeType.line, { x: x + 2.75, y: Y0 + 0.475, w: 0.35, h: 0, line: { color: INK, width: 2, endArrowType: "triangle" } });
});
card(s, 0.6, 3.2, 6.3, 3.45);
panelTitle(s, "One example run (simplified excerpt)", 0.85, 3.3, 5.8);
text(s, [
  '"schema": "happylab-probe/1"',
  '"run_id": "20261026T193106Z_S1_curl_r08"',
  '"record_check": "identical"',
  '"winning_family": "v4"',
  `"inter_family_attempt_delay_ms": ${pick("pb_ifd", /^[\d.]+/)}`,
  `"tcp_setup_time_ms": ${pick("pb_setup", /^[\d.]+/)}`,
  '"evidence": "Packet-level (pcap)"',
].join("\n"), { x: 0.85, y: 3.8, w: 5.95, h: 2.7, fontFace: "Courier New", fontSize: 14, lineSpacingMultiple: 1.15 });
text(s, bullets([
  "format published as JSON Schema (draft 2020-12), version happylab-probe/1",
  "every measurement carries its evidence tag",
  "Docker image for replay: no lab, no sudo, no network",
  "replays the five original datasets only: HTTPS, QUIC and Wi-Fi records are refused",
]), { x: 7.25, y: 3.25, w: 5.5, h: 3.4, paraSpaceAfter: 8 });
notes(s, "25s", "13:00-13:25", [
  ["25s", "Others can use this. One command re-reads a capture, checks it against its record and prints one JSON object per run, in a published schema, with an evidence tag on every measurement. It also runs in Docker with no lab and no network. Today it covers the five original datasets only."],
], "happylab-probe/1: one JSON object per run.",
"none needed: docs/integration.md has the fields. The excerpt is simplified: in the real output each measurement is an object with value, status and evidence.");

// 18. Upstream
s = content();
title(s, "Upstream: what we want to give back");
card(s, 0.6, Y0, 5.0, 2.45);
card(s, 0.6, 4.2, 5.0, 2.6);
panelTitle(s, "Chromium issue: filed", 0.85, Y0 + 0.1, 4.5);
text(s, "With QUIC forced by a test flag and IPv6 blackholed, no IPv4 attempt was made. We ask whether that is intended, with steps to reproduce.",
     { x: 0.85, y: Y0 + 0.55, w: 4.55, h: 1.3, fontSize: PT.second });
text(s, [{ text: "issues.chromium.org/issues/596546635", options: { hyperlink: { url: "https://issues.chromium.org/issues/596546635" }, color: BLUE } }],
     { x: 0.85, y: Y0 + 1.95, w: 4.55, h: 0.35, fontSize: PT.second });
panelTitle(s, "IETF HAPPY list post: drafted", 0.85, 4.3, 4.5);
text(s, "Our measurements for the working group: delayed AAAA answers, history-based delays, HTTPS, simulated 802.11, and QUIC forced by a test flag. Data and code offered.",
     { x: 0.85, y: 4.75, w: 4.55, h: 1.9, fontSize: PT.second });
text(s, "Resolution delay: how long to wait for a late AAAA answer", { x: 5.95, y: Y0 + 0.05, w: 6.8, h: 0.4, fontSize: PT.sub, bold: true, color: BLUE });
table(s, [
  [hdr("Source"), hdr("Value")],
  [bold("We measured: QUIC forced, HappyEyeballsV3 on"), bold(`${pick("up_gap", /^[\d.]+ ms/)}`)],
  ["This Chromium build's source (our reading)", pick("up_src50", /^\d+ ms/)],
  ["RFC 8305 and draft -04", pick("up_spec50", /\d+ ms/)],
  ["Draft -06 (27 Nov 2026)", pick("up_06", /\d+ ms/)],
  ["Chromium over TCP: IETF 126 minutes, draft PR #148", `${pick("up_tcp15", /\d+/)} ms`],
], { x: 5.95, y: 2.0, w: 6.8, colW: [5.6, 1.2], rowH: 0.48, fontSize: PT.second });
tag(s, "Interpretation", 5.95, 5.15, 1.9);
text(s, `Our ${pick("up_gap", /^[\d.]+ ms/)} is consistent with the 50 ms resolution delay in this build's source. Chromium's 15 ms is its TCP figure, so the two are not directly comparable.`,
     { x: 5.95, y: 5.7, w: 6.8, h: 1.1, fontSize: PT.second, bold: true });
notes(s, "35s", "13:25-14:00", [
  ["15s", "Two contributions. We filed a question with Chromium about the forced-QUIC result, and we have drafted a post to the IETF HAPPY working group with our measurements."],
  ["20s", "One number matters there: how long to wait for a late AAAA answer. The draft now says 25 milliseconds. We measured 52.2, with QUIC forced and Happy Eyeballs version 3 on, consistent with the 50 in this build's source. Chromium's 15 is its TCP figure, so the two are not directly comparable."],
], "52.2 ms measured (QUIC forced, HappyEyeballsV3 on); 15 ms is Chromium's TCP figure.",
"B9 for the measurement. SOURCES: 52.2 ms (51.3-52.6 ms, A answer to the IPv4 Initial, S6, 20 runs). The 50 ms in this build's source is recorded in docs/findings/quic.md as Interpretation (source reading). The 15 ms is in the IETF 126 HAPPY minutes ('TCP: ... 15ms resolution delay when a AAAA response is outstanding') and in the commit message of draft PR #148, merged 28 Oct 2026 ('Chromium uses 15ms'). We have no TCP runs with HappyEyeballsV3 on. The Chromium issue was filed on 14 Dec 2026: https://issues.chromium.org/issues/596546635. The HAPPY post is a draft: do not say it was sent until its link is on the slide.");

// 19. Limitations and what next
s = content();
title(s, "Limitations, and what we would do next");
card(s, 0.6, Y0, 6.4, 5.2);
card(s, 7.3, Y0, 5.45, 5.2);
panelTitle(s, "What these data cannot show", 0.9, Y0 + 0.15, 5.8);
text(s, bullets([
  `one host, two kernels (${pick("kernels", /core on ([\d.]+-\d+)/)} for the core, ${pick("kernels", /four on ([\d.]+-\d+)/)} for the rest)`,
  "synthetic impairments, not carrier measurements",
  "real radios: one laptop, one USB access point chipset, one channel",
  "QUIC only when forced by a test flag; no HTTPS/SVCB discovery",
  "two clients, one version each; one AAAA and one A per name",
]), { x: 0.9, y: Y0 + 0.65, w: 5.9, h: 4.4, paraSpaceAfter: 8 });
panelTitle(s, "With more time", 7.6, Y0 + 0.15, 4.9);
text(s, bullets([
  "a second host",
  "QUIC discovered through HTTPS/SVCB records, with TCP available",
  "several AAAA and A records per name",
  "delay the A answer, the counterpart of S6",
  "healthy IPv6 at 50–170 ms RTT",
  "more clients and versions",
]), { x: 7.6, y: Y0 + 0.65, w: 4.95, h: 4.4, paraSpaceAfter: 8 });
notes(s, "25s", "14:00-14:25", [
  ["15s", "The limits, plainly: one host, synthetic impairments, two clients at one version each. QUIC only when forced, and the real radios are one laptop, one access point chipset and one channel."],
  ["10s", "Next: a second host, QUIC discovered the normal way, and names with several addresses."],
], "every run comes from one host - say it as a limit.",
"B6 for the real-radio scope; B11 for which dataset ran on which link.");

// What each backup slide answers. The closing slide's notes print this map.
const BACKUP_MAP = [
  ["B1", "References", "where does that figure come from?"],
  ["B2", "Prior work", "has this not been measured before?"],
  ["B3", "curl's timeout", "what if you change the timeout?"],
  ["B4", "Jitter", "what if the path is not steady?"],
  ["B5", "SYN timer", "what did you get wrong? what does the kernel do?"],
  ["B6", "Real radios, all predictions", "which predictions failed? what happened to v1? how far does it generalise?"],
  ["B7", "Real radios, near-ties", "why did curl and Chromium differ near the crossover?"],
  ["B8", "HTTPS detail", "is the HTTPS shift just the kernel? where is Chromium's extra time?"],
  ["B9", "QUIC detail", "is that a fair comparison? what does HappyEyeballsV3 change?"],
  ["B10", "Adaptive timeout, all families", "where did the adaptive policy win?"],
  ["B11", "Datasets", "what counts in 2,248, and what does not?"],
];
// 20. Thank you (the proposal's closing page: the title page's layout, with the race illustration)
s = pres.addSlide({ masterName: "TITLE", sectionTitle: S });
s.addImage({ path: path.join(__dirname, "assets", "aiori_logo.png"), x: 0.6, y: 0.45, w: 1.2, h: 1.2 * 119 / 120,
             altText: "AIORI logo" });
text(s, "Thank You for Your Attention!", { x: 0.6, y: 2.0, w: 7.0, h: 1.6, fontSize: 44, bold: true, color: BLUE });
text(s, "Questions?", { x: 0.6, y: 3.7, w: 7.0, h: 0.55, fontSize: 28 });
text(s, "NetDefenders · A3-PS028-TC278", { x: 0.6, y: 4.75, w: 7.0, h: 0.4, bold: true });
text(s, "happylab-aiori-ps-028.vercel.app", { x: 0.6, y: 5.2, w: 7.0, h: 0.35, fontSize: PT.second, color: BLUE });
race(s);
notes(s, "5s, then questions", "14:25-14:30", [
  ["5s", "Thank you. We are happy to take questions."],
], "2,248 certified runs in 11 datasets, including 1,328 in the five original datasets.",
`which slide answers which question:
${BACKUP_MAP.map(([k, what, q]) => `${k} ${what}: ${q}`).join("\n")}

IF THE DEMO OVERRAN: skip slide 12 (25 s), then slide 10 (35 s).`);

// B1. References (the proposal's bibliography page: numbered entries on one panel)
S = sec("Backup");
s = content();
title(s, "B1 · References");
const refs = [
  "D. Schinazi, T. Pauly. Happy Eyeballs Version 2: Better Connectivity Using Concurrency. RFC 8305, IETF, December 2017. (reference design)",
  "T. Pauly et al. Happy Eyeballs Version 3. draft-ietf-happy-happyeyeballs-v3-04, pinned at -04; background only, no conformance claimed.",
  "P. Sattler et al. Lazy Eye Inspection: Capturing the State of Happy Eyeballs Implementations. ACM IMC 2025, doi:10.1145/3730567.3732925.",
  "V. Bajpai, J. Schönwälder. Measuring the Effects of Happy Eyeballs. ACM/IRTF/ISOC ANRW 2016.",
  "curl documentation: --happy-eyeballs-timeout-ms (documented default 200 ms).",
  "Happy Eyeballs Webtester, happy-eyeballs.net.",
  "IETF 126 HAPPY minutes, datatracker.ietf.org/doc/minutes-126-happy (Chromium's 15 ms resolution delay, TCP).",
  "draft-ietf-happy-happyeyeballs-v3-06 (27 Nov 2026), and its pull request #148 (25 ms; “Chromium uses 15ms”).",
  "RFC 9000 (QUIC) and RFC 8446 (TLS 1.3). Background for slides 11 and 14.",
];
card(s, 0.6, Y0, 12.15, 5.2);
let ry = Y0 + 0.2;
refs.forEach((r, i) => {
  const h = r.length > 125 ? 0.62 : 0.32;   // two lines or one at 16 pt across 11.0 in
  text(s, `[${i + 1}]`, { x: 0.9, y: ry, w: 0.6, h: 0.32, fontSize: PT.second, bold: true, color: BLUE });
  text(s, r, { x: 1.5, y: ry, w: 11.0, h, fontSize: PT.second });
  ry += h + 0.12;
});
backupNotes(s, BACKUP_MAP[0][2], ["Sattler et al. are reference 3, the source of the 200 ms and 300 ms delays. References 7 and 8 are the sources of Chromium's 15 ms."],
  "[3] Sattler et al., IMC 2025: the 200 ms (curl) and 300 ms (Chromium-based browsers) they report.");

// B2. Prior work
s = content();
title(s, "B2 · Prior work: published delays beside ours");
const prow = [
  [hdr("Client"), hdr("Published CAD [3]"), hdr("Our inter-family delay, S1"), hdr("Our T (jitter-loss)")],
  ["curl", "200 ms", `${n("curl_ifd_S1")} ms`, `${n("curl_T_jl")} ms`],
  ["Chromium", "300 ms", `${n("chr_ifd_S1")} ms`, `${n("chr_T_jl")} ms`],
];
table(s, prow, { colW: [2.2, 2.9, 4.2, 2.85] });
text(s, "Our measured inter-family attempt delays (200.956 ms for curl, 301.067 ms for Chromium) match the values they published first.", { x: 0.6, y: 3.15, w: 12.15, h: 0.7, bold: true });
card(s, 0.6, 3.95, 12.15, 2.4);
panelTitle(s, "What we add", 0.9, 4.1, 11.5);
text(s, [
  { text: "the cost of racing against an oracle baseline, not measured in that work", options: { bullet: true, breakLine: true } },
  { text: "loss and jitter, with a win-fraction model; curl's timeout set to eight values", options: { bullet: true, breakLine: true } },
  { text: "a compound control that exposes the kernel's SYN timer", options: { bullet: true, breakLine: true } },
  { text: "certified datasets with hashes; uncertified data is refused", options: { bullet: true } },
], { x: 0.9, y: 4.55, w: 11.6, h: 1.75, paraSpaceAfter: 4 });
text(s, "[3] P. Sattler et al., “Lazy Eye Inspection: Capturing the State of Happy Eyeballs Implementations”, ACM IMC 2025 (arXiv 2412.00263).",
     { x: 0.6, y: 6.5, w: 12.15, h: 0.3, fontSize: PT.caption, color: MUTED });
backupNotes(s, BACKUP_MAP[1][2], ["Sattler and colleagues report 200 ms for curl and 300 ms for Chromium-based browsers, in section 5.1. They published these values before us. In our core dataset, curl's IPv4 SYN came a median 200.956 ms and Chromium's 301.067 ms after the first IPv6 SYN in S1. T adds the IPv4 handshake, so T never matches 200 or 300.", "If asked about internals: statements about what a client implements are theirs; we report packets. One refinement: we see Chromium send a second IPv6 SYN to the same address from a new port, median 250.625 ms in S1, in all 40 S1 and S2 runs.", "HappyEyeballsV3 is off by default in the Chromium build we tested (recorded in docs/findings/quic.md). We ran it on and off over QUIC only, never over TCP."],
  "200 ms and 300 ms are theirs (section 5.1); 200.956 and 301.067 ms are ours (core S1 medians).");

// B3. Timeout sweep
s = content();
title(s, "B3 · curl's timeout: T tracks timeout + IPv4 handshake");
img(s, "he", 0.45, Y0, "curl T against configured --happy-eyeballs-timeout-ms, with residual panel, he-sweep S1");
const hx = 10.2;
text(s, "8 curl variants, 50 to 500 ms, IPv6 blackholed", { x: hx, y: Y0 + 0.05, w: 2.6, h: 1.1, bold: true });
text(s, `T runs ${n("he_resid_all")} late in every variant`, { x: hx, y: 2.95, w: 2.6, h: 1.1 });
text(s, "A step between 250 and 300 ms that we cannot explain", { x: hx, y: 4.35, w: 2.6, h: 1.1 });
text(s, "he-sweep, n = 10 per cell", { x: hx, y: 6.2, w: 2.6, h: 0.35, fontSize: PT.caption, color: MUTED });
backupNotes(s, BACKUP_MAP[2][2], ["We set curl's timeout to eight values from 50 to 500 ms, with IPv6 blackholed. The prediction was written down before the run: T should be the timeout plus the IPv4 handshake. It tracks that line across the whole range.", "Say tracks, not equals: it runs 0.69 to 1.99 ms late in every variant, with a step between 250 and 300 that we do not explain. Control: curl with 200 set explicitly sent its IPv4 SYN at 200.833 ms, plain curl at 200.832."],
  `${n("he_resid_all")} late - 'tracks', never 'equals'.`);

// B4. Jitter
s = content();
title(s, "B4 · With jitter, the winner becomes a probability");
const jrows = [
  [hdr("Client"), hdr("IPv6 jitter cell"), hdr("Model"), hdr("Observed, 95% Wilson")],
  ["curl", "±50 ms each way", n("j_curl50_pred").replace(/[| ]/g, ""), n("j_curl50_obs")],
  ["curl", "±70 ms each way", n("j_curl70_pred").replace(/[| ]/g, ""), n("j_curl70_obs")],
  ["Chromium", "±50 ms each way", n("j_chr50_pred").replace(/[| ]/g, ""), n("j_chr50_obs")],
  ["Chromium", "±70 ms each way", n("j_chr70_pred").replace(/[| ]/g, ""), n("j_chr70_obs")],
];
table(s, jrows, { colW: [2.0, 3.3, 1.6, 5.25] });
tag(s, "Interpretation", 0.6, 4.45, 2.2);
text(s, "Model: P(IPv6 wins) = Φ((T − μ)/σ). All four cells match within their Wilson intervals.", { x: 3.05, y: 4.45, w: 9.7, h: 0.75 });
text(s, [
  { text: `Inputs measured independently of the outcomes: T from the no-jitter twins (${n("curl_T_jl")} / ${n("chr_T_jl")} ms, jitter-loss), μ and σ from the verify pings.`, options: { bullet: true, breakLine: true } },
  { text: "Written up together with the results, so not a pre-registered prediction. Its T values were fixed before the latency sweep, which then confirmed them.", options: { bullet: true } },
], { x: 0.6, y: 5.3, w: 12.15, h: 1.5, paraSpaceAfter: 6 });
backupNotes(s, BACKUP_MAP[3][2], ["With jitter on IPv6 the winner depends on whether that run's handshake beats T. A simple normal model matches all four cells within their intervals.", "Be precise: the model was committed together with its results, so it was not a prediction made in advance. What was fixed in advance is T, and the later latency sweep confirmed it. On real radios a related model failed for curl (slide 13)."],
  `T from the jitter-loss twins: ${n("curl_T_jl")} ms (curl), ${n("chr_T_jl")} ms (Chromium).`);

// B5. What the packets corrected
s = content();
title(s, "B5 · What the packets corrected");
card(s, 0.6, Y0, 4.3, 4.25);
panelTitle(s, "We predicted: it doubles", 0.9, Y0 + 0.2, 3.8);
text(s, `A doubling timer: SYNs at ${n("rto_pred_times")}, so gaps of about 1, 2 and 4 s.`, { x: 0.9, y: Y0 + 0.75, w: 3.75, h: 1.4 });
text(s, "Committed to the findings doc on 21 Nov 2026 at 18:02 UTC, with results pending, before the campaign's first session.",
     { x: 0.9, y: Y0 + 2.4, w: 3.75, h: 1.4, fontSize: PT.second, color: MUTED });
text(s, "The captures showed: gap to the next SYN on the same socket (Gv6c30)", { x: 5.2, y: Y0, w: 7.55, h: 0.75, bold: true });
const g = (k) => n(k).replace("median ", "");
const rto = [
  [hdr("Retransmission"), hdr("curl"), hdr("Chromium")],
  ["1st", g("rto_curl_1"), g("rto_chr_1")],
  ["2nd", g("rto_curl_2"), g("rto_chr_2")],
  ["3rd", g("rto_curl_3"), g("rto_chr_3")],
  ["4th", g("rto_curl_4"), "none"],
];
table(s, rto, { x: 5.2, y: 2.35, w: 7.55, colW: [2.55, 2.5, 2.5] });
text(s, "About 1 s every time, up to the fifth SYN.", { x: 5.2, y: 5.2, w: 7.55, h: 0.4, bold: true });
tag(s, "Interpretation", 0.6, 6.1, 2.2);
text(s, "matches net.ipv4.tcp_syn_linear_timeouts = 4 in hl-client", { x: 3.05, y: 6.1, w: 9.7, h: 0.42, valign: "middle" });
backupNotes(s, BACKUP_MAP[4][2], ["With IPv4 blackholed and 30% loss on IPv6, the kernel's SYN retransmissions become visible. We predicted a doubling timer: 1, 2, 4 seconds. That prediction is in the git history before the campaign ran.", "The captures showed about one second between every SYN, up to the fifth, for both clients. Our reading, labelled as interpretation, is that this matches tcp_syn_linear_timeouts, which is 4 in our client namespace. We kept the wrong prediction visible."],
  "about 1 s between SYNs (1037.0 ms first gap for curl, then 1023.9 ms) - not 1, 2, 4 s.");

// B6. Real radios: every prediction
s = content();
title(s, "B6 · Real 802.11 radios: every prediction, scored");
tag(s, "Real 802.11 radios", 0.6, Y0 - 0.1, 2.6);
text(s, `${n("wr_score")}. Shaped by the v1 pilot. Not certified, not in either total.`, { x: 3.4, y: Y0 - 0.1, w: 9.35, h: 0.42, fontSize: PT.second, valign: "middle", bold: true });
const F = (t) => ({ text: t, options: { bold: true, color: RED } });
table(s, [
  [hdr("What was predicted"), hdr("Held"), hdr("Failed, with the measured value")],
  ["Winning family, S1–S6 and C0 (W1, W2)", "2", "–"],
  ["Inter-family attempt delay (D1)", "1", "–"],
  ["TCP setup: medians, sign and spread (T1–T6)", "5", F(`T6: ${n("wr_t6")}`)],
  ["Scenario penalties (P1–P5)", "5", "–"],
  ["DNS time (N1)", "1", "–"],
  ["The link and the server side (L1–L4)", "3", F(`L4: ${n("wr_l4")}`)],
  ["Lab checks and driver counters (K1, K2)", "2", "–"],
  ["Near the crossover (X1 per client, X2)", "1", F(`X1 curl: ${xc("wr_x_curl")[1]}, predicted ${xc("wr_x_curl")[0]}. X2: ${n("wr_x2")}`)],
], { y: 1.95, colW: [4.55, 0.8, 6.8], rowH: [0.4, 0.38, 0.38, 0.38, 0.38, 0.38, 0.38, 0.38, 0.62], fontSize: 15 });
text(s, bullets([
  "v1's own prediction was never tested, except its machine check (M1), which held: the v1 campaign never ran.",
  "Scope: one laptop, one USB access point chipset, one channel, one position, power save off; DNS not over the air.",
]), { x: 0.6, y: 5.95, w: 12.15, h: 0.85, fontSize: PT.second, paraSpaceAfter: 4 });
backupNotes(s, BACKUP_MAP[5][2], [
  "All 24 predictions are counted here: 20 held and 4 failed. Predictions and scoring code were committed before any v2 data, and neither changed after it. But the v1 pilot shaped the design, the checks and the predicted numbers, so this is not an independent test of v1.",
  "v1 stopped after its pilot because the link's median moved by 1.0 to 2.1 ms between rounds, more than its checks allowed. Do not generalise: one laptop holds both radios, with one access point chipset, on one channel.",
  "Timing accuracy: the attempt delay and DNS timings are intervals on the client's own clock, so radio jitter does not enter them. Setup time, penalties and the winner near the crossover include radio round trips."],
  "20 held, 4 failed: T6, L4, X1 for curl, X2.");

// B7. Real radios: near-ties
s = content();
title(s, "B7 · Real 802.11 radios: the near-ties");
tag(s, "Real 802.11 radios", 0.6, Y0 - 0.1, 2.6);
text(s, "Exploratory: looked at after the data, predicted by nobody, and it changes no verdict.", { x: 3.4, y: Y0 - 0.1, w: 9.35, h: 0.42, fontSize: PT.second, valign: "middle", bold: true });
text(s, bullets([
  `The SYN-ACK that left the access point ahead also reached the client ahead, in ${n("wr_same")}.`,
  `IPv6's left ahead in ${pick("wr_v6left", /(\d+) runs/)} runs: IPv6 won all of them.`,
  `IPv4's left ahead in ${pick("wr_v4left", /(\d+) runs/)}, by at most ${pick("wr_v4left", /[\d.]+ ms/)}. Both then reached the client at most ${n("wr_gap")} apart:`,
]), { x: 0.6, y: 2.05, w: 12.15, h: 1.5, paraSpaceAfter: 6 });
table(s, [
  [hdr("IPv4's SYN-ACK left ahead"), hdr("Runs"), hdr("IPv6 won"), hdr("IPv4 won")],
  ["curl, IPv6 RTT 220 ms", ...row("wr_tie_curl").slice(1)],
  ["Chromium, IPv6 RTT 320 ms", ...row("wr_tie_chr").slice(1)],
], { y: 3.75, colW: [5.4, 2.25, 2.25, 2.25] });
text(s, "The captures do not show why the two clients differ here, and we claim no reason.", { x: 0.6, y: 5.5, w: 12.15, h: 0.4, bold: true });
tag(s, "Interpretation", 0.6, 6.15, 2.2);
text(s, `This covers the return leg only. The uplink did matter: with equal uplink times, the order would have changed in ${pick("wr_uplink", /\d+/)} of 200 runs.`,
     { x: 3.05, y: 6.05, w: 9.7, h: 0.65, fontSize: PT.second, valign: "middle" });
backupNotes(s, BACKUP_MAP[6][2], [
  "We do not know. In the 35 near-ties, IPv4's SYN-ACK left the access point slightly ahead. curl ended on IPv6 in all ten of its cases and Chromium on IPv4 in all 25. Both SYN-ACKs reached the client within 0.012 ms of each other. The captures do not show a reason, and we claim none.",
  "Do not say that the radio played no part: on the way back the order never changed, but uplink times changed the order in 17 of 200 runs."],
  "35 near-ties: curl 10 of 10 to IPv6, Chromium 25 of 25 to IPv4.");

// B8. HTTPS detail
s = content();
title(s, "B8 · HTTPS: the kernel step, and Chromium's extra time");
text(s, "TCP setup, median ms. The control is plain HTTP on the HTTPS campaign's kernel.", { x: 0.6, y: Y0 - 0.05, w: 12.15, h: 0.35, fontSize: PT.second });
const ctl = (c) => { const [a, b, c0, c1, h, k, d] = c; return [`${a} ${b}`, c0, c1, h, k.replace(/ \[.*/, ""), d.replace(/ \[.*/, "")]; };
table(s, [
  [hdr("Cell"), hdr("Core HTTP, 7.0.0-38"), hdr("Control HTTP, 7.0.0-43"), hdr("HTTPS, 7.0.0-43"), hdr("Kernel step"), hdr("TLS step")],
  ctl(row("hh_ctl_cc")), ctl(row("hh_ctl_cs")), ctl(row("hh_ctl_hc")), ctl(row("hh_ctl_hs")),
], { y: 1.95, colW: [1.95, 2.3, 2.5, 2.1, 1.65, 1.65], rowH: 0.42, fontSize: PT.second });
text(s, "S2–S6 have no same-kernel control, so their share of the shift is not measured.", { x: 0.6, y: 4.2, w: 12.15, h: 0.35, fontSize: PT.second, color: MUTED });
card(s, 0.6, 4.7, 12.15, 2.05);
panelTitle(s, "Where the time to secure connection goes, beyond setup plus one RTT", 0.9, 4.8, 11.5);
text(s, bullets([
  `Chromium: ${pick("hh_chr_after", /^[\d.–]+ ms/)} between the server's handshake flight and the client's encrypted reply`,
  `its NetLog records a certificate verification job of ${pick("hh_cert", /[\d–]+ ms/)} in that interval (client log)`,
  `curl: ${pick("hh_curl_before", /^[\d.–]+ ms/)} before its ClientHello; not explained, as no client log covers it`,
]), { x: 0.9, y: 5.25, w: 11.6, h: 1.4, fontSize: PT.second, paraSpaceAfter: 4 });
backupNotes(s, BACKUP_MAP[7][2], [
  "The core ran on kernel 7.0.0-38 and HTTPS on 7.0.0-43, so we ran a plain-HTTP control on the newer kernel. In three of the four cells the kernel step is larger than the TLS step. TLS moves setup by -0.12 to +0.16 ms.",
  "Chromium's extra time sits at the client, after the server's flight. Its log shows certificate verification there. That most of the time belongs to verification is our interpretation. We do not say what either client implements."],
  "TLS step -0.12 to +0.16 ms.");

// B9. QUIC detail
s = content();
title(s, "B9 · QUIC forced by a test flag: the detail");
const qr = (c) => [c[0], c[1], c[2], c[6], c[7]];
table(s, [
  [hdr("Cell"), hdr("Winner, TCP"), hdr("Winner, QUIC: HEv3 off / on"), hdr("TCP + TLS (ms)"), hdr("QUIC setup: HEv3 off / on (ms)")],
  qr(row("q_c0")), qr(row("q_s1")), qr(row("q_s2")), qr(row("q_s3")), qr(row("q_s6")),
], { y: Y0 - 0.05, colW: [0.9, 1.9, 3.75, 2.0, 3.6], rowH: 0.4, fontSize: PT.second });
card(s, 0.6, 4.05, 6.0, 2.75);
panelTitle(s, "Not a like-for-like pair", 0.85, 4.15, 5.5);
text(s, bullets([
  "same start: the run's earliest attempt packet",
  "TCP + TLS ends at the client's earliest encrypted record, QUIC at its earliest application-key packet",
  `that QUIC end came ${pick("q_end_off", /^[\d.–]+/)} ms (HEv3 off) or ${pick("q_end_on", /^[\d.–]+/)} ms (on) after the client's earliest Handshake packet`,
]), { x: 0.85, y: 4.6, w: 5.6, h: 2.1, fontSize: PT.second, paraSpaceAfter: 4 });
card(s, 6.75, 4.05, 6.0, 2.75);
panelTitle(s, "What else the runs showed", 7.0, 4.15, 5.5);
text(s, bullets([
  "200 of 200 runs: one attempt, to one address",
  `S6 with HEv3 on: IPv4, ${pick("up_gap", /^[\d.]+ ms/)} after the A answer, before the AAAA answer arrived`,
  "expecting QUIC to behave as TCP did failed in S1 and S2, and in S6 with HEv3 on; a source reading got the winners right and missed two S1 details",
]), { x: 7.0, y: 4.6, w: 5.6, h: 2.1, fontSize: PT.second, paraSpaceAfter: 4 });
backupNotes(s, BACKUP_MAP[8][2], [
  "The two metrics start at the same point and end at different packets, so compare the pattern, not the milliseconds. The differences between QUIC and TCP are much larger than the gap between the two end points, so the direction stands.",
  "We registered two hypotheses. The TCP-based one failed in S1 and S2 for both settings, and in S6 with HappyEyeballsV3 on. The one from reading the source had every winner right. It missed two details of the S1 description: the 4 s close fell just under the window in one run per setting, and ICMP errors appeared on the DNS link, though none on the QUIC path.",
  "If asked why S1 has no IPv4 attempt: the packets do not show it, and we make no claim. We have no TCP runs with HappyEyeballsV3 on."],
  "0 of 40 loads in S1; 52.2 ms in S6 with HappyEyeballsV3 on.");

// B10. Adaptive timeout, all families
s = content();
title(s, "B10 · Adaptive timeout: all five families");
const fr = { B: row("at_hB"), C: row("at_hC"), D: row("at_hD"), E: row("at_hE") };
const fam = (c) => {
  const k = c[0][0], pt = (v) => v.replace(/ \[.*/, ""), d = fr[k] ? `${fr[k][4]} (${fr[k][1]})` : "not tested";
  return [c[0], pt(c[1]), pt(c[2]), pt(c[3]), pt(c[4]), bold(pt(c[5])), k === "D" ? { text: d, options: { bold: true, color: GREEN } } : d];
};
table(s, [
  [hdr("Sequence family"), hdr("fixed 200"), hdr("trivial"), hdr("adaptive"), hdr("adaptive-rtt"), hdr("fixed 100"), hdr("vs frontier (IPv6 share)")],
  fam(row("at_A")), fam(row("at_B")), fam(row("at_C")), fam(row("at_D")), fam(row("at_E")),
], { y: Y0, colW: [3.2, 1.4, 1.25, 1.35, 1.6, 1.4, 1.95], rowH: 0.46, fontSize: PT.second });
tag(s, "Derived (pcap − lab RTT)", 0.6, 4.75, 3.3);
text(s, "Mean TCP setup, ms. Last column: adaptive-rtt, ms faster (+) or slower (−) than the frontier, and its share of slow-IPv6 (S3) connections won by IPv6.", { x: 4.1, y: 4.75, w: 8.65, h: 0.42, fontSize: PT.second, valign: "middle", color: MUTED });
text(s, bullets([
  "S1 is the IPv6 blackhole, S3 is IPv6 +150 ms. Fixed 100 ms has the lowest mean time of these policies in all five families, but it moves every slow-IPv6 connection to IPv4.",
  `The frontier is the best mix of fixed waits ≥ 100 ms that keeps as many slow-IPv6 connections on IPv6. adaptive-rtt is above it only in D, by ${pick("at_front", /[\d.]+ ms/)} (1–2 %). We had expected none.`,
]), { x: 0.6, y: 5.35, w: 12.15, h: 1.45, fontSize: PT.second, paraSpaceAfter: 5 });
backupNotes(s, BACKUP_MAP[9][2], [
  "Two different tests, so keep them apart. On mean time, fixed 100 ms is faster than every history-based policy in every family: in D, 81.1 ms against 97.6 for adaptive-rtt. Against the frontier, which also asks how many slow-IPv6 connections stay on IPv6, adaptive-rtt wins once, by 1.52 ms in D. We had registered 'on or behind', so that is our one miss.",
  "The margin is small and holds for these synthetic sequences, not in general. The lab has no healthy IPv6 path between 50 and 170 ms, which is where a computed wait would matter most. Curl only, 10 runs per cell."],
  "+1.52 ms over the frontier in D; still slower than fixed 100 ms on mean time there.");

// B11. Datasets. The rows are read from docs/datasets/README.md, the table the totals are derived from.
s = content();
title(s, "B11 · What is counted, and what is not");
table(s, [
  [hdr("Dataset"), hdr("Runs"), hdr("Certified"), hdr("Original five"), hdr("What it is")],
  ...ds.map(([a, b, c, d, e]) => [a, b, c, d, e.replace(/ \(the frozen core dataset.*\)/, ", frozen")].map((v) => ({ text: v, options: { color: c === "yes" ? INK : MUTED, bold: c === "yes" && v === a } }))),
], { y: 1.35, colW: [2.5, 0.8, 1.05, 1.3, 6.5], rowH: 0.295, fontSize: 12, margin: [0, 0.1, 0, 0.1] });
text(s, `Certified: ${n("cert_runs")}. Of those, the five original datasets: ${pick("core5_runs", /^[\d,]+ runs/)}.`,
     { x: 0.6, y: 6.55, w: 12.15, h: 0.35, fontSize: PT.second, bold: true });
backupNotes(s, BACKUP_MAP[10][2], [
  "Certified means: listed in a manifest, and every record passes the checks. Real-network and real-radio data are never certified and never counted, however clean they are. Two rows have 0 runs: the first real-radio design, whose campaign never ran."],
  "2,248 certified runs in 11 datasets, including 1,328 in the five original datasets.");

// ---- write ---------------------------------------------------------------------------------
if (pres.slides.length !== TALK + BACKUP) throw new Error(`${pres.slides.length} slides, expected ${TALK + BACKUP}`);
module.exports = { FIGURES };
if (require.main === module) {
  const out = path.join(__dirname, "HappyLab_PS028_TC278.pptx");
  pres.writeFile({ fileName: out }).then((f) => {
    // pptxgenjs writes directory entries into the ZIP; cloud viewers refuse them.
    require("child_process").execFileSync("zip", ["-dq", f, "*/"]);
    console.log("wrote", f);
  });
}
