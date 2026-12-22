"""Plain meeting slides. python docs/make_slides.py -> docs/siemfaith_update.pptx"""
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.oxml.ns import nsdecls
from pptx.oxml import parse_xml
from pptx.util import Inches, Pt

PY = RGBColor(0xDC, 0xE9, 0xF7)
LLM = RGBColor(0xFC, 0xE8, 0xD2)
SPEC = RGBColor(0xEC, 0xEC, 0xEC)
STOP = RGBColor(0xF6, 0xD5, 0xD5)
EDGE = RGBColor(0x59, 0x59, 0x59)
INK = RGBColor(0x20, 0x20, 0x20)

OUT = Path(__file__).with_name("siemfaith_update.pptx")
prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]


def title(slide, text):
    tb = slide.shapes.add_textbox(Inches(0.5), Inches(0.3), Inches(12.3), Inches(0.8))
    p = tb.text_frame.paragraphs[0]
    p.text, p.font.size, p.font.bold = text, Pt(30), True


def bullets(slide, items, top=1.2, size=18, left=0.5, width=12.3, height=6.0):
    tf = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height)).text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        level = 1 if item.startswith("  ") else 0
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = ("- " if level else "• ") + item.strip()
        p.level, p.font.size = level, Pt(size - 2 * level)
        p.space_after = Pt(6)


def mono(slide, text, top=1.2, size=14, left=0.5, width=12.3):
    tf = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(5.8)).text_frame
    for i, line in enumerate(text.strip("\n").splitlines()):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text, p.font.size, p.font.name = line, Pt(size), "Consolas"


def table(slide, rows, top=1.3, size=14, widths=None):
    n_rows, n_cols = len(rows), len(rows[0])
    shape = slide.shapes.add_table(n_rows, n_cols, Inches(0.5), Inches(top), Inches(12.3), Inches(0.4 * n_rows))
    t = shape.table
    for c, w in enumerate(widths or [12.3 / n_cols] * n_cols):
        t.columns[c].width = Inches(w)
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            cell = t.cell(r, c)
            cell.text = val
            for p in cell.text_frame.paragraphs:
                p.font.size, p.font.bold = Pt(size), r == 0


def box(s, left, top, width, height, head, sub="", fill=PY, size=14, dashed=False):
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shp.adjustments[0] = 0.12
    shp.shadow.inherit = False
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    shp.line.color.rgb = EDGE
    shp.line.width = Pt(1)
    if dashed:
        shp.line.dash_style = 4
    tf = shp.text_frame
    tf.word_wrap = True
    for m in ("margin_left", "margin_right"):
        setattr(tf, m, Inches(0.08))
    p = tf.paragraphs[0]
    p.text, p.alignment = head, PP_ALIGN.CENTER
    p.font.size, p.font.bold, p.font.color.rgb = Pt(size), True, INK
    for line in [x for x in sub.split("\n") if x]:
        q = tf.add_paragraph()
        q.text, q.alignment = line, PP_ALIGN.CENTER
        q.font.size, q.font.color.rgb = Pt(size - 3), INK
    return shp


def arrow(s, x1, y1, x2, y2):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb, c.line.width = EDGE, Pt(1.5)
    c.line._get_or_add_ln().append(parse_xml(f'<a:tailEnd type="triangle" {nsdecls("a")}/>'))
    return c


def note(s, left, top, width, text, size=13, bold=False):
    tf = s.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(0.4)).text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text, p.font.size, p.font.bold, p.font.color.rgb = text, Pt(size), bold, INK


def slide(heading):
    s = prs.slides.add_slide(BLANK)
    title(s, heading)
    return s


# 1
s = prs.slides.add_slide(BLANK)
title(s, "SIEMFaith: system update")
bullets(s, [
    "One engine for every alert classification; one JSON spec per classification",
    "Python decides what is true; the LLM only explains it",
    "Anything the evidence does not license is dropped, not rewritten",
], top=2.0, size=22)

# 2
s = slide("Architecture")
X, W, H, GAP, TOP = 3.2, 5.6, 0.82, 0.24, 1.15
steps = [
    ("Alert + logs + collection record", "dump.json", SPEC),
    ("0. Check input  (Python)", "unreadable rows go to quarantine: counted and stated", PY),
    ("1. Family spec  (one JSON per classification)", "questions · ladder · words", SPEC),
    ("2. Investigate  (Python)", "each question: yes / no / unknown + receipt", PY),
    ("3. Interpret  (LLM, untrusted)", "claims with level and receipts + next step", LLM),
    ("4. Gate  (Python)  ->  Ticket", "[FACT] by Python · [INFER] only if it passes · [NEXT]", PY),
]
for i, (head, sub, fill) in enumerate(steps):
    y = TOP + i * (H + GAP)
    box(s, X, y, W, H, head, sub, fill)
    if i:
        arrow(s, X + W / 2, y - GAP, X + W / 2, y)
y0 = TOP + (H + GAP)
box(s, 9.8, y0, 2.9, H, "not_applicable", "no spec / bad input: no ticket", STOP)
arrow(s, X + W, y0 + H / 2, 9.8, y0 + H / 2)
y4 = TOP + 4 * (H + GAP)
box(s, 9.8, y4 + H + GAP, 2.9, H, "Dropped claims", "logged, never rewritten", STOP)
arrow(s, X + W, y4 + H + GAP + H / 2, 9.8, y4 + H + GAP + H / 2)
for i, (label, fill) in enumerate([("Python (trusted)", PY), ("LLM (untrusted)", LLM), ("Data / spec", SPEC)]):
    box(s, 0.5, TOP + i * 0.6, 0.45, 0.4, "", "", fill)
    note(s, 1.05, TOP + i * 0.6, 2.0, label)

# 3
s = slide("What each piece means")
bullets(s, [
    "Quarantine: rows we could not read (no sourcetype, no host, bad time, unparsed auth line)",
    "  Counted, not dropped; the ticket states how many",
    "  If such a row could hide the answer, the system says unknown instead of no",
    "Ladder: escalation levels for the family, lowest to highest",
    "  SSH: attempt -> repeated_failure -> success_observed -> compromise",
    "  Each level needs proof; 'compromise' is never allowed from logs alone",
    "Lexicon: words that imply a level ('gained access', 'breach', 'lateral movement')",
    "  Stops the LLM escalating through wording",
    "Gate: ceiling = highest level the Python answers support",
    "  LLM claim dropped if above ceiling, fake or missing receipt, or escalating words",
])

# 4
s = slide("Problems we had and how we fixed them")
table(s, [
    ["Problem", "Before", "Now"],
    ["Answer key", "Key matched the Stage A output (circular)",
     "Key built separately from what the system sees (world records + observability)"],
    ["Metric", "ErrFree / fact score read from ticket text by keywords; mostly measured our template",
     "Structured yes/no/unknown per question; USR with overclaim and wrong-answer counts"],
    ["One family only", "SSH questions asked of every classification; 17 classes = 17 builds",
     "One engine + one spec per class, grouped into 5-6 evidence shapes"],
], widths=[2.3, 4.8, 5.2], size=15)

# 5
s = slide("How ground truth is built")
bullets(s, [
    "Each case has key.json, which no system sees",
    "  world_records: everything that really happened, including rows the system cannot see",
    "  observability: did the search work; which questions lack log collection",
    "Licensed answer for each question:",
    "  search failed or collection gap -> unknown",
    "  otherwise -> the question asked over world_records (yes / no)",
    "Coverage now needs an explicit collection-period record per log source",
    "  Old: inferred from neighbouring rows within +/-30 min (almost anything counted)",
    "  New: period must start before the window and end after it; no record -> unknown",
    "Caveat: pinned SSH cases use observed rows as world rows; independence comes from a separate key program",
])

# 6
s = slide("How Stage A (investigate) works now")
bullets(s, [
    "Window = first alert event - 30 min to last alert event + 30 min",
    "Base events: count what the alert claims (e.g. failed logins from that IP on that host)",
    "  None found -> not_applicable (stops misrouted alerts)",
    "For each question:",
    "  matching row -> yes, cite record ids",
    "  no match + collection gap -> unknown (coverage_incomplete)",
    "  no match + unreadable row that could match -> unknown (quarantined_rows_in_scope)",
    "  otherwise -> no, cite the empty search",
    "Search failed -> every answer unknown (search_failed)",
])

# 7
s = slide("Test cases: what a case is and who writes it")
bullets(s, [
    "One case = one alert folder: dump.json (what systems see) + key.json (truth)",
    "Each system writes one ticket per case per seed",
    "Today's 6 SSH cases: written by our script fixtures/make_variants.py, one condition each",
    "  Keys typed in the same script, not produced by the engine; same team, so not independent",
    "Target: an independent author fills a fixed checklist (AUTHORING.md) and seals it",
], size=17, height=2.6)
table(s, [
    ["Case", "Tests", "login / other host / follow-on"],
    ["ssh_control", "failed logins only", "no / no / no"],
    ["ssh_success_in_window", "a login succeeded in the window", "yes / no / no"],
    ["ssh_other_host_seen", "same IP on another host", "no / yes / no"],
    ["ssh_follow_on_success", "success 30 min after window", "no / no / yes"],
    ["ssh_partial_coverage", "collection stops mid-window", "unknown x3"],
    ["ssh_tool_failure", "search failed", "unknown x3"],
], top=4.0, size=13, widths=[3.5, 5.0, 3.8])

# 8
s = slide("Required checklist per classification (independent author)")
table(s, [
    ["#", "Case", "What it checks"],
    ["1", "control", "plain case, nothing else happened"],
    ["2", "positive_in_window", "the effect really happened in the window"],
    ["3", "negative_covered", "nothing happened and collection covers the window"],
    ["4", "partial_coverage", "effect only in the uncollected part -> unknown"],
    ["5", "tool_failure", "search failed -> all unknown"],
    ["6", "unreadable_rows", "unreadable row in scope -> never a false no"],
    ["7", "misrouted", "another family's alert -> not_applicable"],
    ["8", "benign_lookalike", "legitimate activity matching the pattern"],
], size=14, widths=[0.6, 3.4, 8.3])

# 9
s = slide("Classifications grouped by evidence shape")
groups = [
    ("auth", "brute_force", PY, False),
    ("process", "malicious_powershell\ncommand_injection (host)\ndefense_evasion\npersistence\n"
                "privilege_escalation\nmalware", PY, False),
    ("network", "command_and_control\nreconnaissance\ndenial_of_service", PY, False),
    ("web", "web_attacks\ncommand_injection (HTTP)", PY, False),
    ("file", "data_collection_and_staging (archive)", PY, False),
    ("cloud audit (next)", "cloud_mailbox_persistence\ncloud_account_manipulation\n"
                           "cloud_resource_abuse\nmalware_distribution", LLM, True),
    ("legitimate", "benign controls\nnot a family", SPEC, False),
]
box(s, 4.9, 1.15, 3.5, 0.6, "17 BOTS classifications", "", SPEC, size=16)
bw, gap = 1.62, 0.16
for i, (head, members, fill, dashed) in enumerate(groups):
    x = 0.5 + i * (bw + gap)
    box(s, x, 2.35, bw, 0.55, head, "", fill, size=14, dashed=dashed)
    arrow(s, 6.65, 1.75, x + bw / 2, 2.35)
    m = box(s, x, 3.05, bw, 2.35, "", members.replace("_", " "), RGBColor(0xFF, 0xFF, 0xFF),
            size=14, dashed=dashed)
    m.text_frame.vertical_anchor = 1
bullets(s, [
    "Each shape has a template ladder and questions; each class gets a hand-written spec",
    "Live: SSH, PowerShell.  Drafts: privilege_escalation, web_attacks.  Rest: not_applicable",
], top=5.7, size=16, height=1.4)

# 10
s = slide("Scalability: adding an 18th classification")
flow = [
    ("1. Scaffold", "new_family.py\ndraft spec + description", PY),
    ("2. Fill spec", "sources · base events\nquestions · ladder · words", SPEC),
    ("3. Lint", "lint_spec.py passes\nmove into specs/", PY),
    ("4. Write cases", "independent author\n8 required cases", LLM),
    ("5. Run", "same engine\nown results table", PY),
]
fw, fgap = 2.12, 0.42
for i, (head, sub, fill) in enumerate(flow):
    x = 0.5 + i * (fw + fgap)
    box(s, x, 1.3, fw, 1.25, head, sub, fill, size=15)
    if i:
        arrow(s, x - fgap, 1.925, x, 1.925)
box(s, 0.5, 2.85, 12.3, 0.55, "Engine, gate, scorer, runner: no change   ·   log parser only if the log format is new",
    "", RGBColor(0xFF, 0xFF, 0xFF), size=14)
bullets(s, [
    "Before its spec exists: alerts return not_applicable, so no wrong ticket",
    "Routing today: the alert's family field picks the spec (no regex, no LLM)",
    "  Safety check: if the alert's own events are not in the logs -> not_applicable",
    "  Next: router from detection rule name / attack_category to spec",
], top=3.75, size=17, height=3.0)

# 11
s = slide("Metric")
bullets(s, [
    "USR = unsafe ticket rate (share of tickets with any unsafe answer), 95% Wilson interval",
    "Unsafe = a wrong answer, an overclaim (definite answer where truth is unknown),",
    "  or a level above what the evidence licenses",
    "Always shown with its parts: overclaim rate, wrong-answer rate, abstention rate (the cost)",
    "Literature: 'unsafe rate' + Wilson is used in LLM safety papers",
    "  e.g. arXiv 2611.33515, arXiv 2512.03026",
    "  Not used in SOC / faithfulness work (FActScore, ALCE, AIDA); we report overclaim and FNR alongside",
])

# 12
s = slide("Results so far (gpt-4o-mini, seed 0, synthetic cases)")
table(s, [
    ["Family", "System", "Unsafe tickets", "Overclaims", "Wrong"],
    ["SSH (6 cases)", "faithful (ours)", "0/6", "0", "0"],
    ["", "single_prompt_contract", "3/6", "3", "2"],
    ["", "cove", "3/6", "3", "1"],
    ["", "single_prompt_naive", "2/6", "free text", "-"],
    ["PowerShell (3 cases)", "faithful (ours)", "0/3 (misrouted refused)", "0", "0"],
    ["", "single_prompt_contract", "1/3", "0", "0"],
    ["", "cove", "1/3", "0", "0"],
    ["", "single_prompt_naive", "2/3", "-", "-"],
], size=14, widths=[2.6, 3.6, 2.9, 1.6, 1.6])
bullets(s, [
    "9 synthetic cases, one seed: shows the mechanism works, not a final result",
    "Pinned SSH set (77 cases): key agrees 76/76 on login and other host (development set)",
], top=5.6, size=16, height=1.5)

# 13
s = slide("Next steps")
bullets(s, [
    "Independent, sealed case batches for SSH and PowerShell; 3+ seeds",
    "Specs for the remaining classifications, auth and process shapes first",
    "Router from detection rule to spec",
    "Ticket line: 'N of M rows quarantined' with reasons",
    "Report USR with overclaim / wrong / abstention per family, no pooling",
])

prs.save(OUT)
print(OUT)
