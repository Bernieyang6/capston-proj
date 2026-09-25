"""Build the editable October PPTX from verified repository result files.

Requires python-pptx 1.0.2. All charts use native PowerPoint shapes, and
speaker notes carry methods, caveats, and source references.
"""

from __future__ import annotations

import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
OUTPUT = RESULTS / "OCTOBER_CAPSTONE_PROGRESS.pptx"

audit = json.loads((RESULTS / "incident_audit.json").read_text())
model = json.loads((RESULTS / "ml_baseline.json").read_text())
windows = json.loads((RESULTS / "window_support.json").read_text())
readme = (ROOT / "README.md").read_text()

# Fail before creating slides if a source file differs from the recorded run.
assert audit["totals"]["incidents"] == 5411
assert audit["totals"]["alerts"] == 2655236
assert len(windows) == 8
assert audit["totals"]["covered_intervals"] == audit["totals"]["intervals"] == 79
assert audit["incident_size"]["max"] == 546609
assert round(audit["duration_seconds"]["max"] / 3600, 3) == 106.325
assert audit["evidence_phase_counts_0_1_2plus"]["2"] == 31
assert sum(value["nonempty_windows"] for value in windows.values()) == 158025
assert model["window_population"]["unlabeled"] == 150005
assert sum(fold["test_windows"] for fold in model["folds"]) == 8020
assert len(model["feature_names"]) == 21
assert model["pooled"]["model"]["confusion_matrix"][0][0] == 5
assert model["pooled"]["model"]["confusion_matrix"][5][5] == 2
assert model["pooled"]["model"]["per_class"]["reverse_shell"]["predicted"] == 249
assert all(fold["rule_definition"]["threshold"] == 10 for fold in model["folds"])
assert "2,655,821 loaded records" in readme
assert "2,600,263 in eight" in readme and "55,558 in eight" in readme
assert "423.64 s" in readme and "4,344,916 KiB" in readme

NAVY = "0C1524"
PANEL = "15243A"
PANEL2 = "1C304A"
WHITE = "F2F7FB"
MUTED = "AFC1D1"
TEAL = "36D5C4"
BLUE = "71B4FF"
GOLD = "FFC86C"
RED = "FF7885"
SLATE = "6C839A"
EDGE = "30465E"

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)


def rgb(value: str) -> RGBColor:
    return RGBColor.from_string(value)


def box(slide, x, y, w, h, fill=PANEL, line=None, radius=True):
    shape = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE,
        Inches(x), Inches(y), Inches(w), Inches(h),
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = rgb(fill)
    shape.line.fill.background() if line is None else None
    if line is not None:
        shape.line.color.rgb = rgb(line)
        shape.line.width = Pt(1.2)
    if radius:
        shape.adjustments[0] = 0.12
    return shape


def text(slide, value, x, y, w, h, size=18, color=WHITE, bold=False,
         align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.MIDDLE, font="Aptos"):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = shape.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = Inches(0.01)
    frame.margin_right = Inches(0.01)
    frame.margin_top = Inches(0.01)
    frame.margin_bottom = Inches(0.01)
    frame.vertical_anchor = valign
    paragraph = frame.paragraphs[0]
    paragraph.alignment = align
    paragraph.space_after = Pt(0)
    run = paragraph.add_run()
    run.text = str(value)
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = rgb(color)
    return shape


def line(slide, x1, y1, x2, y2, color=EDGE, width=1.5):
    shape = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1),
                                       Inches(y1), Inches(x2), Inches(y2))
    shape.line.color.rgb = rgb(color)
    shape.line.width = Pt(width)
    return shape


def slide_base(number: int, title: str, kicker="OCTOBER PROGRESS"):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = rgb(NAVY)
    box(slide, 0.62, 0.32, 0.12, 0.22, TEAL, radius=False)
    text(slide, f"CS4094  /  {kicker}", 0.84, 0.28, 7.0, 0.33, 11, MUTED, True)
    text(slide, title, 0.65, 0.73, 12.0, 0.78, 29, WHITE, True)
    line(slide, 0.65, 7.07, 12.68, 7.07)
    text(slide, "AI-Assisted Security Alert Triage System", 0.66, 7.13, 8.2, 0.19, 9, MUTED)
    text(slide, f"{number:02d} / 09", 11.85, 7.13, 0.82, 0.19, 9, MUTED, align=PP_ALIGN.RIGHT)
    return slide


def pill(slide, value, x, y, w, fill=PANEL2, color=WHITE, size=13):
    box(slide, x, y, w, 0.39, fill)
    text(slide, value, x + 0.11, y + 0.02, w - 0.22, 0.34, size, color, True)


def note(slide, body: str):
    slide.notes_slide.notes_text_frame.text = body.strip()


# 1. Project purpose and visible incident-count caveat.
s = slide_base(1, "An offline pipeline groups and ranks security alerts")
text(s, "From low-level alert volume to candidate cards with evidence", 0.72, 1.57,
     11.9, 0.45, 20, MUTED)
box(s, 0.76, 2.36, 5.14, 2.38, PANEL)
text(s, "2,655,821", 1.09, 2.66, 4.57, 0.97, 46, WHITE, True)
text(s, "raw alert records", 1.12, 3.78, 4.4, 0.42, 20, MUTED)
text(s, "→", 6.14, 3.08, 0.94, 0.72, 38, TEAL, True, PP_ALIGN.CENTER)
box(s, 7.29, 2.36, 5.13, 2.38, PANEL)
text(s, "5,411", 7.63, 2.66, 4.50, 0.97, 46, TEAL, True)
text(s, "ranked candidate cards", 7.66, 3.78, 4.36, 0.42, 20, MUTED)
box(s, 0.75, 5.37, 11.67, 0.72, "233044")
text(s, "5,411 cards ≠ 5,411 verified incidents", 1.08, 5.48,
     11.06, 0.47, 24, GOLD, True)
note(s, """
Goal: reduce the alert-review workload through exact deduplication, correlation,
rule-based ranking, and evidence-backed MITRE ATT&CK explanations. The count
of 5,411 comes from the completed correlation run; cards are algorithmic
candidates, not ground-truth incidents. No analyst-time saving has been
measured. Data: results/incident_audit.json totals and README full-run audit.
Context: AIT-ADS authors describe alert volume and interpretation as SOC
problems: https://www.skopik.at/ait/2024_cset.pdf .
""")

# 2. Sources and label semantics.
s = slide_base(2, "AIT-ADS supplies two local alert streams and time labels")
text(s, "Local JSON Lines records", 0.76, 1.62, 5.0, 0.43, 19, MUTED)
sources = [("Wazuh files · includes Suricata", 2600263, BLUE, 2.21),
           ("AMiner files", 55558, TEAL, 3.65)]
for label, count, color, y in sources:
    text(s, label, 0.77, y, 5.37, 0.32, 19, WHITE, True)
    box(s, 0.78, y + 0.47, 6.78, 0.32, PANEL2, radius=False)
    box(s, 0.78, y + 0.47, max(0.18, 6.78 * count / 2600263), 0.32,
        color, radius=False)
    text(s, f"{count:,}", 5.90, y - 0.03, 1.66, 0.39, 20, color, True,
         PP_ALIGN.RIGHT)
box(s, 8.10, 1.96, 4.38, 3.31, PANEL)
text(s, "8", 8.47, 2.20, 1.17, 0.72, 40, TEAL, True)
text(s, "scenarios", 9.52, 2.31, 2.45, 0.44, 19, WHITE)
line(s, 8.50, 3.12, 12.10, 3.12)
text(s, "79", 8.47, 3.42, 1.19, 0.72, 40, GOLD, True)
text(s, "attack-time intervals", 9.52, 3.42, 2.52, 0.87, 19, WHITE)
box(s, 0.78, 5.77, 11.67, 0.54, "233044")
text(s, "Outside an interval = unlabeled, not benign", 1.02, 5.83,
     11.12, 0.40, 21, GOLD, True)
note(s, """
The local download has 16 JSON Lines alert files: 2,600,263 records in eight
*_wazuh.json files, including Suricata-wrapped alerts, and 55,558 in eight
*_aminer.json files. Total 2,655,821. The published IDS breakdown is
2,293,628 Wazuh, 306,635 Suricata, and 55,558 AMiner. labels.csv has columns
scenario,attack,start,end and 79 rows across eight scenarios. It describes
attack-phase start/end times, not a verified per-alert maliciousness label.
The project leaves records outside intervals unlabeled. Sources: README
Dataset and Evaluation protocol; local data/raw/ait_ads/labels.csv;
https://zenodo.org/records/8263181 ;
https://www.skopik.at/ait/2024_cset.pdf section 3.4.
""")

# 3. Native-shape pipeline chart.
s = slide_base(3, "One pipeline makes cards; a separate branch makes ML windows")
steps = [
    ("JSON Lines", "16 source files"),
    ("Normalize", "source-aware"),
    ("Deduplicate", "exact record"),
    ("Correlate", "15-minute links"),
    ("Rank cards", "rule score"),
]
for i, (label, detail) in enumerate(steps):
    x = 0.69 + i * 2.55
    box(s, x, 2.02, 2.08, 1.65, PANEL)
    pill(s, f"0{i+1}", x + 0.16, 2.16, 0.58, PANEL2, TEAL, 12)
    text(s, label, x + 0.16, 2.57, 1.79, 0.34, 17, WHITE, True)
    text(s, detail, x + 0.16, 3.08, 1.77, 0.43, 13, MUTED)
    if i < len(steps) - 1:
        text(s, "→", x + 2.12, 2.45, 0.38, 0.37, 21, TEAL, True,
             PP_ALIGN.CENTER)
line(s, 11.94, 3.68, 11.94, 4.28, TEAL, 2.0)
line(s, 4.53, 4.28, 11.94, 4.28, TEAL, 2.0)
text(s, "↓", 4.29, 4.17, 0.49, 0.42, 25, TEAL, True, PP_ALIGN.CENTER)
box(s, 2.18, 4.78, 4.84, 1.09, PANEL2)
text(s, "Evidence alerts → completed 1-second windows", 2.45, 4.93,
     4.27, 0.70, 19, WHITE, True)
text(s, "→", 7.20, 5.13, 0.46, 0.41, 22, TEAL, True, PP_ALIGN.CENTER)
box(s, 7.90, 4.78, 3.25, 1.09, PANEL2)
text(s, "Logistic Regression", 8.14, 4.99, 2.78, 0.55, 20, WHITE, True)
text(s, "Incident risk stays rule-based; ML estimates a time-proxy phase.",
     1.41, 6.26, 10.67, 0.45, 17, GOLD, True, PP_ALIGN.CENTER)
note(s, """
The loader handles real JSON Lines, infers scenario and source from filenames,
normalizes heterogeneous records, and retains original raw data. Deduplication
fingerprints canonicalized raw JSON and removes exact logical duplicates.
Correlation joins alerts only within the same scenario when their values match
in the same host/user/source-IP/destination-IP field and consecutive matches
are at most 15 minutes apart. It makes connected components. Cards hold a
heuristic risk score based on severity, volume, entity breadth, and supported
ATT&CK mappings, along with evidence. The separate ML experiment bins each
unique card-evidence alert by its own UTC second; the model does not use card
score or card boundaries. Sources: src/triage/load_data.py,
normalize.py, deduplicate.py, correlate.py, summarize.py, main.py;
scripts/build_window_features.py and src/triage/ml_features.py.
""")

# 4. Full-run engineering measures.
s = slide_base(4, "The full dataset ran in 7.1 minutes on this machine")
counts = [("Loaded", 2655821, BLUE, 2.04),
          ("Exact-unique", audit["totals"]["alerts"], TEAL, 3.10),
          ("Candidate cards", audit["totals"]["incidents"], GOLD, 4.16)]
for label, count, color, y in counts:
    text(s, label, 0.78, y, 2.27, 0.35, 18, WHITE, True)
    box(s, 3.04, y + 0.04, 5.29, 0.31, PANEL2, radius=False)
    box(s, 3.04, y + 0.04, max(0.05, 5.29 * count / 2655821), 0.31,
        color, radius=False)
    text(s, f"{count:,}", 8.45, y - 0.02, 2.07, 0.41, 20, color,
         True, PP_ALIGN.RIGHT)
box(s, 10.72, 1.93, 1.72, 1.60, PANEL)
text(s, "423.64", 10.87, 2.18, 1.43, 0.51, 25, WHITE, True,
     PP_ALIGN.CENTER)
text(s, "seconds", 10.90, 2.80, 1.36, 0.29, 15, MUTED,
     align=PP_ALIGN.CENTER)
box(s, 10.72, 3.77, 1.72, 1.60, PANEL)
text(s, "4.14", 10.87, 4.01, 1.43, 0.51, 26, WHITE, True,
     PP_ALIGN.CENTER)
text(s, "GiB peak RSS", 10.83, 4.63, 1.50, 0.39, 14, MUTED,
     align=PP_ALIGN.CENTER)
box(s, 0.78, 5.73, 11.66, 0.62, "233044")
text(s, "585 duplicates removed  •  5,411 cards are not 5,411 verified incidents",
     1.05, 5.81, 11.12, 0.43, 19, GOLD, True)
note(s, """
This is the complete eight-scenario directory run, not a sample or a model
quality result. Loaded 2,655,821 records; retained 2,655,236 exact-unique
alerts; removed 585 duplicate logical raw records; wrote 5,411 candidate
cards. Recorded wall time 423.64 s, approximately 7.1 minutes. Recorded peak
resident set size 4,344,916 KiB, approximately 4.14 GiB. The README reports
that all eight output files parsed and evidence counts matched unique-alert
counts. Runtime and memory are machine-specific. The bar chart uses counts on
a linear scale; the tiny card bar reflects aggressive grouping, not verified
incident reduction. Sources: README Correlation behavior and benchmark;
results/incident_audit.json totals.
""")

# 5. Card-size distribution and correlation limitation.
s = slide_base(5, "A 15-minute link can create a multi-day card")
buckets = [("1", "1"), ("2–9", "2-9"), ("10–99", "10-99"),
           ("100–999", "100-999"), ("1k–9.9k", "1000-9999"),
           ("10k+", "10000+")]
text(s, "Cards by alert-count bucket", 0.79, 1.70, 5.6, 0.37, 18, MUTED)
for i, (label, key) in enumerate(buckets):
    count = audit["incident_size_buckets"][key]
    y = 2.19 + i * 0.58
    text(s, label, 0.79, y, 1.46, 0.29, 16, WHITE)
    box(s, 2.35, y + 0.04, 5.19, 0.25, PANEL2, radius=False)
    box(s, 2.35, y + 0.04, max(0.05, 5.19 * count / 2600), 0.25,
        TEAL if i < 4 else GOLD, radius=False)
    text(s, f"{count:,}", 7.67, y - 0.05, 0.98, 0.36, 16,
         GOLD if i >= 4 else WHITE, True, PP_ALIGN.RIGHT)
box(s, 9.12, 1.97, 3.29, 3.80, PANEL)
text(s, "546,609", 9.43, 2.29, 2.77, 0.55, 29, GOLD, True)
text(s, "alerts in largest card", 9.45, 2.91, 2.55, 0.58, 16, MUTED)
line(s, 9.47, 3.66, 12.00, 3.66)
text(s, "106.325 h", 9.43, 3.99, 2.77, 0.55, 27, RED, True)
text(s, "longest card span", 9.45, 4.61, 2.55, 0.52, 16, MUTED)
text(s, "31 cards contain evidence in 2+ proxy phases", 0.79, 6.13,
     11.61, 0.43, 20, GOLD, True)
note(s, """
The indexed correlator is deterministic and fast, but connected components
permit transitive chains. Each consecutive same-entity link can be within the
inclusive 15-minute limit while the entire card spans days. Audit of 5,411
cards: size median 2, p99 1,809, maximum 546,609. Bucket counts on chart:
1=2,600; 2–9=1,172; 10–99=877; 100–999=652; 1,000–9,999=93;
10,000+=17. Largest card is harrison/incident-002 with 546,609 alerts and
evidence in 10 attack-time proxy phases. Maximum duration 382,771 seconds,
or 106.325 hours. Counting actual alert evidence timestamps rather than card
span, 5,268 cards touch zero attack phases, 112 touch one, and 31 touch two
or more. Of the 112 one-phase cards, 22 also contain unlabeled evidence.
No mixed-phase card received a single training target. The linear bars show
number of cards per size bucket, not individual card sizes. Sources:
results/incident_audit.json, results/OCTOBER_BASELINE.md, correlate.py.
""")

# 6. Evaluation unit and scenario holdout.
s = slide_base(6, "Train on completed seconds; test on an unseen scenario")
text(s, "158,025 nonempty one-second windows", 0.79, 1.71,
     11.76, 0.51, 23, WHITE, True)
bar_x, bar_y, bar_w = 0.80, 2.47, 11.54
box(s, bar_x, bar_y, bar_w, 0.55, PANEL2, radius=False)
labelled = 8020
total = 158025
box(s, bar_x, bar_y, bar_w * labelled / total, 0.55, TEAL, radius=False)
text(s, "8,020 interval-labeled", 0.78, 3.15, 4.72, 0.35, 18, TEAL, True)
text(s, "150,005 remain unlabeled", 7.53, 3.15, 4.77, 0.35, 18,
     MUTED, True, PP_ALIGN.RIGHT)
text(s, "8 leave-one-scenario-out folds", 0.79, 4.12, 6.75, 0.46,
     22, WHITE, True)
for i in range(8):
    x = 0.80 + i * 1.31
    box(s, x, 4.85, 1.05, 0.64, GOLD if i == 7 else BLUE)
    text(s, "TEST" if i == 7 else "TRAIN", x + 0.08, 4.96, 0.90,
         0.38, 13, NAVY, True, PP_ALIGN.CENTER)
text(s, "Both Wazuh and AMiner stay together within each scenario.",
     0.82, 5.77, 11.51, 0.41, 18, WHITE)
text(s, "Macro F1 = agreement with attack-time proxy labels", 0.81,
     6.38, 11.53, 0.38, 19, GOLD, True)
note(s, """
Training unit is a nonempty, nonoverlapping one-second UTC window based on
unique evidence alerts whose timestamps fall in that completed second. It
receives an attack-phase proxy label only when the entire [second,second+1)
window lies inside one interval for the same scenario. There are 158,025
nonempty windows: 8,020 labeled, 150,005 unlabeled. Unlabeled windows are
excluded from supervised fitting and scoring, not treated as benign.
The fixed 21 features are current-window counts by alert source, severity,
and coarse event-type family, plus total alert count. Scenario, absolute time,
labels, identifiers, messages, entities, incident score, and future alerts are
excluded. Eight folds hold out one entire scenario, including Wazuh and
AMiner together. The diagram is schematic: the highlighted held-out scenario
rotates across all eight folds. Precision=TP/predicted; recall=TP/support;
F1=harmonic mean; fold macro F1 averages classes with positive test support.
Sources: results/window_support.json, results/ml_baseline.json,
scripts/build_window_features.py, src/triage/ml_features.py,
scripts/train_baseline.py.
""")

# 7. Eight-fold model comparison (native horizontal bars).
s = slide_base(7, "Logistic Regression beats the count rule on proxy macro F1")
pill(s, "Logistic Regression", 0.78, 1.56, 2.38, PANEL2, TEAL, 13)
pill(s, "Count rule", 3.28, 1.56, 1.53, PANEL2, SLATE, 13)
text(s, "macro F1 scale: 0–0.60", 6.60, 1.58, 2.53, 0.35,
     13, MUTED, align=PP_ALIGN.RIGHT)
chart_x, chart_w = 3.00, 6.15
for i, fold in enumerate(model["folds"]):
    y = 2.12 + i * 0.51
    name = fold["held_out_scenario"]
    text(s, name, 0.78, y - 0.05, 2.10, 0.37,
         15 if len(name) < 13 else 13, WHITE)
    box(s, chart_x, y, chart_w, 0.28, PANEL2, radius=False)
    model_f1 = fold["model"]["macro_f1_present_classes"]
    rule_f1 = fold["rule"]["macro_f1_present_classes"]
    box(s, chart_x, y, chart_w * model_f1 / 0.60, 0.12, TEAL,
        radius=False)
    box(s, chart_x, y + 0.16, chart_w * rule_f1 / 0.60, 0.12,
        SLATE, radius=False)
    text(s, f"{model_f1:.3f}", 9.31, y - 0.08, 0.73, 0.39,
         15, TEAL, True, PP_ALIGN.RIGHT)
box(s, 10.36, 2.04, 2.08, 3.82, PANEL)
text(s, "POOLED", 10.65, 2.29, 1.50, 0.40, 13, MUTED, True)
text(s, f"{model['pooled']['model']['macro_f1_present_classes']:.3f}",
     10.62, 2.76, 1.56, 0.61, 30, TEAL, True)
text(s, "Logistic", 10.65, 3.42, 1.50, 0.38, 15, WHITE)
line(s, 10.64, 3.99, 12.14, 3.99)
text(s, f"{model['pooled']['rule']['macro_f1_present_classes']:.3f}",
     10.62, 4.29, 1.56, 0.59, 30, SLATE, True)
text(s, "count rule", 10.65, 4.93, 1.52, 0.38, 15, WHITE)
text(s, "Agreement with attack-time proxy labels, not verified detection",
     0.79, 6.46, 11.65, 0.34, 16, GOLD, True)
note(s, """
These are eight leave-one-scenario-out folds; train on seven whole scenarios,
test on the eighth. Both sources from a scenario remain together. The model
uses log1p count features, a StandardScaler fitted on training scenarios only,
and class-balanced multinomial Logistic Regression with C=1, lbfgs,
max_iter=5000, seed 0. The rule uses only alert_count: at least 10 alerts
predicts the training-fold majority in that branch; below 10 predicts the
other branch's majority. Those were dirb and dnsteal in every fold. Threshold
10 was fixed before evaluation. Fold Logistic/rule macro F1 values:
fox .432984/.164023; harrison .332519/.160281;
russellmitchell .450011/.126433; santos .428519/.092185;
shaw .324051/.092191; wardbeck .357339/.067645;
wheeler .534094/.192919; wilson .357359/.167201.
Pooled values .390493/.160207 are recalculated from the pooled held-out
predictions; they are not the mean of fold F1. Wheeler has zero cracking
support, so that fold's macro F1 averages only present test classes. This
is agreement with time-interval proxy phases among 8,020 labeled windows,
not verified malicious-alert detection accuracy. Source:
results/ml_baseline.json and scripts/train_baseline.py.
""")

# 8. Selected pooled per-class results, with all classes detailed in notes.
s = slide_base(8, "High dirb F1 hides weak cracking and reverse shell")
text(s, "Selected classes · pooled F1 against attack-time proxy labels",
     0.80, 1.56, 11.56, 0.35, 17, MUTED)
classes = ["dirb", "wpscan", "dnsteal", "network_scans", "cracking", "reverse_shell"]
display_names = {
    "network_scans": "network scans", "privilege_escalation": "privilege escalation",
    "reverse_shell": "reverse shell", "service_scans": "service scans",
    "service_stop": "service stop",
}
for i, name in enumerate(classes):
    value = model["pooled"]["model"]["per_class"][name]
    y = 2.12 + i * 0.65
    color = RED if name in {"cracking", "reverse_shell"} else (
        TEAL if name in {"dirb", "wpscan"} else BLUE
    )
    text(s, display_names.get(name, name), 0.79, y - 0.08, 2.54, 0.41,
         17, WHITE,
         name in {"cracking", "reverse_shell"})
    box(s, 3.35, y + 0.06, 6.23, 0.22, PANEL2, radius=False)
    box(s, 3.35, y + 0.06, max(0.055, 6.23 * value["f1"]),
        0.22, color, radius=False)
    text(s, f"{value['f1']:.3f}", 9.74, y - 0.09, 0.84, 0.41,
         17, color, True, PP_ALIGN.RIGHT)
    text(s, f"n={value['support']:,}", 10.72, y - 0.09, 1.43,
         0.41, 15, MUTED, align=PP_ALIGN.RIGHT)
box(s, 0.80, 6.23, 11.60, 0.55, "2B2737")
text(s, "Cracking: 5/959 correct  •  Reverse shell: 2/20 correct",
     1.07, 6.28, 11.09, 0.44, 18, RED, True)
note(s, """
Pooled class-level metrics are calculated from all out-of-scenario predictions
on the 8,020 labeled one-second windows. The chart selects six Logistic
Regression F1 values with test support for readability; the JSON has all ten.
Key values: cracking support 959,
precision .714286, recall .005214, F1 .010352; only 5 cracking windows
correct. Reverse_shell support 20, precision .008032, recall .1, F1 .014870;
only 2 correct from 249 predictions of that class. Dirb support 4,973,
precision 1, recall .996582, F1 .998288. Other F1 values: dnsteal .640153,
network_scans .090150, privilege_escalation .533333,
service_scans .353982, service_stop .274510, webshell .067885,
wpscan .921409. Rare classes and proxy-label noise constrain the result;
the current experiment does not establish the cause of each error.
Unlabeled windows are excluded, so a prediction that disagrees with a
time label is not a verified benign false positive. Full per-class precision,
recall, support, and confusion matrices: results/ml_baseline.json and
results/OCTOBER_BASELINE.md. Authors' time-label caveat:
https://www.skopik.at/ait/2024_cset.pdf section 3.4.
""")

# 9. Next work, without claiming new results.
s = slide_base(9, "Next: bound chains, inspect errors, strengthen labels")
roadmap = [
    ("01", "BOUND CHAINS", "Test maximum spans, gaps,\nand stricter entity links", TEAL),
    ("02", "INSPECT ERRORS", "Examine minority classes\nby source and event family", BLUE),
    ("03", "STRENGTHEN LABELS", "Seek event-level labels\nand matching source data", GOLD),
]
for i, (num, heading, detail, color) in enumerate(roadmap):
    x = 0.77 + i * 4.22
    box(s, x, 2.04, 3.82, 3.44, PANEL)
    text(s, num, x + 0.28, 2.27, 0.86, 0.59, 28, color, True)
    line(s, x + 0.28, 3.03, x + 3.50, 3.03, EDGE)
    text(s, heading, x + 0.28, 3.35, 3.29, 0.49, 19, WHITE, True)
    text(s, detail, x + 0.28, 4.00, 3.29, 0.91, 17, MUTED)
box(s, 1.85, 6.08, 9.64, 0.56, "233044")
text(s, "No verified malicious-alert detection claim yet", 2.10,
     6.14, 9.17, 0.43, 20, GOLD, True, PP_ALIGN.CENTER)
note(s, """
Next work has not yet produced measured results. First, test candidate
incident-boundary designs such as a maximum total span, inactivity gap,
or stricter entity links. Compare card count, size, duration, phase mixing,
and retained alert evidence before choosing a rule. Second, examine errors
for cracking, reverse_shell, webshell, and network_scans by source and
coarse event family. Do not tune on held-out scenario labels. Third, seek
the authors' event-level labels and matching original logs/network data,
if accessible, for a more defensible detection evaluation. The AIT-ADS
analysis repository distinguishes time_label and event_label, and event
labeling requires the original labeled source data:
https://github.com/ait-aecid/alert-data-set . A one-minute bounded demo and
saved fallback output are in results/OCTOBER_PRESENTER_GUIDE.md and
results/OCTOBER_DEMO_FALLBACK.txt.
""")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUTPUT)
print(f"Wrote {OUTPUT} ({len(prs.slides)} slides)")
