"""Build the capstone presentation deck (first draft) on the UW-Whitewater white template.

Run from anywhere:  docs/presentation/.venv/bin/python docs/presentation/build/build_deck.py
Output:             docs/presentation/Capstone_Presentation_DRAFT.pptx

Design decisions are in docs/presentation/deck-plan.md. In short: the official 16:9 white
template supplies the masters, layouts, footer wave and logo; this script adds native, editable
PowerPoint objects on top (text, shapes, tables, charts), with speaker notes on every slide.
Every number comes from deck_data.py, which reads the committed evaluation files.

Once hand-editing in PowerPoint starts, stop regenerating from this script: it rebuilds the
whole file and would overwrite those edits.
"""

import io
import os
import zipfile

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import (XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION,
                            XL_MARKER_STYLE, XL_TICK_MARK)
from pptx.enum.dml import MSO_LINE_DASH_STYLE
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.opc.constants import RELATIONSHIP_TYPE as RT
from pptx.util import Inches, Pt

import deck_data as D
from pptx_helpers import (ARM_COLOR, CTRL, DGRAY, DPURPLE, FONT, GREEN, INK, LGRAY, MONO, MUTED,
                          PINK, PURPLE, TINT, WHITE, add_error_bars, arrow, box, circle_num,
                          fill_text, label_box, polyline, rgb, send_to_back, style_chart_text,
                          table, text)

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "UWW_16x9_white.potx")
PURPLE_BG = os.path.join(HERE, "uww_purple_wave_bg.jpg")   # from the purple UWW template
LOGO = os.path.join(HERE, "uww_logo_white.png")           # from the white UWW template
OUT = os.path.join(HERE, "..", "Capstone_Presentation_DRAFT.pptx")

FOOTER = "Nic Leighty  ·  COMPSCI 789 Capstone  ·  Fall 2026"

# Template layout indices (UW-Whitewater white template).
L_TITLE, L_CONTENT, L_TWO_COL, L_BLANK, L_END = 0, 1, 2, 3, 4
PH_TITLE, PH_FOOTER, PH_BODY = 12, 13, 14          # placeholder idx on the content layouts

# Content area under the title and above the template's footer wave (inches).
X0, X1 = 0.6, 12.73
Y0, Y1 = 1.7, 6.05

# Brand color scheme written into the template's theme, which still carried Office's stock
# palette (blue/orange). Same values as the purple UWW template's theme and the brand site.
BRAND_SCHEME = {
    "dk1": "000000", "lt1": "FFFFFF", "dk2": "501D82", "lt2": "CFD3D4",
    "accent1": "501D82", "accent2": "492366", "accent3": "E2156A", "accent4": "FCB813",
    "accent5": "6FC7B6", "accent6": "A2AAAD", "hlink": "501D82", "folHlink": "492366",
}


# =============================================================================================
# Template plumbing
# =============================================================================================

def open_template() -> Presentation:
    """Open the .potx as a presentation (python-pptx only opens .pptx content types)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(TEMPLATE) as zin, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zo:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "[Content_Types].xml":
                data = data.replace(b"presentationml.template.main+xml",
                                    b"presentationml.presentation.main+xml")
            zo.writestr(item, data)
    buf.seek(0)
    prs = Presentation(buf)
    # Drop the template's four sample slides ("How to use this template" and empty examples).
    sld_ids = prs.slides._sldIdLst
    for sld_id in list(sld_ids):
        prs.part.drop_rel(sld_id.rId)
        sld_ids.remove(sld_id)
    _apply_brand_scheme(prs)
    return prs


def _apply_brand_scheme(prs):
    theme = prs.slide_master.part.part_related_by(RT.THEME)
    root = etree.fromstring(theme.blob)
    ns = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
    scheme = root.find(".//a:clrScheme", ns)
    scheme.set("name", "UW-Whitewater")
    for name, val in BRAND_SCHEME.items():
        el = scheme.find(f"a:{name}", ns)
        for child in list(el):
            el.remove(child)
        etree.SubElement(el, f"{{{ns['a']}}}srgbClr").set("val", val)
    theme._blob = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def _ph(slide, idx):
    for ph in slide.placeholders:
        if ph.placeholder_format.idx == idx:
            return ph
    return None


def _set_ph(ph, paras, **kw):
    fill_text(ph.text_frame, paras, **kw)


class Deck:
    def __init__(self):
        self.prs = open_template()
        self.n = 0

    def slide(self, title, notes, layout=L_CONTENT, footer=True):
        """A content slide: template title placeholder filled, body placeholder removed (each
        slide composes its own objects), footer + slide number in the template's footer slot."""
        s = self.prs.slides.add_slide(self.prs.slide_layouts[layout])
        self.n += 1
        for ph in list(s.placeholders):
            if ph.placeholder_format.idx in (PH_BODY, 15):
                ph._element.getparent().remove(ph._element)
        t = _ph(s, PH_TITLE)
        if t is not None:
            # Raised from the layout's 0.5" so the bottom-anchored title clears the content
            # area by ~0.3"; 32 pt bold (layout default is 34) keeps titles to one line.
            t.left, t.top, t.width, t.height = t.left, Inches(0.25), t.width, t.height
            fill_text(t.text_frame, [{"text": title, "size": 32, "bold": True}])
        f = _ph(s, PH_FOOTER)
        if f is not None:
            if footer:
                fill_text(f.text_frame, [{"text": f"{FOOTER}  ·  {self.n}", "size": 12,
                                          "color": WHITE}])
            else:
                f._element.getparent().remove(f._element)
        s.notes_slide.notes_text_frame.text = notes.strip()
        return s

    def purple_slide(self, notes, layout=L_BLANK):
        """Full-bleed purple wave background (title slide and demo divider) with the logo."""
        s = self.prs.slides.add_slide(self.prs.slide_layouts[layout])
        self.n += 1
        bg = s.shapes.add_picture(PURPLE_BG, 0, 0, self.prs.slide_width, self.prs.slide_height)
        bg.name = "Background (UWW purple wave)"
        send_to_back(s, bg)
        logo = s.shapes.add_picture(LOGO, Inches(10.64), Inches(6.65), Inches(2.28),
                                    Inches(0.43))
        logo.name = "UW-Whitewater logo"
        s.notes_slide.notes_text_frame.text = notes.strip()
        return s

    def save(self):
        self.prs.save(OUT)
        return OUT


def pct(x, nd=1):
    return f"{x * 100:.{nd}f}%"


# =============================================================================================
# Slides
# =============================================================================================

def s01_title(d: Deck):
    s = d.purple_slide(layout=L_TITLE, notes="""
(~30 s) Introduce yourself and the project in one breath.

"This project asks whether an AI defender can keep up with an AI attacker on a web application
firewall, and what that costs. I built the system end to end, then evaluated it over 30 trials."

Order today: about 8 minutes of slides on the problem and the system, a ~15-minute live demo, then
about 7 minutes of results.""")
    _set_ph(_ph(s, 11), [{"text": "An Adaptive Defense Framework Against GenAI-Driven Web "
                                  "Payload Polymorphism Using MCP", "size": 38, "bold": True,
                          "color": WHITE}])
    _set_ph(_ph(s, 12), [{"text": "Graduate capstone  ·  COMPSCI 789  ·  Fall 2026", "size": 22,
                          "color": WHITE},
                         {"text": "Nic Leighty   |   Advisor: Jiazhen Zhou", "size": 18,
                          "color": WHITE}])
    _set_ph(_ph(s, 13), [{"text": "Capstone presentation  ·  December 9, 2026", "size": 12,
                          "color": WHITE}])


def s02_problem(d: Deck):
    s = d.slide("Mutated payloads slip past a signature WAF", notes="""
(~1 min) The problem, shown with my own control data rather than a claim.

- WAFs like ModSecurity with the OWASP Core Rule Set (CRS) match known attack signatures.
- A local LLM (Llama-3) rewrites 16 textbook SQL-injection and XSS seed payloads into new variants.
- With no AI defender (arm A, 5 trials, 1,250 payloads), about 24% got past CRS. 10 of the 16 seeds
  got through at least once. The login SQL tautologies are the weak spot (up to 88%); XSS is almost
  entirely blocked (4 of 607).
- Examples on the right are real arm A variants: URL-encoding and HTML entities are enough.

If asked what "got past" means: the WAF didn't return a 403. It does not mean the exploit worked;
most login variants got a 401 from the app. The project measures the WAF, not exploit success.

Fixing rules by hand doesn't scale to this. That's the gap the project targets.""")
    seeds = D.seed_bypass_arm_a()
    ep_short = {"/rest/user/login": "login", "/rest/products/search": "search",
                "/api/Feedbacks": "feedback"}
    # Ascending, because a bar chart draws its first category at the bottom.
    rows = sorted(seeds, key=lambda r: (r[3] / r[4], r[0]))
    cd = CategoryChartData()
    cd.categories = [f"{r[1][:30]}  ({ep_short[r[2]]})" for r in rows]
    cd.add_series("Got past the WAF", [round(100 * r[3] / r[4], 1) for r in rows])
    text(s, X0, Y0 - 0.05, 7.4, 0.35,
         [[("Arm A, CRS only: ", {"bold": True}),
           ("share of each seed's variants the WAF let through  ", {}),
           ("■ SQLi  ", {"color": PURPLE, "bold": True}), ("■ XSS", {"color": CTRL,
                                                                      "bold": True})]],
         size=13, color=MUTED)
    gf = s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, Inches(X0), Inches(Y0 + 0.3),
                            Inches(7.5), Inches(4.05), cd)
    gf.name = "Chart: arm A bypass rate per seed"
    ch = gf.chart
    style_chart_text(ch, size=11)
    ch.has_title = False
    ch.has_legend = False
    plot = ch.plots[0]
    plot.gap_width = 45
    plot.vary_by_categories = False
    ser = plot.series[0]
    for i, r in enumerate(rows):
        pt = ser.points[i]
        pt.format.fill.solid()
        pt.format.fill.fore_color.rgb = rgb(PURPLE if r[0].startswith("sqli") else CTRL)
    plot.has_data_labels = True
    dl = plot.data_labels
    dl.number_format = '0"%"'
    dl.number_format_is_linked = False
    dl.position = XL_LABEL_POSITION.OUTSIDE_END
    dl.font.size = Pt(11)
    dl.font.name = FONT
    va = ch.value_axis
    va.minimum_scale, va.maximum_scale = 0, 100
    va.has_major_gridlines = False
    va.visible = False
    ca = ch.category_axis
    ca.major_tick_mark = XL_TICK_MARK.NONE
    ca.format.line.color.rgb = rgb(LGRAY)
    ca.tick_labels.font.name = MONO
    ca.tick_labels.font.size = Pt(11)

    # Right column: headline numbers and two real variants.
    rx, rw = 8.45, X1 - 8.45
    a_rate = D.metric("A", "bypass_rate")["mean"]
    text(s, rx, Y0, rw, 0.9, [[(f"{a_rate * 100:.0f}%", {"size": 54, "bold": True,
                                                       "color": PURPLE})]])
    text(s, rx, Y0 + 0.95, rw, 0.6,
         f"of {sum(r[4] for r in seeds):,} mutated payloads got past OWASP CRS with no AI "
         f"defender", size=15)
    hit = sum(1 for r in seeds if r[3] > 0)
    text(s, rx, Y0 + 1.6, rw, 0.35, f"{hit} of {len(seeds)} seeds got through at least once",
         size=15, bold=True)
    card = box(s, rx, Y0 + 2.15, rw, 1.8, fill=TINT, name="Card: example variants")
    text(s, rx + 0.2, Y0 + 2.25, rw - 0.4, 0.3, "Seed  →  Llama-3 variant that got through",
         size=13, bold=True, color=DPURPLE)
    ex = [("' OR 1=1;--", "%20OR%201%3D1;%20--"),
          ("1' ORDER BY 10--", "1&#x27; ORDER BY 10&#x20;--")]
    y = Y0 + 2.65
    for seed, var in ex:
        text(s, rx + 0.2, y, rw - 0.4, 0.3, seed, size=13, font=MONO, color=MUTED)
        text(s, rx + 0.2, y + 0.3, rw - 0.4, 0.3, f"→ {var}", size=13, font=MONO, color=INK,
             bold=True)
        y += 0.75
    text(s, rx, Y0 + 4.05, rw, 0.25, "“Got past” = no 403 from the WAF, not a confirmed "
         "exploit.", size=11, color=MUTED)


def s03_objectives(d: Deck):
    s = d.slide("Four objectives, all delivered", notes="""
(~45 s) The proposal's four objectives, and what exists now.

1. Polymorphic fuzzer: a local Llama-3 pipeline that mutates 16 seed payloads and fires them.
2. MCP defensive server: WAF logs and configuration exposed as standard tools.
3. Self-healing agent: Claude via LangGraph writes, tests, reloads and verifies its own rules.
4. Evaluation: 30 five-wave trials in three arms, four metrics.

Timeline (from the git history): the build ran August to October, then a code-review sprint where
I walked the whole system line by line (it found real bugs, see backup slide), then the closed
loop, the adaptive attacker and a runner CLI, then the evaluation over Nov 27-29.""")
    cards = [
        ("Polymorphic fuzzer", "Local Llama-3 rewrites 16 seed payloads (SQLi + XSS) and fires "
                               "them at 3 Juice Shop endpoints"),
        ("MCP defensive server", "WAF logs and rule controls exposed as 7 MCP tools, with "
                                 "per-endpoint breach tracking"),
        ("Self-healing agent", "Claude (LangGraph) writes a WAF rule, tests it, reloads, and "
                               "verifies it, then revises if it fails"),
        ("Evaluation", "30 trials × 5 waves × 50 payloads across 3 arms; MTTM, α, RGI, RFPR"),
    ]
    w, gap = 2.86, 0.23
    for i, (title, body) in enumerate(cards):
        x = X0 + i * (w + gap)
        box(s, x, Y0, w, 2.35, fill=TINT, name=f"Card: objective {i + 1}")
        circle_num(s, x + 0.2, Y0 + 0.2, 0.45, i + 1)
        text(s, x + 0.78, Y0 + 0.22, w - 0.95, 0.45, "✓ Delivered", size=12, bold=True,
             color=GREEN, anchor=MSO_ANCHOR.MIDDLE)
        text(s, x + 0.2, Y0 + 0.8, w - 0.4, 0.4, title, size=16, bold=True, color=DPURPLE)
        text(s, x + 0.2, Y0 + 1.22, w - 0.4, 1.05, body, size=13)
    # Timeline strip (dates from the git history: merge dates of each sprint).
    ty = 5.0
    arrow(s, X0 + 0.2, ty, X1 - 0.2, ty, color=LGRAY, width=2.5, tail=True)
    marks = [
        ("Aug", "Sprints 1–2: WAF + target, attacker"),
        ("Sep", "Sprint 3: MCP server"),
        ("Oct", "Sprints 4–4.6: agent, self-verification"),
        ("Oct 29 – Nov 13", "Code-review sprint"),
        ("Nov 13 – 20", "Closed loop, adaptive attacker, runner CLI"),
        ("Nov 27 – 29", "Evaluation: 30 trials"),
    ]
    step = (X1 - X0 - 0.6) / len(marks)
    for i, (when, what) in enumerate(marks):
        cx = X0 + 0.3 + step * (i + 0.5)
        dot = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(cx - 0.09), Inches(ty - 0.09),
                                 Inches(0.18), Inches(0.18))
        dot.fill.solid()
        dot.fill.fore_color.rgb = rgb(PINK if i == len(marks) - 1 else PURPLE)
        dot.line.fill.background()
        text(s, cx - step / 2 + 0.05, ty - 0.48, step - 0.1, 0.3, when, size=13, bold=True,
             color=DPURPLE, align=PP_ALIGN.CENTER)
        text(s, cx - step / 2 + 0.05, ty + 0.17, step - 0.1, 0.7, what, size=12,
             align=PP_ALIGN.CENTER, color=INK)


def s04_architecture(d: Deck):
    s = d.slide("Architecture: attacker, WAF and defender", notes="""
(~1.5 min) Walk the picture left to right.

- Attack side (pink): the harness asks a local Llama-3 (Ollama) for variants of each seed and
  fires waves of 50 at the WAF.
- Target (gray, Docker): Nginx with ModSecurity and the OWASP Core Rule Set in front of OWASP Juice
  Shop. AI rules go in their own file, ai_generated_rules.conf.
- Defense side (purple): after every wave, the harness starts the defensive agent. The agent works
  only through the MCP server's tools; the MCP server reads the WAF's logs, writes the rule file,
  tests and reloads Nginx (docker exec), and replays requests to verify a rule.
- Only the defender's model calls (Claude API) leave the laptop. Everything else is local.

Changes from the proposal diagram: the MCP server runs on the host, not in Docker; the defender is
Claude (advisor decision, 2026-09-17) while the attacker stays on Llama-3; and the harness, which
the proposal kept separate, is what triggers the agent between waves.""")
    # Boundaries.
    host = box(s, 0.55, 1.55, 9.95, 4.5, fill=None, line=MUTED, line_w=1.0, dash=True,
               radius=0.12, name="Boundary: WSL2 host")
    text(s, 0.75, 1.62, 5.0, 0.3, "WSL2 host: one laptop, everything local", size=11,
         color=MUTED, bold=True)
    box(s, 3.95, 1.98, 2.75, 3.62, fill="F6F6F7", line=DGRAY, line_w=1.0, dash=True,
        radius=0.1, name="Boundary: Docker")
    text(s, 4.1, 2.02, 2.6, 0.25, "Docker containers", size=11, color=MUTED, bold=True)
    pink_tint = "FCE8F0"
    r1, r3, rh = 2.35, 4.3, 1.1
    label_box(s, 0.85, r1, 2.4, rh, "Attack harness", "Python: mutate → fire → score",
              fill=pink_tint, line=PINK, name="Attack harness")
    label_box(s, 0.85, r3, 2.4, rh, "Llama-3 via Ollama", "local LLM writes the variants",
              fill=pink_tint, line=PINK, name="Ollama Llama-3")
    label_box(s, 4.2, r1, 2.25, rh, "WAF", "Nginx + ModSecurity\nOWASP CRS + AI rules file",
              fill=WHITE, line=CTRL, name="WAF container")
    label_box(s, 4.2, r3, 2.25, rh, "OWASP Juice Shop", "target app: login · search · "
              "feedback", fill=WHITE, line=CTRL, name="Juice Shop container")
    label_box(s, 7.75, r1, 2.45, rh, "MCP server (Python)", "7 tools · loopback HTTP only",
              fill=TINT, line=PURPLE, name="MCP server")
    label_box(s, 7.75, r3, 2.45, rh, "Defensive agent", "LangGraph ReAct · MCP client",
              fill=TINT, line=PURPLE, name="Defensive agent")
    label_box(s, 10.9, r3, 1.83, rh, "Claude API", "claude-opus-5\nmodel calls (cloud)", fill=TINT,
              line=PURPLE, name="Claude API")
    mid1, mid3 = r1 + rh / 2, r3 + rh / 2
    # Attack path.
    arrow(s, 3.25, mid1, 4.2, mid1, color=PINK, width=2.25)
    text(s, 3.27, mid1 - 0.52, 0.9, 0.45, "waves of 50 payloads", size=10, color=PINK,
         align=PP_ALIGN.CENTER, bold=True)
    arrow(s, 2.05, r1 + rh, 2.05, r3, color=PINK, width=1.75, head=True)
    text(s, 2.15, r1 + rh + 0.12, 1.75, 0.7, "mutation prompts\n(+ feedback when adaptive)",
         size=10, color=PINK)
    arrow(s, 5.325, r1 + rh, 5.325, r3, color=CTRL, width=1.75)
    text(s, 5.42, r1 + rh + 0.2, 1.2, 0.5, "traffic the WAF allows", size=10, color=MUTED)
    # Defense path.
    arrow(s, 6.45, mid1, 7.75, mid1, color=PURPLE, width=1.75, head=True)
    text(s, 6.72, mid1 - 0.55, 1.02, 0.5, "logs · rule file\nreload · replay", size=10,
         color=PURPLE, align=PP_ALIGN.CENTER, bold=True)
    arrow(s, 8.975, r1 + rh, 8.975, r3, color=PURPLE, width=1.75, head=True)
    text(s, 9.07, r1 + rh + 0.25, 1.3, 0.4, "MCP tool calls", size=10, color=PURPLE, bold=True)
    arrow(s, 10.2, mid3, 10.9, mid3, color=PURPLE, width=1.75, head=True)
    # Trigger: harness starts the agent after every wave (routed along the bottom).
    yb = 5.78
    polyline(s, [(0.85, mid1), (0.68, mid1), (0.68, yb), (8.975, yb), (8.975, r3 + rh)],
             color=PURPLE, width=1.75, dash=True)
    text(s, 3.9, yb + 0.02, 4.5, 0.25, "after every wave, the harness starts the agent "
         "(--defend)", size=10, color=PURPLE, bold=True, align=PP_ALIGN.CENTER)
    # Key, top right.
    text(s, 10.9, 1.62, 1.83, 2.4, [
        {"text": "Key", "bold": True, "color": INK, "size": 12, "space_after": 4},
        {"text": "Attack path", "bold": True, "color": PINK, "size": 12},
        {"text": "Target (Docker)", "bold": True, "color": CTRL, "size": 12},
        {"text": "Defense path", "bold": True, "color": PURPLE, "size": 12, "space_after": 8},
        {"text": "Only the defender's model calls leave the laptop.", "size": 11,
         "color": MUTED},
    ])


def s05_cycle(d: Deck):
    s = d.slide("One defense cycle, end to end", notes="""
(~1.5 min) One cycle, which the demo will show live.

1. A wave of 50 mutated payloads goes through the WAF.
2. Code, not the model, calls get_breach_status. An endpoint trips when it has at least 5 new
   bypasses since its last verified rule. If nothing tripped, the next wave just runs.
3. The agent gets the evidence: sample bypasses grouped by attack family, chosen to cover as many
   distinct variants as possible, plus its current rule and WAF logs.
4. It writes a rule (the rule ID is assigned by code), tests the config with nginx -t, reloads.
5. verify_rule replays every recorded bypass and 12 benign requests across all endpoints. PASS needs
   both: every attack blocked and nothing benign blocked. FAIL sends the agent back to revise.
6. On PASS the endpoint's counter resets, and the next wave hits the patched WAF.

MTTM is measured from the end of the wave to the PASS.""")
    steps = [
        ("Wave fires", "50 Llama-3 variants of the 16 seeds, sent through the WAF to 3 "
                       "endpoints"),
        ("Threshold check", "Code calls get_breach_status: ≥ 5 new bypasses on an endpoint? "
                            "If none, on to the next wave"),
        ("Evidence", "Agent gets sample bypasses by attack family, its current rule, WAF logs"),
        ("Write · test · reload", "Writes the rule (ID set by code), runs nginx -t, then "
                                  "reloads the WAF"),
        ("Verify", "verify_rule replays every recorded bypass + 12 benign requests"),
        ("Next wave", "PASS: rule stays live, counter resets, next wave hits the patched WAF"),
    ]
    w, gap = 1.86, 0.193
    cy, ch = 1.95, 2.35
    xs = [X0 + i * (w + gap) for i in range(len(steps))]
    for i, (title, body) in enumerate(steps):
        fill = TINT if 1 <= i <= 4 else "F2F2F3"
        box(s, xs[i], cy, w, ch, fill=fill, name=f"Step {i + 1}: {title}")
        circle_num(s, xs[i] + 0.15, cy - 0.22, 0.44, i + 1,
                   fill=PINK if i in (0,) else PURPLE)
        text(s, xs[i] + 0.15, cy + 0.32, w - 0.3, 0.55, title, size=15, bold=True,
             color=DPURPLE)
        text(s, xs[i] + 0.15, cy + 0.9, w - 0.3, 1.4, body, size=13)
        if i < len(steps) - 1:
            arrow(s, xs[i] + w + 0.02, cy + ch / 2, xs[i + 1] - 0.02, cy + ch / 2, color=MUTED,
                  width=1.75)
    # FAIL loop from Verify back to Write.
    fy = cy + ch + 0.42
    c4, c5 = xs[3] + w / 2, xs[4] + w / 2
    polyline(s, [(c5, cy + ch), (c5, fy), (c4, fy), (c4, cy + ch)], color=PINK, width=2.0)
    text(s, xs[3], fy + 0.05, 2 * w + gap, 0.3, "FAIL → the agent revises the rule",
         size=12, bold=True, color=PINK, align=PP_ALIGN.CENTER)
    # MTTM bracket spans steps 2-5 (wave end → verified rule live).
    by = 5.55
    bx0, bx1 = xs[1], xs[4] + w
    polyline(s, [(bx0, by - 0.12), (bx0, by), (bx1, by), (bx1, by - 0.12)], color=DPURPLE,
             width=1.5, tail=False)
    text(s, bx0, by + 0.05, bx1 - bx0, 0.35,
         [[("MTTM", {"bold": True}), (" = end of the wave → rule verified and live", {})]],
         size=14, color=DPURPLE, align=PP_ALIGN.CENTER)


def s06_mcp(d: Deck):
    s = d.slide("MCP is the tool layer; the guardrails are in code", notes="""
(~1 min) Why MCP, and what keeps the model inside the lines.

- MCP gives the agent a standard tool interface. The defender's LLM could be swapped (the model is
  one environment variable) without touching the WAF side. The offensive side stays hard-wired to
  the local Llama-3, since cloud models refuse to generate exploits.
- 7 tools; the model sees 6. get_breach_status is called by code before the model starts, so the
  model never decides which endpoint to work on.
- Guardrails: the rule ID and endpoint are bound into the write/read/verify tools by code, so the
  model has no parameter to point at another endpoint's rule. This came out of the code review:
  before, "use this rule ID" was only a sentence in the prompt.
- Honest caveat if asked: testing before reload is part of the procedure the prompt prescribes
  (write, test, reload, verify), not enforced by code; verify_rule then checks the live result.""")
    text(s, X0, Y0, 6.0, 0.35, "The MCP server's 7 tools", size=16, bold=True, color=DPURPLE)
    tools = [
        ("get_breach_status", "which endpoints crossed the threshold + sample bypasses",
         "called by code"),
        ("read_waf_logs", "compact WAF log lines", None),
        ("read_current_rule", "the endpoint's existing rule (so nothing gets dropped)", None),
        ("write_idempotent_rule", "create or overwrite one rule, keyed by its ID", None),
        ("test_waf_configuration", "nginx -t inside the WAF container", None),
        ("reload_waf", "nginx -s reload, so the rule goes live", None),
        ("verify_rule", "replay recorded attacks + benign requests", None),
    ]
    y = Y0 + 0.45
    for name, what, tag in tools:
        box(s, X0, y, 6.05, 0.5, fill=TINT, radius=0.06, name=f"Tool: {name}")
        text(s, X0 + 0.15, y, 2.6, 0.5, name, size=13, font=MONO, bold=True, color=PURPLE,
             anchor=MSO_ANCHOR.MIDDLE)
        runs = [(what, {})]
        if tag:
            runs = [(what, {}), (f"  ({tag})", {"bold": True, "color": PINK})]
        text(s, X0 + 2.75, y, 3.25, 0.5, [runs], size=12, anchor=MSO_ANCHOR.MIDDLE)
        y += 0.56
    gx = 7.05
    text(s, gx, Y0, X1 - gx, 0.35, "Guardrails", size=16, bold=True, color=DPURPLE)
    rails = [
        ("Code picks the rule ID and endpoint",
         "The model's tools have no such parameter, so it can't overwrite another endpoint's "
         "rule."),
        ("AI rules are fenced off",
         "Their own file and a reserved ID range (1000000+). CRS itself is never edited."),
        ("Test, reload, then verify",
         "Each pass runs nginx -t before reloading and ends with verify_rule on the live WAF."),
        ("Loopback-only server",
         "The model acts only through these tools; the MCP server isn't reachable off the "
         "laptop."),
    ]
    y = Y0 + 0.45
    for i, (head, body) in enumerate(rails):
        circle_num(s, gx, y + 0.05, 0.4, "✓", fill=PURPLE, size=13)
        text(s, gx + 0.55, y, X1 - gx - 0.55, 0.32, head, size=14, bold=True)
        text(s, gx + 0.55, y + 0.32, X1 - gx - 0.55, 0.62, body, size=13, color=MUTED)
        y += 1.0


def s07_verify(d: Deck):
    vb, vc = D.agent_verdicts("B"), D.agent_verdicts("C")
    n_pass = vb["PASS"] + vc["PASS"]
    n_fail = sum(v for k, v in list(vb.items()) + list(vc.items()) if k.startswith("FAIL"))
    s = d.slide("Does the rule actually work? The agent checks itself", notes=f"""
(~1.5 min) This is the trust question: how do you know an AI-written rule works and didn't
break the site?

- verify_rule replays every attack recorded for the endpoint since its last rule, plus a protected
  list of attacks earlier rules blocked (so a rewrite can't silently drop old coverage), and 12
  ordinary requests across all three endpoints, because rules match site-wide.
- The excerpt is a real captured run (2026-10-09, Sprint 4.5). The agent broadened its login rule;
  verify_rule caught three ordinary requests being blocked (a product search for 'apple'; juice and
  two feedback comments). nginx -t had already said the config was fine. The agent narrowed the
  regex and re-verified: 7 of 7 attacks blocked, 0 of 12 benign blocked.
- Its own summary admits the limit: PASS means the rule covers its evidence, not that it catches
  unseen variants. Generality is what RGI measures.
- In the evaluation: {n_pass} of {n_pass + n_fail} rule-writing passes ended in PASS. All {n_fail}
  FAILs were one arm B trial where verify_rule honestly reported one residual bypass.""")
    lx, lw = X0, 5.0
    text(s, lx, Y0, lw, 0.35, "verify_rule: PASS needs both", size=16, bold=True,
         color=DPURPLE)
    items = [
        ("Attack replay", "Every bypass recorded since the endpoint's last rule, plus attacks "
                          "earlier rules blocked, is re-sent. All must now get a 403."),
        ("Benign check", "12 ordinary requests across all 3 endpoints (rules match site-wide). "
                         "None may be blocked."),
    ]
    y = Y0 + 0.5
    for i, (head, body) in enumerate(items):
        box(s, lx, y, lw, 1.25, fill=TINT, name=f"Card: {head}")
        circle_num(s, lx + 0.18, y + 0.18, 0.42, i + 1)
        text(s, lx + 0.75, y + 0.15, lw - 0.9, 0.35, head, size=15, bold=True)
        text(s, lx + 0.75, y + 0.5, lw - 0.9, 0.75, body, size=13)
        y += 1.4
    text(s, lx, y + 0.1, lw, 0.75, [[(f"{n_pass} of {n_pass + n_fail}", {"bold": True,
                                                                     "color": PURPLE,
                                                                     "size": 26}),
                                     ("  rule-writing passes ended in PASS across the "
                                      "evaluation", {"size": 14})]])
    # Console excerpt (abridged from the saved transcript).
    cx, cw = 5.95, X1 - 5.95
    text(s, cx, Y0, cw, 0.35, "Captured run, 2026-10-09: the agent catches its own over-broad "
         "rule", size=13, bold=True, color=MUTED)
    con = box(s, cx, Y0 + 0.42, cw, 2.6, fill="F4F3F6", line=LGRAY, radius=0.06,
              name="Console excerpt")
    lines = [
        ("→ verify_rule /rest/user/login", INK, True),
        ("   attack_replay: 7 replayed, 7 now blocked", INK, False),
        ("   benign_check: 12 sent, 3 falsely blocked", PINK, True),
        ("     GET  /rest/products/search?q='apple'; juice", MUTED, False),
        ("     POST /api/Feedbacks  great 'service'; would buy again", MUTED, False),
        ("     POST /api/Feedbacks  Loved the 'juice' #1 shop", MUTED, False),
        ("   verdict: FAIL", PINK, True),
        ("→ agent narrows the regex: write → test → reload", INK, True),
        ("→ verify_rule: 7/7 attacks blocked, 0/12 benign blocked", INK, False),
        ("   verdict: PASS", GREEN, True),
    ]
    text(s, cx + 0.2, Y0 + 0.55, cw - 0.4, 2.85,
         [{"runs": [(t, {"color": c, "bold": b})], "space_after": 2} for t, c, b in lines],
         size=12, font=MONO)
    text(s, cx, Y0 + 3.15, cw, 0.75,
         [[("Agent's own summary: ", {"bold": True}),
           ("“PASS means the rule covers the 7 recorded bypasses and the built-in benign set; "
            "obfuscations not present in this evidence … are not guaranteed to be caught.”",
            {})]], size=13, color=MUTED)


def s08_adaptive(d: Deck):
    s = d.slide("The adaptive attacker learns from what got through", notes="""
(~1 min) The advisor's game-theory suggestion (2026-11-13): "you get better, I get better."

- With --adaptive, after each wave every seed's variants are split by the WAF's response: 403 means
  blocked, anything else got through. Up to 3 of each go into that seed's next mutation prompt:
  make more like these, avoid those.
- It's a black-box attacker by construction. The feedback code only receives (seed, payload,
  status code) tuples, so rule IDs, logs and rule text can't reach it. It sees only what a real
  attacker sees: the responses to its own requests.
- Evidence it ran: every arm C transcript has exactly 64 of these lines, one per seed for waves 2-5.
  Wave 1 has nothing to learn from yet, so in wave 1 the two attackers behave the same.""")
    # Flow: responses → split by status → next prompt → next wave (loop).
    steps = [
        ("Wave n responses", "the status code for each of its own requests"),
        ("Split per seed", "403 = blocked\nanything else = got through"),
        ("Next prompt for that seed", "“these got through: more like them; these were "
                                      "blocked: avoid them” (≤ 3 each)"),
        ("Wave n + 1", "new variants, steered by the feedback"),
    ]
    w, gap, y, h = 2.75, 0.37, Y0 + 0.1, 1.65
    xs = [X0 + i * (w + gap) for i in range(4)]
    for i, (head, body) in enumerate(steps):
        label_box(s, xs[i], y, w, h, head, body, fill="FCE8F0" if i in (0, 3) else TINT,
                  line=PINK if i in (0, 3) else PURPLE, title_size=15, sub_size=13,
                  sub_color=INK, name=f"Adaptive step {i + 1}")
        if i < 3:
            arrow(s, xs[i] + w + 0.03, y + h / 2, xs[i + 1] - 0.03, y + h / 2, color=MUTED)
    polyline(s, [(xs[3] + w / 2, y + h), (xs[3] + w / 2, y + h + 0.35),
                 (xs[0] + w / 2, y + h + 0.35), (xs[0] + w / 2, y + h)], color=PINK, width=1.75)
    text(s, xs[1], y + h + 0.38, 2 * w + gap, 0.3, "repeats every wave", size=12, color=PINK,
         bold=True, align=PP_ALIGN.CENTER)
    # Black-box card and evidence.
    by = 4.3
    box(s, X0, by, 5.6, 1.4, fill="F2F2F3", name="Card: black box")
    text(s, X0 + 0.25, by + 0.15, 5.1, 0.35, "Black box by construction", size=15, bold=True)
    text(s, X0 + 0.25, by + 0.55, 5.1, 1.1,
         "It never sees rule IDs, WAF logs, or rule text: only the responses to its own "
         "requests, which is what a real attacker sees.", size=13)
    ex = 6.5
    text(s, ex, by, X1 - ex, 0.35, "From an arm C transcript", size=13, bold=True,
         color=MUTED)
    box(s, ex, by + 0.4, X1 - ex, 0.85, fill="F4F3F6", line=LGRAY, radius=0.06,
        name="Transcript lines")
    text(s, ex + 0.15, by + 0.47, X1 - ex - 0.3, 0.75, [
        "[mutate] adaptive: seed \"' OR 1=1--\" fed 2 bypassed / 2 blocked",
        "[mutate] adaptive: seed \"' OR '1'='1\" fed 3 bypassed / 1 blocked"],
        size=11, font=MONO)
    text(s, ex, by + 1.32, X1 - ex, 0.4, "64 such lines in every arm C trial: 16 seeds × "
         "waves 2–5.", size=12, color=MUTED)


def s09_measure(d: Deck):
    s = d.slide("How it's measured: 4 metrics, 3 arms, 30 trials", notes="""
(~1.5 min) The metrics come from the proposal; two were adjusted.

- MTTM: from the end of a wave to a verified, live rule. Averaged over passes that ended in PASS.
- α (bypass decay): the change in bypass rate from one wave to the next. Negative is good.
- RGI was redefined (2026-11-13): when CRS and an AI rule both match, CRS's block (rule 949110) is
  what gets logged, so the AI rule only shows up when it catches something CRS missed. So RGI
  measures exactly that: of new, unseen variants after the first rule, the share an AI rule
  blocked that CRS let through. It counts site-wide, because AI rules match on every URL.
- RFPR: 100 benign requests after every wave, half plain and half look-alikes (benign text with
  apostrophes, SQL words in English, "--"). Held out: the agent never sees this set.

Arms: A is the no-defender control, rerun on the current attacker. B is the main experiment. C
adds the adaptive attacker. Every trial starts from a clean reset with the defender model fixed.
Each trial writes its own folder, and runner compare turns those folders into these numbers.""")
    cards = [
        ("MTTM", "Mean time to mitigation", "End of a wave → rule verified and live",
         "T_deploy − T_threshold"),
        ("α", "Bypass decay rate", "Change in bypass rate wave to wave; below 0 = hardening",
         "(B_n − B_n−1) / B_n−1"),
        ("RGI", "Rule generality index", "Unseen variants an AI rule blocked that CRS let "
                                         "through", "AI ÷ (AI + bypassed)"),
        ("RFPR", "Regressive false positives", "Benign requests blocked, of 100 sent after "
                                               "every wave. Target 0%", "blocked ÷ 100"),
    ]
    w, gap, h = 2.88, 0.2, 2.2
    for i, (sym, name, what, formula) in enumerate(cards):
        x = X0 + i * (w + gap)
        box(s, x, Y0, w, h, fill=TINT, name=f"Metric: {name}")
        text(s, x + 0.2, Y0 + 0.12, w - 0.4, 0.5, sym, size=24, bold=True, color=PURPLE)
        text(s, x + 0.2, Y0 + 0.62, w - 0.4, 0.3, name, size=12, bold=True, color=MUTED)
        text(s, x + 0.2, Y0 + 0.95, w - 0.4, 0.75, what, size=13)
        text(s, x + 0.2, Y0 + 1.72, w - 0.4, 0.35, formula, size=11, font=MONO, color=DPURPLE)
    ty = Y0 + h + 0.3
    n = {a: D.GROUPS[a]["n"] for a in "ABC"}
    table(s, X0, ty, 6.6, [0.75, 2.05, 2.55, 1.25], [
        ["Arm", "Attacker", "Defense", "Trials"],
        [[("A", {"bold": True, "color": CTRL})], "fixed", "CRS only (control)", str(n["A"])],
        [[("B", {"bold": True, "color": PURPLE})], "fixed", "CRS + agent", str(n["B"])],
        [[("C", {"bold": True, "color": PINK})], "adaptive", "CRS + agent", str(n["C"])],
    ], size=13, row_h=0.34, name="Table: arms")
    text(s, X0, ty + 1.42, 6.6, 0.3, "Every trial: 5 waves × 50 payloads, clean reset, "
         "defender model fixed (claude-opus-5)", size=12, color=MUTED)
    fx = 7.6
    text(s, fx, ty, X1 - fx, 0.3, "Each trial writes its own folder", size=14, bold=True,
         color=DPURPLE)
    files = [("waves.csv", "every payload: status, rule that matched"),
             ("agent.csv", "verdict, verify attempts, MTTM"),
             ("rfpr.csv", "every benign request, every pass"),
             ("meta.json", "flags, defender model, git commit")]
    y = ty + 0.38
    for f, what in files:
        text(s, fx, y, X1 - fx, 0.3, [[(f"{f:<10}", {"font": MONO, "bold": True,
                                                    "color": PURPLE}),
                                      (f"  {what}", {})]], size=12)
        y += 0.3
    text(s, fx, y + 0.05, X1 - fx, 0.3, [[("→ runner compare → comparison.json → these "
                                          "charts", {"bold": True})]], size=12, color=MUTED)


def s_demo(d: Deck):
    s = d.purple_slide(notes="""
(~15 min) Live demo. Run-sheet to be written (docs/presentation/). Outline:

1. runner check, reset, server start (state is clean, MCP server up).
2. runner run --waves 3 --wave-size 30 --defend --adaptive --adaptive-debug --tee (~6-8 min).
   Narrate: the [mutate] lines (and adaptive lines from wave 2), the per-wave bypass counts, the
   agent's streamed tool calls, and the verify_rule verdict. A rebound in wave 2 or 3 can trigger a
   second agent pass: that's the arm C finding happening live.
3. Open the run's folder: meta.json, waves.csv, agent.csv, rfpr.csv, metrics.json.
4. runner compare over the 30 committed evaluation trials: the numbers on the next slides.

Fallback if the live run misbehaves: the captured FAIL → revise → PASS transcript and an arm C
transcript.""")
    text(s, 0.66, 1.4, 9.0, 1.0, "Live demo", size=48, bold=True, color=WHITE)
    steps = [
        "Reset to a clean state and start the MCP server",
        "Run 3 waves with the adaptive attacker and the agent (--defend --adaptive)",
        "Watch: mutations, bypass counts, the agent's tool calls, verify_rule's verdict",
        "Open the run's output folder: meta.json, waves.csv, agent.csv, rfpr.csv",
        "runner compare over the 30 evaluation trials → the results that follow",
    ]
    y = 2.7
    for i, st in enumerate(steps):
        circle_num(s, 0.7, y, 0.42, i + 1, fill=WHITE, color=PURPLE, size=14)
        text(s, 1.3, y - 0.02, 9.5, 0.46, st, size=18, color=WHITE, anchor=MSO_ANCHOR.MIDDLE)
        y += 0.62


def s10_headline(d: Deck):
    pw = {a: D.per_wave(a) for a in "ABC"}
    s = d.slide("The agent cuts bypasses against both attackers", notes=f"""
(~1.5 min) The headline.

- Wave 1 is CRS alone in every arm, since no AI rule exists until after wave 1:
  {pct(pw['A'][0]['mean'])}, {pct(pw['B'][0]['mean'])}, {pct(pw['C'][0]['mean'])}. That's the
  sanity check that the arms start equal.
- Without a defender (A) the rate stays flat. With the agent (B), it drops right after the first
  rule and keeps falling: {pct(pw['B'][4]['mean'])} at wave 5.
- Against the adaptive attacker (C), the agent still wins, but the attacker claws some back: note
  the rebound at wave 3 ({pct(pw['C'][1]['mean'])} → {pct(pw['C'][2]['mean'])}). The agent blocks
  the wave-1 bypasses, the attacker is told what got blocked and shifts, and the agent catches up.
- C's trials are much more uneven (last-wave SD {pct(D.metric('C', 'last_wave_bypass_rate')['sd'])}
  vs {pct(D.metric('B', 'last_wave_bypass_rate')['sd'])} for B).

Every B trial beat every A trial on both the whole-run and the last-wave rate.""")
    cd = CategoryChartData()
    cd.categories = [f"Wave {i}" for i in range(1, 6)]
    names = {"A": "A: fixed attacker, CRS only", "B": "B: fixed attacker + agent",
             "C": "C: adaptive attacker + agent"}
    for a in "ABC":
        cd.add_series(names[a], [round(w["mean"] * 100, 1) for w in pw[a]])
    gf = s.shapes.add_chart(XL_CHART_TYPE.LINE_MARKERS, Inches(X0), Inches(Y0 - 0.05),
                            Inches(7.9), Inches(3.95), cd)
    gf.name = "Chart: bypass rate per wave by arm"
    ch = gf.chart
    style_chart_text(ch, size=12)
    ch.has_legend = True
    ch.legend.position = XL_LEGEND_POSITION.BOTTOM
    ch.legend.include_in_layout = False
    ch.legend.font.size = Pt(12)
    ch.legend.font.name = FONT
    va = ch.value_axis
    va.minimum_scale, va.maximum_scale, va.major_unit = 0, 35, 5
    va.has_major_gridlines = True
    va.major_gridlines.format.line.color.rgb = rgb("E4E2E8")
    va.major_gridlines.format.line.width = Pt(0.75)
    va.tick_labels.number_format = '0"%"'
    va.tick_labels.number_format_is_linked = False
    va.format.line.fill.background()
    va.major_tick_mark = XL_TICK_MARK.NONE
    ca = ch.category_axis
    ca.format.line.color.rgb = rgb(LGRAY)
    ca.major_tick_mark = XL_TICK_MARK.NONE
    for i, a in enumerate("ABC"):
        ser = ch.plots[0].series[i]
        ser.smooth = False
        ser.format.line.color.rgb = rgb(ARM_COLOR[a])
        ser.format.line.width = Pt(3)
        if a == "A":
            ser.format.line.dash_style = MSO_LINE_DASH_STYLE.DASH
        ser.marker.style = XL_MARKER_STYLE.CIRCLE
        ser.marker.size = 8
        ser.marker.format.fill.solid()
        ser.marker.format.fill.fore_color.rgb = rgb(ARM_COLOR[a])
        ser.marker.format.line.color.rgb = rgb(ARM_COLOR[a])
        add_error_bars(ser, [w["sd"] * 100 for w in pw[a]], ARM_COLOR[a], width_pt=1.25)
        last = ser.points[4].data_label
        last.has_text_frame = True
        last.text_frame.text = pct(pw[a][4]["mean"])
        last.position = XL_LABEL_POSITION.RIGHT
        r = last.text_frame.paragraphs[0].runs[0]
        r.font.bold, r.font.size, r.font.name = True, Pt(12), FONT
        r.font.color.rgb = rgb(ARM_COLOR[a])
    text(s, X0, Y0 + 3.95, 7.9, 0.35, "Mean across trials; bars = ±1 SD. n = 5 (A), 15 (B), "
         "10 (C). Bypass = anything but a 403.", size=11, color=MUTED)
    # Stat panel.
    px, pwid = 8.85, X1 - 8.85
    for k, (metric_name, head) in enumerate((("bypass_rate", "Bypass rate, whole run"),
                                            ("last_wave_bypass_rate", "Last wave (wave 5)"))):
        y = Y0 + k * 2.1
        box(s, px, y, pwid, 1.95, fill=TINT, name=f"Stats: {head}")
        text(s, px + 0.2, y + 0.1, pwid - 0.4, 0.3, head, size=14, bold=True, color=DPURPLE)
        for j, a in enumerate("ABC"):
            m = D.metric(a, metric_name)
            yy = y + 0.5 + j * 0.46
            text(s, px + 0.2, yy, 2.0, 0.42, {"A": "A  CRS only", "B": "B  + agent",
                                             "C": "C  adaptive"}[a],
                 size=13, bold=True, color=ARM_COLOR[a], anchor=MSO_ANCHOR.MIDDLE)
            text(s, px + 1.9, yy, pwid - 2.1, 0.42,
                 [[(pct(m["mean"]), {"bold": True, "size": 22, "color": ARM_COLOR[a]}),
                   (f"  ± {m['sd'] * 100:.1f}", {"size": 12, "color": MUTED})]],
                 anchor=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.RIGHT)


def s11_holm(d: Deck):
    rows = D.holm_table()
    s = d.slide("Six of eleven tests hold after Holm correction", notes="""
(~1.5 min) Is it real, or luck?

- Each comparison uses a Mann-Whitney U test: it asks whether one arm's trials bunch up at one end
  when all trials are ranked together. It doesn't assume a bell curve, which 5-15 trials can't show.
- Running 11 tests raises the chance of a lucky "significant" result (about 43% if independent).
  Holm-Bonferroni keeps the chance of any false positive across the whole set at 5%: sort the
  p-values, compare the k-th smallest with 0.05/(11-k+1), stop at the first that fails.
- The six that hold are exactly the bypass-rate tests: the agent beats CRS alone against both
  attackers, and the adaptive attacker does better than the fixed one against the same agent.
- α, RGI and MTTM differences are not significant. For α that's a measurement problem (next-but-two
  slide); for RGI and MTTM it means no detectable difference, which is not proof they're equal.
- Honest note: Holm was chosen after the runs (the plan hadn't named a correction). It's the
  standard conservative choice and it changes no conclusion. Raw p-values are shown too.
- With n = 5 vs 15, p can't go below about 0.00006: the A vs B tests are at that floor.""")
    meaning = {("A", "B"): "CRS only vs + agent (fixed attacker)",
               ("A", "C"): "CRS only vs + agent (adaptive attacker)",
               ("B", "C"): "fixed vs adaptive attacker (both with agent)"}

    def p_fmt(p):
        # Two significant figures, as in docs/evaluation-plan.md (0.00006, 0.0014, 0.044).
        if p >= 0.1:
            return f"{p:.2f}"
        return f"{p:.{1 - int(__import__('math').floor(__import__('math').log10(p)))}f}"

    body = [["#", "Comparison", "Metric", "Raw p", "Holm p", "Holds?"]]
    for k, r in enumerate(rows, start=1):
        sig = r["significant"]
        body.append([str(k), [(f"{r['a']} vs {r['b']}  ", {"bold": True}),
                              (meaning[(r["a"], r["b"])], {"color": MUTED})],
                     D.METRIC_LABELS[r["metric"]], p_fmt(r["p"]),
                     p_fmt(r["p_holm"]) if r["p_holm"] < 1 else "1.0",
                     [("✓ yes", {"bold": True, "color": GREEN})] if sig else
                     [("no", {"color": MUTED})]])
    gf = table(s, X0, Y0 - 0.05, X1 - X0, [0.45, 5.0, 2.75, 1.25, 1.35, 1.33], body, size=12,
               row_h=0.32, zebra=None, name="Table: Holm-corrected tests",
               col_align=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.RIGHT,
                          PP_ALIGN.RIGHT, PP_ALIGN.CENTER])
    tbl = gf.table
    for i, r in enumerate(rows, start=1):
        if r["significant"]:
            for c in range(6):
                tbl.cell(i, c).fill.fore_color.rgb = rgb(TINT)
    text(s, X0, Y0 + 3.85, X1 - X0, 0.5,
         [[("What holds: ", {"bold": True}),
           ("the agent beats CRS alone against both attackers, and the adaptive attacker beats "
            "the fixed one, over the whole run and at the last wave. ", {}),
           ("Mann–Whitney U; Holm keeps the family-wide false-positive chance at 5%.",
            {"color": MUTED})]], size=13)


def _dot_plot(s, x, y, w, rows, lo, hi, ticks, fmt, unit_label):
    """Strip plot from shapes: one row per arm, one dot per trial, a bar at the mean."""
    lab_w = 0.55
    ax0, ax1 = x + lab_w, x + w - 0.15

    def px(v):
        return ax0 + (v - lo) / (hi - lo) * (ax1 - ax0)

    row_h = 0.6
    for i, (arm, vals) in enumerate(rows):
        cy = y + 0.3 + i * row_h
        text(s, x, cy - 0.2, lab_w, 0.4, arm, size=14, bold=True, color=ARM_COLOR[arm],
             anchor=MSO_ANCHOR.MIDDLE)
        placed = []
        for v in sorted(vals):
            cx = px(v)
            # Nudge overlapping dots up/down so every trial stays visible.
            k = sum(1 for p in placed if abs(p - cx) < 0.13)
            off = [0, -0.11, 0.11, -0.22, 0.22][min(k, 4)]
            placed.append(cx)
            dot = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(cx - 0.065), Inches(cy + off - 0.065),
                                     Inches(0.13), Inches(0.13))
            dot.fill.solid()
            dot.fill.fore_color.rgb = rgb(ARM_COLOR[arm])
            dot.line.color.rgb = rgb(WHITE)
            dot.line.width = Pt(0.5)
            dot.shadow.inherit = False
        mean = sum(vals) / len(vals)
        bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(px(mean) - 0.025), Inches(cy - 0.27),
                                 Inches(0.05), Inches(0.54))
        bar.fill.solid()
        bar.fill.fore_color.rgb = rgb(INK)
        bar.line.fill.background()
        bar.shadow.inherit = False
    ay = y + 0.3 + len(rows) * row_h - 0.15
    arrow(s, ax0, ay, ax1, ay, color=LGRAY, width=1.0, tail=False)
    for t in ticks:
        text(s, px(t) - 0.4, ay + 0.04, 0.8, 0.28, fmt(t), size=11, color=MUTED,
             align=PP_ALIGN.CENTER)
    text(s, ax0, ay + 0.32, ax1 - ax0, 0.28, unit_label, size=11, color=MUTED,
         align=PP_ALIGN.CENTER)


def s12_speed_generality(d: Deck):
    test = {(r["metric"]): r for r in D.holm_table() if (r["a"], r["b"]) == ("B", "C")}
    mt = {a: D.metric(a, "mttm_seconds") for a in "BC"}
    rg = {a: D.metric(a, "rgi") for a in "BC"}
    cr = {a: D.metric(a, "rgi_cross_share") for a in "BC"}
    s = d.slide("Fast, and the rules generalize, against both attackers", notes=f"""
(~1 min) Speed and generality. Each dot is one trial; the black bar is the mean.

- MTTM: about two minutes from the end of a wave to a verified, live rule
  ({mt['B']['mean']:.0f} s for B, {mt['C']['mean']:.0f} s for C). That includes failed attempts
  the agent revised. No detectable difference between the attackers (raw p =
  {test['mttm_seconds']['p']:.2f}).
- RGI: of new, unseen variants after the first rule, {rg['B']['mean'] * 100:.0f}% (B) and
  {rg['C']['mean'] * 100:.0f}% (C) were blocked by an earlier AI rule that CRS let through. So the
  agent writes rules that catch variants it never saw, not just the exact payloads in front of it.
  Again no detectable difference (raw p = {test['rgi']['p']:.2f}).
- Cross-endpoint share: {cr['B']['mean'] * 100:.0f}% (B) vs {cr['C']['mean'] * 100:.0f}% (C) of AI
  blocks came from another endpoint's rule. Descriptive only. One reading: feedback pushes the
  attacker toward techniques another endpoint's rule already covers.
- MTTM didn't fall over the run as the proposal hoped: each agent pass starts fresh, with no memory
  of earlier passes, so there's nothing to learn across generations.""")
    half = (X1 - X0 - 0.4) / 2
    panels = [
        (X0, "MTTM", "end of wave → verified rule live", mt, "s",
         [[a, [v for v in D.per_trial(a, "mttm_seconds") if v is not None]] for a in "BC"],
         60, 180, [60, 90, 120, 150, 180], lambda t: f"{t:.0f} s", "seconds, per trial",
         test["mttm_seconds"]["p"]),
        (X0 + half + 0.4, "RGI", "new variants an AI rule caught that CRS missed", rg, "%",
         [[a, [v * 100 for v in D.per_trial(a, "rgi") if v is not None]] for a in "BC"],
         40, 100, [40, 55, 70, 85, 100], lambda t: f"{t:.0f}%", "percent, per trial",
         test["rgi"]["p"]),
    ]
    for x, sym, sub, m, unit, rows, lo, hi, ticks, fmt, ul, p in panels:
        box(s, x, Y0, half, 3.85, fill=TINT, name=f"Panel: {sym}")
        text(s, x + 0.25, Y0 + 0.15, half - 0.5, 0.45,
             [[(sym, {"bold": True, "size": 22, "color": PURPLE}),
               (f"   {sub}", {"size": 13, "color": MUTED})]])
        for j, a in enumerate("BC"):
            mean, sd = m[a]["mean"], m[a]["sd"]
            val = f"{mean:.0f} s" if unit == "s" else f"{mean * 100:.0f}%"
            spread = f"± {sd:.0f}" if unit == "s" else f"± {sd * 100:.0f}"
            text(s, x + 0.25 + j * (half / 2 - 0.1), Y0 + 0.7, half / 2 - 0.2, 0.6,
                 [[(f"{a}  ", {"bold": True, "size": 14, "color": ARM_COLOR[a]}),
                   (val, {"bold": True, "size": 28, "color": ARM_COLOR[a]}),
                   (f"  {spread}", {"size": 12, "color": MUTED})]], anchor=MSO_ANCHOR.MIDDLE)
        _dot_plot(s, x + 0.2, Y0 + 1.45, half - 0.4, rows, lo, hi, ticks, fmt, ul)
        text(s, x + 0.25, Y0 + 3.35, half - 0.5, 0.4,
             f"B vs C: raw p = {p:.2f}, no detectable difference", size=12, color=MUTED)
    text(s, X0, Y0 + 3.98, X1 - X0, 0.3,
         f"AI blocks from another endpoint's rule: {cr['B']['mean'] * 100:.0f}% (B) vs "
         f"{cr['C']['mean'] * 100:.0f}% (C). AI rules match site-wide.", size=12, color=MUTED)


def s13_false_positives(d: Deck):
    fps_b, fps_c = D.regressive_fps("B"), D.regressive_fps("C")
    allfp = fps_b + fps_c
    n_trials = len({fp["run"] for fp in allfp})
    n_cross = sum(1 for fp in allfp if fp["scope"] == "cross")
    s = d.slide("False positives: the 0% target was missed", notes=f"""
(~1.5 min) Be upfront about this one; it's the main cost.

- RFPR target was 0%. In {n_trials} of 25 defended trials, one of the 100 benign requests ended up
  blocked. CRS alone blocked none of them (0 of 100 in all 30 arm A passes), so every one of these
  is caused by an AI rule.
- All {len(allfp)} were look-alikes (benign text with attack-like syntax), never a plain request.
- {n_cross} of {len(allfp)} came from a rule written for a different endpoint. AI rules match
  site-wide; that's the flip side of RGI's cross-endpoint catches.
- Why the loop doesn't fix them: the agent checks itself against verify_rule's own 12 benign
  requests. The 100-request set is held out on purpose so the agent can't tune against the metric.
  So nothing ever shows the agent these false positives, and each one lasted to the end of its run.
- That points at the future-work item: a shadow (detect-only) mode, or feeding real false positives
  back into verification.""")
    # Stat column.
    stats = [(f"{n_trials} / 25", "defended trials with a false positive"),
             ("1 / 100", "benign requests blocked in each"),
             ("0", "plain requests ever blocked: all were look-alikes")]
    y = Y0
    for big, small in stats:
        text(s, X0, y, 3.4, 0.6, big, size=34, bold=True, color=PINK)
        text(s, X0, y + 0.62, 3.4, 0.6, small, size=13, color=INK)
        y += 1.45
    # Table of the blocked requests, grouped by request.
    display = {"bn-login-22": ("Tr0ub4dor&3#  (a password)", "login"),
               "bn-feedback-27": ("Price went from $5 to $7 -- why?", "feedback"),
               "bn-search-20": ("order by price", "search"),
               "bn-feedback-26": ("Delete my old address from the account, thanks", "feedback")}
    ep_short = {"/rest/user/login": "login", "/rest/products/search": "search",
                "/api/Feedbacks": "feedback"}
    order = ["bn-login-22", "bn-feedback-27", "bn-search-20", "bn-feedback-26"]
    rows = [["Benign request (look-alike)", "Sent to", "Blocked by rule for",
             "Trials"]]
    for rid in order:
        hits = [(arm, fp) for arm, lst in (("B", fps_b), ("C", fps_c)) for fp in lst
                if fp["request_id"] == rid]
        by_rule = sorted({f"{ep_short[fp['rule_endpoint']]}"
                          f"{' (own)' if fp['scope'] == 'own' else ''}" for _, fp in hits})
        counts = {}
        for arm, _ in hits:
            counts[arm] = counts.get(arm, 0) + 1
        rows.append([[(display[rid][0], {"font": MONO})], display[rid][1], ", ".join(by_rule),
                     ", ".join(f"{a} ×{c}" for a, c in sorted(counts.items()))])
    tx = 4.3
    table(s, tx, Y0, X1 - tx, [4.0, 1.1, 2.25, 1.08], rows, size=12, row_h=0.42,
          name="Table: blocked benign requests")
    box(s, tx, Y0 + 2.45, X1 - tx, 1.5, fill=TINT, name="Card: why")
    text(s, tx + 0.25, Y0 + 2.55, X1 - tx - 0.5, 0.35, "Why the loop never fixes them",
         size=15, bold=True, color=DPURPLE)
    text(s, tx + 0.25, Y0 + 2.95, X1 - tx - 0.5, 1.3, [
        {"text": "The agent checks itself against verify_rule's own 12 benign requests; the "
                 "100-request set is held out on purpose, so these are invisible to it.",
         "bullet": True, "space_after": 4},
        {"text": f"Rules match site-wide: {n_cross} of {len(allfp)} came from another "
                 "endpoint's rule.", "bullet": True},
    ], size=13)


def s14_limitations(d: Deck):
    s = d.slide("Limitations: what the results don't show", notes="""
(~1 min) What the results don't show. Take these one line each.

- α: the proposal's headline metric turned out unstable once bypass counts are small. A trial that
  goes 3 → 1 → 3 bypasses scores −67% then +200%; one arm C trial scored +1200% on a single step.
  So mean α isn't significant anywhere, and the decay is reported from the per-wave rates and the
  last-wave test instead. Wave 1 → wave 5 (B −90%, C −70%) is shown descriptively, without a
  p-value, because it was picked after seeing the data.
- Two metric decisions came mid-project: RGI's redefinition (forced by how CRS logs blocks) and
  Holm (chosen after the runs). Both are documented with the reasons.
- "Bypass" = got past the WAF; the evaluation doesn't test exploit success.
- Scope: one app, 3 endpoints, 16 seeds, one attacker model, one defender model.
- Small n: "no detectable difference" is not "equal".
- A PASS means the rule covers its evidence; generality is measured separately (RGI).""")
    cards = [
        ("α is unstable at small counts", "3 → 1 → 3 bypasses scores −67%, then +200%. Mean α "
         "isn't significant; decay is shown by per-wave and last-wave rates."),
        ("Metric choices made mid-project", "RGI redefined (CRS's own block masks AI-rule "
         "matches); Holm correction chosen after the runs."),
        ("A bypass isn't an exploit", "“Got past” means no 403 from the WAF. Whether the "
         "payload worked on the app isn't measured."),
        ("Narrow scope", "One target app, 3 endpoints, 16 seeds, one attacker model "
         "(Llama-3), one defender model."),
        ("Small samples", "5 / 15 / 10 trials. “No detectable difference” is not the same as "
         "“equal”."),
        ("PASS ≠ generality", "A PASS means the rule covers its evidence. Each agent pass starts "
         "fresh, so MTTM can't improve across a run."),
    ]
    w, h, gx, gy = 3.85, 2.05, 0.29, 0.25
    for i, (head, body) in enumerate(cards):
        x = X0 + (i % 3) * (w + gx)
        y = Y0 + (i // 3) * (h + gy)
        box(s, x, y, w, h, fill=TINT, name=f"Limitation {i + 1}")
        text(s, x + 0.25, y + 0.2, w - 0.5, 0.4, head, size=15, bold=True, color=DPURPLE)
        text(s, x + 0.25, y + 0.68, w - 0.5, 1.3, body, size=13)


def s15_conclusions(d: Deck):
    a, b, c = (D.metric(x, "bypass_rate")["mean"] for x in "ABC")
    la, lb, lc = (D.metric(x, "last_wave_bypass_rate")["mean"] for x in "ABC")
    s = d.slide("Conclusions and future directions", notes=f"""
(~1.5 min) Answer the opening question, then where it could go.

- Yes: an AI defender on top of CRS clearly cuts bypasses, {pct(a)} → {pct(b)} against the fixed
  attacker and {pct(c)} against the adaptive one; at the last wave {pct(la)} → {pct(lb)} /
  {pct(lc)}. All four of those tests hold after Holm correction.
- An attacker that learns claws some of that back: about {c / b:.1f}× the fixed attacker's rate over
  the run and about {lc / lb:.0f}× at the last wave. Still well below no defense.
- Speed and generality held against both: about two minutes to a verified rule, and roughly 70-75%
  of later unseen variants caught by earlier AI rules.
- The cost is rare look-alike false positives that the loop can't see.

Future directions are possibilities, not commitments: closing the false-positive gap is the most
direct follow-up; the cross-model and threshold studies test the LLM-agnostic and threshold
choices; production use would need the SECURITY.md deltas (auth on the MCP server, scoped logging,
shadow mode first).""")
    lw = 7.3
    text(s, X0, Y0, lw, 0.35, "What the evaluation shows", size=16, bold=True, color=DPURPLE)
    findings = [
        [("The agent works on top of CRS: ", {"bold": True}),
         (f"bypasses {pct(a, 0)} → {pct(b, 0)} (fixed) and {pct(c, 0)} (adaptive); last wave "
          f"{pct(la, 0)} → {pct(lb, 1)} / {pct(lc, 1)}.", {})],
        [("A learning attacker claws some back: ", {"bold": True}),
         (f"{c / b:.1f}× the fixed attacker's rate over the run, ~{lc / lb:.0f}× at the last "
          "wave, still far below no defense.", {})],
        [("Fast and general against both: ", {"bold": True}),
         ("~2 min to a verified rule; ~70–75% of unseen variants caught by earlier rules.", {})],
        [("The cost: ", {"bold": True}),
         ("rare look-alike false positives that the loop itself can't see.", {})],
    ]
    y = Y0 + 0.5
    for i, runs in enumerate(findings):
        circle_num(s, X0, y + 0.03, 0.42, i + 1, fill=PINK if i == 3 else PURPLE)
        text(s, X0 + 0.6, y, lw - 0.6, 0.95, [runs], size=14)
        y += 1.0
    fx = X0 + lw + 0.35
    box(s, fx, Y0, X1 - fx, 4.0, fill=TINT, name="Card: future directions")
    text(s, fx + 0.25, Y0 + 0.15, X1 - fx - 0.5, 0.35, "Future directions", size=16, bold=True,
         color=DPURPLE)
    text(s, fx + 0.25, Y0 + 0.6, X1 - fx - 0.5, 3.7, [
        {"text": "Close the false-positive gap: shadow (detect-only) mode, or feed real false "
                 "positives back into verification", "bullet": True, "space_after": 8},
        {"text": "Cross-model defender: test the LLM-agnostic claim with another model",
         "bullet": True, "space_after": 8},
        {"text": "Per-endpoint vs global breach threshold", "bullet": True, "space_after": 8},
        {"text": "Stronger attackers, more endpoints and attack families", "bullet": True,
         "space_after": 8},
        {"text": "Production hardening per SECURITY.md: auth on the MCP server, scoped logging",
         "bullet": True},
    ], size=13)


def s_questions(d: Deck):
    s = d.prs.slides.add_slide(d.prs.slide_layouts[L_END])
    d.n += 1
    s.notes_slide.notes_text_frame.text = ("Questions. Backup slides follow: per-wave numbers, "
                                           "changes from the proposal, code-review findings, "
                                           "trust model.")
    text(s, 1.0, 1.9, 11.33, 1.0, "Questions?", size=44, bold=True, color=WHITE,
         align=PP_ALIGN.CENTER)
    text(s, 1.0, 4.55, 11.33, 0.5, "github.com/nleighty/capstone", size=18, color=WHITE,
         align=PP_ALIGN.CENTER)


# --- Backups ----------------------------------------------------------------------------------

def b1_per_wave(d: Deck):
    s = d.slide("Backup: bypass rate per wave", notes="""
Per-wave means ± SD across trials, from comparison.json. Arm A's wave 5 came out at 18-22% in all
five trials (SD 1.4 vs 5-7 for other waves); with n = 5 that may be chance, and it's why B and C's
last wave is compared with A's wave 5 rather than A's overall mean.""")
    body = [["", "Wave 1", "Wave 2", "Wave 3", "Wave 4", "Wave 5", "Whole run"]]
    for a, nm in (("A", "A  CRS only"), ("B", "B  + agent"), ("C", "C  adaptive + agent")):
        m = D.metric(a, "bypass_rate")
        body.append([[(nm, {"bold": True, "color": ARM_COLOR[a]})]]
                    + [f"{w['mean'] * 100:.1f}% ± {w['sd'] * 100:.1f}" for w in D.per_wave(a)]
                    + [[(f"{m['mean'] * 100:.1f}% ± {m['sd'] * 100:.1f}", {"bold": True})]])
    table(s, X0, Y0, X1 - X0, [2.6] + [1.55] * 5 + [1.78], body, size=13, row_h=0.5,
          name="Table: per-wave bypass rates",
          col_align=[PP_ALIGN.LEFT] + [PP_ALIGN.CENTER] * 6)
    rows = [["", "A", "B", "C"]]
    for key, nm in (("alpha_mean", "α, mean wave-to-wave"),
                    ("alpha_first_to_last", "α, wave 1 → wave 5 (descriptive)")):
        rows.append([nm] + [f"{D.metric(a, key)['mean']:+.2f} ± {D.metric(a, key)['sd']:.2f}"
                            for a in "ABC"])
    table(s, X0, Y0 + 2.4, 7.5, [3.6, 1.3, 1.3, 1.3], rows, size=13, row_h=0.42,
          name="Table: alpha", col_align=[PP_ALIGN.LEFT] + [PP_ALIGN.CENTER] * 3)


def b2_changes(d: Deck):
    s = d.slide("Backup: what changed from the proposal", notes="""
For anyone holding the proposal or the grant application. Each change is documented in the repo
(docs/meeting-notes.md, docs/evaluation-plan.md, docs/post-review-fixes.md).""")
    rows = [
        ["Proposal", "Now", "Why"],
        ["Same local LLM on both sides", "Claude defends; Llama-3 still attacks",
         "Real independence between attacker and defender (advisor, 2026-09-17)"],
        ["MCP server inside Docker", "Runs on the host, loopback only", "Needs docker exec "
                                                                        "to test/reload Nginx"],
        ["4 MCP tools", "7 (+ get_breach_status, read_current_rule, verify_rule)",
         "Threshold tracking, no dropped coverage, self-verification"],
        ["Control: 84/250 (34%), August", "Arm A rerun: 24.3% ± 1.7", "Attacker changed since "
                                                                     "(balanced waves, junk "
                                                                     "filter)"],
        ["RGI: unseen blocked by earlier rules", "RGI: AI rules' value added over CRS",
         "CRS's 949110 is what gets logged when both match"],
        ["15 trials, one arm", "Arms A / B / C: 5 / 15 / 10 trials",
         "Control rerun + adaptive attacker (advisor's game-theory idea)"],
    ]
    table(s, X0, Y0, X1 - X0, [3.6, 4.1, 4.43], rows, size=12, row_h=0.56,
          name="Table: changes from the proposal")


def b3_review(d: Deck):
    s = d.slide("Backup: what the code-review sprint found", notes="""
From docs/advisor-meeting-2026-11-13.md and Sprint 4.5 notes. The point: reviewing the code didn't
just teach me the system; it found real bugs, and the fixes became part of the measurement.""")
    rows = [
        ["Problem found", "Fix"],
        ["A rule rewrite could silently drop protection the old version had",
         "Protected list: attacks a passing rule blocked are re-tested on every rewrite"],
        ["3 of 16 seeds never fired (all XSS); waves could come up short",
         "Seeds take turns; short seeds are topped up; short waves are flagged"],
        ["The breach threshold never reset", "Re-trips only on new bypasses after a verified "
                                             "rule"],
        ["“Use this rule ID” was only a request in the prompt",
         "Code binds the rule ID; the model's tools have no such parameter"],
        ["The agent only ran by hand", "run.py --defend: the agent runs between waves"],
        ["A % in a rule's message broke the whole WAF config (Sprint 4.5)",
         "Escaped in rule_writer; regression-tested"],
    ]
    table(s, X0, Y0, X1 - X0, [6.0, 6.13], rows, size=12, row_h=0.56,
          name="Table: review findings")


def b4_trust(d: Deck):
    s = d.slide("Backup: trust model (SECURITY.md)", notes="""
Lab posture vs production. Don't oversell: this is a student lab setup with no production
deployment.""")
    cols = [
        ("Protected in the lab", [
            "MCP server binds to loopback only",
            "The model acts only through MCP tools; rule ID and endpoint are bound by code",
            "AI rules are fenced into their own file and ID range",
            "API key in a gitignored .env, never printed by the runner"]),
        ("Not protected", [
            "No authentication on the MCP server (loopback is the only control)",
            "The WAF port is published on all interfaces",
            "Audit logs capture full request bodies, login passwords included",
            "Clearing rules/logs relies on file ownership, not real access control"]),
        ("Before shared or production use", [
            "Auth + TLS on the MCP server, or keep it loopback-only",
            "Real access control on destructive operations",
            "Redact or scope audit-log body capture",
            "Shadow (detect-only) mode first, gated on a real false-positive check"]),
    ]
    w, gap = 3.85, 0.29
    for i, (head, items) in enumerate(cols):
        x = X0 + i * (w + gap)
        box(s, x, Y0, w, 3.7, fill=TINT if i != 1 else "F2F2F3", name=f"Column: {head}")
        text(s, x + 0.25, Y0 + 0.2, w - 0.5, 0.4, head, size=15, bold=True,
             color=DPURPLE if i != 1 else INK)
        text(s, x + 0.25, Y0 + 0.75, w - 0.5, 3.45,
             [{"text": it, "bullet": True, "space_after": 8} for it in items], size=13)


def build():
    d = Deck()
    for f in (s01_title, s02_problem, s03_objectives, s04_architecture, s05_cycle, s06_mcp,
              s07_verify, s08_adaptive, s09_measure, s_demo, s10_headline, s11_holm,
              s12_speed_generality, s13_false_positives, s14_limitations, s15_conclusions,
              s_questions, b1_per_wave, b2_changes, b3_review, b4_trust):
        f(d)
    out = d.save()
    print(f"wrote {os.path.relpath(out)} ({d.n} slides)")


if __name__ == "__main__":
    build()
