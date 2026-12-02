"""Small drawing helpers on top of python-pptx, plus the deck's visual constants.

python-pptx covers text, shapes, tables and native charts, but a few things the deck needs
(arrowheads, bullets in free text boxes, chart error bars, letting a picture sit behind the
layout's placeholders) are only reachable through the underlying OOXML, so those are patched in
here with lxml. Everything stays a native, editable PowerPoint object: no rendered images except
the template's own background and logo.
"""

from lxml import etree
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

# --- UW-Whitewater brand palette (from the university's brand site, colors page) -------------
PURPLE = "501D82"      # Warhawk Purple (primary)
DPURPLE = "492366"     # dark purple (secondary)
TINT = "F1ECF6"        # very light purple tint for cards (a tint of Warhawk Purple)
LGRAY = "CFD3D4"       # light gray (secondary)
DGRAY = "A2AAAD"       # dark gray (secondary) - decorative only, too light for text
PINK = "E2156A"        # accent: highlights and arm C
GOLD = "FCB813"        # accent: fills only (too light for text/lines on white)
MINT = "6FC7B6"        # accent
INK = "1E1A22"         # body text (near-black)
MUTED = "5A5560"       # secondary text, still ≥ 4.5:1 on white
CTRL = "6E7275"        # arm A (control) series: a darker shade of brand gray, ≥ 4.5:1
GREEN = "2E7D4F"       # "significant / pass" marks
WHITE = "FFFFFF"

FONT = "Avenir Next LT Pro"   # the template's own text font
MONO = "Consolas"

ARM_COLOR = {"A": CTRL, "B": PURPLE, "C": PINK}


def rgb(hex6: str) -> RGBColor:
    return RGBColor.from_string(hex6)


# --- Text -------------------------------------------------------------------------------------

def _apply_run(run, size=None, color=None, bold=None, italic=None, font=None):
    f = run.font
    if size is not None:
        f.size = Pt(size)
    if color is not None:
        f.color.rgb = rgb(color)
    if bold is not None:
        f.bold = bold
    if italic is not None:
        f.italic = italic
    f.name = font or FONT


def set_bullet(paragraph, char="•", indent_in=0.22, color=None):
    """Hanging-indent bullet on a paragraph in a free text box (python-pptx has no API)."""
    pPr = paragraph._p.get_or_add_pPr()
    pPr.set("marL", str(Inches(indent_in)))
    pPr.set("indent", str(-Inches(indent_in)))
    for tag in ("a:buClr", "a:buFont", "a:buChar", "a:buNone", "a:buAutoNum"):
        for el in pPr.findall(qn(tag)):
            pPr.remove(el)
    if color:
        buClr = etree.SubElement(pPr, qn("a:buClr"))
        etree.SubElement(buClr, qn("a:srgbClr")).set("val", color)
    etree.SubElement(pPr, qn("a:buFont")).set("typeface", "Arial")
    etree.SubElement(pPr, qn("a:buChar")).set("char", char)


def fill_text(tf, paras, size=16, color=INK, bold=False, font=None, align=PP_ALIGN.LEFT,
              space_after=None, line_spacing=None):
    """Write paragraphs into a text frame.

    `paras` is a string, or a list whose items are either a string, a list of runs
    `[(text, {opts})]`, or a dict {'runs'|'text', 'bullet', 'size', 'color', 'bold', 'align',
    'space_after', 'font'} for per-paragraph control.
    """
    if isinstance(paras, str):
        paras = [paras]
    tf.clear()
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        opts = para if isinstance(para, dict) else {}
        runs = opts.get("runs") if opts else None
        if runs is None:
            text = opts.get("text") if opts else para
            runs = text if isinstance(text, list) else [(text, {})]
        p.alignment = opts.get("align", align)
        sa = opts.get("space_after", space_after)
        if sa is not None:
            p.space_after = Pt(sa)
        if line_spacing:
            p.line_spacing = line_spacing
        for text, ro in runs:
            r = p.add_run()
            r.text = text
            _apply_run(r, size=ro.get("size", opts.get("size", size)),
                       color=ro.get("color", opts.get("color", color)),
                       bold=ro.get("bold", opts.get("bold", bold)),
                       italic=ro.get("italic"), font=ro.get("font", opts.get("font", font)))
        if opts.get("bullet"):
            set_bullet(p, color=opts.get("bullet_color", PURPLE))


def text(slide, x, y, w, h, paras, size=16, color=INK, bold=False, font=None,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, margin=0.0, name=None, space_after=None,
         line_spacing=None, wrap=True):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = wrap
    tf.vertical_anchor = anchor
    for side in ("left", "right", "top", "bottom"):
        setattr(tf, f"margin_{side}", Inches(margin))
    fill_text(tf, paras, size=size, color=color, bold=bold, font=font, align=align,
              space_after=space_after, line_spacing=line_spacing)
    if name:
        tb.name = name
    return tb


# --- Shapes -----------------------------------------------------------------------------------

def box(slide, x, y, w, h, fill=TINT, line=None, line_w=1.0, radius=0.08, name=None,
        dash=False, shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = min(0.5, radius / min(w, h))
    if fill:
        s.fill.solid()
        s.fill.fore_color.rgb = rgb(fill)
    else:
        s.fill.background()
    if line:
        s.line.color.rgb = rgb(line)
        s.line.width = Pt(line_w)
        if dash:
            ln = s.line._get_or_add_ln()
            etree.SubElement(ln, qn("a:prstDash")).set("val", "dash")
    else:
        s.line.fill.background()
    s.shadow.inherit = False
    if name:
        s.name = name
    return s


def label_box(slide, x, y, w, h, title, sub=None, fill=TINT, line=None, title_color=INK,
              sub_color=MUTED, title_size=14, sub_size=11, name=None, line_w=1.25,
              align=PP_ALIGN.CENTER):
    """A rounded box with a bold title and an optional smaller second line, centred."""
    s = box(slide, x, y, w, h, fill=fill, line=line, line_w=line_w, name=name)
    tf = s.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    for side in ("left", "right"):
        setattr(tf, f"margin_{side}", Inches(0.08))
    for side in ("top", "bottom"):
        setattr(tf, f"margin_{side}", Inches(0.04))
    paras = [{"text": title, "bold": True, "size": title_size, "color": title_color,
              "align": align}]
    if sub:
        paras.append({"text": sub, "size": sub_size, "color": sub_color, "align": align})
    fill_text(tf, paras)
    return s


def circle_num(slide, x, y, d, n, fill=PURPLE, color=WHITE, size=14):
    s = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(d), Inches(d))
    s.fill.solid()
    s.fill.fore_color.rgb = rgb(fill)
    s.line.fill.background()
    s.shadow.inherit = False
    tf = s.text_frame
    for side in ("left", "right", "top", "bottom"):
        setattr(tf, f"margin_{side}", 0)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    fill_text(tf, [{"text": str(n), "bold": True, "size": size, "color": color,
                    "align": PP_ALIGN.CENTER}])
    return s


def _arrow_ends(line_el, head=False, tail=True):
    for tag, on in (("a:headEnd", head), ("a:tailEnd", tail)):
        if on:
            e = etree.SubElement(line_el, qn(tag))
            e.set("type", "triangle")
            e.set("w", "med")
            e.set("len", "med")


def arrow(slide, x1, y1, x2, y2, color=MUTED, width=1.75, head=False, tail=True, dash=False,
          name=None):
    """Straight connector from (x1,y1) to (x2,y2), arrowhead at the end (and start if head)."""
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1),
                                   Inches(x2), Inches(y2))
    c.line.color.rgb = rgb(color)
    c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    if dash:
        etree.SubElement(ln, qn("a:prstDash")).set("val", "dash")
    _arrow_ends(ln, head=head, tail=tail)
    if name:
        c.name = name
    return c


def polyline(slide, points, color=MUTED, width=1.75, tail=True, head=False, dash=False,
             name=None):
    """Open multi-segment line through `points` (inches), arrowhead at the last point."""
    pts = [(int(Inches(x)), int(Inches(y))) for x, y in points]
    fb = slide.shapes.build_freeform(pts[0][0], pts[0][1], scale=1.0)
    fb.add_line_segments(pts[1:], close=False)
    s = fb.convert_to_shape()
    s.fill.background()
    s.line.color.rgb = rgb(color)
    s.line.width = Pt(width)
    s.shadow.inherit = False
    ln = s.line._get_or_add_ln()
    if dash:
        etree.SubElement(ln, qn("a:prstDash")).set("val", "dash")
    _arrow_ends(ln, head=head, tail=tail)
    if name:
        s.name = name
    return s


def send_to_back(slide, shape):
    """Move a shape to the bottom of the z-order (just after the group properties)."""
    tree = slide.shapes._spTree
    tree.remove(shape._element)
    tree.insert(2, shape._element)


# --- Tables -----------------------------------------------------------------------------------

def table(slide, x, y, w, col_widths, rows, header_fill=PURPLE, size=13, row_h=0.36,
          zebra=TINT, name=None, header_size=None, col_align=None):
    """Plain, readable table. `rows[0]` is the header. Cells may be strings or run lists."""
    nrows, ncols = len(rows), len(rows[0])
    gf = slide.shapes.add_table(nrows, ncols, Inches(x), Inches(y), Inches(w),
                                Inches(row_h * nrows))
    tbl = gf.table
    # Drop the built-in table style banding so our fills are the only ones.
    tblPr = tbl._tbl.tblPr
    tblPr.set("firstRow", "1")
    tblPr.set("bandRow", "0")
    for i, cw in enumerate(col_widths):
        tbl.columns[i].width = Inches(cw)
    for r in range(nrows):
        tbl.rows[r].height = Inches(row_h)
        for c in range(ncols):
            cell = tbl.cell(r, c)
            cell.margin_left = cell.margin_right = Inches(0.08)
            cell.margin_top = cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            val = rows[r][c]
            header = r == 0
            align = (col_align[c] if col_align else PP_ALIGN.LEFT)
            fill_text(cell.text_frame,
                      [{"text": val if isinstance(val, list) else [(str(val), {})],
                        "align": align}],
                      size=(header_size or size) if header else size,
                      color=WHITE if header else INK, bold=header)
            cell.fill.solid()
            if header:
                cell.fill.fore_color.rgb = rgb(header_fill)
            else:
                cell.fill.fore_color.rgb = rgb(zebra if (r % 2 == 0 and zebra) else WHITE)
    if name:
        gf.name = name
    return gf


# --- Charts -----------------------------------------------------------------------------------

C_NS = "http://schemas.openxmlformats.org/drawingml/2006/chart"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"


def add_error_bars(series, values, color, width_pt=1.0, alpha=70):
    """Custom ± error bars on a line/bar series (python-pptx has no API for them).

    `values` are the half-widths per point (here: one standard deviation). Inserted before
    <c:cat>, which is where the OOXML schema requires <c:errBars> in a series.
    """
    def num_lit(vals):
        lit = etree.Element(f"{{{C_NS}}}numLit")
        etree.SubElement(lit, f"{{{C_NS}}}formatCode").text = "General"
        etree.SubElement(lit, f"{{{C_NS}}}ptCount").set("val", str(len(vals)))
        for i, v in enumerate(vals):
            pt = etree.SubElement(lit, f"{{{C_NS}}}pt")
            pt.set("idx", str(i))
            etree.SubElement(pt, f"{{{C_NS}}}v").text = f"{v:.4f}"
        return lit

    eb = etree.Element(f"{{{C_NS}}}errBars")
    etree.SubElement(eb, f"{{{C_NS}}}errDir").set("val", "y")
    etree.SubElement(eb, f"{{{C_NS}}}errBarType").set("val", "both")
    etree.SubElement(eb, f"{{{C_NS}}}errValType").set("val", "cust")
    etree.SubElement(eb, f"{{{C_NS}}}noEndCap").set("val", "0")
    plus = etree.SubElement(eb, f"{{{C_NS}}}plus")
    plus.append(num_lit(values))
    minus = etree.SubElement(eb, f"{{{C_NS}}}minus")
    minus.append(num_lit(values))
    spPr = etree.SubElement(eb, f"{{{C_NS}}}spPr")
    ln = etree.SubElement(spPr, f"{{{A_NS}}}ln")
    ln.set("w", str(int(Pt(width_pt))))
    sf = etree.SubElement(ln, f"{{{A_NS}}}solidFill")
    clr = etree.SubElement(sf, f"{{{A_NS}}}srgbClr")
    clr.set("val", color)
    etree.SubElement(clr, f"{{{A_NS}}}alpha").set("val", str(alpha * 1000))
    ser = series._element
    ser.find(f"{{{C_NS}}}cat").addprevious(eb)


def style_chart_text(chart, size=12, color=MUTED):
    """One font, size and color for every piece of chart text (consistent across charts)."""
    chart.font.size = Pt(size)
    chart.font.name = FONT
    chart.font.color.rgb = rgb(color)
