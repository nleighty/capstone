"""Build the final-report .docx from Nic's REU template and report_content.py.

Usage:
    python3 build_report.py TEMPLATE.docx FIG_DIR LOGO.png OUT.docx

Why edit the template's XML instead of generating a fresh document: the report keeps the REU
template's structure and look (its styles, two-column body, numbered Arial headings, header and
footer), so the template's own parts are kept and only the text, header and body are replaced.

What changes from the template (decided 2026-12-14, see ../report-plan.md):
  * body text 10 pt -> 12 pt (document default size)
  * Wayne State / NSF branding -> UWW logo and header lines
  * numbered [1] references -> APA 7 author-date, alphabetical, hanging indent
  * section 4 "Relation to Sustainable Manufacturing" -> "Threat Model and Scope"

Full-width figures and tables are placed in their own single-column section between continuous
section breaks; everything else flows in the template's two columns.

Once Nic starts hand-editing the .docx, this script is frozen (same rule as the deck generator).
"""
import os
import re
import shutil
import struct
import sys
import tempfile
import zipfile
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import report_content as C  # noqa: E402

EMU_PER_IN = 914400
PURPLE = "4B1F7A"

# Section properties. Body pages use the template's 2-column section (0.5" side margins,
# 1" top/bottom); full-width inserts use the same margins with one column.
SECT_2COL = ('<w:sectPr><w:type w:val="continuous"/><w:pgSz w:w="12240" w:h="15840"/>'
             '<w:pgMar w:top="1440" w:right="720" w:bottom="1440" w:left="720" w:header="720" '
             'w:footer="720" w:gutter="0"/><w:cols w:num="2" w:space="540"/></w:sectPr>')
SECT_1COL = SECT_2COL.replace('<w:cols w:num="2" w:space="540"/>', '<w:cols w:space="540"/>')


def png_size(path):
    with open(path, "rb") as f:
        head = f.read(24)
    w, h = struct.unpack(">II", head[16:24])
    return w, h


# ------------------------------------------------------------------------------- inline text
def smart_quotes(t):
    """Typographic apostrophes/quotes for prose (never applied inside `code`)."""
    t = re.sub(r"(\w)'", "’", t)
    t = t.replace("'", "‘")
    out, opened = [], False
    for ch in t:
        if ch == '"':
            out.append("”" if opened else "“")
            opened = not opened
        else:
            out.append(ch)
    return "".join(out)


def runs(text, base_rpr="", size=None):
    """Turn **bold**, *italic*, `code` markup into <w:r> runs."""
    parts = re.split(r"(\*\*.+?\*\*|`.+?`|\*.+?\*)", text)
    xml = []
    for part in parts:
        if not part:
            continue
        rpr = base_rpr
        if part.startswith("**"):
            body, rpr = smart_quotes(part[2:-2]), rpr + "<w:b/>"
        elif part.startswith("`"):
            body = part[1:-1]
            rpr = rpr + '<w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:cs="Courier New"/>'
            rpr += '<w:sz w:val="%d"/>' % ((size or 24) - 3)
        elif part.startswith("*"):
            body, rpr = smart_quotes(part[1:-1]), rpr + "<w:i/>"
        else:
            body = smart_quotes(part)
        if size and "<w:sz " not in rpr:
            rpr += '<w:sz w:val="%d"/><w:szCs w:val="%d"/>' % (size, size)
        rpr_xml = "<w:rPr>%s</w:rPr>" % rpr if rpr else ""
        xml.append('<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>' % (rpr_xml, escape(body)))
    return "".join(xml)


# ------------------------------------------------------------------------------- blocks
class Builder:
    def __init__(self, fig_dir):
        self.fig_dir = fig_dir
        self.images = []          # (rId, filename, path)
        self.next_id = 500
        self.fig_n = 0
        self.tab_n = 0

    def para(self, text):
        return '<w:p><w:pPr><w:ind w:firstLine="360"/></w:pPr>%s</w:p>' % runs(text)

    def h1(self, text, style="NomenclatureClauseTitle"):
        return ('<w:p><w:pPr><w:pStyle w:val="%s"/><w:keepNext/><w:numPr><w:ilvl w:val="0"/>'
                '<w:numId w:val="1"/></w:numPr><w:spacing w:before="240" w:after="60"/></w:pPr>'
                '<w:r><w:t>%s</w:t></w:r></w:p>' % (style, escape(text)))

    def h2(self, text):
        return ('<w:p><w:pPr><w:keepNext/><w:numPr><w:ilvl w:val="1"/><w:numId w:val="1"/></w:numPr>'
                '<w:spacing w:before="160" w:after="40"/><w:jc w:val="left"/></w:pPr>'
                '<w:r><w:rPr><w:b/></w:rPr><w:t>%s</w:t></w:r></w:p>' % escape(text))

    def plain_heading(self, text):
        # Unnumbered heading (Acknowledgement, References), as in the template.
        return ('<w:p><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="60"/></w:pPr>'
                '<w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:caps/>'
                '</w:rPr><w:t>%s</w:t></w:r></w:p>' % escape(text))

    def image(self, fname, width_in):
        path = os.path.join(self.fig_dir, fname)
        w, h = png_size(path)
        cx = int(width_in * EMU_PER_IN)
        cy = int(cx * h / w)
        rid = "rIdRpt%d" % (len(self.images) + 1)
        self.images.append((rid, "rpt_" + fname, path))
        self.next_id += 1
        n = self.next_id
        return (
            '<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">'
            '<wp:extent cx="%d" cy="%d"/><wp:effectExtent l="0" t="0" r="0" b="0"/>'
            '<wp:docPr id="%d" name="Figure %d"/><wp:cNvGraphicFramePr>'
            '<a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/>'
            '</wp:cNvGraphicFramePr><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
            '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
            '<pic:nvPicPr><pic:cNvPr id="%d" name="%s"/><pic:cNvPicPr/></pic:nvPicPr>'
            '<pic:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
            '<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm>'
            '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData>'
            '</a:graphic></wp:inline></w:drawing></w:r>' % (cx, cy, n, n, n, escape(fname), rid, cx, cy))

    def caption(self, text, before=False):
        # Template style: bold "Figure n:" caption. Figures caption below, tables above.
        label, _, rest = text.partition(":")
        sp = '<w:spacing w:before="160" w:after="60"/>' if before else '<w:spacing w:before="60" w:after="200"/>'
        keep = "<w:keepNext/>" if before else ""
        return ('<w:p><w:pPr>%s%s<w:jc w:val="left"/></w:pPr>%s%s</w:p>'
                % (keep, sp, runs("**%s:**" % label), runs(rest, size=22)))

    def figure(self, fname, width_in, cap):
        self.fig_n += 1
        return ('<w:p><w:pPr><w:keepNext/><w:spacing w:before="120"/><w:jc w:val="center"/></w:pPr>%s</w:p>'
                % self.image(fname, width_in)) + self.caption(cap)

    def table(self, cap, widths_in, rows):
        self.tab_n += 1
        tw = [int(w * 1440) for w in widths_in]
        grid = "".join('<w:gridCol w:w="%d"/>' % w for w in tw)
        border = ('<w:tblBorders><w:top w:val="single" w:sz="8" w:space="0" w:color="000000"/>'
                  '<w:bottom w:val="single" w:sz="8" w:space="0" w:color="000000"/></w:tblBorders>')
        xml = ['<w:tbl><w:tblPr><w:tblW w:w="%d" w:type="dxa"/><w:jc w:val="center"/>%s'
               '<w:tblLayout w:type="fixed"/><w:tblCellMar><w:left w:w="60" w:type="dxa"/>'
               '<w:right w:w="60" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>%s</w:tblGrid>'
               % (sum(tw), border, grid)]
        for i, row in enumerate(rows):
            hdr = i == 0
            xml.append("<w:tr>%s" % ("<w:trPr><w:tblHeader/></w:trPr>" if hdr else "<w:trPr><w:cantSplit/></w:trPr>"))
            for j, cell in enumerate(row):
                tcb = ('<w:tcBorders><w:bottom w:val="single" w:sz="4" w:space="0" w:color="000000"/></w:tcBorders>'
                       if hdr else "")
                jc = "left" if j == 0 or (len(row) > 4 and j <= 2) else "center"
                text = "**%s**" % cell if hdr else cell
                xml.append('<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>%s</w:tcPr><w:p><w:pPr>'
                           '<w:keepNext/><w:spacing w:before="20" w:after="20"/><w:jc w:val="%s"/></w:pPr>%s</w:p></w:tc>'
                           % (tw[j], tcb, jc, runs(text, size=19)))
            xml.append("</w:tr>")
        xml.append("</w:tbl>")
        spacer = '<w:p><w:pPr><w:spacing w:after="120"/></w:pPr></w:p>'
        return self.caption(cap, before=True) + "".join(xml) + spacer

    def code(self, text):
        # pPr children are order-sensitive in the schema: pBdr must precede spacing and jc.
        return ('<w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="4" w:space="4" w:color="999999"/>'
                '<w:bottom w:val="single" w:sz="4" w:space="4" w:color="999999"/></w:pBdr>'
                '<w:spacing w:before="60" w:after="160"/><w:jc w:val="left"/></w:pPr>'
                '<w:r><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:cs="Courier New"/>'
                '<w:sz w:val="15"/><w:szCs w:val="15"/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r></w:p>'
                % escape(text))

    def reference(self, text):
        return ('<w:p><w:pPr><w:spacing w:after="80"/><w:ind w:left="360" w:hanging="360"/>'
                '<w:jc w:val="left"/></w:pPr>%s</w:p>' % runs(text))

    def block(self, item):
        kind = item[0]
        if kind == "p":
            return self.para(item[1])
        if kind == "h1":
            return self.h1(item[1])
        if kind == "abstract_h":
            return self.h1(item[1], style="AbstractClauseTitle")
        if kind == "h2":
            return self.h2(item[1])
        if kind == "figure":
            return self.figure(*item[1:])
        if kind == "table":
            return self.table(*item[1:])
        if kind == "code":
            return self.code(item[1])
        if kind == "fullwidth":
            # End the 2-column section here, put the inserts in a 1-column section, resume.
            inner = "".join(self.block(b) for b in item[1])
            return ('<w:p><w:pPr><w:spacing w:after="0"/>%s</w:pPr></w:p>' % SECT_2COL
                    + inner
                    + '<w:p><w:pPr><w:spacing w:after="0"/>%s</w:pPr></w:p>' % SECT_1COL)
        raise ValueError(kind)


# ------------------------------------------------------------------------------- assembly
def set_text(xml, old, new):
    assert xml.count(">%s<" % old) == 1, old
    return xml.replace(">%s<" % old, ">%s<" % escape(new))


def build(template, fig_dir, logo, out):
    work = tempfile.mkdtemp()
    with zipfile.ZipFile(template) as z:
        z.extractall(work)
    W = lambda p: os.path.join(work, p)  # noqa: E731

    doc = open(W("word/document.xml"), encoding="utf-8").read()

    # --- title block (first two sections of the template)
    doc = set_text(doc, "2022 NSF REU Site: Summer Academy in ", C.DOC_LINE_1)
    doc = set_text(doc, "Sustainable Manufacturing", C.DOC_LINE_2)
    doc = set_text(doc, "Project Title", C.TITLE)
    doc = set_text(doc, "REU Student ", C.AUTHOR[0])
    doc = set_text(doc, "Home Institution", C.AUTHOR[1])
    doc = set_text(doc, "Mentor", C.ADVISOR[0])
    doc = set_text(doc, "Department", C.ADVISOR[1])

    # --- body: replace everything from the Abstract heading up to (not including) the paragraph
    # that carries the template's 2-column sectPr, which closes the body section.
    paras = list(re.finditer(r"<w:p[ >].*?</w:p>", doc, re.S))
    start = next(m.start() for m in paras if ">Abstract<" in m.group(0))
    end_p = next(m for m in paras if '<w:cols w:num="2"' in m.group(0))
    b = Builder(fig_dir)
    body = "".join(b.block(item) for item in C.BODY)
    body += b.plain_heading("Acknowledgement") + "".join(b.para(t) for t in C.ACK)
    body += b.plain_heading("References") + "".join(b.reference(r) for r in C.REFS)
    closing = '<w:p><w:pPr>%s</w:pPr></w:p>' % SECT_2COL
    doc = doc[:start] + body + closing + doc[end_p.end():]
    open(W("word/document.xml"), "w", encoding="utf-8").write(doc)

    # --- images + relationships + content types
    os.makedirs(W("word/media"), exist_ok=True)
    rels = open(W("word/_rels/document.xml.rels"), encoding="utf-8").read()
    add = []
    for rid, name, path in b.images:
        shutil.copy(path, W("word/media/" + name))
        add.append('<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                   'relationships/image" Target="media/%s"/>' % (rid, name))
    rels = rels.replace("</Relationships>", "".join(add) + "</Relationships>")
    open(W("word/_rels/document.xml.rels"), "w", encoding="utf-8").write(rels)
    ct = open(W("[Content_Types].xml"), encoding="utf-8").read()
    if 'Extension="png"' not in ct:
        ct = ct.replace("<Default ", '<Default Extension="png" ContentType="image/png"/><Default ', 1)
    open(W("[Content_Types].xml"), "w", encoding="utf-8").write(ct)

    # --- 12 pt body: set the document default run size
    st = open(W("word/styles.xml"), encoding="utf-8").read()
    st = st.replace('<w:lang w:val="en-US" w:eastAsia="en-US" w:bidi="ar-SA"/></w:rPr></w:rPrDefault>',
                    '<w:sz w:val="24"/><w:szCs w:val="24"/><w:lang w:val="en-US" w:eastAsia="en-US" '
                    'w:bidi="ar-SA"/></w:rPr></w:rPrDefault>', 1)
    assert '<w:sz w:val="24"/><w:szCs w:val="24"/><w:lang' in st
    # Title: a bit larger than body text now that body is 12 pt.
    st = re.sub(r'(<w:style [^>]*w:styleId="Title".*?)<w:sz w:val="24"/>', r'\1<w:sz w:val="28"/>', st, 1, re.S)
    open(W("word/styles.xml"), "w", encoding="utf-8").write(st)

    # --- header: UWW logo (purple on white) + three text lines
    hd = open(W("word/header1.xml"), encoding="utf-8").read()
    hd = set_text(hd, "REU Site: Summer Academy in Sustainable Manufacturing", C.HEADER_LINES[0])
    hd = set_text(hd, "4815 Fourth Street | Detroit, MI 48202", C.HEADER_LINES[1])
    hd = set_text(hd, "Phone: (313) 577-1752 | jlrickli@wayne.edu | yhuang@wayne.edu", C.HEADER_LINES[2])
    lw, lh = png_size(logo)
    cy = 365760
    cx = int(cy * lw / lh)
    hd = hd.replace('cx="960120" cy="365760"', 'cx="%d" cy="%d"' % (cx, cy))
    # The template crops the bottom 28.6% of its logo (srcRect); the UWW logo needs no crop,
    # and the alt text should describe the new image.
    hd = hd.replace('<a:srcRect b="28571"/>', "")
    hd = hd.replace('descr="COE W Logo Color"', 'descr="University of Wisconsin-Whitewater logo"')
    open(W("word/header1.xml"), "w", encoding="utf-8").write(hd)
    shutil.copy(logo, W("word/media/uww_logo.png"))
    hr = open(W("word/_rels/header1.xml.rels"), encoding="utf-8").read()
    hr = hr.replace('Target="media/image1.jpeg"', 'Target="media/uww_logo.png"')
    open(W("word/_rels/header1.xml.rels"), "w", encoding="utf-8").write(hr)
    os.remove(W("word/media/image1.jpeg"))

    # --- document properties
    core = open(W("docProps/core.xml"), encoding="utf-8").read()
    core = re.sub(r"<dc:title>.*?</dc:title>", "<dc:title>%s</dc:title>" % escape(C.TITLE), core)
    core = re.sub(r"<dc:creator>.*?</dc:creator>", "<dc:creator>Nic Leighty</dc:creator>", core)
    open(W("docProps/core.xml"), "w", encoding="utf-8").write(core)

    # --- zip (files only, no folder entries)
    if os.path.exists(out):
        os.remove(out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(W("[Content_Types].xml"), "[Content_Types].xml")
        for root, _, files in os.walk(work):
            for f in files:
                full = os.path.join(root, f)
                arc = os.path.relpath(full, work).replace(os.sep, "/")
                if arc != "[Content_Types].xml":
                    z.write(full, arc)
    shutil.rmtree(work)
    print("wrote %s: %d figures, %d tables, %d images" % (out, b.fig_n, b.tab_n, len(b.images)))


if __name__ == "__main__":
    build(*sys.argv[1:5])
