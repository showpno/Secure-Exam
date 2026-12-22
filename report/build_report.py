"""
build_report.py — render report/SecureExam_Report.pdf with ReportLab.

Reproducible, self-contained (no LaTeX). Pulls student/course details from
report/metadata.json and the measured figures from evidence/manifest.json.
Two-pass build (multiBuild) so the table of contents and list of figures carry
correct page numbers.

Rebuild:  .venv/bin/python report/prepare_figures.py && \
          .venv/bin/python report/build_report.py
"""
import json
import subprocess
import os
from datetime import date

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.colors import HexColor, white, black
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, Image, Table,
    TableStyle, PageBreak, NextPageTemplate, KeepTogether, Flowable,
)
from reportlab.platypus.tableofcontents import TableOfContents

from PIL import Image as PILImage

import diagrams as dg

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ASSETS = os.path.join(ROOT, "report", "assets")
OUT = os.path.join(ROOT, "report", "SecureExam_Report.pdf")

# ---- palette (matches the application) ----
PAPER = HexColor("#F7F6F1")
INK = HexColor("#142C37")
TEAL = HexColor("#075D55")
OXBLOOD = HexColor("#922D35")
RULE = HexColor("#D8D5CC")
TEALTINT = HexColor("#E6EFEC")
MUTED = HexColor("#54606A")
ROWALT = HexColor("#FBFAF7")

MARGIN = 23 * mm
PAGE_W, PAGE_H = A4

meta = json.load(open(os.path.join(ROOT, "report", "metadata.json"), encoding="utf-8"))
manifest = json.load(open(os.path.join(ROOT, "evidence", "manifest.json"), encoding="utf-8"))
# the committed revision being built (the manifest's, when there is no git checkout)
REV = manifest["source_revision"]
if os.path.isdir(os.path.join(ROOT, ".git")):
    REV = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                         text=True).stdout.strip() or REV
TESTS = manifest["test_suite"]["total_passed"]


# ---------------------------------------------------------------------------
# styles
# ---------------------------------------------------------------------------
def styles():
    ss = getSampleStyleSheet()
    body = ParagraphStyle("Body", parent=ss["BodyText"], fontName="Times-Roman",
                          fontSize=11, leading=15.5, alignment=TA_JUSTIFY,
                          textColor=INK, spaceAfter=7)
    h1 = ParagraphStyle("H1", fontName="Times-Bold", fontSize=16, leading=19,
                        textColor=INK, spaceBefore=16, spaceAfter=8, keepWithNext=True)
    h2 = ParagraphStyle("H2", fontName="Times-Bold", fontSize=12.5, leading=16,
                        textColor=TEAL, spaceBefore=12, spaceAfter=5, keepWithNext=True)
    cap = ParagraphStyle("Cap", fontName="Helvetica-Oblique", fontSize=8.5,
                         leading=11.5, textColor=MUTED, spaceBefore=4, spaceAfter=10,
                         alignment=TA_LEFT)
    code = ParagraphStyle("Code", fontName="Courier", fontSize=8, leading=10.5,
                          textColor=INK, backColor=ROWALT, borderColor=RULE,
                          borderWidth=0.5, borderPadding=6, spaceBefore=4, spaceAfter=8)
    small = ParagraphStyle("Small", parent=body, fontSize=9.5, leading=13,
                           alignment=TA_LEFT, spaceAfter=4)
    bullet = ParagraphStyle("Bullet", parent=body, leftIndent=14, bulletIndent=2,
                            spaceAfter=3)
    ref = ParagraphStyle("Ref", parent=body, fontSize=9.5, leading=13,
                         alignment=TA_LEFT, leftIndent=18, firstLineIndent=-18,
                         spaceAfter=5)
    toc0 = ParagraphStyle("TOC0", fontName="Times-Bold", fontSize=11, leading=17,
                          textColor=INK)
    toc1 = ParagraphStyle("TOC1", fontName="Times-Roman", fontSize=10, leading=15,
                          textColor=INK, leftIndent=16)
    tocf = ParagraphStyle("TOCF", fontName="Times-Roman", fontSize=9.5, leading=14,
                          textColor=INK, leftIndent=0)
    return dict(body=body, h1=h1, h2=h2, cap=cap, code=code, small=small,
                bullet=bullet, ref=ref, toc0=toc0, toc1=toc1, tocf=tocf)


S = styles()


# ---------------------------------------------------------------------------
# document template with header/footer + TOC capture
# ---------------------------------------------------------------------------
class ReportDoc(BaseDocTemplate):
    def __init__(self, filename, **kw):
        super().__init__(filename, **kw)
        self.fig_counter = 0
        self.tbl_counter = 0
        frame = Frame(MARGIN, MARGIN, PAGE_W - 2 * MARGIN, PAGE_H - 2 * MARGIN - 12 * mm,
                      id="body", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        # No cover page: the student attaches their own university cover, so the
        # document opens directly on the Abstract as page 1.
        self.addPageTemplates([
            PageTemplate(id="body", frames=[frame], onPage=self._header_footer),
        ])

    def _header_footer(self, canvas, doc):
        canvas.saveState()
        # header rule
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.6)
        y = PAGE_H - MARGIN + 6 * mm
        canvas.line(MARGIN, y, PAGE_W - MARGIN, y)
        canvas.setFillColor(TEAL)
        canvas.rect(MARGIN, y, 48, 2, fill=1, stroke=0)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(MARGIN, y + 3, "SecureExam — Cryptography Lab Project")
        canvas.drawRightString(PAGE_W - MARGIN, y + 3,
                               meta["student"]["name"] + " · " + meta["student"]["id"])
        # footer
        canvas.setStrokeColor(RULE)
        fy = MARGIN - 5 * mm
        canvas.line(MARGIN, fy, PAGE_W - MARGIN, fy)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawCentredString(PAGE_W / 2, fy - 11, "%d" % doc.page)
        canvas.drawRightString(PAGE_W - MARGIN, fy - 11, "rev " + REV[:10])
        canvas.restoreState()

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph):
            st = flowable.style.name
            if st == "H1":
                self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))
            elif st == "H2":
                self.notify("TOCEntry", (1, flowable.getPlainText(), self.page))
            elif st == "Cap":
                txt = flowable.getPlainText()
                if txt.startswith("Figure"):
                    num = txt.split(".")[0]
                    rest = txt.split(". ", 1)[-1]
                    if len(rest) > 70:
                        cut = rest[:70].rsplit(" ", 1)[0]
                        rest = cut + "\u2026"
                    self.notify("TOCFig", (0, num + ". " + rest, self.page))


# ---------------------------------------------------------------------------
# flowable helpers
# ---------------------------------------------------------------------------
def fig_image(path, max_w=None, max_h=430):
    """Scale an image to fit the frame width (and a max height) preserving ratio."""
    if max_w is None:
        max_w = PAGE_W - 2 * MARGIN
    iw, ih = PILImage.open(path).size
    scale = min(max_w / iw, max_h / ih)
    w, h = iw * scale, ih * scale
    img = Image(path, width=w, height=h)
    img.hAlign = "CENTER"
    # thin border via a wrapping table
    t = Table([[img]], colWidths=[w])
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, RULE),
                           ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    t.hAlign = "CENTER"
    return t


_fig_n = [0]
_tbl_n = [0]


def figure(path, caption, source, max_h=430):
    _fig_n[0] += 1
    cap = Paragraph(f"<b>Figure {_fig_n[0]}.</b> {caption} "
                    f"<font color='#54606A'>Source: {source}.</font>", S["cap"])
    return KeepTogether([fig_image(path, max_h=max_h), cap])


def diagram(draw, caption, source):
    _fig_n[0] += 1
    draw.hAlign = "CENTER"
    cap = Paragraph(f"<b>Figure {_fig_n[0]}.</b> {caption} "
                    f"<font color='#54606A'>Source: {source}.</font>", S["cap"])
    return KeepTogether([draw, cap])


def table(data, caption, source, col_widths=None, header=True, small=False):
    _tbl_n[0] += 1
    fs = 8 if small else 9
    frame_w = PAGE_W - 2 * MARGIN
    ncol = len(data[0])
    if col_widths is None:
        col_widths = [frame_w / ncol] * ncol
    # cell paragraph styles so HTML entities render and text wraps
    cell = ParagraphStyle("TCell", fontName="Helvetica", fontSize=fs,
                          leading=fs + 2.5, textColor=INK)
    chead = ParagraphStyle("THead", parent=cell, fontName="Helvetica-Bold")

    def mk(x, is_head):
        if isinstance(x, (Paragraph, Table, KeepTogether, Image)):
            return x
        return Paragraph(str(x), chead if is_head else cell)

    cells = [[mk(c, header and ri == 0) for c in row] for ri, row in enumerate(data)]
    ts = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [white, ROWALT]),
    ]
    if header:
        ts += [("BACKGROUND", (0, 0), (-1, 0), TEALTINT),
               ("LINEBELOW", (0, 0), (-1, 0), 0.8, TEAL)]
    t = Table(cells, colWidths=col_widths, repeatRows=1 if header else 0)
    t.setStyle(TableStyle(ts))
    cap = Paragraph(f"<b>Table {_tbl_n[0]}.</b> {caption} "
                    f"<font color='#54606A'>Source: {source}.</font>", S["cap"])
    # short tables stay on one page with their caption (no orphaned rows)
    if len(data) <= 8:
        return [KeepTogether([t, Spacer(1, 3), cap])]
    return [t, Spacer(1, 3), cap]


def P(text, style="body"):
    return Paragraph(text, S[style])


def H1(text):
    return Paragraph(text, S["h1"])


def H2(text):
    return Paragraph(text, S["h2"])


def code(text):
    esc = (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
           .replace("\n", "<br/>").replace(" ", "&nbsp;"))
    return Paragraph(esc, S["code"])


def bullets(items):
    return [Paragraph("• " + it, S["bullet"]) for it in items]


# content is assembled in content.py to keep this file focused
from content import build_story  # noqa: E402


def main():
    doc = ReportDoc(OUT, pagesize=A4, title=meta["title"],
                    author=meta["student"]["name"])
    story = build_story(doc, S, meta, manifest,
                        figure=figure, diagram=diagram, table=table, P=P, H1=H1,
                        H2=H2, code=code, bullets=bullets, dg=dg,
                        NextPageTemplate=NextPageTemplate, PageBreak=PageBreak,
                        Spacer=Spacer, TableOfContents=TableOfContents, S_styles=S)
    doc.multiBuild(story)
    print("built", OUT)


if __name__ == "__main__":
    main()
