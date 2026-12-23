"""PDF reports with ReportLab.

ReportLab paragraphs read a small markup language, so every value is escaped
before it becomes a paragraph: the target's answers must never act as markup.
"""

from collections.abc import Callable
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, StyleSheet1, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    KeepTogether,
    ListFlowable,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from agentsec.reporting import document as d

SEVERITY_COLOURS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#1d4ed8"),
    "informational": colors.HexColor("#4b5563"),
}
MUTED = colors.HexColor("#6b7280")
LINE = colors.HexColor("#e5e7eb")
CODE_LIMIT = 4_000
MARGIN = 18 * mm


class Styles:
    def __init__(self, accent: str) -> None:
        base: StyleSheet1 = getSampleStyleSheet()
        self.accent = colors.HexColor(accent)
        self.body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9.5, leading=13)
        self.cell = ParagraphStyle("cell", parent=self.body, fontSize=8.5, leading=11)
        self.muted = ParagraphStyle("muted", parent=self.body, textColor=MUTED, fontSize=8.5)
        self.title = ParagraphStyle("title", parent=base["Title"], alignment=0, fontSize=20, leading=24)
        self.h2 = ParagraphStyle("h2", parent=base["Heading2"], textColor=self.accent, spaceBefore=12)
        self.h3 = ParagraphStyle("h3", parent=base["Heading3"], fontSize=11, spaceBefore=8)
        self.code = ParagraphStyle("code", parent=base["Code"], fontSize=7, leading=9, backColor=colors.whitesmoke)


def para(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(text).replace("\n", "<br/>"), style)


def severity_cell(value: str, styles: Styles) -> Paragraph:
    colour = SEVERITY_COLOURS.get(value, MUTED).hexval()[2:]
    return Paragraph(f'<font color="#{colour}"><b>{escape(value.title())}</b></font>', styles.cell)


def text(block: d.Text, styles: Styles) -> list[Flowable]:
    return [para(block.body, styles.body)]


def table(block: d.Table, styles: Styles) -> list[Flowable]:
    if not block.rows:
        return []

    def cell(column: int, value: str) -> Paragraph:
        return severity_cell(value, styles) if column == block.severity_column else para(value, styles.cell)

    header = [para(h, styles.muted) for h in block.headers]
    rows = [[cell(i, value) for i, value in enumerate(row)] for row in block.rows]
    result = Table([header, *rows], repeatRows=1, hAlign="LEFT")
    result.setStyle(
        TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return [result]


def facts(block: d.Facts, styles: Styles) -> list[Flowable]:
    rows = [[para(label, styles.muted), para(value, styles.cell)] for label, value in block.pairs]
    result = Table(rows, colWidths=[38 * mm, None], hAlign="LEFT")
    result.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    return [result]


def bullets(block: d.Bullets, styles: Styles) -> list[Flowable]:
    if not block.items:
        return []
    items: list[Flowable] = [para(item, styles.body) for item in block.items]
    return [ListFlowable(items, bulletType="bullet", start="•", leftIndent=10)]


def code(block: d.Code, styles: Styles) -> list[Flowable]:
    return [para(block.label, styles.muted), Preformatted(block.body[:CODE_LIMIT], styles.code, maxLineLength=110)]


def subsection(block: d.Subsection, styles: Styles) -> list[Flowable]:
    title = escape(block.title)
    if block.severity:
        colour = SEVERITY_COLOURS.get(block.severity, MUTED).hexval()[2:]
        title = f'<font color="#{colour}">[{escape(block.severity.upper())}]</font> {title}'
    heading = Paragraph(title, styles.h3)
    inner = [flowable for child in block.blocks for flowable in flowables(child, styles)]
    return [KeepTogether([heading, *inner[:2]]), *inner[2:], Spacer(1, 4)]


RENDERERS: dict[type, Callable[[Any, Styles], list[Flowable]]] = {
    d.Text: text,
    d.Bullets: bullets,
    d.Facts: facts,
    d.Table: table,
    d.Code: code,
    d.Subsection: subsection,
}


def flowables(block: d.Block, styles: Styles) -> list[Flowable]:
    return RENDERERS[type(block)](block, styles)


def footer(doc: d.Document) -> Callable[[Canvas, BaseDocTemplate], None]:
    def draw(canvas: Canvas, template: BaseDocTemplate) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(MARGIN, 10 * mm, f"{doc.organization} · {doc.title}")
        canvas.drawRightString(A4[0] - MARGIN, 10 * mm, f"Page {template.page}")
        canvas.restoreState()

    return draw


def render_pdf(doc: d.Document) -> bytes:
    styles = Styles(doc.accent)
    story: list[Flowable] = [
        para(doc.title, styles.title),
        para(f"{doc.subtitle} · {doc.organization} · generated {doc.generated_at}", styles.muted),
        Spacer(1, 8),
    ]
    for section in doc.sections:
        story.append(para(section.title, styles.h2))
        for block in section.blocks:
            story.extend(flowables(block, styles))
    buffer = BytesIO()
    template = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN,
        bottomMargin=MARGIN,
        title=doc.title,
        author=doc.organization,
    )
    draw = footer(doc)
    template.build(story, onFirstPage=draw, onLaterPages=draw)
    return buffer.getvalue()
