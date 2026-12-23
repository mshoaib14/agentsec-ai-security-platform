"""Assessment reports in PDF, HTML and JSON, in management and technical variants."""

import json
from dataclasses import dataclass

from agentsec.domains.states import ReportFormat, ReportKind
from agentsec.reporting.content import ReportData, build_document
from agentsec.reporting.html import render_html
from agentsec.reporting.pdf import render_pdf

MEDIA_TYPES = {
    ReportFormat.PDF: "application/pdf",
    ReportFormat.HTML: "text/html; charset=utf-8",
    ReportFormat.JSON: "application/json",
}


@dataclass(frozen=True)
class RenderedReport:
    content: bytes
    media_type: str
    extension: str


def render(data: ReportData, kind: ReportKind, output: ReportFormat) -> RenderedReport:
    if output is ReportFormat.JSON:
        content = json.dumps({"kind": kind.value, **data.as_dict()}, indent=2, default=str).encode()
    else:
        document = build_document(data, kind)
        content = render_pdf(document) if output is ReportFormat.PDF else render_html(document)
    return RenderedReport(content, MEDIA_TYPES[output], output.value)
