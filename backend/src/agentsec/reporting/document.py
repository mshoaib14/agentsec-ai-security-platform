"""A small document model that the HTML and PDF renderers both draw.

The report's content is decided once, here; each renderer only decides how it looks.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Text:
    body: str


@dataclass(frozen=True)
class Bullets:
    items: list[str]


@dataclass(frozen=True)
class Facts:
    """Label and value pairs, shown as a two-column list."""

    pairs: list[tuple[str, str]]


@dataclass(frozen=True)
class Table:
    headers: list[str]
    rows: list[list[str]]
    severity_column: int | None = None


@dataclass(frozen=True)
class Code:
    label: str
    body: str


@dataclass(frozen=True)
class Subsection:
    title: str
    severity: str | None = None
    blocks: list["Block"] = field(default_factory=list)


Block = Text | Bullets | Facts | Table | Code | Subsection


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    blocks: list[Block]


@dataclass(frozen=True)
class Document:
    title: str
    subtitle: str
    organization: str
    generated_at: str
    accent: str
    sections: list[Section]
