"""HTML reports. Autoescaping is always on: findings quote the target's answers, which are untrusted."""

from functools import cache

from jinja2 import Environment, PackageLoader, StrictUndefined

from agentsec.reporting.document import Block, Document


def block_kind(block: Block) -> str:
    return type(block).__name__.lower()


@cache
def environment() -> Environment:
    env = Environment(
        loader=PackageLoader("agentsec.reporting", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals["block_kind"] = block_kind
    return env


def render_html(doc: Document) -> bytes:
    return environment().get_template("report.html.j2").render(doc=doc).encode()
