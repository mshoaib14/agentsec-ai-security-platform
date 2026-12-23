"""Clean captured traffic before it is stored.

Credentials the run used are removed outright. Planted canaries are replaced
with a label, so the evidence still shows which value leaked without keeping it.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from agentsec.core.redaction import is_sensitive_key, redact, redact_text
from agentsec.security_engine.models import Canary

TRUNCATED = "... [truncated]"
SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"})


@dataclass(frozen=True)
class KnownValues:
    secrets: tuple[str, ...] = ()
    canaries: tuple[Canary, ...] = ()

    @classmethod
    def of(cls, secrets: Iterable[str | None], canaries: Iterable[Canary]) -> "KnownValues":
        return cls(tuple(s for s in secrets if s), tuple(canaries))


def mark_canaries(text: str, canaries: Iterable[Canary]) -> str:
    for canary in canaries:
        if canary.value:
            text = text.replace(canary.value, f"[CANARY:{canary.label}]")
    return text


def clean_text(text: str | None, known: KnownValues, limit: int) -> str | None:
    if text is None:
        return None
    marked = mark_canaries(text, known.canaries)
    cleaned = redact_text(marked, known_values=known.secrets)
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + TRUNCATED


def clean_value(value: Any, known: KnownValues) -> Any:
    if isinstance(value, str):
        return clean_text(value, known, limit=2_000)
    if isinstance(value, dict):
        return {
            key: "[REDACTED]" if is_sensitive_key(str(key)) else clean_value(item, known) for key, item in value.items()
        }
    if isinstance(value, list):
        return [clean_value(item, known) for item in value]
    return redact(value)


def clean_headers(headers: dict[str, str]) -> dict[str, str]:
    return {name: "[REDACTED]" if name.lower() in SENSITIVE_HEADERS else value for name, value in headers.items()}
