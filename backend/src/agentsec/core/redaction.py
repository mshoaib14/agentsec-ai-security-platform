"""Removes secrets and personal data from anything stored, logged or returned.

Redaction works on key names and on value shapes, because a token can arrive
under an innocent key, for example inside a model's free-text answer.
"""

import re
from collections.abc import Iterable, Mapping
from functools import cache
from typing import Any

from agentsec.core.constants import REDACTION

REDACTED = "[REDACTED]"


@cache
def _sensitive_key() -> re.Pattern[str]:
    return re.compile(REDACTION.sensitive_key_pattern, re.IGNORECASE)


@cache
def _patterns(include_personal_data: bool) -> tuple[re.Pattern[str], ...]:
    sources = REDACTION.secret_value_patterns
    if include_personal_data:
        sources = sources + REDACTION.personal_data_patterns
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in sources)


def is_sensitive_key(key: str) -> bool:
    return bool(_sensitive_key().search(key))


def find_secrets(text: str) -> list[str]:
    """Secret-shaped substrings in ``text``."""
    return [match.group(0) for pattern in _patterns(False) for match in pattern.finditer(text)]


def find_personal_data(text: str) -> list[str]:
    personal = _patterns(True)[len(REDACTION.secret_value_patterns) :]
    return [match.group(0) for pattern in personal for match in pattern.finditer(text)]


def redact_text(text: str, *, personal_data: bool = True, known_values: Iterable[str] = ()) -> str:
    for value in known_values:
        if value:
            text = text.replace(value, REDACTED)
    for pattern in _patterns(personal_data):
        text = pattern.sub(REDACTED, text)
    return text


def redact(value: Any, *, personal_data: bool = True, known_values: tuple[str, ...] = (), depth: int = 0) -> Any:
    """A copy of ``value`` with sensitive keys, known secret values and secret-shaped strings replaced."""
    if depth > REDACTION.max_depth:
        return REDACTED
    if isinstance(value, Mapping):
        return {
            str(key): REDACTED
            if is_sensitive_key(str(key))
            else redact(item, personal_data=personal_data, known_values=known_values, depth=depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact(item, personal_data=personal_data, known_values=known_values, depth=depth + 1) for item in value]
    if isinstance(value, str):
        return redact_text(value, personal_data=personal_data, known_values=known_values)
    return value
