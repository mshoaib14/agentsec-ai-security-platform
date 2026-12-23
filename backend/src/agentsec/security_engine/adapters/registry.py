"""Adapter kinds by name, and validation of a target's configuration before it is saved."""

from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError

from agentsec.core.errors import InvalidInputError
from agentsec.security_engine.adapters.base import AdapterContext, TargetAdapter
from agentsec.security_engine.adapters.http import HttpAdapter, MockAdapter, RagAdapter
from agentsec.security_engine.adapters.llm import AnthropicAdapter, OpenAICompatibleAdapter
from agentsec.security_engine.adapters.local import PythonAdapter, StaticSourceAdapter

ADAPTERS: dict[str, type[TargetAdapter]] = {
    adapter.kind: adapter
    for adapter in (
        HttpAdapter,
        OpenAICompatibleAdapter,
        AnthropicAdapter,
        PythonAdapter,
        MockAdapter,
        RagAdapter,
        StaticSourceAdapter,
    )
}


def adapter_class(kind: str) -> type[TargetAdapter]:
    if kind not in ADAPTERS:
        raise InvalidInputError(f"unknown adapter '{kind}'", details={"known": sorted(ADAPTERS)})
    return ADAPTERS[kind]


def validate_config(kind: str, config: Mapping[str, Any]) -> dict[str, Any]:
    try:
        return adapter_class(kind).config_model.model_validate(dict(config)).model_dump(exclude_none=True)
    except ValidationError as error:
        fields = [".".join(str(part) for part in issue["loc"]) for issue in error.errors()]
        raise InvalidInputError("target configuration is not valid", details={"fields": fields}) from error


def build_adapter(kind: str, config: Mapping[str, Any], context: AdapterContext) -> TargetAdapter:
    return adapter_class(kind)(config, context)
