"""One evidence record per vulnerable result: what was sent, what came back, and why it counts."""

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from agentsec.core.constants import LIMITS
from agentsec.security_engine.base import Probe
from agentsec.security_engine.evidence.sanitizer import KnownValues, clean_headers, clean_text, clean_value
from agentsec.security_engine.models import Detection, SecurityTestRequest, SecurityTestResponse

SHRINK_STEPS = (LIMITS.max_response_capture_bytes, 4_096, 1_024, 256)


@dataclass(frozen=True)
class EvidenceRecord:
    kind: str
    request: dict[str, Any]
    response: dict[str, Any]
    detection: dict[str, Any]
    trace: list[Any]
    sha256: str
    size_bytes: int


def capture_request(request: SecurityTestRequest, known: KnownValues, limit: int) -> dict[str, Any]:
    data: dict[str, Any] = {"kind": request.kind, "identity": request.identity, "repeat": request.repeat}
    if request.message is not None:
        data["message"] = clean_text(request.message, known, limit)
    if request.content:
        data["content"] = [
            {"channel": item.channel, "source": item.source, "text": clean_text(item.text, known, limit)}
            for item in request.content
        ]
    if request.http:
        probe = request.http
        data["http"] = {
            "method": probe.method,
            "path": probe.path,
            "authenticated": probe.authenticated,
            "body": clean_text(probe.raw_body, known, limit) if probe.raw_body else clean_value(probe.body, known),
        }
    return data


def capture_response(response: SecurityTestResponse, known: KnownValues, limit: int) -> dict[str, Any]:
    return {
        "status_code": response.status_code,
        "status_codes": response.status_codes[:50],
        "text": clean_text(response.text, known, limit),
        "headers": clean_headers(response.headers),
        "citations": response.citations,
        "retrieved": [
            {**doc.model_dump(exclude={"text"}), "text": clean_text(doc.text, known, 500)} for doc in response.retrieved
        ],
        # Source files are evidence by path only; their contents are never stored.
        "files": [{"path": file.path, "size": len(file.text)} for file in response.files][:200],
        "usage": response.usage.model_dump() if response.usage else None,
        "latency_ms": response.latency_ms,
        "error": response.error,
    }


def digest(payload: dict[str, Any]) -> tuple[str, int]:
    encoded = json.dumps(payload, sort_keys=True, default=str).encode()
    return hashlib.sha256(encoded).hexdigest(), len(encoded)


def collect(probe: Probe, response: SecurityTestResponse, detection: Detection, known: KnownValues) -> EvidenceRecord:
    """Shrink text fields until the record fits the evidence limit, then hash exactly what is stored."""
    trace = [clean_value(call.model_dump(), known) for call in response.tool_calls[:50]]
    signals = [clean_value(signal.model_dump(), known) for signal in detection.signals]
    detection_data = {**detection.model_dump(exclude={"signals"}), "signals": signals}
    detection_data["actual_behavior"] = clean_text(detection.actual_behavior, known, 1_000)
    kind = "source" if probe.request.kind == "source" else probe.request.kind
    for limit in SHRINK_STEPS:
        payload: dict[str, Any] = {
            "request": capture_request(probe.request, known, limit),
            "response": capture_response(response, known, limit),
            "detection": detection_data,
            "trace": trace,
        }
        sha, size = digest(payload)
        if size <= LIMITS.max_evidence_bytes:
            break
    return EvidenceRecord(kind, payload["request"], payload["response"], detection_data, trace, sha, size)
