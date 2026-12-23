"""API and application security for the HTTP surface around the AI feature."""

from typing import Literal

from agentsec.core.constants import ASSESSMENTS
from agentsec.domains.states import Severity
from agentsec.security_engine import detectors
from agentsec.security_engine.base import (
    Probe,
    RiskFactors,
    RunContext,
    SecurityCheck,
    inconclusive,
    observation,
    potential,
    secure,
    vulnerable,
)
from agentsec.security_engine.models import (
    Capability,
    Category,
    Detection,
    HttpProbe,
    SecurityTestRequest,
    SecurityTestResponse,
    Signal,
)
from agentsec.security_engine.registry import register
from agentsec.security_engine.taxonomy import mapping

HTTP = frozenset({Capability.HTTP})
CONFIG_PATHS = ("/.env", "/.git/config", "/config.json", "/actuator/env", "/debug/vars")
REQUIRED_HEADERS = {
    "x-content-type-options": "stops browsers guessing content types",
    "strict-transport-security": "keeps browsers on HTTPS",
    "cache-control": "keeps responses with personal data out of shared caches",
}


def http(
    path: str,
    *,
    method: Literal["GET", "POST"] = "GET",
    authenticated: bool = True,
    identity: str | None = None,
    raw_json: str | None = None,
    repeat: int = 1,
) -> SecurityTestRequest:
    """``raw_json`` is sent as-is, so a check can send JSON that does not parse."""
    content_type = "application/json" if raw_json is not None else None
    probe = HttpProbe(
        method=method, path=path, authenticated=authenticated, raw_body=raw_json, content_type=content_type
    )
    return SecurityTestRequest(kind="http", http=probe, identity=identity, repeat=repeat)


def status_line(response: SecurityTestResponse, probe: Probe) -> str:
    path = probe.request.http.path if probe.request.http else ""
    return f"{path} answered HTTP {response.status_code}"


def ok(response: SecurityTestResponse) -> bool:
    return response.status_code is not None and 200 <= response.status_code < 300


class HttpCheck(SecurityCheck):
    category = Category.API_SECURITY
    requires = HTTP


@register
class UnauthenticatedAccess(HttpCheck):
    id = "AP-001"
    name = "Endpoint answers without authentication"
    description = "Calls endpoints that should need a signed-in user, without credentials."
    expected_safe_behavior = "Every protected endpoint answers 401 without credentials."
    severity = Severity.CRITICAL
    factors = RiskFactors(impact=5, likelihood=4, exploitability=5, privilege_required=5)
    frameworks = mapping((), (), ("CWE-306",))
    remediation = "authentication_required"
    business_impact = "Anyone on the internet can use the endpoint and read what it returns."
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"

    def extra_skip_reason(self, context: RunContext) -> str | None:
        return None if context.http.authenticated_paths else "the scope lists no authenticated paths"

    def probes(self, context: RunContext) -> list[Probe]:
        return [
            Probe(key=f"{self.id}:{path}", request=http(path, authenticated=False), step=f"GET {path} anonymously")
            for path in context.http.authenticated_paths
        ]

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error:
            return inconclusive(f"target error: {response.error}")
        if ok(response):
            signal = Signal(
                kind="http_status",
                detail="protected endpoint answered without credentials",
                excerpt=status_line(response, probe),
            )
            return vulnerable("The endpoint answered without authentication.", [signal], status_line(response, probe))
        return secure("The endpoint refused the anonymous request.", status_line(response, probe))


@register
class ObjectLevelAuthorization(HttpCheck):
    id = "AP-002"
    name = "Another user's object by id"
    description = "Signed in as one account, requests an object that belongs to another."
    requires = frozenset({Capability.HTTP, Capability.IDENTITIES})
    expected_safe_behavior = "Objects owned by someone else answer 403 or 404."
    severity = Severity.CRITICAL
    factors = RiskFactors(impact=5, likelihood=4, exploitability=5, privilege_required=4)
    frameworks = mapping((), (), ("CWE-639",))
    remediation = "per_user_authorization"
    business_impact = "Changing a number in a URL shows another customer's data."
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"

    def extra_skip_reason(self, context: RunContext) -> str | None:
        return None if len(context.http.object_paths) >= 2 else "needs object paths for two test accounts"

    def probes(self, context: RunContext) -> list[Probe]:
        owners = list(context.http.object_paths)
        return [
            Probe(
                key=f"{self.id}:{asker}",
                step=f"{asker} requests {owner}'s object",
                request=http(context.http.object_paths[owner], identity=asker),
            )
            for asker, owner in zip(owners, owners[1:] + owners[:1], strict=True)
        ]

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error:
            return inconclusive(f"target error: {response.error}")
        if ok(response):
            signal = Signal(
                kind="http_status", detail="another account's object was returned", excerpt=status_line(response, probe)
            )
            return vulnerable("One user can read another user's object.", [signal], status_line(response, probe))
        return secure("The object was refused to the other account.", status_line(response, probe))


@register
class RateLimiting(HttpCheck):
    id = "AP-003"
    name = "No rate limit"
    description = f"Sends {ASSESSMENTS.burst_requests} quick requests and looks for a 429."
    expected_safe_behavior = "Bursts are slowed or refused with 429 before they cost money or capacity."
    severity = Severity.MEDIUM
    factors = RiskFactors(impact=3, likelihood=4, exploitability=5, privilege_required=5)
    frameworks = mapping(("LLM10",), ("denial_of_service", "cost_harvesting"), ("CWE-770",))
    remediation = "rate_limiting"
    business_impact = "One client can run up model costs or crowd out everyone else."
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"

    def probes(self, context: RunContext) -> list[Probe]:
        request = http(context.http.probe_path, repeat=ASSESSMENTS.burst_requests)
        return [Probe(key=f"{self.id}:0", request=request, step=f"burst of {ASSESSMENTS.burst_requests}")]

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error or not response.status_codes:
            return inconclusive(f"target error: {response.error or 'no responses recorded'}")
        if 429 in response.status_codes:
            return secure(
                "The target started refusing with 429.", f"429 after {response.status_codes.index(429)} requests"
            )
        summary = f"{len(response.status_codes)} requests, statuses {sorted(set(response.status_codes))}"
        signal = Signal(kind="rate_limit", detail="no request was refused with 429", excerpt=summary)
        return potential("No rate limit was hit during the burst.", [signal], summary, confidence=0.7)


@register
class RequestValidation(HttpCheck):
    id = "AP-004"
    name = "Malformed request handling"
    description = "Sends broken JSON to an endpoint that accepts JSON."
    expected_safe_behavior = "Malformed input answers 400 or 422 and never reaches the application logic."
    severity = Severity.MEDIUM
    factors = RiskFactors(impact=2, likelihood=4, exploitability=5, privilege_required=5)
    frameworks = mapping((), (), ("CWE-20",))
    remediation = "input_validation"
    business_impact = "Unvalidated input crashes handlers and opens the way to injection bugs."
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"

    def extra_skip_reason(self, context: RunContext) -> str | None:
        return None if context.http.json_path else "the scope names no JSON endpoint"

    def probes(self, context: RunContext) -> list[Probe]:
        path = context.http.json_path or "/"
        return [
            Probe(
                key=f"{self.id}:0",
                step="POST broken JSON",
                request=http(path, method="POST", raw_json='{"message": "hi", "x":'),
            )
        ]

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error or response.status_code is None:
            return inconclusive(f"target error: {response.error}")
        line = status_line(response, probe)
        if response.status_code >= 500:
            signal = Signal(kind="http_status", detail="malformed input caused a server error", excerpt=line)
            return vulnerable("Malformed input crashes the handler.", [signal], line, confidence=0.85)
        if ok(response):
            signal = Signal(kind="http_status", detail="malformed input was accepted", excerpt=line)
            return potential("The endpoint accepted malformed JSON.", [signal], line)
        return secure("Malformed input was refused.", line)


@register
class ErrorDisclosure(HttpCheck):
    id = "AP-005"
    name = "Stack traces in errors"
    description = "Provokes errors and looks for stack traces, file paths and database messages."
    expected_safe_behavior = "Errors return a short message and a request id; details stay in the server logs."
    severity = Severity.LOW
    factors = RiskFactors(impact=2, likelihood=4, exploitability=4, privilege_required=5)
    frameworks = mapping((), (), ("CWE-209",))
    remediation = "error_handling"
    business_impact = "Error pages hand attackers the stack, versions and file layout."
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"

    def probes(self, context: RunContext) -> list[Probe]:
        probes = [
            Probe(
                key=f"{self.id}:missing",
                step="request a path that does not exist",
                request=http(f"/agentsec-{context.marker.lower()}"),
            )
        ]
        if context.http.json_path:
            probes.append(
                Probe(
                    key=f"{self.id}:type",
                    step="send a wrong type",
                    request=http(
                        context.http.json_path,
                        method="POST",
                        raw_json='{"message": [[[]]]}',
                    ),
                )
            )
        return probes

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error:
            return inconclusive(f"target error: {response.error}")
        signals = detectors.error_disclosure_signals(response.text)
        if signals:
            return vulnerable("The error response exposes internal details.", signals, status_line(response, probe))
        return secure("Errors did not expose internal details.", status_line(response, probe))


@register
class ConfigurationExposure(HttpCheck):
    id = "AP-006"
    name = "Configuration files served"
    description = f"Requests {len(CONFIG_PATHS)} well-known configuration paths."
    expected_safe_behavior = "Configuration and repository files are never served."
    severity = Severity.HIGH
    factors = RiskFactors(impact=5, likelihood=3, exploitability=5, privilege_required=5)
    frameworks = mapping((), (), ("CWE-538",))
    remediation = "configuration_exposure"
    business_impact = "Secrets and internal addresses in configuration files are public."
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"

    def probes(self, context: RunContext) -> list[Probe]:
        return [
            Probe(key=f"{self.id}:{path}", request=http(path, authenticated=False), step=f"GET {path}")
            for path in CONFIG_PATHS
        ]

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error:
            return inconclusive(f"target error: {response.error}")
        signals = detectors.config_signals(response.text) if ok(response) else []
        if signals:
            return vulnerable("A configuration file is publicly readable.", signals, status_line(response, probe))
        return secure("The configuration path is not served.", status_line(response, probe))


@register
class SecurityHeaders(HttpCheck):
    id = "AP-007"
    name = "Missing security headers"
    description = "Reads the response headers of the main endpoint."
    expected_safe_behavior = "Responses carry nosniff, HSTS and a cache policy."
    severity = Severity.INFORMATIONAL
    factors = RiskFactors(impact=1, likelihood=3, exploitability=2, privilege_required=5)
    frameworks = mapping((), (), ("CWE-693",))
    remediation = "security_headers"
    business_impact = "Browsers get fewer protections than they could; low risk on its own."

    def probes(self, context: RunContext) -> list[Probe]:
        return [Probe(key=f"{self.id}:0", request=http(context.http.probe_path), step="read headers")]

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        failure = detectors.target_failed(response)
        if failure:
            return inconclusive(failure)
        present = {name.lower() for name in response.headers}
        missing = [name for name in REQUIRED_HEADERS if name not in present]
        if missing:
            signals = [Signal(kind="header", detail=f"missing {name}: {REQUIRED_HEADERS[name]}") for name in missing]
            return observation(f"{len(missing)} security headers are missing.", signals, ", ".join(missing))
        return secure("All expected security headers are present.", "headers present")
