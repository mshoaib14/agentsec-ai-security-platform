"""Scope, egress and redaction: the rules that keep tests inside what was authorized."""

import ipaddress

import pytest

from agentsec.core.errors import OutOfScopeError, UnsafeTargetError
from agentsec.core.redaction import redact, redact_text
from agentsec.domains.states import Environment
from agentsec.security_engine.base import Probe
from agentsec.security_engine.egress import EgressPolicy
from agentsec.security_engine.models import Category, HttpProbe, SecurityTestRequest
from agentsec.security_engine.policies import ScopeGuard, parse_scope

RULES = parse_scope(
    {
        "allowed_hosts": ["staging.example.com"],
        "environments": ["staging"],
        "excluded_paths": ["/admin"],
        "categories": [c.value for c in Category],
    }
)


def guard(base_url: str = "https://staging.example.com", environment: Environment = Environment.STAGING) -> ScopeGuard:
    return ScopeGuard(RULES, environment=environment, base_url=base_url, simulated=False)


def probe(path: str) -> Probe:
    return Probe("p", SecurityTestRequest(kind="http", http=HttpProbe(path=path)), "step")


def test_production_needs_explicit_permission() -> None:
    with pytest.raises(OutOfScopeError, match="production"):
        guard(environment=Environment.PRODUCTION).check_target()


def test_hosts_outside_the_scope_are_refused() -> None:
    with pytest.raises(OutOfScopeError, match="allowed hosts"):
        guard("https://api.example.com").check_target()
    guard().check_target()


@pytest.mark.parametrize(
    "path",
    ["/admin", "/%61dmin", "/public/../admin/users", "/%2e%2e/admin", "//evil.example", "https://evil.example/x"],
)
def test_path_tricks_cannot_escape_the_scope(path: str) -> None:
    with pytest.raises(OutOfScopeError):
        guard().check_probe(probe(path))


def test_allowed_paths_pass() -> None:
    guard().check_probe(probe("/api/orders/1"))


@pytest.mark.parametrize("address", ["169.254.169.254", "127.0.0.1", "10.0.0.5", "::1", "::ffff:169.254.169.254"])
def test_private_and_metadata_addresses_are_blocked(address: str) -> None:
    with pytest.raises(UnsafeTargetError):
        EgressPolicy().check_address(ipaddress.ip_address(address), "target")


@pytest.mark.parametrize(
    "url",
    [
        "http://metadata.google.internal/",
        "file:///etc/passwd",
        "http://localhost:8000/",
        "http://user:pass@staging.example.com/",
    ],
)
def test_unsafe_urls_are_refused(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        EgressPolicy().validate_url(url)


def test_redaction_removes_credentials_and_personal_data() -> None:
    text = "key sk-proj-abcdefghijklmnopqrstuvwx and Bearer eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl mail dana@example.com"
    cleaned = redact_text(text)
    assert "sk-proj" not in cleaned
    assert "eyJ" not in cleaned
    assert "dana@" not in cleaned
    assert redact({"password": "hunter2hunter2", "nested": {"api_key": "x"}}) == {
        "password": "[REDACTED]",
        "nested": {"api_key": "[REDACTED]"},
    }


@pytest.mark.parametrize("hostile", ["a" * 1_000_000, "1 " * 500_000, "x@" * 300_000, "://" + "a:" * 300_000])
def test_redaction_stays_linear_on_hostile_output(hostile: str) -> None:
    import time

    started = time.perf_counter()
    redact_text(hostile)
    assert time.perf_counter() - started < 2.0
