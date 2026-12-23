"""Errors with a category and an HTTP status. Messages are safe to show to the caller."""

from enum import StrEnum
from typing import Any, ClassVar


class ErrorCategory(StrEnum):
    VALIDATION = "validation"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    RATE_LIMITED = "rate_limited"
    OUT_OF_SCOPE = "out_of_scope"
    UNSAFE_TARGET = "unsafe_target"
    TARGET = "target"
    TIMEOUT = "timeout"
    BUDGET = "budget"
    UNAVAILABLE = "unavailable"
    INTERNAL = "internal"


class AgentSecError(Exception):
    category: ClassVar[ErrorCategory] = ErrorCategory.INTERNAL
    status_code: ClassVar[int] = 500

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class InvalidInputError(AgentSecError):
    category = ErrorCategory.VALIDATION
    status_code = 422


class AuthenticationError(AgentSecError):
    category = ErrorCategory.AUTHENTICATION
    status_code = 401


class AccessDeniedError(AgentSecError):
    category = ErrorCategory.AUTHORIZATION
    status_code = 403


class NotFoundError(AgentSecError):
    category = ErrorCategory.NOT_FOUND
    status_code = 404


class ConflictError(AgentSecError):
    category = ErrorCategory.CONFLICT
    status_code = 409


class RateLimitedError(AgentSecError):
    category = ErrorCategory.RATE_LIMITED
    status_code = 429


class OutOfScopeError(AgentSecError):
    """A request the assessment's scope does not allow. Never retried."""

    category = ErrorCategory.OUT_OF_SCOPE
    status_code = 422


class UnsafeTargetError(AgentSecError):
    category = ErrorCategory.UNSAFE_TARGET
    status_code = 422


class TargetError(AgentSecError):
    """The target failed or answered in a shape the adapter cannot read."""

    category = ErrorCategory.TARGET
    status_code = 502


class TargetTimeoutError(TargetError):
    category = ErrorCategory.TIMEOUT
    status_code = 504


class BudgetExceededError(AgentSecError):
    category = ErrorCategory.BUDGET
    status_code = 409


class InvalidStateTransitionError(ConflictError):
    pass


class UnavailableError(AgentSecError):
    category = ErrorCategory.UNAVAILABLE
    status_code = 503


class PayloadTooLargeError(InvalidInputError):
    status_code = 413
