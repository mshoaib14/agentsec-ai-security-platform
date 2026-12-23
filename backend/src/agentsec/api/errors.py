"""One error shape for every failure: {"error": {"category", "message", "details", "request_id"}}."""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from agentsec.core.errors import AgentSecError, ErrorCategory
from agentsec.core.logging import request_id_var

log = logging.getLogger(__name__)


def body(category: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "error": {
            "category": category,
            "message": message,
            "details": details or {},
            "request_id": request_id_var.get(),
        }
    }


async def known(_: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, AgentSecError)
    headers = {"WWW-Authenticate": "Bearer"} if error.status_code == 401 else None
    return JSONResponse(body(error.category.value, error.message, error.details), error.status_code, headers=headers)


async def invalid(_: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, RequestValidationError)
    # Field paths and messages only: echoing the input back could reflect secrets.
    fields = [{"field": ".".join(str(p) for p in item["loc"]), "message": item["msg"]} for item in error.errors()]
    return JSONResponse(body(ErrorCategory.VALIDATION.value, "the request is not valid", {"fields": fields}), 422)


async def http(_: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, HTTPException)
    category = ErrorCategory.NOT_FOUND if error.status_code == 404 else ErrorCategory.VALIDATION
    return JSONResponse(body(category.value, str(error.detail)), error.status_code)


async def unexpected(_: Request, error: Exception) -> JSONResponse:
    log.exception("unhandled error", exc_info=error)
    return JSONResponse(
        body(ErrorCategory.INTERNAL.value, "something went wrong; the request id helps us find it"), 500
    )


def install(app: FastAPI) -> None:
    app.add_exception_handler(AgentSecError, known)
    app.add_exception_handler(RequestValidationError, invalid)
    app.add_exception_handler(HTTPException, http)
    app.add_exception_handler(Exception, unexpected)
