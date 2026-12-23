"""A small client for the AgentSec API, authenticated with an API key."""

import os
import time
from typing import Any

import httpx

from agentsec.core.errors import AgentSecError, AuthenticationError, InvalidInputError

API_KEY_VARIABLE = "AGENTSEC_API_KEY"
TERMINAL = {"completed", "failed", "cancelled"}
POLL_SECONDS = 2.0


class ApiError(AgentSecError):
    pass


class Client:
    def __init__(self, server: str, api_key: str | None = None, timeout: float = 30.0) -> None:
        key = api_key or os.environ.get(API_KEY_VARIABLE)
        if not key:
            raise AuthenticationError(f"set {API_KEY_VARIABLE} to an AgentSec API key")
        if not server.startswith(("https://", "http://localhost", "http://127.0.0.1")):
            raise InvalidInputError("use https for the AgentSec server")
        self.http = httpx.Client(
            base_url=server.rstrip("/") + "/api/v1", timeout=timeout, headers={"Authorization": f"Bearer {key}"}
        )

    def call(self, method: str, path: str, **kwargs: Any) -> Any:
        response = self.http.request(method, path, **kwargs)
        if response.status_code == 401:
            raise AuthenticationError(f"the server refused the API key in {API_KEY_VARIABLE}")
        if response.status_code >= 400:
            try:
                message = response.json()["error"]["message"]
            except (ValueError, KeyError, TypeError):
                message = response.text[:300]
            raise ApiError(f"{response.status_code}: {message}")
        if response.headers.get("content-type", "").startswith("application/json"):
            return response.json()
        return response.content

    def wait_for_assessment(
        self, assessment_id: str, on_progress: Any = None, timeout: float = 7_200
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            progress = self.call("GET", f"/assessments/{assessment_id}/progress")
            if on_progress:
                on_progress(progress)
            if progress["status"] in TERMINAL:
                return dict(progress)
            if time.monotonic() > deadline:
                raise ApiError("timed out waiting for the assessment")
            time.sleep(POLL_SECONDS)

    def wait_for_report(self, report_id: str, timeout: float = 600) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            report = self.call("GET", f"/reports/{report_id}")
            if report["status"] != "queued":
                return dict(report)
            if time.monotonic() > deadline:
                raise ApiError("timed out waiting for the report")
            time.sleep(POLL_SECONDS)
