import httpx
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentsec.api.middleware import RequestContext
from agentsec.core.config import Settings
from agentsec.core.tracing import configure_tracing

EXPORTER = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(EXPORTER))
trace.set_tracer_provider(_provider)


async def ok(_: object) -> JSONResponse:
    return JSONResponse({"ok": True}, status_code=202)


async def test_each_request_is_a_span_named_by_its_route() -> None:
    app = RequestContext(Starlette(routes=[Route("/items/{item_id}", ok)]))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/items/42", headers={"x-request-id": "trace-me-1234"})
    span = EXPORTER.get_finished_spans()[-1]
    assert span.name == "GET /items/{item_id}"
    assert span.attributes is not None
    assert span.attributes["http.response.status_code"] == response.status_code == 202
    assert span.attributes["agentsec.request_id"] == "trace-me-1234"


def test_tracing_stays_off_without_an_endpoint() -> None:
    assert configure_tracing(Settings(otel_exporter_endpoint=None), "api") is False
