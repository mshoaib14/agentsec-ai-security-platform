"""Optional OpenTelemetry tracing. Off unless AGENTSEC_OTEL_EXPORTER_ENDPOINT is set; a no-op tracer otherwise."""

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from agentsec.core.config import Settings

tracer = trace.get_tracer("agentsec")
_configured: list[bool] = []


def configure_tracing(settings: Settings, component: str) -> bool:
    """Sends spans to the OTLP/HTTP endpoint. Safe to call more than once; only the first call counts."""
    if _configured or not settings.otel_exporter_endpoint:
        return False
    resource = Resource.create({"service.name": f"{settings.service_name}-{component}"})
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(endpoint=f"{settings.otel_exporter_endpoint.rstrip('/')}/v1/traces")
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    _configured.append(True)
    return True
