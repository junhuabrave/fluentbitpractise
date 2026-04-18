from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource, SERVICE_NAME
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import Counter, Gauge, Histogram

from .settings import settings

heartbeats_total = Counter(
    "fb_heartbeats_total",
    "Total heartbeat requests received from agents",
    ["hostname"],
)
agents_active = Gauge("fb_agents_active", "Agents in healthy state")
agents_stale = Gauge("fb_agents_stale", "Agents in stale state")
agents_missing = Gauge("fb_agents_missing", "Agents in missing state")
rules_loaded = Gauge("fb_rules_loaded_total", "Number of rules currently loaded")
rules_version_info = Gauge(
    "fb_rules_version_info",
    "Current rules version (label only — value always 1)",
    ["version"],
)
request_duration = Histogram(
    "fb_http_request_duration_seconds",
    "HTTP request latency",
    ["method", "path"],
)


def setup_tracing() -> None:
    resource = Resource({SERVICE_NAME: settings.service_name})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otlp_endpoint))
    )
    trace.set_tracer_provider(provider)
