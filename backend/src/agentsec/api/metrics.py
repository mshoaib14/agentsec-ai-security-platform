"""Prometheus metrics. Labels use route templates, never raw paths, so ids cannot explode them."""

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

registry = CollectorRegistry()
requests = Counter("agentsec_http_requests_total", "HTTP requests", ["method", "route", "status"], registry=registry)
latency = Histogram("agentsec_http_request_seconds", "HTTP request latency", ["method", "route"], registry=registry)
queue_depth = Gauge("agentsec_queued_assessments", "Assessments waiting for a worker", registry=registry)
workers_seen = Gauge("agentsec_workers_recent", "Workers that reported in the last two minutes", registry=registry)
