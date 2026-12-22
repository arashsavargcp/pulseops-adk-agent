"""OpenTelemetry distributed tracing setup with Google Cloud Trace export.

Links root agent invocations -> sub-agent runs -> tool calls -> background
memory consolidation spans using W3C Trace Context propagation.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterator
from typing import Any

_TRACER_NAME = "pulseops.adk.agent"
_TRACING_CONFIGURED = False


def configure_tracing(
    *,
    service_name: str = "pulseops-adk-agent",
    project_id: str | None = None,
    export_to_cloud_trace: bool | None = None,
) -> bool:
    """Configures an OpenTelemetry TracerProvider with Cloud Trace export.

    Args:
        service_name: Logical service name attached to OpenTelemetry Resource.
        project_id: GCP project ID used by CloudTraceSpanExporter.
        export_to_cloud_trace: Forces Cloud Trace export on/off. When None,
            enables Cloud Trace if `OTEL_TRACES_EXPORTER=google_cloud_trace`.

    Returns:
        True if OpenTelemetry tracing was initialized, False if OTel is disabled
        or unavailable in a minimal test environment.
    """
    global _TRACING_CONFIGURED
    if _TRACING_CONFIGURED:
        return True

    if os.environ.get("OTEL_SDK_DISABLED", "").strip().lower() == "true":
        return False

    try:
        from opentelemetry import trace
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
    except ImportError:
        return False

    resource = Resource.create({"service.name": service_name})
    provider = TracerProvider(resource=resource)

    should_export_cloud = (
        export_to_cloud_trace
        if export_to_cloud_trace is not None
        else os.environ.get("OTEL_TRACES_EXPORTER", "").strip() == "google_cloud_trace"
    )

    exporter_added = False
    if should_export_cloud and project_id:
        try:
            from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

            provider.add_span_processor(
                BatchSpanProcessor(CloudTraceSpanExporter(project_id=project_id))
            )
            exporter_added = True
        except Exception:
            exporter_added = False

    if not exporter_added and os.environ.get("OTEL_TRACES_EXPORTER") == "console":
        provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))

    trace.set_tracer_provider(provider)
    _TRACING_CONFIGURED = True
    return True


def get_current_trace_context() -> tuple[str, str]:
    """Returns `(trace_id_hex, span_id_hex)` for the active OpenTelemetry span."""
    try:
        from opentelemetry import trace

        span = trace.get_current_span()
        ctx = span.get_span_context() if span is not None else None
        if ctx is not None and ctx.is_valid:
            return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"
    except ImportError:
        pass
    return "", ""


@contextlib.contextmanager
def traced_span(name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]:
    """Starts a linked OpenTelemetry child span (safe no-op if OTel is absent)."""
    try:
        from opentelemetry import trace

        tracer = trace.get_tracer(_TRACER_NAME)
        with tracer.start_as_current_span(name) as span:
            if attributes:
                for key, value in attributes.items():
                    span.set_attribute(key, str(value))
            yield span
            return
    except ImportError:
        pass
    yield None
