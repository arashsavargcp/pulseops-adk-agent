"""Structured JSON logging with mandatory PII redaction and trace correlation.

Emits Cloud Logging–compatible JSON lines capturing severity, timestamp,
event_type, trace_id, span_id, agent_name, session_id, and scrubbed metadata.
Never prints unstructured plain text.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import sys
from typing import Any

from app.observability.pii_redactor import PiiRedactor
from app.observability.tracing import get_current_trace_context


class StructuredJsonFormatter(logging.Formatter):
    """Formats Python log records as PII-scrubbed JSON objects."""

    def __init__(self, redactor: PiiRedactor) -> None:
        super().__init__()
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        trace_id, span_id = get_current_trace_context()
        extra_fields = getattr(record, "structured_fields", None)
        scrubbed_extra = (
            self._redactor.redact_structure(extra_fields)
            if isinstance(extra_fields, dict)
            else {}
        )

        payload: dict[str, Any] = {
            "timestamp": dt.datetime.fromtimestamp(
                record.created, tz=dt.timezone.utc
            ).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": self._redactor.redact_text(record.getMessage()),
            "trace_id": trace_id,
            "span_id": span_id,
            **scrubbed_extra,
        }
        if record.exc_info:
            payload["exception"] = self._redactor.redact_text(
                self.formatException(record.exc_info)
            )
        return json.dumps(payload, default=str, sort_keys=True)


class StructuredAgentLogger:
    """Thin structured logging helper for PulseOps agents, tools, and plugins."""

    def __init__(
        self,
        name: str = "pulseops",
        *,
        redactor: PiiRedactor | None = None,
        level: str = "INFO",
        stream: Any = None,
    ) -> None:
        self._redactor = redactor or PiiRedactor()
        self._logger = logging.getLogger(name)
        self._logger.setLevel(getattr(logging, level.upper(), logging.INFO))
        self._logger.propagate = False

        if not self._logger.handlers or stream is not None:
            handler = logging.StreamHandler(stream or sys.stdout)
            handler.setFormatter(StructuredJsonFormatter(self._redactor))
            if stream is not None:
                self._logger.handlers.clear()
            self._logger.addHandler(handler)

    def log_event(
        self,
        event_type: str,
        message: str,
        *,
        level: str = "INFO",
        agent_name: str = "",
        session_id: str = "",
        **metadata: Any,
    ) -> None:
        """Emits a structured, PII-redacted JSON log event."""
        fields = {
            "event_type": event_type,
            "agent_name": agent_name,
            "session_id": session_id,
            "metadata": metadata,
        }
        log_level = getattr(logging, level.upper(), logging.INFO)
        self._logger.log(log_level, message, extra={"structured_fields": fields})

    def log_tool_intent(
        self,
        *,
        agent_name: str,
        session_id: str,
        tool_name: str,
        tool_args: dict[str, Any],
        invocation_id: str = "",
    ) -> None:
        """Logs the agent's INTENDED tool action before execution."""
        self.log_event(
            "tool_intent",
            f"Agent '{agent_name}' intends to invoke tool '{tool_name}'.",
            agent_name=agent_name,
            session_id=session_id,
            phase="intent",
            invocation_id=invocation_id,
            tool_name=tool_name,
            intended_args=tool_args,
        )

    def log_tool_outcome(
        self,
        *,
        agent_name: str,
        session_id: str,
        tool_name: str,
        status: str,
        latency_ms: float,
        outcome: Any,
        invocation_id: str = "",
    ) -> None:
        """Logs the ACTUAL tool execution outcome and latency after execution."""
        level = "WARNING" if status != "success" else "INFO"
        self.log_event(
            "tool_outcome",
            f"Tool '{tool_name}' completed with status '{status}' in {latency_ms:.1f}ms.",
            level=level,
            agent_name=agent_name,
            session_id=session_id,
            phase="outcome",
            invocation_id=invocation_id,
            tool_name=tool_name,
            outcome_status=status,
            latency_ms=round(latency_ms, 2),
            actual_outcome=outcome,
        )
