"""Observability ADK Plugin: Intent-vs-Outcome capture, OTel tracing, async memory.

Logs the agent's INTENDED tool invocation in `before_tool_callback` and the
ACTUAL execution outcome + latency in `after_tool_callback`, correlated with
active OpenTelemetry trace/span IDs and scrubbed of PII. Also triggers
non-blocking background memory consolidation in `after_agent_callback`.
"""

from __future__ import annotations

import time
from typing import Any

from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.observability.logging import StructuredAgentLogger
from app.observability.tracing import traced_span

try:
    from google.adk.plugins.base_plugin import BasePlugin as _AdkBasePlugin
except ImportError:  # pragma: no cover - allows offline unit testing without google-adk

    class _AdkBasePlugin:  # type: ignore[no-redef]
        def __init__(self, name: str) -> None:
            self.name = name


class ObservabilityPlugin(_AdkBasePlugin):
    """Captures structured Intent vs. Outcome telemetry and schedules async memory."""

    def __init__(
        self,
        *,
        logger: StructuredAgentLogger,
        memory_consolidator: AsyncMemoryConsolidator,
    ) -> None:
        super().__init__(name="pulseops_observability")
        self._logger = logger
        self._memory_consolidator = memory_consolidator
        self._inflight_tool_starts: dict[str, float] = {}

    async def before_agent_callback(
        self,
        *,
        agent: Any,
        callback_context: Any,
    ) -> None:
        agent_name = getattr(agent, "name", getattr(callback_context, "agent_name", "unknown"))
        session_id = getattr(getattr(callback_context, "session", None), "id", "")
        self._logger.log_event(
            "agent_turn_start",
            f"Starting agent '{agent_name}'.",
            agent_name=agent_name,
            session_id=session_id,
        )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
    ) -> None:
        """Records tool INTENT prior to execution."""
        tool_name = getattr(tool, "name", str(tool))
        agent_name = getattr(tool_context, "agent_name", "unknown")
        session_id = getattr(getattr(tool_context, "session", None), "id", "")
        invocation_id = str(getattr(tool_context, "invocation_id", ""))
        call_key = f"{invocation_id}:{agent_name}:{tool_name}"
        self._inflight_tool_starts[call_key] = time.perf_counter()

        self._logger.log_tool_intent(
            agent_name=agent_name,
            session_id=session_id,
            tool_name=tool_name,
            tool_args=tool_args,
            invocation_id=invocation_id,
        )
        return None

    async def after_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
        result: dict[str, Any],
    ) -> None:
        """Records actual tool OUTCOME and latency after execution."""
        _ = tool_args
        tool_name = getattr(tool, "name", str(tool))
        agent_name = getattr(tool_context, "agent_name", "unknown")
        session_id = getattr(getattr(tool_context, "session", None), "id", "")
        invocation_id = str(getattr(tool_context, "invocation_id", ""))
        call_key = f"{invocation_id}:{agent_name}:{tool_name}"

        started = self._inflight_tool_starts.pop(call_key, None)
        latency_ms = (time.perf_counter() - started) * 1000.0 if started is not None else 0.0
        status = (
            str(result.get("status", "success"))
            if isinstance(result, dict)
            else "success"
        )

        self._logger.log_tool_outcome(
            agent_name=agent_name,
            session_id=session_id,
            tool_name=tool_name,
            status=status,
            latency_ms=latency_ms,
            outcome=result,
            invocation_id=invocation_id,
        )
        return None

    async def after_agent_callback(
        self,
        *,
        agent: Any,
        callback_context: Any,
    ) -> None:
        """Triggers non-blocking async memory consolidation after coordinator turns."""
        agent_name = getattr(agent, "name", getattr(callback_context, "agent_name", "unknown"))
        session = getattr(callback_context, "session", None)
        session_id = str(getattr(session, "id", "local-session"))
        user_id = str(getattr(session, "user_id", "local-operator"))
        state = getattr(callback_context, "state", {}) or {}

        with traced_span("plugin.after_agent", {"agent_name": agent_name, "session_id": session_id}):
            self._logger.log_event(
                "agent_turn_complete",
                f"Completed agent '{agent_name}'.",
                agent_name=agent_name,
                session_id=session_id,
            )

            # Consolidate long-term incident takeaways asynchronously on root turns
            # so expensive memory work never blocks the user-facing response.
            if agent_name == "pulseops_coordinator":
                plan = str(state.get("remediation_plan", "")).strip()
                triage = str(state.get("triage_findings", "")).strip()
                ticket_id = str(state.get("last_ticket_id", "")).strip()
                rollback_id = str(state.get("last_rollback_id", "")).strip()

                summary_bits = [bit for bit in (triage, plan) if bit]
                if summary_bits or ticket_id or rollback_id:
                    raw_summary = " | ".join(
                        bit
                        for bit in (
                            *summary_bits,
                            f"ticket={ticket_id}" if ticket_id else "",
                            f"rollback={rollback_id}" if rollback_id else "",
                        )
                        if bit
                    )
                    tags = [
                        tag
                        for tag in (
                            "incident_memory",
                            str(state.get("last_rolled_back_service", "")),
                            ticket_id,
                        )
                        if tag
                    ]
                    add_session_fn = getattr(callback_context, "add_session_to_memory", None)
                    self._memory_consolidator.schedule_consolidation(
                        session_id=session_id,
                        user_id=user_id,
                        raw_summary=raw_summary[:1500],
                        tags=tags,
                        adk_memory_sync=add_session_fn if callable(add_session_fn) else None,
                    )
        return None
