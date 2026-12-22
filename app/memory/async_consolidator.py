"""Asynchronous background memory consolidation with mandatory PII redaction.

Runs expensive memory extraction and persistence in detached `asyncio.Task`s so
user-facing agent turns return immediately without UI blocking. Every memory entry
is scrubbed via `PiiRedactor` before writing to SQLite or Vertex AI Memory Bank.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from app.data.synthetic_store import SyntheticOpsStore
from app.observability.logging import StructuredAgentLogger
from app.observability.pii_redactor import PiiRedactor
from app.observability.tracing import traced_span


class AsyncMemoryConsolidator:
    """Schedules non-blocking memory consolidation jobs with PII redaction."""

    def __init__(
        self,
        *,
        store: SyntheticOpsStore,
        redactor: PiiRedactor,
        logger: StructuredAgentLogger,
    ) -> None:
        self._store = store
        self._redactor = redactor
        self._logger = logger
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    def schedule_consolidation(
        self,
        *,
        session_id: str,
        user_id: str,
        raw_summary: str,
        tags: list[str],
        adk_memory_sync: Callable[[], Awaitable[Any]] | None = None,
    ) -> asyncio.Task[str]:
        """Queues background memory scrubbing + persistence without blocking the caller."""
        task = asyncio.create_task(
            self._consolidate_worker(
                session_id=session_id,
                user_id=user_id,
                raw_summary=raw_summary,
                tags=tags,
                adk_memory_sync=adk_memory_sync,
            ),
            name=f"pulseops-memory-{session_id}",
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    async def _consolidate_worker(
        self,
        *,
        session_id: str,
        user_id: str,
        raw_summary: str,
        tags: list[str],
        adk_memory_sync: Callable[[], Awaitable[Any]] | None = None,
    ) -> str:
        """Scrubs PII, persists consolidated incident memory, and syncs Memory Bank."""
        with traced_span(
            "memory.consolidate_async",
            {"session_id": session_id, "user_id": user_id},
        ):
            report = self._redactor.redact_text_with_report(raw_summary)
            scrubbed_tags = [self._redactor.redact_text(tag) for tag in tags]

            memory_id = await asyncio.to_thread(
                self._store.save_consolidated_memory,
                session_id=session_id,
                user_id=user_id,
                summary=report.redacted_text,
                tags=scrubbed_tags,
            )

            if adk_memory_sync is not None:
                try:
                    await adk_memory_sync()
                except Exception as exc:
                    self._logger.log_event(
                        "memory_bank_sync_error",
                        f"Background ADK Memory Bank sync failed: {type(exc).__name__}",
                        level="WARNING",
                        agent_name="async_memory_consolidator",
                        session_id=session_id,
                        memory_id=memory_id,
                    )

            self._logger.log_event(
                "memory_consolidated",
                f"Persisted scrubbed incident memory '{memory_id}' asynchronously.",
                agent_name="async_memory_consolidator",
                session_id=session_id,
                memory_id=memory_id,
                pii_redactions=report.redaction_count,
                pii_categories=list(report.categories_matched),
            )
            return memory_id

    @property
    def pending_count(self) -> int:
        return len(self._pending_tasks)

    async def flush(self, timeout_seconds: float = 10.0) -> None:
        """Awaits all in-flight background memory tasks (used during shutdown/tests)."""
        if not self._pending_tasks:
            return
        await asyncio.wait_for(
            asyncio.gather(*list(self._pending_tasks), return_exceptions=True),
            timeout=timeout_seconds,
        )
