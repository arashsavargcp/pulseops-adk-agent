"""Factory for persistent ADK SessionService and MemoryService backends.

Supports:
- Persistent SQLite / Cloud SQL PostgreSQL sessions via `DatabaseSessionService`
- Managed Agent Platform Sessions via `VertexAiSessionService`
- Long-term cross-session memory via `VertexAiMemoryBankService` (prod) or
  `InMemoryMemoryService` (local dev)
"""

from __future__ import annotations

import pathlib
from typing import Any

from app.config import PulseOpsConfig


def build_session_service(config: PulseOpsConfig) -> Any:
    """Instantiates the configured persistent ADK SessionService."""
    backend = config.session_backend.strip().lower()
    if backend == "vertex_ai" and config.agent_engine_id:
        from google.adk.sessions import VertexAiSessionService

        return VertexAiSessionService(
            project=config.project_id,
            location=config.location,
            agent_engine_id=config.agent_engine_id,
        )

    if backend == "database":
        from google.adk.sessions import DatabaseSessionService

        if config.session_db_url.startswith("sqlite"):
            raw_path = config.session_db_url.split("///", maxsplit=1)[-1]
            if raw_path and raw_path != ":memory:":
                pathlib.Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        return DatabaseSessionService(db_url=config.session_db_url)

    from google.adk.sessions import InMemorySessionService

    return InMemorySessionService()


def build_memory_service(config: PulseOpsConfig) -> Any:
    """Instantiates the configured ADK MemoryService (Memory Bank in prod)."""
    backend = config.memory_backend.strip().lower()
    if backend == "vertex_memory_bank" and config.agent_engine_id:
        from google.adk.memory import VertexAiMemoryBankService

        return VertexAiMemoryBankService(
            project=config.project_id,
            location=config.location,
            agent_engine_id=config.agent_engine_id,
        )

    from google.adk.memory import InMemoryMemoryService

    return InMemoryMemoryService()
