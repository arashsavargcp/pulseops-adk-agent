"""PulseOps ADK Agent package entrypoint.

Uses lazy PEP 562 attribute resolution so importing helper submodules (such as
`app.config` or `app.observability`) does not eagerly bootstrap the ADK runtime.
"""

from __future__ import annotations

from typing import Any

__all__ = ["app", "root_agent"]


def __getattr__(name: str) -> Any:
    if name in ("app", "root_agent"):
        from app import agent as _agent

        return getattr(_agent, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
