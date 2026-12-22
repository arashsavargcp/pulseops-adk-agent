"""Central typed configuration for PulseOps ADK Agent.

All runtime configuration is loaded from environment variables (or Secret Manager
for sensitive credentials). No API keys or secrets are hardcoded anywhere in code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class ModelRoutingConfig:
    """Strategic model routing configuration.

    Fast, low-latency workloads (triage, tool lookups, history compaction,
    and self-evaluation critics) use Flash; complex multi-step root-cause
    synthesis and remediation planning use Pro.
    """

    fast_model: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_FAST_MODEL", "gemini-2.5-flash")
    )
    reasoning_model: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_REASONING_MODEL", "gemini-2.5-pro")
    )
    triage_temperature: float = 0.1
    planning_temperature: float = 0.2
    critic_temperature: float = 0.0


@dataclass(frozen=True)
class CompactionAndCacheConfig:
    """Context window hygiene settings for ADK EventsCompactionConfig and ContextCacheConfig."""

    compaction_interval: int = field(
        default_factory=lambda: _env_int("PULSEOPS_COMPACTION_INTERVAL", 12)
    )
    overlap_size: int = field(default_factory=lambda: _env_int("PULSEOPS_COMPACTION_OVERLAP", 3))
    cache_min_tokens: int = field(default_factory=lambda: _env_int("PULSEOPS_CACHE_MIN_TOKENS", 2048))
    cache_ttl_seconds: int = field(default_factory=lambda: _env_int("PULSEOPS_CACHE_TTL_SECONDS", 1800))
    cache_intervals: int = field(default_factory=lambda: _env_int("PULSEOPS_CACHE_INTERVALS", 10))


@dataclass(frozen=True)
class PulseOpsConfig:
    """Top-level configuration container for PulseOps."""

    app_name: str = "app"
    project_id: str = field(
        default_factory=lambda: os.environ.get("GOOGLE_CLOUD_PROJECT", "demo-synthetic-project")
    )
    location: str = field(
        default_factory=lambda: os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1")
    )
    staging_bucket: str = field(
        default_factory=lambda: os.environ.get("STAGING_BUCKET", "")
    )
    session_backend: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_SESSION_BACKEND", "database")
    )
    session_db_url: str = field(
        default_factory=lambda: os.environ.get(
            "PULSEOPS_SESSION_DB_URL", "sqlite+aiosqlite:///./data/pulseops_sessions.db"
        )
    )
    memory_backend: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_MEMORY_BACKEND", "in_memory")
    )
    agent_engine_id: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_AGENT_ENGINE_ID", "")
    )
    vertex_search_datastore_id: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_VERTEX_SEARCH_DATASTORE_ID", "")
    )
    enable_cloud_dlp: bool = field(
        default_factory=lambda: _env_bool("PULSEOPS_ENABLE_CLOUD_DLP", False)
    )
    enable_model_armor: bool = field(
        default_factory=lambda: _env_bool("PULSEOPS_ENABLE_MODEL_ARMOR", False)
    )
    model_armor_template_id: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_MODEL_ARMOR_TEMPLATE_ID", "")
    )
    enable_secret_manager: bool = field(
        default_factory=lambda: _env_bool("PULSEOPS_ENABLE_SECRET_MANAGER", False)
    )
    ticketing_api_secret_name: str = field(
        default_factory=lambda: os.environ.get(
            "PULSEOPS_TICKETING_API_SECRET_NAME", "pulseops-ticketing-api-key"
        )
    )
    log_level: str = field(
        default_factory=lambda: os.environ.get("PULSEOPS_LOG_LEVEL", "INFO")
    )
    models: ModelRoutingConfig = field(default_factory=ModelRoutingConfig)
    context: CompactionAndCacheConfig = field(default_factory=CompactionAndCacheConfig)


def load_config() -> PulseOpsConfig:
    """Returns a fresh PulseOpsConfig instance populated from the environment."""
    return PulseOpsConfig()
