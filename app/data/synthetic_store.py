"""Persistent synthetic SQLite store for PulseOps telemetry, runbooks, and audits.

All services, versions, runbooks, and metrics are 100% synthetic toy data designed
for public demonstration and deterministic evaluation. Includes lightweight
bag-of-tokens cosine similarity search over persisted runbook embeddings as a
local counterpart to Vertex AI Search / Vector Search.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import pathlib
import re
import sqlite3
import threading
import uuid
from typing import Any

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_VECTOR_DIM = 64

_SEED_SERVICES: tuple[dict[str, Any], ...] = (
    {
        "service_name": "checkout-api",
        "environment": "prod",
        "active_version": "v2.14.3",
        "previous_stable_version": "v2.14.2",
        "error_rate_pct": 12.4,
        "p95_latency_ms": 1840,
        "healthy_pods": 5,
        "desired_pods": 8,
        "slo_breached": 1,
        "recent_event": (
            "Canary rollout v2.14.3 completed 18m ago; connection pool exhaustion "
            "observed against cart-cache replicas."
        ),
    },
    {
        "service_name": "checkout-api",
        "environment": "staging",
        "active_version": "v2.14.3",
        "previous_stable_version": "v2.14.2",
        "error_rate_pct": 0.4,
        "p95_latency_ms": 210,
        "healthy_pods": 2,
        "desired_pods": 2,
        "slo_breached": 0,
        "recent_event": "Staging smoke tests passed under low concurrency.",
    },
    {
        "service_name": "inventory-svc",
        "environment": "prod",
        "active_version": "v4.8.1",
        "previous_stable_version": "v4.8.0",
        "error_rate_pct": 0.12,
        "p95_latency_ms": 95,
        "healthy_pods": 6,
        "desired_pods": 6,
        "slo_breached": 0,
        "recent_event": "Steady state; zero alerts in last 24h.",
    },
    {
        "service_name": "payments-gateway",
        "environment": "prod",
        "active_version": "v3.2.0",
        "previous_stable_version": "v3.1.9",
        "error_rate_pct": 6.8,
        "p95_latency_ms": 1420,
        "healthy_pods": 4,
        "desired_pods": 6,
        "slo_breached": 1,
        "recent_event": (
            "Release v3.2.0 introduced stricter TLS handshake retry timeout causing "
            "504 gateway timeouts during peak checkout."
        ),
    },
    {
        "service_name": "search-index",
        "environment": "prod",
        "active_version": "v1.9.4",
        "previous_stable_version": "v1.9.3",
        "error_rate_pct": 0.05,
        "p95_latency_ms": 62,
        "healthy_pods": 10,
        "desired_pods": 10,
        "slo_breached": 0,
        "recent_event": "Index shard rebalance completed cleanly.",
    },
)

_SEED_RUNBOOKS: tuple[dict[str, Any], ...] = (
    {
        "runbook_id": "RB-CHK-001",
        "service_name": "checkout-api",
        "title": "Checkout API 5xx Spike & Connection Pool Exhaustion After Release",
        "keywords": "checkout-api timeout 5xx spike connection pool exhaustion cart-cache rollback v2.14",
        "diagnosis_steps": [
            "Verify error_rate_pct > 2.0% and p95_latency_ms > 800ms via lookup_synthetic_service_telemetry.",
            "Confirm whether a new release rolled out within the last 60 minutes.",
            "Check pod readiness ratio (healthy_pods < desired_pods indicates cascading pool timeouts).",
        ],
        "mitigation_steps": [
            "Open a P1 critical incident ticket assigned to commerce-core-sre.",
            "Request explicit human approval before executing rollback to previous_stable_version.",
            "Run verify_service_recovery_health immediately after rollback to confirm error rate < 1.0%.",
        ],
        "rollback_safe": 1,
    },
    {
        "runbook_id": "RB-PAY-002",
        "service_name": "payments-gateway",
        "title": "Payments Gateway 504 Timeout & TLS Handshake Regression",
        "keywords": "payments-gateway 504 timeout tls handshake retry latency spike rollback v3.2",
        "diagnosis_steps": [
            "Inspect payments-gateway prod telemetry for elevated 5xx error rates and latency > 1000ms.",
            "Verify recent deploy notes for TLS client timeout or connection-pool changes.",
        ],
        "mitigation_steps": [
            "Create a P1 incident ticket routed to payments-reliability-sre.",
            "Obtain human-in-the-loop sign-off to roll back payments-gateway to previous_stable_version.",
            "Verify SLO recovery using verify_service_recovery_health before closing incident.",
        ],
        "rollback_safe": 1,
    },
    {
        "runbook_id": "RB-INV-003",
        "service_name": "inventory-svc",
        "title": "Inventory Service Stale Read & Replica Lag Triage",
        "keywords": "inventory-svc stale read replica lag cache invalidation db load",
        "diagnosis_steps": [
            "Confirm inventory-svc error rate and p95 latency baseline.",
            "Inspect read-replica lag metrics before performing any schema-coupled rollback.",
        ],
        "mitigation_steps": [
            "Prefer traffic shifting or cache flush over blind rollback if migrations ran.",
            "Create a P2 ticket assigned to inventory-platform-sre if lag persists > 15m.",
        ],
        "rollback_safe": 0,
    },
    {
        "runbook_id": "RB-SRCH-004",
        "service_name": "search-index",
        "title": "Search Index Shard Imbalance & Query Latency Degradation",
        "keywords": "search-index latency shard rebalance query timeout degraded relevance",
        "diagnosis_steps": [
            "Check search-index p95 latency and healthy pod count via telemetry lookup.",
            "Verify if automated shard rebalancing is still in flight.",
        ],
        "mitigation_steps": [
            "Throttle background re-indexing jobs rather than rolling back serving binaries.",
            "Log a P3 ticket for search-infra-sre if latency exceeds 300ms for > 10 minutes.",
        ],
        "rollback_safe": 0,
    },
)


def compute_hashed_embedding(text: str, dim: int = _VECTOR_DIM) -> list[float]:
    """Computes a deterministic L2-normalized hashed token embedding vector."""
    vec = [0.0] * dim
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:2], "big") % dim
        sign = 1.0 if (digest[2] % 2 == 0) else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """Returns cosine similarity clamped to [0.0, 1.0] for positive relevance scoring."""
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    return max(0.0, min(1.0, (dot + 1.0) / 2.0))


class SyntheticOpsStore:
    """Thread-safe SQLite store backing PulseOps telemetry, runbooks, tickets, and memory."""

    def __init__(self, db_path: str | pathlib.Path = "./data/pulseops_ops.db") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            pathlib.Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_if_empty()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS service_telemetry (
                    service_name TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    active_version TEXT NOT NULL,
                    previous_stable_version TEXT NOT NULL,
                    error_rate_pct REAL NOT NULL,
                    p95_latency_ms INTEGER NOT NULL,
                    healthy_pods INTEGER NOT NULL,
                    desired_pods INTEGER NOT NULL,
                    slo_breached INTEGER NOT NULL,
                    recent_event TEXT NOT NULL,
                    PRIMARY KEY (service_name, environment)
                );

                CREATE TABLE IF NOT EXISTS runbooks (
                    runbook_id TEXT PRIMARY KEY,
                    service_name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    keywords TEXT NOT NULL,
                    diagnosis_steps_json TEXT NOT NULL,
                    mitigation_steps_json TEXT NOT NULL,
                    rollback_safe INTEGER NOT NULL,
                    embedding_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    service_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    suspected_root_cause TEXT NOT NULL,
                    assigned_team TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rollback_audit (
                    rollback_id TEXT PRIMARY KEY,
                    service_name TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    previous_version TEXT NOT NULL,
                    target_version TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    executed_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS consolidated_memories (
                    memory_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """
            )

    def _seed_if_empty(self) -> None:
        with self._lock, self._conn:
            svc_count = self._conn.execute(
                "SELECT COUNT(1) FROM service_telemetry"
            ).fetchone()[0]
            if svc_count == 0:
                self._conn.executemany(
                    """
                    INSERT INTO service_telemetry (
                        service_name, environment, active_version, previous_stable_version,
                        error_rate_pct, p95_latency_ms, healthy_pods, desired_pods,
                        slo_breached, recent_event
                    ) VALUES (
                        :service_name, :environment, :active_version, :previous_stable_version,
                        :error_rate_pct, :p95_latency_ms, :healthy_pods, :desired_pods,
                        :slo_breached, :recent_event
                    )
                    """,
                    _SEED_SERVICES,
                )

            rb_count = self._conn.execute("SELECT COUNT(1) FROM runbooks").fetchone()[0]
            if rb_count == 0:
                for rb in _SEED_RUNBOOKS:
                    embed_text = " ".join(
                        [
                            rb["service_name"],
                            rb["title"],
                            rb["keywords"],
                            *rb["diagnosis_steps"],
                            *rb["mitigation_steps"],
                        ]
                    )
                    self._conn.execute(
                        """
                        INSERT INTO runbooks (
                            runbook_id, service_name, title, keywords,
                            diagnosis_steps_json, mitigation_steps_json,
                            rollback_safe, embedding_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rb["runbook_id"],
                            rb["service_name"],
                            rb["title"],
                            rb["keywords"],
                            json.dumps(rb["diagnosis_steps"]),
                            json.dumps(rb["mitigation_steps"]),
                            rb["rollback_safe"],
                            json.dumps(compute_hashed_embedding(embed_text)),
                        ),
                    )

    def list_known_services(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT service_name FROM service_telemetry ORDER BY service_name"
            ).fetchall()
            return [str(row["service_name"]) for row in rows]

    def get_telemetry(self, service_name: str, environment: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM service_telemetry
                WHERE service_name = ? AND environment = ?
                """,
                (service_name, environment),
            ).fetchone()
            if row is None:
                return None
            return {
                "service_name": row["service_name"],
                "environment": row["environment"],
                "active_version": row["active_version"],
                "previous_stable_version": row["previous_stable_version"],
                "error_rate_pct": float(row["error_rate_pct"]),
                "p95_latency_ms": int(row["p95_latency_ms"]),
                "healthy_pods": int(row["healthy_pods"]),
                "desired_pods": int(row["desired_pods"]),
                "slo_breached": bool(row["slo_breached"]),
                "recent_event": row["recent_event"],
            }

    def search_runbooks(
        self, query: str, service_name: str, max_results: int = 3
    ) -> list[dict[str, Any]]:
        """Hybrid vector cosine similarity + lexical token + service affinity ranking."""
        q_vec = compute_hashed_embedding(f"{service_name} {query}")
        q_tokens = set(_TOKEN_RE.findall(query.lower()))

        with self._lock:
            rows = self._conn.execute("SELECT * FROM runbooks").fetchall()

        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            rb_vec = json.loads(row["embedding_json"])
            vec_score = cosine_similarity(q_vec, rb_vec)
            rb_tokens = set(
                _TOKEN_RE.findall(f"{row['title']} {row['keywords']} {row['service_name']}".lower())
            )
            overlap = len(q_tokens & rb_tokens) / max(1, len(q_tokens))
            svc_boost = 0.25 if row["service_name"] == service_name else 0.0
            final_score = round(min(1.0, 0.50 * vec_score + 0.35 * overlap + svc_boost), 4)
            scored.append(
                (
                    final_score,
                    {
                        "runbook_id": row["runbook_id"],
                        "title": row["title"],
                        "service_name": row["service_name"],
                        "similarity_score": final_score,
                        "diagnosis_steps": json.loads(row["diagnosis_steps_json"]),
                        "mitigation_steps": json.loads(row["mitigation_steps_json"]),
                        "rollback_safe": bool(row["rollback_safe"]),
                    },
                )
            )

        scored.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in scored[: max(1, max_results)]]

    def create_ticket(
        self,
        *,
        service_name: str,
        severity: str,
        summary: str,
        suspected_root_cause: str,
        assigned_team: str,
    ) -> dict[str, Any]:
        ticket_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        created_at = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO incident_tickets (
                    ticket_id, service_name, severity, summary,
                    suspected_root_cause, assigned_team, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    service_name,
                    severity,
                    summary,
                    suspected_root_cause,
                    assigned_team,
                    created_at,
                ),
            )
        return {
            "ticket_id": ticket_id,
            "severity": severity,
            "service_name": service_name,
            "assigned_team": assigned_team,
            "redacted_summary": summary,
            "created_at_utc": created_at,
        }

    def execute_rollback(
        self,
        *,
        service_name: str,
        environment: str,
        target_version: str,
        justification: str,
    ) -> dict[str, Any]:
        current = self.get_telemetry(service_name, environment)
        if current is None:
            raise KeyError(f"Service '{service_name}' not found in '{environment}'.")

        rollback_id = f"RBK-{uuid.uuid4().hex[:8].upper()}"
        executed_at = dt.datetime.now(dt.timezone.utc).isoformat()
        previous_version = current["active_version"]

        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE service_telemetry
                SET active_version = ?,
                    previous_stable_version = ?,
                    error_rate_pct = 0.18,
                    p95_latency_ms = 145,
                    healthy_pods = desired_pods,
                    slo_breached = 0,
                    recent_event = ?
                WHERE service_name = ? AND environment = ?
                """,
                (
                    target_version,
                    previous_version,
                    f"Rolled back from {previous_version} to {target_version} ({rollback_id}).",
                    service_name,
                    environment,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO rollback_audit (
                    rollback_id, service_name, environment,
                    previous_version, target_version, justification, executed_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rollback_id,
                    service_name,
                    environment,
                    previous_version,
                    target_version,
                    justification,
                    executed_at,
                ),
            )

        return {
            "rollback_id": rollback_id,
            "service_name": service_name,
            "environment": environment,
            "previous_version": previous_version,
            "active_version": target_version,
            "executed_at_utc": executed_at,
        }

    def save_consolidated_memory(
        self, *, session_id: str, user_id: str, summary: str, tags: list[str]
    ) -> str:
        memory_id = f"MEM-{uuid.uuid4().hex[:10].upper()}"
        created_at = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO consolidated_memories (
                    memory_id, session_id, user_id, summary, tags_json, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (memory_id, session_id, user_id, summary, json.dumps(tags), created_at),
            )
        return memory_id

    def list_memories(self, user_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT memory_id, session_id, user_id, summary, tags_json, created_at_utc
                FROM consolidated_memories
                WHERE user_id = ?
                ORDER BY created_at_utc DESC
                """,
                (user_id,),
            ).fetchall()
            return [
                {
                    "memory_id": row["memory_id"],
                    "session_id": row["session_id"],
                    "user_id": row["user_id"],
                    "summary": row["summary"],
                    "tags": json.loads(row["tags_json"]),
                    "created_at_utc": row["created_at_utc"],
                }
                for row in rows
            ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
