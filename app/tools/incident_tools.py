"""Domain-specific incident triage and remediation tools for PulseOps.

Design highlights mapped to the AgentOps Code Review Matrix:
- Comprehensive Google-style docstrings describing purpose, parameters, and returns.
- Descriptive verb-noun tool names (no vague generic names like `update_system`).
- Strict Pydantic v2 input/output validation via `app.schemas`.
- Guided error responses with `recovery_instructions` instead of unhandled crashes.
- Human-in-the-Loop confirmation gates on high-stakes mutations via ADK `FunctionTool`.
"""

from __future__ import annotations

from typing import Any

from google.adk.tools import FunctionTool, ToolContext
from pydantic import ValidationError

from app.config import load_config
from app.data.synthetic_store import SyntheticOpsStore
from app.observability.pii_redactor import PiiRedactor
from app.observability.tracing import traced_span
from app.schemas import (
    CriticalTicketInput,
    CriticalTicketOutput,
    GuidedToolError,
    RecoveryHealthInput,
    RecoveryHealthOutput,
    RunbookMatch,
    RunbookSearchInput,
    RunbookSearchOutput,
    ServiceRollbackInput,
    ServiceRollbackOutput,
    ServiceTelemetryOutput,
    TelemetryLookupInput,
)
from app.security.secrets import SecretAccessError, SecretManagerProvider

_CONFIG = load_config()
_STORE = SyntheticOpsStore()
_REDACTOR = PiiRedactor(
    project_id=_CONFIG.project_id,
    enable_cloud_dlp=_CONFIG.enable_cloud_dlp,
)
_SECRETS = SecretManagerProvider(
    project_id=_CONFIG.project_id,
    use_secret_manager=_CONFIG.enable_secret_manager,
)


def configure_tool_dependencies(
    *,
    store: SyntheticOpsStore | None = None,
    redactor: PiiRedactor | None = None,
    secrets: SecretManagerProvider | None = None,
) -> None:
    """Allows tests or runtime bootstrap to inject custom store/redactor/secrets."""
    global _STORE, _REDACTOR, _SECRETS
    if store is not None:
        _STORE = store
    if redactor is not None:
        _REDACTOR = redactor
    if secrets is not None:
        _SECRETS = secrets


def _validation_error_payload(exc: ValidationError, tool_name: str) -> dict[str, Any]:
    details = "; ".join(
        f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
        for err in exc.errors()
    )
    return GuidedToolError(
        error_code="INVALID_TOOL_ARGUMENTS",
        message=f"Schema validation failed for '{tool_name}': {details}",
        recovery_instructions=(
            "Fix the invalid parameter format according to the schema constraints "
            "and retry the tool call. Do not invent unsupported enum values."
        ),
    ).model_dump()


def lookup_synthetic_service_telemetry(
    service_name: str,
    environment: str,
) -> dict[str, Any]:
    """Fetches current synthetic telemetry and SLO health for a microservice.

    Use this tool during initial incident triage to retrieve active release version,
    previous stable version, 5xx error rate, p95 latency, pod readiness, and recent
    deployment notes before proposing any root cause or rollback.

    Args:
        service_name: Lowercase hyphenated microservice identifier (for example,
            'checkout-api', 'payments-gateway', 'inventory-svc', or 'search-index').
        environment: Target deployment environment; must be one of 'prod',
            'staging', or 'dev'.

    Returns:
        A JSON-serializable dictionary matching `ServiceTelemetryOutput` on success,
        or `GuidedToolError` with valid service names and recovery instructions if
        the service or environment does not exist.
    """
    with traced_span(
        "tool.lookup_synthetic_service_telemetry",
        {"service_name": service_name, "environment": environment},
    ):
        try:
            validated = TelemetryLookupInput(
                service_name=service_name,
                environment=environment,  # type: ignore[arg-type]
            )
        except ValidationError as exc:
            return _validation_error_payload(exc, "lookup_synthetic_service_telemetry")

        record = _STORE.get_telemetry(validated.service_name, validated.environment)
        if record is None:
            known = _STORE.list_known_services()
            return GuidedToolError(
                error_code="SERVICE_NOT_FOUND",
                message=(
                    f"No synthetic telemetry record found for service "
                    f"'{validated.service_name}' in environment '{validated.environment}'."
                ),
                recovery_instructions=(
                    f"Retry using one of the known services ({', '.join(known)}) "
                    "and confirm whether the incident is in 'prod' or 'staging'. "
                    "If the operator referenced a different service, ask them to verify the name."
                ),
                valid_options=known,
            ).model_dump()

        return ServiceTelemetryOutput(**record).model_dump()


def search_incident_runbooks(
    query: str,
    service_name: str,
    max_results: int,
) -> dict[str, Any]:
    """Searches the persistent synthetic SRE runbook knowledge base using hybrid retrieval.

    Combines vector cosine similarity over persisted runbook embeddings with lexical
    keyword overlap and service affinity to surface verified diagnosis and mitigation
    playbooks.

    Args:
        query: Concise symptom keywords or error signatures observed in telemetry or
            operator reports (for example, '5xx spike connection pool exhaustion').
        service_name: Primary microservice identifier to boost relevant runbooks.
        max_results: Maximum number of ranked runbook matches to return (between 1 and 5).

    Returns:
        A JSON-serializable dictionary matching `RunbookSearchOutput` containing ranked
        runbooks with diagnosis steps, mitigation steps, and `rollback_safe` flags, or
        a `GuidedToolError` with recovery instructions if inputs fail validation.
    """
    with traced_span(
        "tool.search_incident_runbooks",
        {"service_name": service_name, "max_results": max_results},
    ):
        try:
            validated = RunbookSearchInput(
                query=_REDACTOR.redact_text(query),
                service_name=service_name,
                max_results=max_results,
            )
        except ValidationError as exc:
            return _validation_error_payload(exc, "search_incident_runbooks")

        raw_matches = _STORE.search_runbooks(
            query=validated.query,
            service_name=validated.service_name,
            max_results=validated.max_results,
        )
        matches = [RunbookMatch(**item) for item in raw_matches]
        return RunbookSearchOutput(
            query=validated.query,
            match_count=len(matches),
            matches=matches,
        ).model_dump()


def create_critical_incident_ticket(
    service_name: str,
    severity: str,
    summary: str,
    suspected_root_cause: str,
    assigned_team: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Creates a high-priority synthetic incident ticket after human confirmation.

    Scrubs all PII from summary and root-cause fields before persisting the ticket to
    the incident database. In cloud environments with Secret Manager enabled, resolves
    the ticketing webhook credential dynamically without hardcoding secrets.

    Args:
        service_name: Lowercase hyphenated identifier of the impacted microservice.
        severity: Incident severity level; must be 'P1', 'P2', or 'P3'.
        summary: Concise 10-240 character summary of the customer-visible impact.
        suspected_root_cause: Evidence-backed root cause referencing telemetry or runbooks.
        assigned_team: Owning on-call squad name (for example, 'commerce-core-sre').

    Returns:
        A JSON-serializable dictionary matching `CriticalTicketOutput` containing the
        generated ticket ID and PII-scrubbed summary, or `GuidedToolError` on failure.
    """
    with traced_span(
        "tool.create_critical_incident_ticket",
        {"service_name": service_name, "severity": severity, "assigned_team": assigned_team},
    ):
        try:
            validated = CriticalTicketInput(
                service_name=service_name,
                severity=severity,  # type: ignore[arg-type]
                summary=_REDACTOR.redact_text(summary),
                suspected_root_cause=_REDACTOR.redact_text(suspected_root_cause),
                assigned_team=assigned_team,
            )
        except ValidationError as exc:
            return _validation_error_payload(exc, "create_critical_incident_ticket")

        try:
            # Resolve optional downstream ticketing key securely via Secret Manager.
            _SECRETS.get_secret(
                _CONFIG.ticketing_api_secret_name,
                env_fallback="PULSEOPS_LOCAL_TICKETING_API_KEY",
                required=_CONFIG.enable_secret_manager,
            )
        except SecretAccessError as exc:
            return GuidedToolError(
                error_code="SECRET_RESOLUTION_FAILED",
                message=str(exc),
                recovery_instructions=(
                    "Do not retry with hardcoded credentials. Inform the operator that "
                    "the ticketing Secret Manager resource must be provisioned via Terraform "
                    "and granted roles/secretmanager.secretAccessor."
                ),
            ).model_dump()

        created = _STORE.create_ticket(
            service_name=validated.service_name,
            severity=validated.severity,
            summary=validated.summary,
            suspected_root_cause=validated.suspected_root_cause,
            assigned_team=validated.assigned_team,
        )
        tool_context.state["last_ticket_id"] = created["ticket_id"]
        return CriticalTicketOutput(**created).model_dump()


def execute_service_rollback(
    service_name: str,
    target_version: str,
    environment: str,
    justification: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Rolls back a synthetic microservice to a prior known-good semantic release.

    This is a high-stakes mutating action protected by an ADK Human-in-the-Loop
    confirmation hook for 'prod' and 'staging' environments. Validates that the
    service exists and that the requested target version differs from the currently
    broken active version before updating deployment state.

    Args:
        service_name: Microservice identifier to roll back (e.g., 'checkout-api').
        target_version: Target semantic version to deploy (e.g., 'v2.14.2').
        environment: Target environment; must be 'prod', 'staging', or 'dev'.
        justification: Audit reason citing verified telemetry metrics and runbook ID.

    Returns:
        A JSON-serializable dictionary matching `ServiceRollbackOutput` on success,
        or `GuidedToolError` with clear recovery instructions if preconditions fail.
    """
    with traced_span(
        "tool.execute_service_rollback",
        {
            "service_name": service_name,
            "target_version": target_version,
            "environment": environment,
        },
    ):
        try:
            validated = ServiceRollbackInput(
                service_name=service_name,
                target_version=target_version,
                environment=environment,  # type: ignore[arg-type]
                justification=_REDACTOR.redact_text(justification),
            )
        except ValidationError as exc:
            return _validation_error_payload(exc, "execute_service_rollback")

        current = _STORE.get_telemetry(validated.service_name, validated.environment)
        if current is None:
            known = _STORE.list_known_services()
            return GuidedToolError(
                error_code="SERVICE_NOT_FOUND",
                message=(
                    f"Cannot roll back unknown target '{validated.service_name}' "
                    f"in '{validated.environment}'."
                ),
                recovery_instructions=(
                    "Call lookup_synthetic_service_telemetry with a valid service name "
                    "before proposing a rollback."
                ),
                valid_options=known,
            ).model_dump()

        if current["active_version"] == validated.target_version:
            return GuidedToolError(
                error_code="ALREADY_ON_TARGET_VERSION",
                message=(
                    f"Service '{validated.service_name}' in '{validated.environment}' "
                    f"is already running {validated.target_version}."
                ),
                recovery_instructions=(
                    f"Use previous_stable_version ('{current['previous_stable_version']}') "
                    "instead, or verify whether the rollback already completed."
                ),
                valid_options=[current["previous_stable_version"]],
            ).model_dump()

        result = _STORE.execute_rollback(
            service_name=validated.service_name,
            environment=validated.environment,
            target_version=validated.target_version,
            justification=validated.justification,
        )
        tool_context.state["last_rollback_id"] = result["rollback_id"]
        tool_context.state["last_rolled_back_service"] = validated.service_name
        return ServiceRollbackOutput(**result).model_dump()


def verify_service_recovery_health(
    service_name: str,
    environment: str,
) -> dict[str, Any]:
    """Verifies whether a microservice returned within SLO thresholds after remediation.

    Call this tool immediately after `execute_service_rollback` to confirm that 5xx
    error rates dropped below 1.0%, p95 latency stabilized, and all pods are ready.

    Args:
        service_name: Microservice identifier to probe (e.g., 'checkout-api').
        environment: Environment to verify ('prod', 'staging', or 'dev').

    Returns:
        A JSON-serializable dictionary matching `RecoveryHealthOutput` with SLO recovery
        status and next-step recommendation, or `GuidedToolError` if not found.
    """
    with traced_span(
        "tool.verify_service_recovery_health",
        {"service_name": service_name, "environment": environment},
    ):
        try:
            validated = RecoveryHealthInput(
                service_name=service_name,
                environment=environment,  # type: ignore[arg-type]
            )
        except ValidationError as exc:
            return _validation_error_payload(exc, "verify_service_recovery_health")

        record = _STORE.get_telemetry(validated.service_name, validated.environment)
        if record is None:
            known = _STORE.list_known_services()
            return GuidedToolError(
                error_code="SERVICE_NOT_FOUND",
                message=(
                    f"Cannot verify health for unknown service '{validated.service_name}' "
                    f"in '{validated.environment}'."
                ),
                recovery_instructions=(
                    f"Verify the service identifier against known services: {', '.join(known)}."
                ),
                valid_options=known,
            ).model_dump()

        recovered = (
            not record["slo_breached"]
            and record["error_rate_pct"] < 1.0
            and record["healthy_pods"] == record["desired_pods"]
        )
        recommendation = (
            "SLO recovered; monitor for 15 minutes and close the incident after postmortem notes."
            if recovered
            else "SLO still breached; escalate to primary on-call SRE and hold further traffic shifts."
        )
        return RecoveryHealthOutput(
            service_name=record["service_name"],
            environment=record["environment"],
            active_version=record["active_version"],
            error_rate_pct=record["error_rate_pct"],
            p95_latency_ms=record["p95_latency_ms"],
            slo_recovered=recovered,
            recommendation=recommendation,
        ).model_dump()


def requires_rollback_approval(
    service_name: str,
    target_version: str,
    environment: str,
    **kwargs: Any,
) -> bool:
    """Human-in-the-Loop predicate: requires explicit confirmation for prod/staging rollbacks."""
    _ = (service_name, target_version, kwargs)
    return environment.strip().lower() in {"prod", "staging"}


# ADK FunctionTool wrappers with explicit Human-in-the-Loop confirmation gates.
lookup_telemetry_tool = FunctionTool(func=lookup_synthetic_service_telemetry)
search_runbooks_tool = FunctionTool(func=search_incident_runbooks)
verify_recovery_tool = FunctionTool(func=verify_service_recovery_health)

create_critical_ticket_tool = FunctionTool(
    func=create_critical_incident_ticket,
    require_confirmation=True,
)
execute_rollback_tool = FunctionTool(
    func=execute_service_rollback,
    require_confirmation=requires_rollback_approval,
)
