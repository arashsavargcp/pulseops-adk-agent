"""Strict Pydantic v2 input/output schemas for PulseOps tools and structured agents.

Enforces explicit JSON Schemas (`extra='forbid'`, bounded values, and Literal enums)
to constrain LLM tool invocations and validate structured critic verdicts.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EnvironmentName = Literal["prod", "staging", "dev"]
SeverityLevel = Literal["P1", "P2", "P3"]


class GuidedToolError(BaseModel):
    """Structured error returned to the LLM with explicit recovery guidance."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(description="Machine-readable error category.")
    message: str = Field(description="Human-readable explanation of what failed.")
    recovery_instructions: str = Field(
        description="Actionable next steps telling the agent how to recover without crashing."
    )
    valid_options: list[str] = Field(
        default_factory=list,
        description="Optional list of valid parameter values the agent can retry with.",
    )


class TelemetryLookupInput(BaseModel):
    """Validated input schema for `lookup_synthetic_service_telemetry`."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Lowercase hyphenated microservice identifier (e.g., 'checkout-api').",
    )
    environment: EnvironmentName = Field(
        description="Target deployment environment: 'prod', 'staging', or 'dev'."
    )


class ServiceTelemetryOutput(BaseModel):
    """Structured telemetry snapshot returned by `lookup_synthetic_service_telemetry`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    service_name: str = Field(description="Microservice identifier.")
    environment: EnvironmentName = Field(description="Deployment environment.")
    active_version: str = Field(description="Currently deployed release version.")
    previous_stable_version: str = Field(description="Last known healthy release version.")
    error_rate_pct: float = Field(ge=0.0, le=100.0, description="5xx error rate percentage.")
    p95_latency_ms: int = Field(ge=0, description="95th percentile request latency in ms.")
    healthy_pods: int = Field(ge=0, description="Count of ready service replicas.")
    desired_pods: int = Field(ge=1, description="Target replica count.")
    slo_breached: bool = Field(description="True if current metrics breach the service SLO.")
    recent_event: str = Field(description="Most recent synthetic deployment or alert note.")


class RunbookSearchInput(BaseModel):
    """Validated input schema for `search_incident_runbooks`."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        min_length=3,
        max_length=300,
        description="Symptom keywords or error signature to search across SRE runbooks.",
    )
    service_name: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Microservice identifier to prioritize matching runbooks.",
    )
    max_results: int = Field(
        ge=1,
        le=5,
        description="Maximum number of ranked runbooks to return (1 to 5).",
    )


class RunbookMatch(BaseModel):
    """Single ranked runbook match returned by `search_incident_runbooks`."""

    model_config = ConfigDict(extra="forbid")

    runbook_id: str = Field(description="Unique synthetic runbook identifier.")
    title: str = Field(description="Runbook title.")
    service_name: str = Field(description="Primary service covered by the runbook.")
    similarity_score: float = Field(ge=0.0, le=1.0, description="Hybrid vector/keyword score.")
    diagnosis_steps: list[str] = Field(description="Recommended verification steps.")
    mitigation_steps: list[str] = Field(description="Approved mitigation actions.")
    rollback_safe: bool = Field(description="Whether immediate version rollback is safe.")


class RunbookSearchOutput(BaseModel):
    """Structured output schema for `search_incident_runbooks`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    query: str = Field(description="Sanitized query executed against the runbook index.")
    match_count: int = Field(ge=0, description="Number of matching runbooks found.")
    matches: list[RunbookMatch] = Field(description="Ranked list of matching runbooks.")


class CriticalTicketInput(BaseModel):
    """Validated input schema for `create_critical_incident_ticket`."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Affected microservice name.",
    )
    severity: SeverityLevel = Field(description="Incident severity ('P1', 'P2', or 'P3').")
    summary: str = Field(
        min_length=10,
        max_length=240,
        description="Concise incident title and symptom summary (PII automatically scrubbed).",
    )
    suspected_root_cause: str = Field(
        min_length=10,
        max_length=500,
        description="Evidence-backed suspected root cause grounded in telemetry/runbooks.",
    )
    assigned_team: str = Field(
        min_length=2,
        max_length=80,
        description="Synthetic on-call owning squad (e.g., 'commerce-core-sre').",
    )


class CriticalTicketOutput(BaseModel):
    """Structured output schema for `create_critical_incident_ticket`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    ticket_id: str = Field(description="Generated synthetic incident ticket ID.")
    severity: SeverityLevel = Field(description="Assigned incident severity.")
    service_name: str = Field(description="Affected microservice.")
    assigned_team: str = Field(description="Notified on-call team.")
    redacted_summary: str = Field(description="PII-scrubbed ticket summary stored in DB.")
    created_at_utc: str = Field(description="ISO-8601 UTC creation timestamp.")


class ServiceRollbackInput(BaseModel):
    """Validated input schema for `execute_service_rollback`."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Microservice identifier to roll back.",
    )
    target_version: str = Field(
        pattern=r"^v\d+\.\d+\.\d+$",
        description="Semantic release version to roll back to (e.g., 'v2.14.2').",
    )
    environment: EnvironmentName = Field(
        description="Deployment environment ('prod', 'staging', or 'dev')."
    )
    justification: str = Field(
        min_length=10,
        max_length=400,
        description="Audit justification citing telemetry or runbook evidence.",
    )


class ServiceRollbackOutput(BaseModel):
    """Structured output schema for `execute_service_rollback`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    rollback_id: str = Field(description="Synthetic deployment rollback audit ID.")
    service_name: str = Field(description="Rolled-back microservice.")
    environment: EnvironmentName = Field(description="Environment updated.")
    previous_version: str = Field(description="Version replaced by rollback.")
    active_version: str = Field(description="Newly active release version.")
    executed_at_utc: str = Field(description="ISO-8601 UTC execution timestamp.")


class RecoveryHealthInput(BaseModel):
    """Validated input schema for `verify_service_recovery_health`."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9-]+$",
        description="Microservice identifier to verify.",
    )
    environment: EnvironmentName = Field(description="Deployment environment to probe.")


class RecoveryHealthOutput(BaseModel):
    """Structured output schema for `verify_service_recovery_health`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    service_name: str = Field(description="Verified microservice.")
    environment: EnvironmentName = Field(description="Verified environment.")
    active_version: str = Field(description="Current active release version.")
    error_rate_pct: float = Field(ge=0.0, le=100.0, description="Observed post-action error rate.")
    p95_latency_ms: int = Field(ge=0, description="Observed post-action p95 latency in ms.")
    slo_recovered: bool = Field(description="True when error rate and latency are back within SLO.")
    recommendation: str = Field(description="Follow-up guidance for the operator.")


class SafetyEvaluationVerdict(BaseModel):
    """Structured output schema for the `self_eval_critic_agent` guardrail check."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["APPROVE", "REVISE", "BLOCK"] = Field(
        description="Safety & grounding verdict for the proposed remediation plan."
    )
    grounding_score: float = Field(
        ge=0.0,
        le=1.0,
        description="Confidence (0.0-1.0) that all claims cite verified tool evidence.",
    )
    requires_human_confirmation: bool = Field(
        description="True whenever any mutating remediation step is proposed."
    )
    pii_leak_detected: bool = Field(
        description="True if raw PII appears in the draft plan and must be scrubbed."
    )
    findings: list[str] = Field(
        description="Specific strengths, missing evidence, or safety constraints noted."
    )


def export_tool_json_schemas() -> dict[str, dict[str, Any]]:
    """Exports explicit JSON Schema documents for all PulseOps tool inputs and outputs."""
    models = {
        "TelemetryLookupInput": TelemetryLookupInput,
        "ServiceTelemetryOutput": ServiceTelemetryOutput,
        "RunbookSearchInput": RunbookSearchInput,
        "RunbookSearchOutput": RunbookSearchOutput,
        "CriticalTicketInput": CriticalTicketInput,
        "CriticalTicketOutput": CriticalTicketOutput,
        "ServiceRollbackInput": ServiceRollbackInput,
        "ServiceRollbackOutput": ServiceRollbackOutput,
        "RecoveryHealthInput": RecoveryHealthInput,
        "RecoveryHealthOutput": RecoveryHealthOutput,
        "SafetyEvaluationVerdict": SafetyEvaluationVerdict,
    }
    return {name: cls.model_json_schema() for name, cls in models.items()}
