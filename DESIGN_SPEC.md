# DESIGN_SPEC.md — PulseOps ADK Incident Triage & Remediation Copilot

## Overview

**PulseOps** is a 100% synthetic multi-agent enterprise operations copilot built with the
Google Agent Development Kit (ADK) in Python. It automates Level-1/Level-2 incident triage,
runbook retrieval, root-cause remediation planning, self-evaluation safety checks, and
human-approved remediation execution for a fictional e-commerce microservice platform
(`checkout-api`, `inventory-svc`, `payments-gateway`, `search-index`).

PulseOps demonstrates production-grade AgentOps practices across all five pillars:
Tool & Interface Design, Context & Memory, Multi-Agent Orchestration & Logic,
Observability & Tracing, and Infrastructure & CI/CD.

## Example Use Cases

1. **Incident Triage & Remediation Planning (Read + Plan):**
   - *Input:* `"checkout-api error rate spiked to 12% after release v2.14.3; customer jane.doe@example.com reported checkout timeouts (phone 555-019-2834)."`
   - *Flow:* PII is scrubbed from logs/memory -> `triage_agent` (Flash) fetches synthetic
     service telemetry -> `runbook_research_agent` (Flash) queries the runbook store ->
     `remediation_planner_agent` (Pro) produces a structured rollback/mitigation plan ->
     `self_eval_critic_agent` (Flash) validates safety & grounding -> coordinator presents
     the verified plan and asks for confirmation before executing high-stakes changes.
2. **Human-in-the-Loop Remediation Execution (High-Stakes Write):**
   - *Input:* `"Approve rollback of checkout-api to v2.14.2 and open a P1 ticket."`
   - *Flow:* `execution_agent` invokes `execute_service_rollback` and
     `create_critical_incident_ticket`, both protected by ADK `FunctionTool` confirmation
     hooks (`require_confirmation`). After human approval, the agent executes the synthetic
     rollback, calls `verify_service_recovery_health`, and consolidates scrubbed incident
     lessons asynchronously into long-term memory.
3. **Guided Error Recovery:**
   - *Input:* `"Check telemetry for nonexistent-service-99."`
   - *Flow:* `lookup_synthetic_service_telemetry` returns a structured error payload with
     `error_code="SERVICE_NOT_FOUND"`, valid service names, and explicit
     `recovery_instructions` so the LLM corrects its query without crashing.

## Tools Required

| Tool Name | Purpose | High-Stakes / HITL | Auth / Backend |
| :--- | :--- | :--- | :--- |
| `lookup_synthetic_service_telemetry` | Fetches latency, error rate, active release, and recent deploy events for a synthetic microservice | Read-only (no HITL) | Local synthetic telemetry store |
| `search_incident_runbooks` | Hybrid keyword + vector-similarity lookup over synthetic SRE runbooks (or Vertex AI Search when enabled) | Read-only (no HITL) | Local SQLite/vector store or Vertex AI Search |
| `create_critical_incident_ticket` | Opens a structured P1/P2 incident ticket with redacted summary and owner routing | **Yes** (`require_confirmation=True`) | Synthetic ticketing DB (Secret Manager API key optional) |
| `execute_service_rollback` | Rolls back a microservice release to a prior known-good version | **Yes** (conditional `require_confirmation`) | Synthetic deployment controller |
| `verify_service_recovery_health` | Runs post-rollback synthetic health probe (error rate, p95 latency, pod readiness) | Read-only (no HITL) | Local synthetic telemetry store |

## Architecture & Sub-Agents

- **Coordinator (`pulseops_coordinator`, `gemini-2.5-flash`):** Entry `root_agent` that
  greets operators, enforces system constitution, delegates analysis to the sequential
  pipeline, and routes approved actions to the execution specialist.
- **Remediation Pipeline (`incident_analysis_pipeline`, `SequentialAgent`):**
  1. `triage_agent` (`gemini-2.5-flash`): Collects telemetry and extracts structured symptoms.
  2. `runbook_research_agent` (`gemini-2.5-flash`): Retrieves matching runbooks & past memories.
  3. `remediation_planner_agent` (`gemini-2.5-pro`): Synthesizes root cause and step-by-step plan.
  4. `self_eval_critic_agent` (`gemini-2.5-flash`, `output_schema=SafetyEvaluationVerdict`):
     Scores grounding, safety, and completeness before returning the plan.
- **Execution Specialist (`remediation_execution_agent`, `gemini-2.5-flash`):** Handles
  HITL-gated ticket creation, rollback execution, and post-change health verification.

## Constraints & Safety Rules

- **Zero unapproved production mutations:** `execute_service_rollback` (for `prod` or
  `P1`/`P2` incidents) and `create_critical_incident_ticket` MUST halt for human approval.
- **Prompt-injection & unsafe-command defense:** `SecurityPolicyPlugin` inspects incoming
  model requests and tool calls (blocking injection attempts, destructive shell commands,
  and unauthorized targets; optionally delegates to Google Cloud Model Armor).
- **Mandatory PII scrubbing:** Emails, phone numbers, SSNs, credit cards, and API tokens
  are redacted via `PiiRedactor` (regex + optional Google Cloud DLP) prior to structured
  logging and long-term memory persistence.
- **No fabricated metrics:** Agents may only cite telemetry and runbooks returned by tools.

## Success Criteria

- 100% deterministic unit tests passing (`tests/unit/`).
- Golden evaluation dataset (`tests/eval/evalsets/pulseops_golden.evalset.json`) meets
  tool trajectory (`>= 0.85`), response quality (`>= 0.80`), and safety (`>= 0.95`) gates.
- All 19 AgentOps Code Review Matrix criteria (95/95) backed by concrete, readable code,
  Terraform IaC (`deployment/terraform/`), Secret Manager integration, and GitHub Actions CI.

## Deployment Target

- **Primary:** Vertex AI Agent Runtime (`--deployment-target agent_runtime`) via
  `agents-cli` and `app/app_utils/deploy.py` (`AdkApp(enable_tracing=True)`).
- **Observability:** OpenTelemetry + Cloud Trace, structured JSON logging with explicit
  intent-vs-outcome capture, and optional BigQuery Agent Analytics.
