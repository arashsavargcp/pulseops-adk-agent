# PulseOps — Synthetic Incident Triage & Remediation Copilot (Google ADK)

**PulseOps** is a 100% synthetic, public-safe enterprise operations multi-agent system built with the **Google Agent Development Kit (ADK)** in Python. It demonstrates end-to-end **AgentOps** best practices across Tool & Interface Design, Context & Memory, Multi-Agent Orchestration, Observability & Tracing, and Infrastructure & CI/CD.

> **Synthetic Data Notice:** All microservices (`checkout-api`, `payments-gateway`, `inventory-svc`, `search-index`), telemetry metrics, SRE runbooks, and tickets are synthetic toy data created solely for educational and assessment purposes. No proprietary code, customer data, or credentials are included.

---

## Architecture Overview

```mermaid
flowchart LR
    User["Operator / SRE"] --> Guard["SecurityPolicyPlugin\n(Prompt Injection, Allow-List,\nOptional Model Armor, PII Scrub)"]
    Guard --> Coord["pulseops_coordinator\n(Gemini 2.5 Flash)"]

    Coord --> Pipe["incident_analysis_pipeline\n(ADK SequentialAgent)"]
    Pipe --> S1["1. triage_agent\n(Gemini 2.5 Flash)\nlookup_synthetic_service_telemetry"]
    S1 --> S2["2. runbook_research_agent\n(Gemini 2.5 Flash)\nsearch_incident_runbooks + PreloadMemoryTool"]
    S2 --> S3["3. remediation_planner_agent\n(Gemini 2.5 Pro)\nRoot Cause & Plan Synthesis"]
    S3 --> S4["4. self_eval_critic_agent\n(Gemini 2.5 Flash)\nSafetyEvaluationVerdict (output_schema)"]

    Coord --> Exec["remediation_execution_agent\n(Gemini 2.5 Flash)"]
    Exec --> HITL["Human-in-the-Loop Gate\n(require_confirmation)"]
    HITL --> T1["create_critical_incident_ticket"]
    HITL --> T2["execute_service_rollback"]
    Exec --> T3["verify_service_recovery_health"]

    Coord -.-> Obs["ObservabilityPlugin\nJSON Logs (Intent vs. Outcome)\nOpenTelemetry + Cloud Trace\nAsync Memory Consolidation + PII Redactor"]
```

---

## AgentOps Code Review Matrix Mapping (95 / 95)

| Category | Criteria | Implementation Evidence |
| :--- | :--- | :--- |
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | Full Google-style docstrings describing purpose, every argument, and return payload in [`app/tools/incident_tools.py`](app/tools/incident_tools.py) |
| | Descriptive Naming | Specific verb-noun tools: `lookup_synthetic_service_telemetry`, `search_incident_runbooks`, `create_critical_incident_ticket`, `execute_service_rollback`, `verify_service_recovery_health` |
| | Explicit JSON Schemas | Strict Pydantic v2 input/output models (`ConfigDict(extra="forbid")`) and JSON Schema export in [`app/schemas.py`](app/schemas.py), plus `output_schema=SafetyEvaluationVerdict` on `self_eval_critic_agent` |
| | Guided Error Handling | Structured `GuidedToolError` payloads (`error_code`, `message`, `recovery_instructions`, `valid_options`) returned back to the LLM instead of raising crashes |
| **2. Context & Memory** | Robust System Instructions | Per-agent system constitutions in [`app/prompts.py`](app/prompts.py) defining persona, domain scope, grounding rules, and HITL mandates |
| | History Compaction | `EventsCompactionConfig` with `LlmEventSummarizer` and `ContextCacheConfig` configured on `App(name="app", ...)` in [`app/agent.py`](app/agent.py) |
| | Persistent Session State | `DatabaseSessionService` (SQLite / Cloud SQL) and `VertexAiSessionService` factory in [`app/memory/session_factory.py`](app/memory/session_factory.py) + persistent SQLite hybrid vector/keyword runbook index in [`app/data/synthetic_store.py`](app/data/synthetic_store.py) + optional `VertexAiSearchTool` |
| | Async Memory Operations | Non-blocking `asyncio.create_task` memory consolidation in [`app/memory/async_consolidator.py`](app/memory/async_consolidator.py) triggered from `ObservabilityPlugin.after_agent_callback` |
| **3. Orchestration & Logic** | Multi-Agent Patterns | Coordinator `root_agent` + 4-stage `SequentialAgent` (`incident_analysis_pipeline`) + specialist `remediation_execution_agent` in [`app/agent.py`](app/agent.py) |
| | Strategic Model Routing | `ModelRoutingConfig` in [`app/config.py`](app/config.py): `gemini-2.5-flash` for triage, lookups, compaction, and critic checks; `gemini-2.5-pro` for deep root-cause planning |
| | Guardrails & Policy Plugins | `SecurityPolicyPlugin` (`BasePlugin`) in [`app/plugins/security_policy.py`](app/plugins/security_policy.py) with injection detection, tool allow-list, optional Google Cloud Model Armor screening, and `self_eval_critic_agent` |
| | Human-in-the-Loop Hooks | `FunctionTool(create_critical_incident_ticket, require_confirmation=True)` and conditional `FunctionTool(execute_service_rollback, require_confirmation=requires_rollback_approval)` in [`app/tools/incident_tools.py`](app/tools/incident_tools.py) |
| **4. Observability & Tracing** | Structured JSON Logging | Cloud Logging–compatible JSON formatter (`StructuredJsonFormatter`, zero bare `print()`) in [`app/observability/logging.py`](app/observability/logging.py) |
| | Intent vs. Outcome Capture | `ObservabilityPlugin` logs `tool_intent` (`before_tool_callback`) and `tool_outcome` + latency (`after_tool_callback`) in [`app/plugins/observability_plugin.py`](app/plugins/observability_plugin.py) |
| | Distributed Tracing | OpenTelemetry `TracerProvider` + `CloudTraceSpanExporter` in [`app/observability/tracing.py`](app/observability/tracing.py) + `AdkApp(enable_tracing=True)` |
| | PII Redaction | `PiiRedactor` (regex + optional Google Cloud DLP) in [`app/observability/pii_redactor.py`](app/observability/pii_redactor.py) applied to logging, outbound model text, ticket storage, and async memory pipelines |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | 5-case golden evalset in [`tests/eval/evalsets/pulseops_golden.evalset.json`](tests/eval/evalsets/pulseops_golden.evalset.json), [`tests/eval/eval_config.json`](tests/eval/eval_config.json), Vertex AI GenAI Eval SDK v2 gate in [`eval/run_vertex_eval.py`](eval/run_vertex_eval.py), unit tests in [`tests/unit/`](tests/unit/), and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| | Infrastructure as Code | Modular Terraform in [`deployment/terraform/`](deployment/terraform/) + `agents-cli` & Vertex AI Agent Runtime deployment workflow documented below |
| | Secure Secret Management | `SecretManagerProvider` in [`app/security/secrets.py`](app/security/secrets.py) backed by Google Cloud Secret Manager with `.env.example` and zero hardcoded keys |

---

## Quick Start (Local Development & `agents-cli`)

### 1. Install Dependencies & `agents-cli`

```bash
# Install uv (https://docs.astral.sh/uv/) and google-agents-cli
uv tool install "google-agents-cli~=0.1.3"
uv sync --extra dev

# Copy local environment template (never commit .env)
cp .env.example .env
```

### 2. Inspect Project & Run Locally with `agents-cli`

```bash
# Verify agents-cli project configuration
agents-cli info

# Run a one-off prompt against PulseOps
agents-cli run "checkout-api in prod is throwing 12% 5xx errors. Triage and propose a safe remediation plan."

# Launch the interactive ADK web playground
agents-cli playground
```

### 3. Run Unit Tests & Automated Evaluations

```bash
# Deterministic unit tests (schemas, PII redaction, guardrails, intent/outcome logs, async memory)
uv run pytest tests/unit -v

# Linting & static typing
uv run ruff check app tests eval
uv run mypy app eval

# Run golden ADK evalset via agents-cli
agents-cli eval run --evalset tests/eval/evalsets/pulseops_golden.evalset.json

# Run Vertex AI GenAI Evaluation SDK v2 gate (requires GCP project + GCS destination)
uv run python eval/run_vertex_eval.py \
  --project "$GOOGLE_CLOUD_PROJECT" \
  --location us-central1 \
  --dest "gs://${GOOGLE_CLOUD_PROJECT}-pulseops-staging-dev/eval-results"
```

---

## Infrastructure as Code (Terraform) & Secret Management

Provision APIs, least-privilege service accounts, Secret Manager resources, Artifact Registry, GCS staging bucket, and BigQuery analytics dataset using Terraform:

```bash
cd deployment/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your GCP project_id

terraform init
terraform plan
terraform apply
```

Store credentials securely in **Google Cloud Secret Manager** (never in source code or `.tfvars`):

```bash
printf '%s' "your-synthetic-ticketing-token" | \
  gcloud secrets versions add pulseops-ticketing-api-key --data-file=-
```

---

## Deploying to Vertex AI Agent Runtime

Deploy using `agents-cli` or the included `AdkApp` deployment script (with tracing and optional SPIFFE Agent Identity):

```bash
# Option A: agents-cli (recommended)
agents-cli deploy \
  --project "$GOOGLE_CLOUD_PROJECT" \
  --region us-central1 \
  --service-account "pulseops-runtime-dev@${GOOGLE_CLOUD_PROJECT}.iam.gserviceaccount.com" \
  --secrets "PULSEOPS_LOCAL_TICKETING_API_KEY=pulseops-ticketing-api-key:latest"

# Option B: Direct Vertex AI Agent Runtime SDK script
uv run -m app.app_utils.deploy \
  --project "$GOOGLE_CLOUD_PROJECT" \
  --region us-central1 \
  --staging-bucket "gs://${GOOGLE_CLOUD_PROJECT}-pulseops-staging-dev" \
  --service-account "pulseops-runtime-dev@${GOOGLE_CLOUD_PROJECT}.iam.gserviceaccount.com" \
  --agent-identity
```

---

## Repository Structure

```text
pulseops-adk-agent/
├── DESIGN_SPEC.md
├── README.md
├── pyproject.toml
├── .env.example
├── .gitignore
├── .github/workflows/ci.yml
├── app/
│   ├── __init__.py
│   ├── agent.py                        # ADK App, Coordinator, SequentialAgent, Compaction & Caching
│   ├── config.py                       # Strategic model routing & typed env config
│   ├── prompts.py                      # Per-agent system prompt constitutions
│   ├── schemas.py                      # Strict Pydantic v2 JSON schemas & SafetyEvaluationVerdict
│   ├── app_utils/deploy.py             # Vertex AI Agent Runtime (AdkApp) deploy script
│   ├── data/synthetic_store.py         # Persistent SQLite telemetry, hybrid vector runbooks & audit DB
│   ├── memory/
│   │   ├── async_consolidator.py       # Non-blocking asyncio memory consolidation + PII scrubbing
│   │   └── session_factory.py          # DatabaseSessionService / VertexAiSessionService / Memory Bank
│   ├── observability/
│   │   ├── logging.py                  # Structured JSON logging + Intent vs. Outcome helpers
│   │   ├── pii_redactor.py             # Regex + optional Google Cloud DLP scrubber
│   │   └── tracing.py                  # OpenTelemetry + Cloud Trace span instrumentation
│   ├── plugins/
│   │   ├── observability_plugin.py     # ADK BasePlugin: Intent vs. Outcome + async memory hook
│   │   └── security_policy.py          # ADK BasePlugin: prompt guardrails, allow-list, Model Armor
│   ├── security/secrets.py             # Secret Manager provider with TTL caching
│   └── tools/incident_tools.py         # 5 descriptive tools + guided errors + HITL confirmation gates
├── deployment/terraform/               # Modular GCP IaC (APIs, IAM, GCS, AR, Secret Manager, BQ)
├── eval/run_vertex_eval.py             # Vertex AI GenAI Evaluation SDK v2 CI gate
└── tests/
    ├── eval/
    │   ├── eval_config.json
    │   └── evalsets/pulseops_golden.evalset.json
    └── unit/
        ├── test_core_agentops.py
        └── test_tools_and_schemas.py
```
