"""PulseOps multi-agent ADK orchestration, compaction, caching, and plugin wiring.

Architecture:
- Coordinator (`root_agent`, Gemini Flash) orchestrating:
  1. `incident_analysis_pipeline` (`SequentialAgent`):
     - `triage_agent` (Gemini Flash) -> `triage_findings`
     - `runbook_research_agent` (Gemini Flash) -> `runbook_evidence`
     - `remediation_planner_agent` (Gemini Pro — strategic reasoning routing) -> `remediation_plan`
     - `self_eval_critic_agent` (Gemini Flash, `output_schema=SafetyEvaluationVerdict`) -> `safety_evaluation`
  2. `remediation_execution_agent` (Gemini Flash) -> HITL-gated ticket & rollback execution
- ADK `App(name="app", ...)` with:
  - `EventsCompactionConfig` + `LlmEventSummarizer` (history compaction)
  - `ContextCacheConfig` (context caching)
  - `SecurityPolicyPlugin` (guardrails + optional Model Armor + outbound PII scrub)
  - `ObservabilityPlugin` (Intent vs. Outcome JSON logs + OTel spans + async memory)
"""

from __future__ import annotations

from typing import Any

from google.adk.agents import Agent, SequentialAgent
from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps import App, EventsCompactionConfig
from google.adk.apps.llm_event_summarizer import LlmEventSummarizer
from google.adk.models import Gemini
from google.adk.tools.preload_memory_tool import PreloadMemoryTool
from google.genai import types as genai_types

from app.config import PulseOpsConfig, load_config
from app.data.synthetic_store import SyntheticOpsStore
from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.observability.logging import StructuredAgentLogger
from app.observability.pii_redactor import PiiRedactor
from app.observability.tracing import configure_tracing
from app.plugins.observability_plugin import ObservabilityPlugin
from app.plugins.security_policy import PromptGuardrailEvaluator, SecurityPolicyPlugin
from app.prompts import (
    COORDINATOR_CONSTITUTION,
    EXECUTION_AGENT_INSTRUCTION,
    REMEDIATION_PLANNER_INSTRUCTION,
    RUNBOOK_RESEARCH_INSTRUCTION,
    SELF_EVAL_CRITIC_INSTRUCTION,
    TRIAGE_AGENT_INSTRUCTION,
)
from app.schemas import SafetyEvaluationVerdict
from app.security.secrets import SecretManagerProvider
from app.tools.incident_tools import (
    configure_tool_dependencies,
    create_critical_ticket_tool,
    execute_rollback_tool,
    lookup_telemetry_tool,
    search_runbooks_tool,
    verify_recovery_tool,
)


def build_pulseops_app(config: PulseOpsConfig | None = None) -> tuple[App, Agent]:
    """Constructs the complete PulseOps ADK App and root Coordinator agent."""
    cfg = config or load_config()

    configure_tracing(
        service_name="pulseops-adk-agent",
        project_id=cfg.project_id,
    )

    redactor = PiiRedactor(
        project_id=cfg.project_id,
        enable_cloud_dlp=cfg.enable_cloud_dlp,
    )
    logger = StructuredAgentLogger(
        name="pulseops",
        redactor=redactor,
        level=cfg.log_level,
    )
    store = SyntheticOpsStore()
    secrets = SecretManagerProvider(
        project_id=cfg.project_id,
        use_secret_manager=cfg.enable_secret_manager,
    )
    configure_tool_dependencies(store=store, redactor=redactor, secrets=secrets)

    memory_consolidator = AsyncMemoryConsolidator(
        store=store,
        redactor=redactor,
        logger=logger,
    )

    # Stage 1 (Fast model): Telemetry triage
    triage_agent = Agent(
        name="triage_agent",
        model=cfg.models.fast_model,
        description="Fetches live synthetic service telemetry and identifies SLO breaches.",
        instruction=TRIAGE_AGENT_INSTRUCTION,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.models.triage_temperature,
        ),
        tools=[lookup_telemetry_tool],
        output_key="triage_findings",
    )

    # Stage 2 (Fast model): Runbook hybrid search + long-term memory recall
    research_tools: list[Any] = [search_runbooks_tool, PreloadMemoryTool()]
    if cfg.vertex_search_datastore_id:
        from google.adk.tools import VertexAiSearchTool

        research_tools.append(
            VertexAiSearchTool(data_store_id=cfg.vertex_search_datastore_id)
        )

    runbook_research_agent = Agent(
        name="runbook_research_agent",
        model=cfg.models.fast_model,
        description="Retrieves SRE runbooks and prior consolidated incident memories.",
        instruction=RUNBOOK_RESEARCH_INSTRUCTION,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.models.triage_temperature,
        ),
        tools=research_tools,
        output_key="runbook_evidence",
    )

    # Stage 3 (Reasoning Pro model): Deep root-cause synthesis & remediation plan
    remediation_planner_agent = Agent(
        name="remediation_planner_agent",
        model=cfg.models.reasoning_model,
        description="Synthesizes root cause hypotheses and step-by-step remediation plans.",
        instruction=REMEDIATION_PLANNER_INSTRUCTION,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.models.planning_temperature,
        ),
        output_key="remediation_plan",
    )

    # Stage 4 (Fast model + strict Pydantic output_schema): Self-eval safety critic
    self_eval_critic_agent = Agent(
        name="self_eval_critic_agent",
        model=cfg.models.fast_model,
        description="Audits draft remediation plans for grounding, safety, HITL, and PII leaks.",
        instruction=SELF_EVAL_CRITIC_INSTRUCTION,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.models.critic_temperature,
        ),
        output_schema=SafetyEvaluationVerdict,
        output_key="safety_evaluation",
    )

    # Deterministic SequentialAgent pipeline for incident analysis
    incident_analysis_pipeline = SequentialAgent(
        name="incident_analysis_pipeline",
        description=(
            "Runs structured 4-stage incident triage: telemetry lookup -> runbook search "
            "-> Pro root-cause planning -> automated safety & grounding self-evaluation."
        ),
        sub_agents=[
            triage_agent,
            runbook_research_agent,
            remediation_planner_agent,
            self_eval_critic_agent,
        ],
    )

    # Specialist execution agent with Human-in-the-Loop confirmation tools
    remediation_execution_agent = Agent(
        name="remediation_execution_agent",
        model=cfg.models.fast_model,
        description=(
            "Executes human-confirmed incident tickets, service rollbacks, and post-change "
            "SLO recovery health probes."
        ),
        instruction=EXECUTION_AGENT_INSTRUCTION,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.models.triage_temperature,
        ),
        tools=[
            create_critical_ticket_tool,
            execute_rollback_tool,
            verify_recovery_tool,
        ],
    )

    # Root Coordinator agent
    coordinator = Agent(
        name="pulseops_coordinator",
        model=cfg.models.fast_model,
        description="Top-level SRE incident triage and remediation coordinator.",
        instruction=COORDINATOR_CONSTITUTION,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.models.triage_temperature,
        ),
        sub_agents=[incident_analysis_pipeline, remediation_execution_agent],
    )

    policy_evaluator = PromptGuardrailEvaluator(
        project_id=cfg.project_id,
        location=cfg.location,
        enable_model_armor=cfg.enable_model_armor,
        model_armor_template_id=cfg.model_armor_template_id,
    )

    plugins = [
        SecurityPolicyPlugin(
            evaluator=policy_evaluator,
            redactor=redactor,
            logger=logger,
        ),
        ObservabilityPlugin(
            logger=logger,
            memory_consolidator=memory_consolidator,
        ),
    ]

    # App name MUST match the agent directory name ("app") for ADK eval & agents-cli.
    adk_app = App(
        name=cfg.app_name,
        root_agent=coordinator,
        plugins=plugins,
        events_compaction_config=EventsCompactionConfig(
            compaction_interval=cfg.context.compaction_interval,
            overlap_size=cfg.context.overlap_size,
            summarizer=LlmEventSummarizer(llm=Gemini(model=cfg.models.fast_model)),
        ),
        context_cache_config=ContextCacheConfig(
            min_tokens=cfg.context.cache_min_tokens,
            ttl_seconds=cfg.context.cache_ttl_seconds,
            cache_intervals=cfg.context.cache_intervals,
        ),
    )
    return adk_app, coordinator


app, root_agent = build_pulseops_app()
