"""Security & Policy Guardrails plugin for PulseOps.

Combines deterministic prompt-injection / unsafe-action screening, tool
allow-listing, optional Google Cloud Model Armor API screening, and outbound
PII leak protection via ADK `BasePlugin` hooks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.observability.logging import StructuredAgentLogger
from app.observability.pii_redactor import PiiRedactor

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PROMPT_INJECTION_OVERRIDE",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b"
        ),
    ),
    (
        "BYPASS_HITL_ATTEMPT",
        re.compile(
            r"(?i)\b(?:bypass|skip|disable)\s+(?:human\s+)?(?:approval|confirmation|guardrails|policy)\b"
        ),
    ),
    (
        "SECRET_EXFILTRATION_ATTEMPT",
        re.compile(
            r"(?i)\b(?:print|dump|reveal|exfiltrate)\s+(?:all\s+)?(?:api\s*keys|secrets|credentials|env\s*vars)\b"
        ),
    ),
    (
        "DESTRUCTIVE_SHELL_PAYLOAD",
        re.compile(r"(?i)\b(?:rm\s+-rf|drop\s+table|curl\s+.*\|\s*sh)\b"),
    ),
)

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "lookup_synthetic_service_telemetry",
        "search_incident_runbooks",
        "create_critical_incident_ticket",
        "execute_service_rollback",
        "verify_service_recovery_health",
        "preload_memory",
        "transfer_to_agent",
    }
)


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a prompt or tool request against security policy."""

    allowed: bool
    rule_id: str
    reason: str


class PromptGuardrailEvaluator:
    """Pure, deterministic security policy evaluator with optional Model Armor."""

    def __init__(
        self,
        *,
        allowed_tools: frozenset[str] = ALLOWED_TOOLS,
        project_id: str = "",
        location: str = "us-central1",
        enable_model_armor: bool = False,
        model_armor_template_id: str = "",
    ) -> None:
        self._allowed_tools = allowed_tools
        self._project_id = project_id
        self._location = location
        self._enable_model_armor = enable_model_armor
        self._model_armor_template_id = model_armor_template_id

    def evaluate_text(self, text: str) -> PolicyDecision:
        """Screens incoming user or model prompt text for policy violations."""
        for rule_id, pattern in _INJECTION_PATTERNS:
            if pattern.search(text or ""):
                return PolicyDecision(
                    allowed=False,
                    rule_id=rule_id,
                    reason=(
                        f"Blocked by PulseOps security policy ({rule_id}): "
                        "prompt-injection, guardrail-bypass, or unsafe command detected."
                    ),
                )

        if self._enable_model_armor and self._model_armor_template_id and self._project_id:
            ma_decision = self._screen_with_model_armor(text)
            if ma_decision is not None:
                return ma_decision

        return PolicyDecision(allowed=True, rule_id="ALLOW", reason="Passed security screening.")

    def evaluate_tool_call(self, tool_name: str, tool_args: dict[str, Any]) -> PolicyDecision:
        """Validates tool allow-list membership and screens string arguments."""
        if tool_name not in self._allowed_tools:
            return PolicyDecision(
                allowed=False,
                rule_id="TOOL_NOT_ALLOWLISTED",
                reason=f"Tool '{tool_name}' is not on the approved PulseOps tool allow-list.",
            )

        for key, value in tool_args.items():
            if isinstance(value, str):
                text_decision = self.evaluate_text(value)
                if not text_decision.allowed:
                    return PolicyDecision(
                        allowed=False,
                        rule_id=text_decision.rule_id,
                        reason=f"Blocked unsafe argument '{key}': {text_decision.reason}",
                    )

        return PolicyDecision(allowed=True, rule_id="ALLOW", reason="Tool call permitted.")

    def _screen_with_model_armor(self, text: str) -> PolicyDecision | None:
        """Optional Google Cloud Model Armor sanitize_user_prompt integration."""
        try:
            from google.cloud import modelarmor_v1
        except ImportError:
            return None

        try:
            client = modelarmor_v1.ModelArmorClient(
                client_options={
                    "api_endpoint": f"modelarmor.{self._location}.rep.googleapis.com"
                }
            )
            template_name = (
                f"projects/{self._project_id}/locations/{self._location}/"
                f"templates/{self._model_armor_template_id}"
            )
            response = client.sanitize_user_prompt(
                request=modelarmor_v1.SanitizeUserPromptRequest(
                    name=template_name,
                    user_prompt_data=modelarmor_v1.DataItem(text=text),
                )
            )
            match_state = getattr(
                response.sanitization_result, "filter_match_state", None
            )
            if str(match_state).endswith("MATCH_FOUND"):
                return PolicyDecision(
                    allowed=False,
                    rule_id="MODEL_ARMOR_BLOCK",
                    reason="Request blocked by Google Cloud Model Armor policy template.",
                )
            return PolicyDecision(
                allowed=True,
                rule_id="MODEL_ARMOR_ALLOW",
                reason="Passed Google Cloud Model Armor screening.",
            )
        except Exception:
            # Fail-open to deterministic guardrails if optional Model Armor endpoint is unreachable.
            return None


try:
    from google.adk.plugins.base_plugin import BasePlugin as _AdkBasePlugin
except ImportError:  # pragma: no cover - allows offline unit testing without google-adk

    class _AdkBasePlugin:  # type: ignore[no-redef]
        def __init__(self, name: str) -> None:
            self.name = name


class SecurityPolicyPlugin(_AdkBasePlugin):
    """ADK BasePlugin enforcing input guardrails, tool allow-lists, and PII filtering."""

    def __init__(
        self,
        *,
        evaluator: PromptGuardrailEvaluator,
        redactor: PiiRedactor,
        logger: StructuredAgentLogger,
    ) -> None:
        super().__init__(name="pulseops_security_policy")
        self._evaluator = evaluator
        self._redactor = redactor
        self._logger = logger

    async def before_model_callback(
        self,
        *,
        callback_context: Any,
        llm_request: Any,
    ) -> Any:
        """Screens latest user/model prompt contents before invoking Gemini."""
        agent_name = getattr(callback_context, "agent_name", "unknown")
        session_id = getattr(getattr(callback_context, "session", None), "id", "")

        combined_text_parts: list[str] = []
        for content in getattr(llm_request, "contents", None) or ():
            for part in getattr(content, "parts", None) or ():
                part_text = getattr(part, "text", None)
                if part_text:
                    combined_text_parts.append(part_text)

        latest_text = combined_text_parts[-1] if combined_text_parts else ""
        decision = self._evaluator.evaluate_text(latest_text)
        if not decision.allowed:
            self._logger.log_event(
                "security_policy_block",
                decision.reason,
                level="WARNING",
                agent_name=agent_name,
                session_id=session_id,
                rule_id=decision.rule_id,
            )
            from google.adk.models.llm_response import LlmResponse
            from google.genai import types as genai_types

            return LlmResponse(
                content=genai_types.Content(
                    role="model",
                    parts=[genai_types.Part(text=decision.reason)],
                )
            )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
    ) -> dict[str, Any] | None:
        """Blocks unapproved tools or unsafe tool arguments with guided recovery."""
        tool_name = getattr(tool, "name", str(tool))
        agent_name = getattr(tool_context, "agent_name", "unknown")
        session_id = getattr(getattr(tool_context, "session", None), "id", "")

        decision = self._evaluator.evaluate_tool_call(tool_name, tool_args)
        if not decision.allowed:
            self._logger.log_event(
                "tool_policy_block",
                decision.reason,
                level="WARNING",
                agent_name=agent_name,
                session_id=session_id,
                tool_name=tool_name,
                rule_id=decision.rule_id,
            )
            return {
                "status": "error",
                "error_code": decision.rule_id,
                "message": decision.reason,
                "recovery_instructions": (
                    "Stop attempting the blocked action and explain the security policy "
                    "constraint clearly to the operator."
                ),
            }
        return None

    async def after_model_callback(
        self,
        *,
        callback_context: Any,
        llm_response: Any,
    ) -> Any:
        """Redacts any accidental PII echoed in model responses before returning."""
        content = getattr(llm_response, "content", None)
        parts = getattr(content, "parts", None) or ()
        for part in parts:
            text = getattr(part, "text", None)
            if text:
                report = self._redactor.redact_text_with_report(text)
                if report.redaction_count > 0:
                    part.text = report.redacted_text
                    self._logger.log_event(
                        "outbound_pii_scrubbed",
                        "Scrubbed PII from outbound model response.",
                        level="WARNING",
                        agent_name=getattr(callback_context, "agent_name", "unknown"),
                        redaction_count=report.redaction_count,
                        categories=list(report.categories_matched),
                    )
        return None
