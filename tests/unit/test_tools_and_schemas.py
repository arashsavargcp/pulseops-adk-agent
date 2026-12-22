"""Unit tests for Pydantic schemas, ADK tools, guided error recovery, and HITL gates.

Runs in full inside CI (`uv run pytest tests/unit -v`) where `pydantic` and
`google-adk` are installed; cleanly skips in minimal stdlib-only environments.
"""

from __future__ import annotations

import pathlib
import tempfile
import unittest
from types import SimpleNamespace

try:
    import pydantic  # noqa: F401
    import google.adk  # noqa: F401

    _HAS_ADK_DEPS = True
except ImportError:
    _HAS_ADK_DEPS = False


@unittest.skipUnless(_HAS_ADK_DEPS, "Requires pydantic and google-adk (installed via uv sync).")
class IncidentToolsAndSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        from app.data.synthetic_store import SyntheticOpsStore
        from app.observability.pii_redactor import PiiRedactor
        from app.security.secrets import SecretManagerProvider
        from app.tools.incident_tools import configure_tool_dependencies

        self._tmp = tempfile.TemporaryDirectory()
        self.store = SyntheticOpsStore(pathlib.Path(self._tmp.name) / "tools.db")
        configure_tool_dependencies(
            store=self.store,
            redactor=PiiRedactor(),
            secrets=SecretManagerProvider("demo-proj", use_secret_manager=False),
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_export_json_schemas(self) -> None:
        from app.schemas import export_tool_json_schemas

        schemas = export_tool_json_schemas()
        self.assertIn("TelemetryLookupInput", schemas)
        self.assertIn("SafetyEvaluationVerdict", schemas)
        self.assertEqual(schemas["TelemetryLookupInput"]["additionalProperties"], False)

    def test_guided_error_on_unknown_service(self) -> None:
        from app.tools.incident_tools import lookup_synthetic_service_telemetry

        result = lookup_synthetic_service_telemetry("unknown-svc-99", "prod")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "SERVICE_NOT_FOUND")
        self.assertIn("checkout-api", result["valid_options"])
        self.assertTrue(result["recovery_instructions"])

    def test_hitl_confirmation_predicate(self) -> None:
        from app.tools.incident_tools import requires_rollback_approval

        self.assertTrue(
            requires_rollback_approval("checkout-api", "v2.14.2", "prod")
        )
        self.assertTrue(
            requires_rollback_approval("checkout-api", "v2.14.2", "staging")
        )
        self.assertFalse(
            requires_rollback_approval("checkout-api", "v2.14.2", "dev")
        )

    def test_create_ticket_and_rollback_end_to_end(self) -> None:
        from app.tools.incident_tools import (
            create_critical_incident_ticket,
            execute_service_rollback,
            verify_service_recovery_health,
        )

        fake_ctx = SimpleNamespace(state={})
        ticket = create_critical_incident_ticket(
            service_name="checkout-api",
            severity="P1",
            summary="Checkout 5xx reported by jane.doe@example.com",
            suspected_root_cause="Release v2.14.3 exhausted connection pools.",
            assigned_team="commerce-core-sre",
            tool_context=fake_ctx,  # type: ignore[arg-type]
        )
        self.assertEqual(ticket["status"], "success")
        self.assertNotIn("jane.doe@example.com", ticket["redacted_summary"])
        self.assertIn("[REDACTED_EMAIL]", ticket["redacted_summary"])

        rb = execute_service_rollback(
            service_name="checkout-api",
            target_version="v2.14.2",
            environment="prod",
            justification="Human-approved rollback per RB-CHK-001.",
            tool_context=fake_ctx,  # type: ignore[arg-type]
        )
        self.assertEqual(rb["status"], "success")
        self.assertEqual(rb["active_version"], "v2.14.2")

        health = verify_service_recovery_health("checkout-api", "prod")
        self.assertEqual(health["status"], "success")
        self.assertTrue(health["slo_recovered"])


if __name__ == "__main__":
    unittest.main()
