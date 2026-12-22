"""Active PII and secret redaction for logging and memory pipelines.

Scrubs sensitive data (emails, phone numbers, SSNs, payment cards, API keys,
and Bearer tokens) deterministically before writing to structured logs or
long-term memory stores. Optionally layers Google Cloud Sensitive Data
Protection (Cloud DLP) de-identification when enabled in GCP environments.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_DEFAULT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "REDACTED_EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "REDACTED_SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "REDACTED_CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    ),
    (
        "REDACTED_PHONE",
        re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
        ),
    ),
    (
        "REDACTED_API_KEY",
        re.compile(
            r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,})\b"
        ),
    ),
    (
        "REDACTED_BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    ),
)

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "secret",
    "api_key",
    "apikey",
    "token",
    "authorization",
    "ssn",
    "credit_card",
)


@dataclass(frozen=True)
class RedactionReport:
    """Summary of PII scrubbing applied to a text payload."""

    redacted_text: str
    redaction_count: int
    categories_matched: tuple[str, ...]
    used_cloud_dlp: bool = False


class PiiRedactor:
    """Redacts PII and secrets from text and nested JSON-serializable structures."""

    def __init__(
        self,
        *,
        project_id: str = "",
        enable_cloud_dlp: bool = False,
    ) -> None:
        self._project_id = project_id
        self._enable_cloud_dlp = enable_cloud_dlp
        self._dlp_client: Any = None

    def redact_text_with_report(self, text: str) -> RedactionReport:
        """Scrubs PII from `text` and returns both scrubbed text and match metadata."""
        if not text:
            return RedactionReport(
                redacted_text=text,
                redaction_count=0,
                categories_matched=(),
                used_cloud_dlp=False,
            )

        scrubbed = text
        total_hits = 0
        categories: list[str] = []

        for label, pattern in _DEFAULT_PATTERNS:
            scrubbed, hits = pattern.subn(f"[{label}]", scrubbed)
            if hits > 0:
                total_hits += hits
                categories.append(label)

        used_dlp = False
        if self._enable_cloud_dlp and self._project_id:
            dlp_result = self._redact_with_cloud_dlp(scrubbed)
            if dlp_result is not None:
                if dlp_result != scrubbed:
                    total_hits += 1
                    categories.append("CLOUD_DLP_DEIDENTIFIED")
                scrubbed = dlp_result
                used_dlp = True

        return RedactionReport(
            redacted_text=scrubbed,
            redaction_count=total_hits,
            categories_matched=tuple(categories),
            used_cloud_dlp=used_dlp,
        )

    def redact_text(self, text: str) -> str:
        """Scrubs PII and credentials from a string."""
        return self.redact_text_with_report(text).redacted_text

    def redact_structure(self, payload: Any) -> Any:
        """Recursively scrubs strings and sensitive keys in dicts, lists, and tuples."""
        if isinstance(payload, str):
            return self.redact_text(payload)
        if isinstance(payload, dict):
            cleaned: dict[str, Any] = {}
            for key, value in payload.items():
                key_str = str(key)
                if any(frag in key_str.lower() for frag in _SENSITIVE_KEY_FRAGMENTS):
                    cleaned[key_str] = "[REDACTED_CREDENTIAL_FIELD]"
                else:
                    cleaned[key_str] = self.redact_structure(value)
            return cleaned
        if isinstance(payload, list):
            return [self.redact_structure(item) for item in payload]
        if isinstance(payload, tuple):
            return tuple(self.redact_structure(item) for item in payload)
        return payload

    def _redact_with_cloud_dlp(self, text: str) -> str | None:
        """Applies Google Cloud Sensitive Data Protection (DLP) de-identification."""
        try:
            from google.cloud import dlp_v2
        except ImportError:
            return None

        if self._dlp_client is None:
            self._dlp_client = dlp_v2.DlpServiceClient()

        parent = f"projects/{self._project_id}/locations/global"
        inspect_config = {
            "info_types": [
                {"name": "EMAIL_ADDRESS"},
                {"name": "PHONE_NUMBER"},
                {"name": "US_SOCIAL_SECURITY_NUMBER"},
                {"name": "CREDIT_CARD_NUMBER"},
                {"name": "PERSON_NAME"},
            ]
        }
        deidentify_config = {
            "info_type_transformations": {
                "transformations": [
                    {
                        "primitive_transformation": {
                            "replace_with_info_type_config": {}
                        }
                    }
                ]
            }
        }
        try:
            response = self._dlp_client.deidentify_content(
                request={
                    "parent": parent,
                    "deidentify_config": deidentify_config,
                    "inspect_config": inspect_config,
                    "item": {"value": text},
                }
            )
            return str(response.item.value)
        except Exception:
            # Regex redaction has already run; fail safely without exposing raw text.
            return None
