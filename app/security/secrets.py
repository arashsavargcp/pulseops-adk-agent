"""Secure secret retrieval backed by Google Cloud Secret Manager.

Never hardcodes API keys or credentials in source files. In production,
secrets are fetched from Google Cloud Secret Manager with in-memory TTL
caching; in local development, an explicit environment variable fallback
is supported when Secret Manager is disabled.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass

_SECRET_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,255}$")
_VERSION_PATTERN = re.compile(r"^(latest|[0-9]+)$")


class SecretAccessError(RuntimeError):
    """Raised when a required secret cannot be safely resolved."""


@dataclass
class _CachedSecret:
    value: str
    expires_at: float


class SecretManagerProvider:
    """Resolves credentials securely from Google Cloud Secret Manager."""

    def __init__(
        self,
        project_id: str,
        *,
        use_secret_manager: bool = True,
        cache_ttl_seconds: int = 300,
    ) -> None:
        self._project_id = project_id
        self._use_secret_manager = use_secret_manager
        self._cache_ttl_seconds = max(1, cache_ttl_seconds)
        self._cache: dict[str, _CachedSecret] = {}

    def get_secret(
        self,
        secret_id: str,
        *,
        version: str = "latest",
        env_fallback: str | None = None,
        required: bool = False,
    ) -> str | None:
        """Retrieves a secret value from Secret Manager or an env var fallback.

        Args:
            secret_id: Secret Manager secret name (alphanumeric, `_`, or `-`).
            version: Secret version number or `"latest"`.
            env_fallback: Optional environment variable name allowed only when
                Secret Manager is disabled (e.g., local synthetic development).
            required: When True, raises SecretAccessError if unresolved.

        Returns:
            The resolved secret string, or None when optional and unavailable.
        """
        if not _SECRET_ID_PATTERN.fullmatch(secret_id):
            raise ValueError(f"Invalid Secret Manager secret_id: {secret_id!r}")
        if not _VERSION_PATTERN.fullmatch(version):
            raise ValueError(f"Invalid Secret Manager version: {version!r}")

        cache_key = f"{secret_id}:{version}"
        now = time.monotonic()
        cached = self._cache.get(cache_key)
        if cached is not None and cached.expires_at > now:
            return cached.value

        resolved: str | None = None
        if self._use_secret_manager:
            resolved = self._fetch_from_gcp_secret_manager(secret_id, version)
        elif env_fallback:
            env_val = os.environ.get(env_fallback, "").strip()
            resolved = env_val or None

        if resolved is None:
            if required:
                raise SecretAccessError(
                    f"Required secret '{secret_id}' could not be resolved. "
                    "Configure Google Cloud Secret Manager (PULSEOPS_ENABLE_SECRET_MANAGER=true) "
                    f"or export {env_fallback or 'the required env var'} for local development."
                )
            return None

        self._cache[cache_key] = _CachedSecret(
            value=resolved,
            expires_at=now + self._cache_ttl_seconds,
        )
        return resolved

    def _fetch_from_gcp_secret_manager(self, secret_id: str, version: str) -> str:
        """Fetches the secret payload via google-cloud-secret-manager."""
        try:
            from google.cloud import secretmanager
        except ImportError as exc:
            raise SecretAccessError(
                "google-cloud-secret-manager is required when "
                "PULSEOPS_ENABLE_SECRET_MANAGER=true."
            ) from exc

        client = secretmanager.SecretManagerServiceClient()
        resource_name = (
            f"projects/{self._project_id}/secrets/{secret_id}/versions/{version}"
        )
        try:
            response = client.access_secret_version(request={"name": resource_name})
            return response.payload.data.decode("utf-8").strip()
        except Exception as exc:
            raise SecretAccessError(
                f"Failed to access Secret Manager resource '{resource_name}': {type(exc).__name__}"
            ) from exc
