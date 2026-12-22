"""Deploy PulseOps ADK Agent to Vertex AI Agent Runtime (Agent Engine).

Usage:
    uv run -m app.app_utils.deploy \
        --project "$GOOGLE_CLOUD_PROJECT" \
        --region us-central1 \
        --staging-bucket "gs://${GOOGLE_CLOUD_PROJECT}-pulseops-staging" \
        --agent-identity

Reuses an existing ReasoningEngine resource when `AGENT_ENGINE_RESOURCE_NAME`
belongs to the active GCP project, updating it in place rather than creating
orphan engines.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib

import vertexai
from vertexai import types as vertex_types
from vertexai.agent_engines import AdkApp

from app.agent import root_agent
from app.observability.logging import StructuredAgentLogger

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEPLOY_REQUIREMENTS = [
    "google-adk>=1.14.0",
    "google-cloud-aiplatform[agent_engines,adk]>=1.112.0",
    "google-cloud-dlp>=3.25.0",
    "google-cloud-logging>=3.11.0",
    "google-cloud-secret-manager>=2.21.0",
    "opentelemetry-api>=1.27.0",
    "opentelemetry-exporter-gcp-trace>=1.7.0",
    "opentelemetry-sdk>=1.27.0",
    "pydantic>=2.9.0",
    "sqlalchemy>=2.0.36",
    "aiosqlite>=0.20.0",
    "cloudpickle>=3.0.0",
]


def deploy_agent_runtime(
    *,
    project_id: str,
    region: str,
    staging_bucket: str,
    display_name: str = "pulseops-adk-agent",
    service_account: str = "",
    enable_agent_identity: bool = False,
) -> str:
    """Creates or updates the PulseOps ReasoningEngine on Vertex AI Agent Runtime."""
    logger = StructuredAgentLogger(name="pulseops.deploy")

    http_options = (
        vertex_types.HttpOptions(api_version="v1beta1")
        if enable_agent_identity
        else None
    )
    client = vertexai.Client(
        project=project_id,
        location=region,
        http_options=http_options,
    )
    adk_app = AdkApp(agent=root_agent, enable_tracing=True)

    deploy_config: dict[str, object] = {
        "display_name": display_name,
        "staging_bucket": staging_bucket.rstrip("/"),
        "requirements": DEPLOY_REQUIREMENTS,
        "extra_packages": ["app"],
        "env_vars": {
            "GOOGLE_GENAI_USE_VERTEXAI": "TRUE",
            "PULSEOPS_SESSION_BACKEND": "vertex_ai",
            "PULSEOPS_MEMORY_BACKEND": "vertex_memory_bank",
            "PULSEOPS_ENABLE_SECRET_MANAGER": "true",
            "OTEL_SDK_DISABLED": "false",
            "OTEL_TRACES_EXPORTER": "google_cloud_trace",
            "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "NO_CONTENT",
        },
    }
    if service_account:
        deploy_config["service_account"] = service_account
    if enable_agent_identity:
        deploy_config["identity_type"] = vertex_types.IdentityType.AGENT_IDENTITY

    # Extra packages must be resolved relative to the repository root.
    os.chdir(PROJECT_ROOT)

    project_number = os.environ.get("GOOGLE_CLOUD_PROJECT_NUMBER", "")
    existing = os.environ.get("AGENT_ENGINE_RESOURCE_NAME", "").strip()
    valid_prefixes = tuple(
        prefix
        for prefix in (
            f"projects/{project_id}/",
            f"projects/{project_number}/" if project_number else "",
        )
        if prefix
    )

    if existing and existing.startswith(valid_prefixes):
        logger.log_event(
            "agent_runtime_update_start",
            f"Updating existing Agent Runtime deployment '{existing}'.",
            agent_name="pulseops_coordinator",
            resource_name=existing,
        )
        remote_agent = client.agent_engines.update(
            name=existing,
            agent=adk_app,
            config=deploy_config,
        )
    else:
        logger.log_event(
            "agent_runtime_create_start",
            f"Creating new Agent Runtime deployment '{display_name}' in {region}.",
            agent_name="pulseops_coordinator",
            project_id=project_id,
            region=region,
        )
        remote_agent = client.agent_engines.create(
            agent=adk_app,
            config=deploy_config,
        )

    resource_name = str(remote_agent.api_resource.name)
    metadata_path = PROJECT_ROOT / "deployment_metadata.json"
    metadata_path.write_text(
        json.dumps(
            {
                "remote_agent_engine_id": resource_name,
                "project_id": project_id,
                "region": region,
                "display_name": display_name,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    logger.log_event(
        "agent_runtime_deploy_complete",
        f"Deployed PulseOps Agent Runtime resource: {resource_name}",
        agent_name="pulseops_coordinator",
        resource_name=resource_name,
    )
    return resource_name


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy PulseOps to Vertex AI Agent Runtime.")
    parser.add_argument("--project", default=os.environ.get("GOOGLE_CLOUD_PROJECT", ""), required=False)
    parser.add_argument("--region", default=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1"))
    parser.add_argument("--staging-bucket", default=os.environ.get("STAGING_BUCKET", ""))
    parser.add_argument("--display-name", default="pulseops-adk-agent")
    parser.add_argument("--service-account", default="")
    parser.add_argument("--agent-identity", action="store_true")
    args = parser.parse_args()

    if not args.project or not args.staging_bucket:
        raise SystemExit(
            "Both --project (or GOOGLE_CLOUD_PROJECT) and --staging-bucket (or STAGING_BUCKET) are required."
        )

    deploy_agent_runtime(
        project_id=args.project,
        region=args.region,
        staging_bucket=args.staging_bucket,
        display_name=args.display_name,
        service_account=args.service_account,
        enable_agent_identity=args.agent_identity,
    )


if __name__ == "__main__":
    main()
