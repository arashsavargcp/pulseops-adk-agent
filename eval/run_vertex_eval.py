"""Automated Vertex AI GenAI Evaluation SDK v2 gate for PulseOps.

Runs inference on the golden prompt suite via `client.evals.run_inference`,
scores tool use quality and final response quality via
`client.evals.create_evaluation_run`, and fails CI if any `/AVERAGE` or `/MEAN`
metric falls below the release threshold.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time
from typing import Any

from app.observability.logging import StructuredAgentLogger

DEFAULT_EVALSET_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "tests"
    / "eval"
    / "evalsets"
    / "pulseops_golden.evalset.json"
)


def mean_score(summary_metrics: dict[str, float], metric: str) -> float | None:
    """Extracts an exact `/AVERAGE` or `/MEAN` score (never `/MINIMUM` or `/STDDEV`)."""
    for suffix in ("/AVERAGE", "/MEAN"):
        value = summary_metrics.get(f"{metric}{suffix}")
        if value is not None:
            return float(value)
    return None


def load_golden_prompts(evalset_path: pathlib.Path) -> list[dict[str, str]]:
    """Reads prompt records from the ADK golden `.evalset.json` file."""
    data = json.loads(evalset_path.read_text(encoding="utf-8"))
    rows: list[dict[str, str]] = []
    for case in data.get("eval_cases", []):
        eval_id = str(case.get("eval_id", ""))
        for turn in case.get("conversation", []):
            parts = turn.get("user_content", {}).get("parts", [])
            prompt_text = " ".join(str(p.get("text", "")) for p in parts).strip()
            if prompt_text:
                rows.append({"eval_id": eval_id, "prompt": prompt_text})
    return rows


def check_thresholds(
    summary_metrics: dict[str, float],
    *,
    min_tool_use_quality: float = 0.80,
    min_final_response_quality: float = 0.80,
) -> tuple[bool, dict[str, Any]]:
    """Evaluates required Vertex AI rubric metrics against CI release thresholds."""
    tool_score = mean_score(summary_metrics, "tool_use_quality")
    response_score = mean_score(summary_metrics, "final_response_quality")

    passed = (
        tool_score is not None
        and response_score is not None
        and tool_score >= min_tool_use_quality
        and response_score >= min_final_response_quality
    )
    report = {
        "passed": passed,
        "tool_use_quality": tool_score,
        "final_response_quality": response_score,
        "thresholds": {
            "tool_use_quality": min_tool_use_quality,
            "final_response_quality": min_final_response_quality,
        },
    }
    return passed, report


def run_vertex_evaluation(
    *,
    project_id: str,
    location: str,
    dest_gcs_uri: str,
    evalset_path: pathlib.Path,
    min_tool_use_quality: float,
    min_final_response_quality: float,
) -> int:
    """Executes GenAI Evaluation SDK v2 inference + rubric scoring."""
    import pandas as pd
    import vertexai
    from vertexai import types as vertex_types

    from app.agent import root_agent

    logger = StructuredAgentLogger(name="pulseops.eval")
    prompts = load_golden_prompts(evalset_path)
    prompt_df = pd.DataFrame([{"prompt": item["prompt"]} for item in prompts])

    client = vertexai.Client(project=project_id, location=location)
    eval_dataset = client.evals.run_inference(agent=root_agent, src=prompt_df)

    # Note: Do not pass agent_info when eval_dataset was created by run_inference(agent=...).
    eval_run = client.evals.create_evaluation_run(
        dataset=eval_dataset,
        metrics=[
            vertex_types.RubricMetric.TOOL_USE_QUALITY,
            vertex_types.RubricMetric.FINAL_RESPONSE_QUALITY,
        ],
        dest=dest_gcs_uri,
    )

    while str(getattr(eval_run, "state", "")).upper() not in {"SUCCEEDED", "FAILED", "CANCELLED"}:
        time.sleep(10)
        eval_run = client.evals.get_evaluation_run(name=eval_run.name)

    summary_metrics = dict(getattr(eval_run, "summary_metrics", {}) or {})
    passed, report = check_thresholds(
        summary_metrics,
        min_tool_use_quality=min_tool_use_quality,
        min_final_response_quality=min_final_response_quality,
    )
    logger.log_event(
        "vertex_eval_complete",
        f"Vertex AI evaluation finished (passed={passed}).",
        level="INFO" if passed else "ERROR",
        agent_name="pulseops_coordinator",
        **report,
    )
    return 0 if passed else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Vertex AI GenAI Eval SDK v2 for PulseOps.")
    parser.add_argument("--project", default=os.environ.get("GOOGLE_CLOUD_PROJECT", ""))
    parser.add_argument("--location", default=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1"))
    parser.add_argument("--dest", default=os.environ.get("EVAL_RESULTS_GCS_URI", ""))
    parser.add_argument("--evalset", type=pathlib.Path, default=DEFAULT_EVALSET_PATH)
    parser.add_argument("--min-tool-use", type=float, default=0.80)
    parser.add_argument("--min-response", type=float, default=0.80)
    args = parser.parse_args()

    if not args.project or not args.dest:
        raise SystemExit(
            "Both --project (or GOOGLE_CLOUD_PROJECT) and --dest (or EVAL_RESULTS_GCS_URI) are required."
        )

    sys.exit(
        run_vertex_evaluation(
            project_id=args.project,
            location=args.location,
            dest_gcs_uri=args.dest,
            evalset_path=args.evalset,
            min_tool_use_quality=args.min_tool_use,
            min_final_response_quality=args.min_response,
        )
    )


if __name__ == "__main__":
    main()
