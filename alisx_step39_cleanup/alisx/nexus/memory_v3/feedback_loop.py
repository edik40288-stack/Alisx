from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .adaptive_budget_model import build_adaptive_budget_model
from .endpoint_noise_model import build_endpoint_noise_model
from .mutation_success_model import build_mutation_success_model
from .role_mismatch_model import build_role_mismatch_model


def build_feedback_loop_v2(
    *,
    working_mutations: list[dict[str, Any]],
    rejected_findings: list[dict[str, Any]],
    confirmed_findings: list[dict[str, Any]],
    reports: dict[str, Any],
) -> dict[str, Any]:
    success = build_mutation_success_model(
        working_mutations,
        confirmed_findings,
        replay_report=reports.get("replay") or {},
        executor_report=reports.get("executor") or {},
    )
    noise = build_endpoint_noise_model(
        rejected_findings,
        replay_report=reports.get("replay") or {},
        differential_report=reports.get("differential") or {},
    )
    role_mismatch = build_role_mismatch_model(
        reports.get("state_violation") or {},
        reports.get("workflow") or {},
        reports.get("identity") or {},
    )
    adaptive = build_adaptive_budget_model(success, noise, role_mismatch)
    return {
        "layer": "learning_loop_v2",
        "models": {
            "mutation_success": success,
            "endpoint_noise": noise,
            "role_mismatch": role_mismatch,
        },
        "adaptive_budget": adaptive,
        "consumers": ["prioritization_engine", "mutation_engine", "differential_engine", "replay_harness"],
        "ownership_rule": "Memory V3 owns learning feedback. Other layers consume directives; they must not rebuild target memory.",
    }


def directive_map(feedback: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    adaptive = feedback.get("adaptive_budget") or feedback
    for row in adaptive.get("directives", []) or []:
        if isinstance(row, dict) and row.get("endpoint_key"):
            out[str(row["endpoint_key"])] = row
    return out


def write_feedback(feedback: dict[str, Any], reports_dir: str | Path) -> None:
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "MEMORY_FEEDBACK.json").write_text(json.dumps(feedback, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    adaptive = feedback.get("adaptive_budget") or {}
    lines = [
        "# ALIS X — Learning Loop V2 Feedback",
        "",
        "Canonical next-run feedback produced by Memory V3.",
        "",
        f"- directives: **{adaptive.get('directive_count', 0)}**",
        "- consumers: prioritization_engine, mutation_engine, differential_engine, replay_harness",
        "",
        "## Top directives",
    ]
    for row in (adaptive.get("directives") or [])[:80]:
        lines.append(f"- `{row.get('endpoint_key')}` priority_delta={row.get('priority_delta')} noise_delta={row.get('noise_score_delta')} budget×{row.get('mutation_budget_multiplier')} replay={row.get('replay_count')} → {', '.join(row.get('reasons') or [])}")
    lines += ["", "## Ownership rule", "- Memory V3 owns learning feedback; other layers consume this report instead of rebuilding memory."]
    (reports_dir / "MEMORY_FEEDBACK.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
