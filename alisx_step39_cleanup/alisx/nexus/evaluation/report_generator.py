from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .metrics_model import EvaluationDashboard


def write_dashboard(dashboard: EvaluationDashboard, reports_dir: str | Path) -> None:
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    data = dashboard.to_dict()
    (reports_dir / "EVALUATION_DASHBOARD.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    (reports_dir / "EVALUATION_DASHBOARD.md").write_text(markdown(data), encoding="utf-8")


def markdown(data: dict[str, Any]) -> str:
    lines = [
        "# ALISX Evaluation Dashboard",
        "",
        f"Health score: **{data.get('health_score')} / 100**",
        f"Health grade: **{data.get('health_grade')}**",
        "",
        "## Coverage",
    ]
    for k, v in (data.get("coverage") or {}).items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Findings"]
    for k, v in (data.get("findings") or {}).items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Role / Object Coverage"]
    for k, v in (data.get("role_object") or {}).items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Mutation / Replay / Proof"]
    for k, v in (data.get("mutation_replay_proof") or {}).items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Bottlenecks"]
    bottlenecks = data.get("bottlenecks") or []
    lines += [f"- {x}" for x in bottlenecks] if bottlenecks else ["- none detected"]
    lines += ["", "## Recommendations"]
    lines += [f"- {x}" for x in (data.get("recommendations") or [])]
    comparison = data.get("comparison") or {}
    lines += ["", "## Run Comparison"]
    if comparison.get("available"):
        lines.append(f"Previous: `{comparison.get('previous_path')}`")
        for k, v in (comparison.get("deltas") or {}).items():
            lines.append(f"- `{k}` delta: {v}")
    else:
        lines.append(f"- {comparison.get('reason', 'no previous run')}")
    lines += ["", "## Source Reports"]
    lines += [f"- `{x}`" for x in data.get("source_reports", [])]
    return "\n".join(lines) + "\n"
