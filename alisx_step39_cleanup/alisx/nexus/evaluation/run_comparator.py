from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def compare_with_previous(reports_dir: str | Path, current: dict[str, Any]) -> dict[str, Any]:
    reports_dir = Path(reports_dir)
    candidates = [
        reports_dir / "EVALUATION_DASHBOARD_PREVIOUS.json",
        reports_dir / "previous" / "EVALUATION_DASHBOARD.json",
        reports_dir / "EVALUATION_DASHBOARD_LAST.json",
    ]
    previous = None
    previous_path = None
    for path in candidates:
        if path.exists():
            try:
                previous = json.loads(path.read_text(encoding="utf-8"))
                previous_path = str(path)
                break
            except Exception:
                continue
    if not previous:
        return {"available": False, "reason": "no previous dashboard found"}

    keys = [
        ("health_score",),
        ("coverage", "endpoint_coverage_percent"),
        ("coverage", "workflow_coverage_percent"),
        ("findings", "confirmed_findings"),
        ("findings", "rejected_findings"),
        ("role_object", "role_coverage_percent"),
        ("role_object", "object_coverage_percent"),
        ("mutation_replay_proof", "mutation_success_rate_percent"),
        ("mutation_replay_proof", "replay_stability_percent"),
        ("mutation_replay_proof", "proof_completeness_percent"),
    ]
    deltas: dict[str, Any] = {}
    for path in keys:
        label = ".".join(path)
        now = _get(current, path)
        old = _get(previous, path)
        if isinstance(now, (int, float)) and isinstance(old, (int, float)):
            deltas[label] = round(float(now) - float(old), 2)
    return {"available": True, "previous_path": previous_path, "deltas": deltas}


def _get(data: dict[str, Any], path: tuple[str, ...]) -> Any:
    cur: Any = data
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur
