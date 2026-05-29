from __future__ import annotations

"""Deprecated compatibility facade for UnifiedExecutor.

Canonical authority is alisx.executor.unified_executor. This nexus module is compat-only for old callers.
The old hands/executor modules remain intact, but canonical runs call one bounded execution owner. This prevents active_hands, brain_to_hands_router,
advanced_active_executors and task_runner from competing as separate execution
sources while preserving their implementation value.
"""

import json
import os
from pathlib import Path
from typing import Any

from alisx.executor.safety_gate import SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.nexus.role_policy import UNIFIED_EXECUTOR_COMPONENTS

TRUTHY = {"1", "true", "yes", "on"}


def _enabled(name: str, default: bool = True) -> bool:
    return os.getenv(name, "true" if default else "false").strip().lower() in TRUTHY


def _write_report(reports_dir: Path, payload: dict[str, Any]) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "UNIFIED_EXECUTOR.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = [
        "# ALIS X — UnifiedExecutor",
        "",
        "Single bounded execution owner for hands/router/runner components.",
        "",
        f"- components: **{len(payload.get('components', []))}**",
        f"- executed_components: **{len(payload.get('executed_components', []))}**",
        f"- status: **{payload.get('status')}**",
        "",
        "## Components",
    ]
    for name in payload.get("components", []):
        role = "executed" if name in payload.get("executed_components", []) else "adapter-only"
        lines.append(f"- `{name}` → {role}")
    lines += ["", "## Notes", "- Advanced active executors remain callable by task-level payload support checks; they are not a standalone golden-pipeline execution stage."]
    (reports_dir / "UNIFIED_EXECUTOR.md").write_text("\n".join(lines), encoding="utf-8")


def evaluate_unified_execution_request(request: dict[str, Any], *, engine: str = "unknown", scope_policy: ScopePolicy | None = None) -> dict[str, Any]:
    """Public preflight for engines: engine -> SafetyGate -> UnifiedExecutor.

    Engines should call this before handing a concrete request to the executor.
    The returned status is a final-contract compatible gate result; execution
    still only happens inside UnifiedExecutor.
    """
    decision = SafetyGate(scope_policy).evaluate(request, engine=engine)
    return decision.to_dict()


def run_unified_executor(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    attacker_cdp: str | None = None,
    victim_cdp: str | None = None,
    top: int = 300,
) -> dict[str, Any]:
    """Deprecated compat wrapper around the canonical executor entrypoint."""
    from alisx.executor.unified_executor import run_unified_executor as canonical_run

    return canonical_run(
        input_dir=str(input_dir),
        reports_dir=str(reports_dir),
        proofs_dir=str(proofs_dir),
        attacker_cdp=attacker_cdp,
        victim_cdp=victim_cdp,
        top=top,
    )
