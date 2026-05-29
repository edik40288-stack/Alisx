from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .forbidden_transition_planner import plan_forbidden_transitions
from .rule_library import default_state_rules
from .state_rule import StateViolationReport, empty_report
from .transition_validator import validate_transitions
from .violation_detector import build_state_facts


def run_state_violation_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 160) -> StateViolationReport:
    """Detect impossible business states from canonical ALISX layers.

    This engine is passive: it consumes workflow, object tracker, identity lab,
    mutation planner and guarded executor artifacts. It emits candidate business
    logic violations and forbidden-transition replay plans, then Proof Core v3
    remains the final confirmation gate.
    """
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    workflow = _load(reports_dir / "WORKFLOW_STATE_MACHINE.json")
    objects = _load(reports_dir / "OBJECT_TRACKER.json")
    identity = _load(reports_dir / "IDENTITY_LAB.json")
    mutation = _load(reports_dir / "MUTATION_ENGINE.json")
    execution = _load(reports_dir / "EXECUTION_RESULTS.json")
    if not any([workflow, objects, identity, mutation, execution]):
        report = empty_report(); _write(report, reports_dir); return report
    rules = default_state_rules()
    facts = build_state_facts(workflow, objects, identity, mutation, execution)
    findings = validate_transitions(rules, facts)[:max(top, 1)]
    plans = plan_forbidden_transitions(rules, facts, list(mutation.get("candidates") or []), list(execution.get("results") or []))[:max(top, 1)]
    report = StateViolationReport(
        generated_at=time.time(), layer="state_violation", rule_count=len(rules),
        plan_count=len(plans), finding_count=len(findings), rules=rules,
        forbidden_transition_plans=plans, findings=findings,
        data_sources={
            "workflow_actions": len(workflow.get("actions") or []),
            "objects": len(objects.get("objects") or []),
            "identity_profiles": len(identity.get("profiles") or []),
            "mutation_candidates": len(mutation.get("candidates") or []),
            "execution_results": len(execution.get("results") or []),
        },
        next_best_actions=_next_best_actions(findings, plans),
    )
    _write(report, reports_dir)
    return report


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _next_best_actions(findings, plans) -> list[str]:
    actions = [
        "Feed STATE_VIOLATIONS.json into Replay Harness and Proof Core v3; never confirm business-logic bugs without replay/proof.",
        "Use forbidden_transition_plans to focus Mutation Engine and Guarded Executor on high-value state boundaries.",
    ]
    if findings:
        actions.append("Prioritize findings with execution_ids and mutation_ids first: they have stronger experimental evidence.")
    if not findings and plans:
        actions.append("No confirmed impossible state yet; execute approved plans through Guarded Executor and repeat via Replay Harness.")
    if not plans:
        actions.append("Capture richer role/object lifecycle flows: unverified user, expired invite, guest export, billing-failed premium, deleted object read.")
    return list(dict.fromkeys(actions))[:8]


def _write(report: StateViolationReport, reports_dir: Path) -> None:
    data = report.to_dict()
    (reports_dir / "STATE_VIOLATIONS.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "STATE_VIOLATIONS.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# State Violation Engine", "",
        "Canonical impossible-state / business-logic detector. Passive only; Proof Core v3 remains the final confirmation gate.", "",
        f"- rules: **{data.get('rule_count', 0)}**",
        f"- forbidden transition plans: **{data.get('plan_count', 0)}**",
        f"- findings: **{data.get('finding_count', 0)}**", "",
        "## Findings",
    ]
    for f in (data.get("findings") or [])[:60]:
        lines.append(f"- **{f.get('severity_hint')}** `{f.get('finding_type')}` {f.get('title')} role={f.get('role')} endpoint=`{f.get('endpoint')}` object=`{f.get('object_key') or '-'}` conf={f.get('confidence')}")
    lines += ["", "## Forbidden transition plans"]
    for p in (data.get("forbidden_transition_plans") or [])[:80]:
        lines.append(f"- p{p.get('priority')} `{p.get('action_type')}` role={p.get('role')} endpoint=`{p.get('endpoint')}` expected={p.get('expected_denial')}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
