from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from .broken_transition_detector import detect_broken_transitions
from .multi_account_comparator import compare_accounts
from .role_matrix import build_role_matrix
from .state_model import WorkflowStateMachineResult, empty_result
from .transition_extractor import extract_actions, extract_states
from .workflow_builder import build_transitions
from .workflow_session import build_workflow_sessions
from .state_snapshotter import build_state_snapshots
from .scenario_recorder import record_scenarios


def run_workflow_state_machine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 120) -> WorkflowStateMachineResult:
    """Build the canonical workflow/state-machine model from captured evidence only."""
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    if not envs:
        result = empty_result(0)
        _write(result, reports_dir)
        return result

    actions = extract_actions(envs)
    _apply_identity_lab(actions, reports_dir)
    _apply_object_tracker(actions, reports_dir)
    states = extract_states(actions)
    sessions = build_workflow_sessions(actions)
    state_snapshots = build_state_snapshots(actions)
    scenario_steps = record_scenarios(actions, sessions, state_snapshots)
    transitions = build_transitions(actions)
    matrix = build_role_matrix(actions)
    findings = []
    findings.extend(compare_accounts(actions, matrix))
    findings.extend(detect_broken_transitions(actions, transitions))
    findings = _dedupe_findings(findings)[:top]

    result = WorkflowStateMachineResult(
        generated_at=time.time(),
        request_count=len(envs),
        action_count=len(actions),
        state_count=len(states),
        transition_count=len(transitions),
        states=states[:top],
        actions=actions[:top * 3],
        transitions=transitions[:top],
        role_matrix=matrix[:top],
        findings=findings,
        sessions=sessions[:top],
        state_snapshots=state_snapshots[:top * 2],
        scenario_steps=scenario_steps[:top * 3],
        next_best_actions=_next_best_actions(findings, transitions, matrix, scenario_steps),
    )
    _write(result, reports_dir)
    return result


def _apply_identity_lab(actions, reports_dir: Path) -> None:
    data = _load_json(reports_dir / "IDENTITY_LAB.json")
    if not data:
        return
    profiles = {str(p.get("actor_id")): p for p in (data.get("profiles") or []) if isinstance(p, dict)}
    by_request = data.get("profile_by_request") or {}
    if not isinstance(by_request, dict):
        return
    for act in actions:
        actor_id = str(by_request.get(act.request_id) or "")
        profile = profiles.get(actor_id) if actor_id else None
        if not profile:
            continue
        act.actor_id = actor_id
        act.role = str(profile.get("role") or act.role)
        act.account_key = str(profile.get("account_key") or act.account_key)
        act.tenant_id = str(profile.get("tenant_id") or "")
        act.workspace_id = str(profile.get("workspace_id") or "")


def _apply_object_tracker(actions, reports_dir: Path) -> None:
    data = _load_json(reports_dir / "OBJECT_TRACKER.json")
    if not data:
        return
    by_request: dict[str, list[str]] = {}
    for obj in data.get("objects") or []:
        if not isinstance(obj, dict):
            continue
        key = f"{obj.get('object_type') or 'object'}:{obj.get('object_id') or ''}"
        if not key.endswith(":"):
            for rid in obj.get("source_request_ids") or []:
                by_request.setdefault(str(rid), []).append(key)
    for act in actions:
        refs = by_request.get(str(act.request_id)) or []
        if refs:
            act.object_refs = list(dict.fromkeys(list(act.object_refs or []) + refs))[:30]


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _dedupe_findings(findings):
    seen: set[tuple[str, str, str]] = set()
    out = []
    for f in sorted(findings, key=lambda x: (x.severity_hint == "critical", x.confidence), reverse=True):
        key = (f.finding_type, f.endpoint, ",".join(f.roles))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _next_best_actions(findings, transitions, matrix, scenario_steps=None) -> list[str]:
    actions = [
        "Replay only captured workflow steps with paired attacker/victim accounts before promoting any finding to proof.",
        "Feed workflow findings into Differential Engine and Proof Core; do not reimplement role/state logic elsewhere.",
    ]
    if any(f.finding_type == "missing_prerequisite_transition" for f in findings):
        actions.append("Prioritize step-skip proof contracts for transitions with missing prerequisites and successful backend status.")
    if any(f.finding_type == "role_matrix_asymmetry" for f in findings):
        actions.append("Prioritize same-endpoint cross-role comparison where attacker/anonymous success differs from victim/owner denial.")
    if any(t.missing_prerequisites for t in transitions):
        actions.append("Capture the legitimate prerequisite path for each missing-prerequisite transition to reduce false positives.")
    if not matrix:
        actions.append("Capture the same workflow under attacker, victim, anonymous and bad_auth roles to build a useful role matrix.")
    if not scenario_steps:
        actions.append("Workflow Capture v2 needs ordered scenarios with actor, state_before, action, state_after and object_changed for every request.")
    return list(dict.fromkeys(actions))[:8]


def _write(result: WorkflowStateMachineResult, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "WORKFLOW_STATE_MACHINE.json").write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    (reports_dir / "WORKFLOW_STATE_MACHINE.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Workflow / State Machine",
        "",
        "Canonical workflow-level state model. It consumes captured evidence and emits ordered actions, transitions, role matrix entries and broken-transition candidates.",
        "",
        f"- requests: **{data.get('request_count', 0)}**",
        f"- actions: **{data.get('action_count', 0)}**",
        f"- states: **{data.get('state_count', 0)}**",
        f"- transitions: **{data.get('transition_count', 0)}**",
        f"- sessions: **{len(data.get('sessions') or [])}**",
        f"- scenario steps: **{len(data.get('scenario_steps') or [])}**",
        f"- findings: **{len(data.get('findings') or [])}**",
        "",
        "## Top findings",
    ]
    for f in (data.get("findings") or [])[:30]:
        lines.append(f"- **{f.get('severity_hint','?')}** `{f.get('finding_type')}` {f.get('endpoint')} roles={','.join(f.get('roles') or [])} confidence={f.get('confidence')}")
    lines += ["", "## Scenario steps"]
    for step in (data.get("scenario_steps") or [])[:40]:
        changed = "changed" if step.get("object_changed") else "observed"
        lines.append(f"- `{step.get('step_id')}` {step.get('business_phrase')} | {step.get('state_before')} → {step.get('state_after')} | object={changed} | endpoint={step.get('endpoint')}")
    lines += ["", "## Top transitions"]
    for t in (data.get("transitions") or [])[:30]:
        miss = ",".join(t.get("missing_prerequisites") or []) or "-"
        lines.append(f"- `{t.get('action_type')}` {t.get('source_state')} → {t.get('target_state')} via {t.get('endpoint')} role={t.get('role')} missing={miss} priority={t.get('priority')}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
