from __future__ import annotations

"""Scenario recorder for Workflow Capture v2.

It turns ordered actions into business-process steps where every request has an
actor, before/after state, action label and changed object evidence.
"""

from .action_classifier import classify_workflow_action
from .state_model import WorkflowAction, WorkflowScenarioStep, WorkflowSession, WorkflowSnapshot


def record_scenarios(actions: list[WorkflowAction], sessions: list[WorkflowSession], snapshots: list[WorkflowSnapshot]) -> list[WorkflowScenarioStep]:
    session_by_action: dict[str, str] = {}
    for session in sessions:
        for action_id in session.action_ids:
            session_by_action[action_id] = session.session_id
    snapshot_by_action_phase = {(s.action_id, s.phase): s for s in snapshots}
    out: list[WorkflowScenarioStep] = []
    for idx, action in enumerate(sorted(actions, key=lambda a: a.index), start=1):
        before = snapshot_by_action_phase.get((action.action_id, "before"))
        after = snapshot_by_action_phase.get((action.action_id, "after"))
        classified = classify_workflow_action(action)
        out.append(WorkflowScenarioStep(
            step_id=f"workflow_step_{idx:04d}",
            session_id=session_by_action.get(action.action_id, "workflow_session_unknown"),
            order=idx,
            actor_id=action.actor_id,
            role=action.role,
            request_id=action.request_id,
            endpoint=action.endpoint,
            method=action.method,
            action_type=action.action_type,
            business_phrase=str(classified.get("business_phrase") or action.action_type),
            state_before=before.state_id if before else action.state_before,
            state_after=after.state_id if after else action.state_after,
            object_changed=_object_changed(action, before, after),
            object_refs=list(action.object_refs or [])[:30],
            risk_boundary=str(classified.get("risk_boundary") or "workflow_boundary"),
            expected_actor_role=str(classified.get("expected_actor_role") or "unknown"),
            success=action.allowed_like_success,
            confidence=float(classified.get("confidence") or 0.55),
        ))
    return out


def _object_changed(action: WorkflowAction, before: WorkflowSnapshot | None, after: WorkflowSnapshot | None) -> bool:
    if action.is_mutation and action.allowed_like_success:
        return True
    before_refs = set(before.object_refs if before else [])
    after_refs = set(after.object_refs if after else [])
    return bool(after_refs - before_refs)
