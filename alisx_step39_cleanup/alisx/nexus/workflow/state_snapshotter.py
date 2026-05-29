from __future__ import annotations

"""Before/after snapshot construction for Workflow Capture v2."""

from .state_model import WorkflowAction, WorkflowSnapshot


def snapshot_for_action(action: WorkflowAction, phase: str) -> WorkflowSnapshot:
    phase = "after" if phase == "after" else "before"
    state_id = action.state_after if phase == "after" else action.state_before
    return WorkflowSnapshot(
        snapshot_id=f"{action.action_id}:{phase}",
        action_id=action.action_id,
        request_id=action.request_id,
        phase=phase,
        actor_id=action.actor_id,
        role=action.role,
        account_key=action.account_key,
        state_id=state_id or "unknown",
        object_refs=list(action.object_refs or [])[:30],
        tenant_id=action.tenant_id,
        workspace_id=action.workspace_id,
        status=action.status,
        markers=list(dict.fromkeys(list(action.markers or []) + _phase_markers(action, phase)))[:30],
        confidence=_snapshot_confidence(action, phase),
    )


def build_state_snapshots(actions: list[WorkflowAction]) -> list[WorkflowSnapshot]:
    snapshots: list[WorkflowSnapshot] = []
    for action in actions:
        snapshots.append(snapshot_for_action(action, "before"))
        snapshots.append(snapshot_for_action(action, "after"))
    return snapshots


def _phase_markers(action: WorkflowAction, phase: str) -> list[str]:
    markers = [f"{phase}_snapshot"]
    if action.allowed_like_success and phase == "after":
        markers.append("successful_after_state")
    if action.is_mutation:
        markers.append("state_changing_action")
    if action.object_refs:
        markers.append("object_touched")
    return markers


def _snapshot_confidence(action: WorkflowAction, phase: str) -> float:
    score = 0.5
    if action.state_before != "unknown" or action.state_after != "unknown":
        score += 0.15
    if action.actor_id:
        score += 0.1
    if action.object_refs:
        score += 0.1
    if phase == "after" and action.status is not None:
        score += 0.05
    return min(0.95, score)
