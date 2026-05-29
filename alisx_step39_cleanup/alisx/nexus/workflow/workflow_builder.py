from __future__ import annotations

from collections import defaultdict
from .state_model import WorkflowAction, WorkflowTransition
from .transition_extractor import PREREQUISITES

RISKY_ACTIONS = {"change_role", "invite_user", "billing", "publish_object", "upload_file", "access_object"}


def build_transitions(actions: list[WorkflowAction]) -> list[WorkflowTransition]:
    transitions: list[WorkflowTransition] = []
    by_account: dict[str, list[WorkflowAction]] = defaultdict(list)
    for act in actions:
        by_account[act.account_key].append(act)

    for account, seq in by_account.items():
        seq.sort(key=lambda a: a.index)
        seen_states: set[str] = set()
        for act in seq:
            prereq = list(PREREQUISITES.get(act.action_type, ()))
            missing = [p for p in prereq if p not in seen_states and p not in {act.state_before, act.state_after}]
            risk = _risk_for(act, missing)
            transitions.append(WorkflowTransition(
                transition_id=f"workflow_transition_{len(transitions)+1:04d}",
                source_state=act.state_before,
                target_state=act.state_after,
                action_type=act.action_type,
                endpoint=act.endpoint,
                role=act.role,
                account_key=account,
                request_id=act.request_id,
                status=act.status,
                prerequisite_states=prereq,
                missing_prerequisites=missing,
                evidence={
                    "source": act.source,
                    "markers": act.markers,
                    "object_refs": act.object_refs[:8],
                    "allowed_like_success": act.allowed_like_success,
                },
                risk=risk,
                priority=_priority_for(act, missing, risk),
            ))
            seen_states.update([act.state_before, act.state_after])
    transitions.sort(key=lambda t: (t.priority, t.risk), reverse=True)
    return transitions


def _risk_for(act: WorkflowAction, missing: list[str]) -> str:
    if missing and act.allowed_like_success and act.action_type in RISKY_ACTIONS:
        return "high"
    if act.action_type in {"change_role", "billing", "publish_object"}:
        return "high" if act.allowed_like_success else "medium"
    if act.action_type in RISKY_ACTIONS:
        return "medium"
    return "low"


def _priority_for(act: WorkflowAction, missing: list[str], risk: str) -> int:
    base = {"high": 90, "medium": 65, "low": 35}.get(risk, 30)
    base += 25 if missing and act.allowed_like_success else 0
    base += 15 if act.role in {"attacker", "anonymous", "bad_auth"} and act.allowed_like_success else 0
    base += 10 if act.object_refs else 0
    return min(base, 100)
