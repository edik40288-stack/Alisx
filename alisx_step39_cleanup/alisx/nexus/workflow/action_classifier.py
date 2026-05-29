from __future__ import annotations

"""Human-readable business action classification for Workflow Capture v2."""

from .state_model import WorkflowAction

VERB_BY_ACTION = {
    "signup": "signs up",
    "email_verification": "verifies email",
    "oauth": "starts oauth",
    "create_workspace": "creates workspace",
    "invite_user": "creates invite",
    "accept_invite": "accepts invite",
    "change_role": "changes role",
    "billing": "changes billing",
    "upload_file": "uploads file",
    "publish_object": "publishes object",
    "access_object": "accesses object",
    "state_change": "changes state",
    "read": "reads object",
}

RISK_BY_ACTION = {
    "invite_user": "invite_boundary",
    "accept_invite": "invite_reuse_or_cross_actor_boundary",
    "change_role": "role_boundary",
    "billing": "billing_state_boundary",
    "upload_file": "upload_processing_boundary",
    "publish_object": "publication_boundary",
    "access_object": "object_visibility_boundary",
}


def classify_workflow_action(action: WorkflowAction) -> dict[str, object]:
    actor = action.role or action.actor_id or "unknown"
    verb = VERB_BY_ACTION.get(action.action_type, action.action_type.replace("_", " "))
    obj = _object_label(action)
    phrase = f"{actor} {verb}"
    if obj:
        phrase = f"{phrase} {obj}"
    return {
        "action_id": action.action_id,
        "request_id": action.request_id,
        "action_type": action.action_type,
        "business_phrase": phrase,
        "risk_boundary": RISK_BY_ACTION.get(action.action_type, "workflow_boundary"),
        "is_state_changing": action.is_mutation,
        "is_success": action.allowed_like_success,
        "expected_actor_role": _expected_role(action.action_type),
        "confidence": _confidence(action),
    }


def _object_label(action: WorkflowAction) -> str:
    if not action.object_refs:
        return ""
    first = str(action.object_refs[0])
    return first.replace(":", " ", 1)[:80]


def _expected_role(action_type: str) -> str:
    if action_type in {"invite_user", "change_role", "billing", "publish_object"}:
        return "owner_or_admin"
    if action_type in {"access_object", "upload_file"}:
        return "authenticated_member"
    if action_type in {"signup", "email_verification", "oauth"}:
        return "anonymous_or_user"
    return "unknown"


def _confidence(action: WorkflowAction) -> float:
    score = 0.55
    if action.action_type not in {"read", "state_change"}:
        score += 0.15
    if action.object_refs:
        score += 0.1
    if action.actor_id:
        score += 0.1
    if action.allowed_like_success:
        score += 0.05
    return min(0.95, score)
