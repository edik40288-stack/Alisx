from __future__ import annotations

from collections import Counter
from .state_model import WorkflowAction, WorkflowFinding, WorkflowTransition


def detect_broken_transitions(actions: list[WorkflowAction], transitions: list[WorkflowTransition]) -> list[WorkflowFinding]:
    findings: list[WorkflowFinding] = []

    for tr in transitions:
        if tr.missing_prerequisites and tr.status is not None and 200 <= int(tr.status) < 400:
            findings.append(WorkflowFinding(
                finding_id=f"workflow_finding_bt_{len(findings)+1:04d}",
                finding_type="missing_prerequisite_transition",
                title="Workflow step appears to succeed without captured prerequisite state.",
                severity_hint="high" if tr.risk == "high" else "medium",
                confidence=0.72 if tr.risk == "high" else 0.62,
                endpoint=tr.endpoint,
                roles=[tr.role],
                evidence=tr.to_dict(),
            ))

    for act in actions:
        if act.role in {"anonymous", "bad_auth"} and act.is_mutation and act.allowed_like_success:
            findings.append(WorkflowFinding(
                finding_id=f"workflow_finding_bt_{len(findings)+1:04d}",
                finding_type="unauthenticated_state_change",
                title="State-changing workflow action succeeded for unauthenticated or bad-auth role.",
                severity_hint="critical",
                confidence=0.82,
                endpoint=act.endpoint,
                roles=[act.role],
                evidence=act.to_dict(),
            ))

    invite_successes = [a for a in actions if a.action_type in {"invite_user", "accept_invite"} and a.allowed_like_success]
    token_counter = Counter()
    token_sources: dict[str, list[str]] = {}
    for act in invite_successes:
        for ref in act.object_refs or [act.endpoint]:
            if "invite" in ref.lower() or "token" in ref.lower() or act.action_type == "accept_invite":
                token_counter[ref] += 1
                token_sources.setdefault(ref, []).append(act.request_id)
    for token, count in token_counter.items():
        if count >= 2:
            findings.append(WorkflowFinding(
                finding_id=f"workflow_finding_bt_{len(findings)+1:04d}",
                finding_type="possible_reusable_invite",
                title="Invite-like workflow token/action appears more than once in successful flows.",
                severity_hint="medium",
                confidence=0.58,
                endpoint="workflow://invite",
                roles=sorted({a.role for a in invite_successes}),
                evidence={"token_or_endpoint": token, "success_count": count, "request_ids": token_sources.get(token, [])},
            ))

    for act in actions:
        if act.action_type == "access_object" and act.allowed_like_success and act.state_before == "email_unverified":
            findings.append(WorkflowFinding(
                finding_id=f"workflow_finding_bt_{len(findings)+1:04d}",
                finding_type="object_visible_before_verification",
                title="Object access succeeded while account state indicates unverified email.",
                severity_hint="medium",
                confidence=0.64,
                endpoint=act.endpoint,
                roles=[act.role],
                evidence=act.to_dict(),
            ))

    for act in actions:
        if "gate_or_frontend_constraint_marker" in act.markers and act.allowed_like_success and act.is_mutation:
            findings.append(WorkflowFinding(
                finding_id=f"workflow_finding_bt_{len(findings)+1:04d}",
                finding_type="frontend_backend_constraint_desync",
                title="Captured backend mutation succeeded despite gate/constraint markers in workflow context.",
                severity_hint="medium",
                confidence=0.56,
                endpoint=act.endpoint,
                roles=[act.role],
                evidence=act.to_dict(),
            ))

    return findings
