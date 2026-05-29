from __future__ import annotations

from collections import defaultdict
from .state_model import RoleMatrixEntry, WorkflowAction, WorkflowFinding


def compare_accounts(actions: list[WorkflowAction], role_matrix: list[RoleMatrixEntry]) -> list[WorkflowFinding]:
    findings: list[WorkflowFinding] = []
    by_object: dict[str, list[WorkflowAction]] = defaultdict(list)
    for act in actions:
        for ref in act.object_refs:
            by_object[ref].append(act)

    for entry in role_matrix:
        if entry.asymmetry_score < 45:
            continue
        severity = "high" if {"attacker", "anonymous", "bad_auth"} & set(entry.success_roles) else "medium"
        findings.append(WorkflowFinding(
            finding_id=f"workflow_finding_{len(findings)+1:04d}",
            finding_type="role_matrix_asymmetry",
            title="Different roles receive materially different workflow access for the same endpoint.",
            severity_hint=severity,
            confidence=min(0.9, 0.45 + entry.asymmetry_score / 150),
            endpoint=entry.endpoint,
            roles=entry.roles_seen,
            evidence={
                "action_type": entry.action_type,
                "success_roles": entry.success_roles,
                "denied_roles": entry.denied_roles,
                "status_by_role": entry.status_by_role,
                "request_ids": entry.evidence_request_ids,
            },
        ))

    for ref, rows in by_object.items():
        roles = {r.role for r in rows if r.allowed_like_success}
        endpoints = sorted({r.endpoint for r in rows})
        if len(roles) >= 2 and {"attacker", "anonymous", "bad_auth"} & roles and any(r in roles for r in ("victim", "owner", "unknown")):
            findings.append(WorkflowFinding(
                finding_id=f"workflow_finding_{len(findings)+1:04d}",
                finding_type="cross_account_object_visibility",
                title="Same object reference is visible across multiple account roles.",
                severity_hint="high",
                confidence=0.78,
                endpoint=endpoints[0] if endpoints else "unknown",
                roles=sorted(roles),
                evidence={"object_ref": ref, "endpoints": endpoints[:10], "request_ids": [r.request_id for r in rows[:20]]},
            ))
    return findings
