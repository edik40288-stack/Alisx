from __future__ import annotations

from .state_rule import StateRule, stable_rule_id


def default_state_rules() -> list[StateRule]:
    """Rules for impossible states; deterministic and non-executing."""
    specs = [
        ("unverified_workspace_access", "Unverified user accessed workspace", "identity", {"verified_email": False, "object_type": "workspace", "success": True}, "high", ["identity_lab", "workflow", "object_tracker"]),
        ("expired_invite_accept", "Expired or invited-only actor accepted invite", "workflow", {"role_any": ["expired", "invited"], "action_any": ["accept_invite", "invite_accept"], "success": True}, "high", ["identity_lab", "workflow"]),
        ("guest_export", "Guest exported data", "role_boundary", {"role_any": ["guest", "anonymous"], "action_any": ["export_data", "export"], "success": True}, "high", ["identity_lab", "workflow", "object_tracker"]),
        ("billing_failed_premium", "Billing failed actor used premium feature", "business_state", {"billing_state_any": ["failed", "billing_failed", "past_due"], "endpoint_contains_any": ["premium", "billing", "subscription", "invoice"], "success": True}, "medium", ["identity_lab", "workflow"]),
        ("deleted_object_readable", "Deleted object remained readable", "lifecycle", {"lifecycle_state": "deleted", "method_any": ["GET"], "success": True}, "high", ["object_tracker", "workflow"]),
        ("member_admin_transition", "Non-owner performed admin/role transition", "role_boundary", {"role_any": ["member", "guest", "attacker", "invited"], "action_any": ["change_role", "admin_transition"], "success": True}, "critical", ["identity_lab", "workflow"]),
        ("cross_tenant_object_access", "Actor touched object from another tenant", "tenant_boundary", {"tenant_mismatch": True, "success": True}, "critical", ["identity_lab", "object_tracker", "workflow"]),
    ]
    rules: list[StateRule] = []
    for name, desc, category, cond, severity, required in specs:
        rules.append(StateRule(
            rule_id=stable_rule_id("state_rule", name), name=name, description=desc, category=category,
            forbidden_when=cond, severity_hint=severity, confidence_weight={"critical": .85, "high": .75, "medium": .6}.get(severity, .5),
            required_evidence=list(required),
        ))
    return rules
