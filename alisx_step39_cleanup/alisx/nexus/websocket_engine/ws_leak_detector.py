from __future__ import annotations

from typing import Any

from .message_schema_learner import WebSocketMessageSchema
from .role_based_ws_comparator import WebSocketRoleComparison
from .subscription_mapper import WebSocketSubscription


def detect_ws_leaks(schemas: list[WebSocketMessageSchema], subscriptions: list[WebSocketSubscription], comparisons: list[WebSocketRoleComparison]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for c in comparisons:
        if c.risk_hint:
            findings.append({
                "finding_type": c.risk_hint,
                "signal_type": "websocket_role_comparison",
                "endpoint": c.endpoint,
                "message_type": c.message_type,
                "roles_seen": c.roles_seen,
                "object_refs": c.object_refs[:30],
                "confidence": c.confidence,
                "replay_required": True,
                "proof_required": True,
            })
    for s in schemas:
        low = f"{s.endpoint} {s.message_type} {s.state_hint} {' '.join(s.keys)}".lower()
        if s.server_push and s.object_refs and any(x in low for x in ("tenant", "workspace", "invoice", "billing", "admin", "role")):
            findings.append({
                "finding_type": "websocket_sensitive_server_push_requires_cross_account_proof",
                "signal_type": "websocket_server_push",
                "endpoint": s.endpoint,
                "message_type": s.message_type,
                "role": s.role,
                "object_refs": s.object_refs[:30],
                "confidence": 0.7,
                "replay_required": True,
                "proof_required": True,
            })
    for sub in subscriptions:
        low = f"{sub.channel} {sub.state_hint} {' '.join(sub.object_refs)}".lower()
        if any(x in low for x in ("tenant", "workspace", "admin", "billing", "role", "invite")):
            findings.append({
                "finding_type": "websocket_subscription_boundary_review",
                "signal_type": "websocket_subscription",
                "endpoint": sub.endpoint,
                "channel": sub.channel,
                "role": sub.role,
                "object_refs": sub.object_refs[:30],
                "confidence": sub.confidence,
                "replay_required": True,
                "proof_required": True,
            })
    return _dedupe(findings)


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set(); out = []
    for item in items:
        key = (item.get("finding_type"), item.get("endpoint"), item.get("message_type"), tuple(item.get("object_refs") or []), item.get("role"))
        if key in seen:
            continue
        seen.add(key); out.append(item)
    return out
