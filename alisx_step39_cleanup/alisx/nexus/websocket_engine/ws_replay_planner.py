from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .message_schema_learner import WebSocketMessageSchema, stable_ws_id
from alisx.core.env_policy import lab_max_power_enabled
from .subscription_mapper import WebSocketSubscription


@dataclass(slots=True)
class WebSocketReplayPlan:
    plan_id: str
    endpoint: str
    role: str
    actor_id: str = ""
    plan_type: str = "subscription_replay"
    mutation_reason: str = "test websocket stateful authorization boundary"
    required_state: str = "captured_session"
    expected_signal: str = "websocket_role_or_object_delta"
    safe_replay_count: int = 2
    execution_policy: dict[str, Any] = field(default_factory=dict)
    proof_requirements: dict[str, Any] = field(default_factory=dict)
    object_refs: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def plan_ws_replay(schemas: list[WebSocketMessageSchema], subscriptions: list[WebSocketSubscription], max_plans: int = 120) -> list[WebSocketReplayPlan]:
    max_power = lab_max_power_enabled()
    out: list[WebSocketReplayPlan] = []
    seen: set[str] = set()
    for sub in subscriptions:
        risk = _reason(sub)
        pid = stable_ws_id("replay", sub.endpoint, sub.role, sub.channel, sub.object_refs[:10])
        if pid in seen:
            continue
        seen.add(pid)
        out.append(WebSocketReplayPlan(
            plan_id=pid,
            endpoint=sub.endpoint,
            role=sub.role,
            actor_id=sub.actor_id,
            plan_type="subscription_replay",
            mutation_reason=risk,
            required_state=sub.state_hint or "captured_session",
            expected_signal="websocket_subscription_access_delta",
            safe_replay_count=2,
            execution_policy={
                "mode": "max_power_ws_execute" if max_power else "guarded_ws_replay_plan_only",
                "protocol": "websocket",
                "require_scope_approval": True,
                "require_replay_approval": not max_power,
                "allow_live_connection": bool(max_power),
                "max_attempts": 3 if max_power else 1,
                "max_parallelism": 1,
                "max_power_execute_to_impact": bool(max_power),
            },
            proof_requirements={"required_evidence": ["baseline", "mutation", "observed_difference", "cross_account_confirmation", "replay_proof"], "minimum_replay_count": 2},
            object_refs=sub.object_refs[:50],
            evidence={"subscription_id": sub.subscription_id, "channel": sub.channel},
        ))
        if len(out) >= max_plans:
            return out
    for schema in schemas:
        if schema.server_push or schema.object_refs:
            pid = stable_ws_id("server_push", schema.endpoint, schema.role, schema.message_type, schema.object_refs[:10])
            if pid in seen:
                continue
            seen.add(pid)
            out.append(WebSocketReplayPlan(
                plan_id=pid,
                endpoint=schema.endpoint,
                role=schema.role,
                actor_id=schema.actor_id,
                plan_type="server_push_comparison",
                mutation_reason="test cross-account websocket server-push leakage",
                required_state=schema.state_hint or "captured_session",
                expected_signal="websocket_server_push_object_delta",
                execution_policy={"mode": "max_power_ws_compare_execute" if max_power else "guarded_ws_compare_plan_only", "protocol": "websocket", "require_scope_approval": True, "allow_live_connection": bool(max_power), "max_power_execute_to_impact": bool(max_power)},
                proof_requirements={"required_evidence": ["baseline", "observed_difference", "cross_account_confirmation", "replay_proof"], "minimum_replay_count": 2},
                object_refs=schema.object_refs[:50],
                evidence={"schema_id": schema.schema_id, "message_type": schema.message_type, "direction": schema.direction},
            ))
            if len(out) >= max_plans:
                break
    return out


def _reason(sub: WebSocketSubscription) -> str:
    low = f"{sub.channel} {sub.state_hint} {' '.join(sub.object_refs)}".lower()
    if "tenant" in low or "workspace" in low:
        return "test websocket cross-tenant subscription boundary"
    if "role" in low or "admin" in low:
        return "test websocket role transition enforcement"
    if "invite" in low:
        return "test websocket invite subscription state boundary"
    return "test websocket stateful authorization boundary"
