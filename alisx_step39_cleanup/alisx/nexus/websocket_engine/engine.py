from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .message_schema_learner import WebSocketMessageSchema, learn_message_schemas
from .role_based_ws_comparator import WebSocketRoleComparison, compare_roles
from .subscription_mapper import WebSocketSubscription, map_subscriptions
from .ws_leak_detector import detect_ws_leaks
from .ws_replay_planner import WebSocketReplayPlan, plan_ws_replay
from alisx.core.env_policy import lab_max_power_enabled


@dataclass(slots=True)
class WebSocketEngineResult:
    generated_at: float
    layer: str
    schema_count: int
    subscription_count: int
    replay_plan_count: int
    role_comparison_count: int
    finding_count: int
    message_schemas: list[WebSocketMessageSchema] = field(default_factory=list)
    subscriptions: list[WebSocketSubscription] = field(default_factory=list)
    replay_plans: list[WebSocketReplayPlan] = field(default_factory=list)
    role_comparisons: list[WebSocketRoleComparison] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    mutation_candidates: list[dict[str, Any]] = field(default_factory=list)
    next_best_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "layer": self.layer,
            "schema_count": self.schema_count,
            "subscription_count": self.subscription_count,
            "replay_plan_count": self.replay_plan_count,
            "role_comparison_count": self.role_comparison_count,
            "finding_count": self.finding_count,
            "message_schemas": [x.to_dict() for x in self.message_schemas],
            "subscriptions": [x.to_dict() for x in self.subscriptions],
            "replay_plans": [x.to_dict() for x in self.replay_plans],
            "role_comparisons": [x.to_dict() for x in self.role_comparisons],
            "findings": self.findings,
            "mutation_candidates": self.mutation_candidates,
            "next_best_actions": self.next_best_actions,
        }


def run_websocket_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 500) -> WebSocketEngineResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    reports = _load_reports(reports_dir)
    schemas = learn_message_schemas(input_dir, reports, top=top)
    subs = map_subscriptions(schemas)
    comparisons = compare_roles(schemas)
    replay_plans = plan_ws_replay(schemas, subs, max_plans=min(top, 160))
    findings = detect_ws_leaks(schemas, subs, comparisons)
    mutation_candidates = _mutation_candidates(replay_plans)
    result = WebSocketEngineResult(
        generated_at=time.time(),
        layer="websocket_engine",
        schema_count=len(schemas),
        subscription_count=len(subs),
        replay_plan_count=len(replay_plans),
        role_comparison_count=len(comparisons),
        finding_count=len(findings),
        message_schemas=schemas[:top],
        subscriptions=subs[:top],
        replay_plans=replay_plans[:top],
        role_comparisons=comparisons[:top],
        findings=findings[:top],
        mutation_candidates=mutation_candidates[:top],
        next_best_actions=_next_best_actions(schemas, subs, replay_plans, findings),
    )
    _write(result, reports_dir)
    return result


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    mapping = {
        "browser_runtime": "BROWSER_RUNTIME.json",
        "recon": "RECON_SURFACE.json",
        "identity_lab": "IDENTITY_LAB.json",
        "object_tracker": "OBJECT_TRACKER.json",
        "workflow": "WORKFLOW_STATE_MACHINE.json",
        "mutation": "MUTATION_ENGINE.json",
    }
    out: dict[str, Any] = {}
    for key, name in mapping.items():
        p = reports_dir / name
        try:
            out[key] = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except Exception:
            out[key] = {}
    return out


def _mutation_candidates(plans: list[WebSocketReplayPlan]) -> list[dict[str, Any]]:
    max_power = lab_max_power_enabled()
    out = []
    for p in plans:
        out.append({
            "mutation_id": p.plan_id,
            "family": "websocket",
            "operator": p.plan_type,
            "mutation_reason": p.mutation_reason,
            "target": {"endpoint": p.endpoint, "method": "WEBSOCKET", "role": p.role, "actor_id": p.actor_id, "object_refs": p.object_refs},
            "required_actor": p.actor_id or p.role,
            "required_state": p.required_state,
            "expected_signal": p.expected_signal,
            "safe_replay_count": p.safe_replay_count,
            "execution_policy": p.execution_policy,
            "proof_requirements": p.proof_requirements,
            "requires_replay_approval": False if max_power else True,
            "safety_profile": "max_power_websocket_execute_to_impact" if max_power else "websocket_guarded_plan_only",
            "max_power_execute_to_impact": bool(max_power),
            "evidence": p.evidence,
        })
    return out


def _next_best_actions(schemas, subs, replay_plans, findings) -> list[str]:
    actions = [
        "Use WEBSOCKET_ENGINE.json as the only stateful realtime analysis source; Browser Runtime only captures events and surfaces.",
        "Feed websocket mutation_candidates through Guarded Executor → Replay Harness → Proof Core v3; do not replay live sockets directly from this layer.",
    ]
    if not schemas:
        actions.append("Capture Browser Runtime Live Mode WebSocket send/message payloads before claiming realtime coverage.")
    if subs:
        actions.append("Compare subscription visibility across identity_lab roles before confirming unauthorized subscription impact.")
    if findings:
        actions.append("Promote only replay-stable websocket findings with cross-account confirmation into Proof Core v3.")
    return actions[:8]


def _write(result: WebSocketEngineResult, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "WEBSOCKET_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "WEBSOCKET_ENGINE.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# WebSocket Engine",
        "",
        "Canonical stateful realtime layer: message type → subscription → actor/object/state → replay plan → proof requirement.",
        "",
        f"- message schemas: **{data.get('schema_count', 0)}**",
        f"- subscriptions: **{data.get('subscription_count', 0)}**",
        f"- replay plans: **{data.get('replay_plan_count', 0)}**",
        f"- role comparisons: **{data.get('role_comparison_count', 0)}**",
        f"- findings requiring proof: **{data.get('finding_count', 0)}**",
        "",
        "## Findings",
    ]
    for f in (data.get("findings") or [])[:80]:
        lines.append(f"- `{f.get('finding_type')}` endpoint=`{f.get('endpoint')}` confidence={f.get('confidence')} replay_required={f.get('replay_required')}")
    lines += ["", "## Replay plans"]
    for p in (data.get("replay_plans") or [])[:80]:
        lines.append(f"- `{p.get('plan_type')}` endpoint=`{p.get('endpoint')}` role=`{p.get('role')}` expected=`{p.get('expected_signal')}`")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
