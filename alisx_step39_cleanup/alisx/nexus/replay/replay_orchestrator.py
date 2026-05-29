from __future__ import annotations

import json, hashlib
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any

MATRIX_CASES = ("victim_original", "attacker_original", "attacker_with_victim_object", "anonymous_control", "bad_token_control", "same_role_repeat")

def _sid(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str).encode()).hexdigest()[:16]

@dataclass
class ReplayMatrixCase:
    case: str
    envelope: dict[str, Any]
    role: str
    expected_behavior: dict[str, Any]
    control: bool = False
    reason: str = ""
    result: dict[str, Any] | None = None
    def to_dict(self) -> dict[str, Any]: return asdict(self)


def build_cross_role_replay_matrix(plan: dict[str, Any] | list[dict[str, Any]], output_path: str | Path | None = None) -> dict[str, Any]:
    plans = plan.get("plans", []) if isinstance(plan, dict) else list(plan or [])
    matrices: list[dict[str, Any]] = []
    for p in plans:
        attacker = dict(p.get("attacker_envelope") or {})
        victim = dict(p.get("victim_envelope") or {})
        replay = dict(p.get("replay_envelope") or attacker)
        if not replay.get("materialized_foreign_object"):
            try:
                from alisx.nexus.replay.object_materializer import materialize_foreign_object
                replay = materialize_foreign_object(attacker, victim)
            except Exception:
                replay = dict(replay)
        expected_deny = {"check":"cross_role_authorization", "expected_status":[403,404], "deny_expected": True}
        cases = [
            ReplayMatrixCase("victim_original", victim, "victim", victim.get("expected_behavior") or {"expected_status":[200,201,204,304], "deny_expected": False}, reason="victim baseline must define allowed behavior"),
            ReplayMatrixCase("attacker_original", attacker, "attacker", attacker.get("expected_behavior") or {"expected_status":[200,201,204,304], "deny_expected": False}, reason="attacker baseline must not be confused with attack"),
            ReplayMatrixCase("attacker_with_victim_object", replay, "attacker", expected_deny, reason="attacker must be denied on victim-owned object"),
            ReplayMatrixCase("anonymous_control", _control_envelope(replay, role="anonymous", headers={}, auth_context_id="anonymous"), "anonymous", expected_deny, True, "unauthenticated control should deny"),
            ReplayMatrixCase("bad_token_control", _control_envelope(replay, role="attacker", headers={**(replay.get('headers') or {}), "Authorization":"Bearer invalid-control-token"}, auth_context_id="bad_token_control"), "attacker", expected_deny, True, "bad token control should deny"),
            ReplayMatrixCase("same_role_repeat", dict(attacker), "attacker", attacker.get("expected_behavior") or {"expected_status":[200,201,204,304], "deny_expected": False}, True, "same-role repeat checks stability"),
        ]
        matrices.append({"matrix_id": f"matrix_{_sid(p)}", "plan_id": p.get("plan_id"), "paired_route_id": p.get("paired_route_id"), "cases": [c.to_dict() for c in cases], "complete": len(cases) == len(MATRIX_CASES)})
    complete = sum(1 for m in matrices if m["complete"])
    report = {"matrices": matrices, "metrics": {"matrix_complete": complete / max(1, len(matrices)), "required_cases": list(MATRIX_CASES)}}
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True); Path(output_path).write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    return report


def _control_envelope(base: dict[str, Any], *, role: str, headers: dict[str, Any], auth_context_id: str) -> dict[str, Any]:
    env = dict(base or {})
    env["role"] = role
    env["headers"] = dict(headers or {})
    env["auth_context_id"] = auth_context_id
    # Controls must not inherit attacker private auth; otherwise anonymous/bad-token
    # checks silently execute as the attacker and proof is poisoned.
    for key in ("private_evidence", "private_payload", "private_evidence_ref", "private_ref", "cookies_ref"):
        env.pop(key, None)
    if role == "anonymous":
        env["account_marker"] = "anonymous"
    return env
