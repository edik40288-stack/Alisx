from __future__ import annotations
from typing import Any

def can_promote_bounded_to_confirmable(data: dict[str, Any]) -> dict[str, Any]:
    checks = {
        "live_executed": bool(data.get("live_executed") or data.get("executed")),
        "replay_stable": bool(data.get("replay_stable") or str(data.get("repeatability")).lower() in {"stable", "repeatable", "replay_stable"} or float(data.get("repeatability", 0) or 0) >= 0.9),
        "ownership_marker": bool(data.get("ownership_marker") or data.get("ownership_confidence", 0) >= 0.9),
        "impact_marker": bool(data.get("impact_marker") or data.get("impact") not in (None, "", "public/no impact")),
    }
    allowed = all(checks.values())
    return {"from": "bounded", "to": "confirmable" if allowed else "bounded", "allowed": allowed, "checks": checks, "weak_promotion": not allowed, "reason": "promotion_requirements_met" if allowed else "missing_" + ",".join(k for k, v in checks.items() if not v)}

class ProofPromotion:
    def evaluate(self, data: dict[str, Any]) -> dict[str, Any]:
        return can_promote_bounded_to_confirmable(data)
