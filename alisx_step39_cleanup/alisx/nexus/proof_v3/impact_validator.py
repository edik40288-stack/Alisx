from __future__ import annotations

from typing import Any


HIGH_IMPACT_TERMS = ("admin", "owner", "billing", "token", "workspace", "tenant", "export", "invite", "role", "private")


def estimate_impact(contract: Any, workflow: dict[str, Any] | None = None) -> tuple[str, dict[str, Any], list[str]]:
    text = " ".join([
        str(getattr(contract, "vulnerable_object", "")),
        str(getattr(contract, "exact_action", "")),
        str(getattr(contract, "expected_forbidden_behavior", "")),
        str(getattr(contract, "observed_behavior", "")),
        str(getattr(contract, "impact", "")),
    ]).lower()
    hits = [t for t in HIGH_IMPACT_TERMS if t in text]
    state_impact = getattr(contract, "state_impact", {}) or {}
    if hits and state_impact:
        sev = "high"
    elif hits or state_impact:
        sev = "medium"
    else:
        sev = "low"
    checks = ["impact_terms:" + ",".join(hits) if hits else "no_high_impact_terms"]
    return sev, {"impact_terms": hits, "workflow_present": bool(workflow), "source": "proof_v3_impact_validator"}, checks
