from __future__ import annotations

from typing import Any

BOUNDARY_WEIGHTS = {
    "tenant": 20, "workspace": 16, "organization": 16, "role": 18,
    "admin": 20, "billing": 18, "identity": 17, "session": 16,
    "object ownership": 17, "authorization": 18, "frontend_auth": 12,
}


def role_boundary_score(endpoint: str, trust_boundary: str | None = None, role: str | None = None, evidence: dict[str, Any] | None = None) -> float:
    text = " ".join([str(endpoint).lower(), str(trust_boundary or "").lower(), str(role or "").lower(), str(evidence or {}).lower()])
    score = 0.0
    for marker, value in BOUNDARY_WEIGHTS.items():
        if marker in text:
            score += value
    if any(r in text for r in ("owner", "admin", "member", "guest", "victim", "attacker")):
        score += 8
    if "forbidden" in text or "403" in text or "frontend-only" in text:
        score += 6
    return min(score, 25.0)


def historical_success(endpoint: str, related_findings: list[str] | None = None, related_mutations: list[str] | None = None, evidence: dict[str, Any] | None = None) -> float:
    text = " ".join([str(endpoint).lower(), str(evidence or {}).lower()])
    score = min(10.0, len(related_findings or []) * 3.0 + len(related_mutations or []) * 1.5)
    if "confirmed" in text or "proof" in text or "replay" in text:
        score += 8
    if "differential" in text or "mutation" in text:
        score += 4
    feedback = (evidence or {}).get("memory_feedback") if isinstance(evidence, dict) else {}
    if isinstance(feedback, dict):
        score += float(feedback.get("historical_success_delta") or 0.0)
        score += max(0.0, float(feedback.get("priority_delta") or 0.0) * 0.35)
    return min(score, 25.0)


def next_actions_for_score(score: float, endpoint: str) -> list[str]:
    if score >= 75:
        return [
            "Spend first mutation/proof budget here.",
            "Require Differential Engine baseline and Proof Core replay confirmation before final finding.",
        ]
    if score >= 55:
        return ["Queue after P0 targets; keep replay proof requirement."]
    if score >= 35:
        return ["Keep as watchlist; spend only leftover budget or when new signals appear."]
    return ["Deprioritize unless new differential, runtime or proof evidence appears."]
