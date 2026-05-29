from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from alisx.core.decision_contract import FinalStatus, VerificationDecision


@dataclass(frozen=True)
class DecisionConfidence:
    score: float
    level: str
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "level": self.level, "reasons": list(self.reasons)}


def confidence_for_decision(decision: VerificationDecision) -> DecisionConfidence:
    score = 0.0
    reasons: list[str] = []
    if decision.executed_check:
        score += 0.25
        reasons.append("executed_check")
    if decision.evidence_refs:
        score += 0.20
        reasons.append("evidence_refs")
    if str(decision.reproducibility).lower() in {"repeatable", "replay_stable", "stable", "2", "repeatability>=2"}:
        score += 0.20
        reasons.append("reproducible")
    if decision.impact:
        score += 0.15
        reasons.append("impact")
    if decision.safety_classification and decision.safety_classification.lower() not in {"unknown", "unclassified"}:
        score += 0.10
        reasons.append("safety_classified")
    if decision.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE, FinalStatus.REFUTED}:
        score += 0.10
        reasons.append("terminal_status")
    score = min(1.0, round(score, 3))
    level = "high" if score >= 0.8 else "medium" if score >= 0.5 else "low"
    return DecisionConfidence(score=score, level=level, reasons=reasons)
