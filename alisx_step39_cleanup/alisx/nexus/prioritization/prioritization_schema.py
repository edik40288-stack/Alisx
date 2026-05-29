from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class PriorityBreakdown:
    auth_sensitivity: float = 0.0
    object_sensitivity: float = 0.0
    role_boundary_score: float = 0.0
    anomaly_rarity: float = 0.0
    business_impact: float = 0.0
    historical_success: float = 0.0
    noise_score: float = 0.0
    replay_instability: float = 0.0

    @property
    def total(self) -> float:
        raw = (
            self.auth_sensitivity
            + self.object_sensitivity
            + self.role_boundary_score
            + self.anomaly_rarity
            + self.business_impact
            + self.historical_success
            - self.noise_score
            - self.replay_instability
        )
        return round(max(0.0, min(100.0, raw)), 3)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["total"] = self.total
        return data


@dataclass(frozen=True)
class PriorityTarget:
    target_id: str
    endpoint: str
    method: str = "GET"
    source: str = "unknown"
    object_type: str | None = None
    role: str | None = None
    trust_boundary: str | None = None
    related_findings: list[str] = field(default_factory=list)
    related_mutations: list[str] = field(default_factory=list)
    related_runtime_signals: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PriorityDecision:
    decision_id: str
    target: PriorityTarget
    breakdown: PriorityBreakdown
    priority_tier: str
    budget_hint: dict[str, Any]
    reasons: list[str]
    next_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["target"] = self.target.to_dict()
        data["breakdown"] = self.breakdown.to_dict()
        return data


@dataclass
class PrioritizationResult:
    generated_at: float
    layer: str
    target_count: int
    decision_count: int
    high_priority_count: int
    decisions: list[PriorityDecision]
    budget: dict[str, Any]
    formula: str
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["decisions"] = [d.to_dict() for d in self.decisions]
        return data


def stable_id(*parts: Any) -> str:
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def tier(score: float) -> str:
    if score >= 75:
        return "p0_hit_first"
    if score >= 55:
        return "p1_high_value"
    if score >= 35:
        return "p2_watchlist"
    return "p3_low_priority"


def now_result(decisions: list[PriorityDecision], budget: dict[str, Any], next_best_actions: list[str]) -> PrioritizationResult:
    return PrioritizationResult(
        generated_at=time.time(),
        layer="prioritization_engine",
        target_count=len({d.target.target_id for d in decisions}),
        decision_count=len(decisions),
        high_priority_count=len([d for d in decisions if d.breakdown.total >= 55]),
        decisions=decisions,
        budget=budget,
        formula="priority = auth_sensitivity + object_sensitivity + role_boundary_score + anomaly_rarity + business_impact + historical_success - noise_score - replay_instability",
        next_best_actions=next_best_actions,
    )
