from __future__ import annotations

"""Canonical state-violation rule model.

This package owns impossible-state rule evaluation. It consumes workflow,
object_tracker, identity_lab, mutation_engine and guarded_executor reports; it
never executes traffic and never replaces Proof Core v3.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import hashlib
import json
import time


def stable_rule_id(*parts: Any) -> str:
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:18]


@dataclass(slots=True)
class StateRule:
    rule_id: str
    name: str
    description: str
    category: str
    forbidden_when: dict[str, Any] = field(default_factory=dict)
    expected_denial: str = "deny_or_no_state_change"
    severity_hint: str = "medium"
    confidence_weight: float = 0.5
    required_evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ForbiddenTransitionPlan:
    plan_id: str
    rule_id: str
    title: str
    actor_id: str
    role: str
    endpoint: str
    method: str
    action_type: str
    object_key: str = ""
    required_state: str = ""
    observed_state: str = ""
    expected_denial: str = "deny_or_no_state_change"
    mutation_ids: list[str] = field(default_factory=list)
    execution_ids: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    priority: int = 0
    replay_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class StateViolationFinding:
    finding_id: str
    rule_id: str
    finding_type: str
    title: str
    severity_hint: str
    confidence: float
    actor_id: str
    role: str
    endpoint: str
    method: str
    action_type: str
    object_key: str = ""
    expected_behavior: str = ""
    observed_behavior: str = ""
    state_impact: str = ""
    mutation_ids: list[str] = field(default_factory=list)
    execution_ids: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    replay_required: bool = True
    proof_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class StateViolationReport:
    generated_at: float
    layer: str
    rule_count: int
    plan_count: int
    finding_count: int
    rules: list[StateRule]
    forbidden_transition_plans: list[ForbiddenTransitionPlan]
    findings: list[StateViolationFinding]
    data_sources: dict[str, int]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "layer": self.layer,
            "rule_count": self.rule_count,
            "plan_count": self.plan_count,
            "finding_count": self.finding_count,
            "rules": [r.to_dict() for r in self.rules],
            "forbidden_transition_plans": [p.to_dict() for p in self.forbidden_transition_plans],
            "findings": [f.to_dict() for f in self.findings],
            "data_sources": self.data_sources,
            "next_best_actions": self.next_best_actions,
        }


def empty_report() -> StateViolationReport:
    return StateViolationReport(
        generated_at=time.time(), layer="state_violation", rule_count=0,
        plan_count=0, finding_count=0, rules=[], forbidden_transition_plans=[], findings=[],
        data_sources={},
        next_best_actions=["Run identity_lab, object_tracker, workflow_state_machine, mutation_engine and guarded_executor before State Violation Engine."],
    )
