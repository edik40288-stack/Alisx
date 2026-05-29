from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
import time


@dataclass(slots=True)
class ResponseObservation:
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body_preview: str = ""
    body_hash: str = ""
    elapsed_ms: float | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class GuardedExecutionResult:
    execution_id: str
    mutation_id: str
    target_url: str
    method: str
    guard_allowed: bool
    dry_run: bool
    status: str
    reason: str
    response: ResponseObservation = field(default_factory=ResponseObservation)
    expected_signal: str = "differential_required"
    required_actor: str = "unknown"
    required_state: str = "unknown"
    safe_replay_count: int = 2
    execution_policy: dict[str, Any] = field(default_factory=dict)
    proof_requirements: dict[str, Any] = field(default_factory=dict)
    checks: dict[str, Any] = field(default_factory=dict)
    request: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if hasattr(self.response, "to_dict"):
            data["response"] = self.response.to_dict()
        return data


@dataclass(slots=True)
class GuardedExecutorReport:
    generated_at: float
    plan_count: int
    attempted_count: int
    allowed_count: int
    dry_run_count: int
    executed_count: int
    blocked_count: int
    results: list[GuardedExecutionResult]
    policy: dict[str, Any]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "plan_count": self.plan_count,
            "attempted_count": self.attempted_count,
            "allowed_count": self.allowed_count,
            "dry_run_count": self.dry_run_count,
            "executed_count": self.executed_count,
            "blocked_count": self.blocked_count,
            "results": [r.to_dict() for r in self.results],
            "policy": self.policy,
            "next_best_actions": self.next_best_actions,
        }
