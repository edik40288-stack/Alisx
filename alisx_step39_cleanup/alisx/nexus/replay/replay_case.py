from __future__ import annotations

"""Canonical Replay Harness data model.

Replay Harness is the single owner of repeatability checks between guarded
execution/differential evidence and Proof Core v3. It does not generate
mutations and it does not bypass Guarded Executor policy.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import hashlib
import json
import time


@dataclass(slots=True)
class ReplayRequestSpec:
    kind: str
    url: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    actor: str = "unknown"
    source: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ReplayObservation:
    step: str
    status: str
    status_code: int | None = None
    body_hash: str = ""
    body_preview: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float | None = None
    error: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ReplayCase:
    replay_id: str
    execution_id: str
    mutation_id: str
    target_url: str
    method: str
    mutation_reason: str = "unknown"
    required_actor: str = "unknown"
    baseline: ReplayRequestSpec | None = None
    mutation: ReplayRequestSpec | None = None
    cross_account: ReplayRequestSpec | None = None
    expected_signal: str = "differential_required"
    safe_replay_count: int = 2
    proof_requirements: dict[str, Any] = field(default_factory=dict)
    required_steps: list[str] = field(default_factory=lambda: ["baseline", "mutation", "baseline_repeat", "mutation_repeat", "cross_account_check"])
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.safe_replay_count = max(1, int(self.safe_replay_count or 1))
        steps = []
        for i in range(self.safe_replay_count):
            if i == 0:
                steps.extend(["baseline", "mutation"])
            elif i == 1:
                steps.extend(["baseline_repeat", "mutation_repeat"])
            else:
                steps.extend([f"baseline_repeat_{i}", f"mutation_repeat_{i}"])
        if self.proof_requirements.get("cross_account_required", True):
            steps.append("cross_account_check")
        self.required_steps = steps
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.baseline:
            data["baseline"] = self.baseline.to_dict()
        if self.mutation:
            data["mutation"] = self.mutation.to_dict()
        if self.cross_account:
            data["cross_account"] = self.cross_account.to_dict()
        return data


@dataclass(slots=True)
class ReplayCaseResult:
    replay_id: str
    execution_id: str
    mutation_id: str
    target_url: str
    status: str
    stable: bool
    replay_proof: dict[str, Any]
    observations: list[ReplayObservation] = field(default_factory=list)
    missing_steps: list[str] = field(default_factory=list)
    reason: str = ""
    failure_reason: str = ""
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "replay_id": self.replay_id,
            "execution_id": self.execution_id,
            "mutation_id": self.mutation_id,
            "target_url": self.target_url,
            "status": self.status,
            "stable": self.stable,
            "replay_proof": self.replay_proof,
            "observations": [o.to_dict() for o in self.observations],
            "missing_steps": self.missing_steps,
            "reason": self.reason,
            "failure_reason": self.failure_reason,
            "confidence": self.confidence,
        }


def stable_replay_id(seed: dict[str, Any]) -> str:
    raw = json.dumps(seed, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
