from __future__ import annotations

"""Concurrency plan helpers.

This file intentionally does not execute network requests. It only compiles
executor-neutral concurrency instructions that guarded proof/replay layers can
consume after explicit policy approval.
"""

from dataclasses import asdict, dataclass
from typing import Any

from .mutation_plan import MutationCandidate


@dataclass(slots=True)
class ConcurrencyPlan:
    mutation_id: str
    request_id: str
    parallelism: int
    delay_ms: int
    requires_lock: bool = True
    requires_before_after_snapshot: bool = True
    execution_mode: str = "proof_gate_required"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compile_concurrency_plans(candidates: list[MutationCandidate]) -> list[ConcurrencyPlan]:
    plans: list[ConcurrencyPlan] = []
    for c in candidates:
        if c.family != "timing":
            continue
        profile = (c.mutated_request or {}).get("timing_profile") or {}
        plans.append(ConcurrencyPlan(
            mutation_id=c.mutation_id,
            request_id=c.target.request_id,
            parallelism=int(profile.get("parallelism", 1)),
            delay_ms=int(profile.get("delay_ms", 0)),
        ))
    return plans
