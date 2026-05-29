from __future__ import annotations

"""Verification scheduler with ALISX noise-control priorities."""

from dataclasses import dataclass, field
from typing import Any, Iterable

from alisx.core.noise_control import NoiseAssessment, assess_candidate


@dataclass(frozen=True)
class ScheduledCandidate:
    candidate: dict[str, Any]
    priority: int
    queue: str
    assessment: NoiseAssessment
    final_status_hint: str = "INCONCLUSIVE"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate": dict(self.candidate),
            "priority": self.priority,
            "queue": self.queue,
            "assessment": self.assessment.to_dict(),
            "final_status_hint": self.final_status_hint,
            "reasons": list(self.reasons),
        }


class VerificationScheduler:
    def schedule(self, candidates: Iterable[dict[str, Any]]) -> list[ScheduledCandidate]:
        scheduled: list[ScheduledCandidate] = []
        for candidate in candidates:
            diff = candidate.get("semantic_diff") if isinstance(candidate.get("semantic_diff"), dict) else None
            assessment = assess_candidate(candidate, diff=diff)
            if not assessment.should_create_finding:
                continue
            hint = "INCONCLUSIVE"
            if candidate.get("role_differential") and not (candidate.get("owner_markers") or candidate.get("capability_markers") or candidate.get("foreign_owner_marker_visible")):
                hint = "INCONCLUSIVE"
            scheduled.append(ScheduledCandidate(dict(candidate), assessment.priority, assessment.queue, assessment, hint, assessment.reasons))
        return sorted(scheduled, key=lambda item: item.priority, reverse=True)

    def high_priority(self, candidates: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.schedule(candidates) if item.queue == "high"]


def schedule_verification(candidates: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item.to_dict() for item in VerificationScheduler().schedule(candidates)]
