from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from alisx.core.decision_contract import FinalStatus, VerificationDecision
from alisx.core.verification_stage import is_reportable_confirmed


@dataclass(frozen=True)
class Reportability:
    public_report: bool
    internal_report: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"public_report": self.public_report, "internal_report": self.internal_report, "reason": self.reason}


def reportability_for_decision(decision: VerificationDecision) -> Reportability:
    if decision.status == FinalStatus.CONFIRMED and is_reportable_confirmed(decision):
        return Reportability(True, True, "confirmed_with_execution_and_readback_evidence")
    if decision.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}:
        return Reportability(False, True, "not_public_confirmed_until_execution_and_readback_evidence")
    if decision.status == FinalStatus.REFUTED:
        return Reportability(False, True, "refuted_internal_trace")
    if decision.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.ERROR}:
        return Reportability(False, True, "non_reportable_terminal_status")
    return Reportability(False, True, "inconclusive_internal_only")
