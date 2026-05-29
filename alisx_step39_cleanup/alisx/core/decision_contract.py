from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Iterable


DECISION_ENGINE_AUTHORITY = "alisx.decisions.decision_engine.DecisionEngine"


class FinalStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    CONFIRMED_HIGH_CONFIDENCE = "CONFIRMED_HIGH_CONFIDENCE"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED_BY_SCOPE = "BLOCKED_BY_SCOPE"
    BLOCKED_BY_SAFETY = "BLOCKED_BY_SAFETY"
    ERROR = "ERROR"


class OffensiveVerdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


class ReportingVerdict(str, Enum):
    REPORT_READY = "REPORT_READY"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    INTERNAL_ONLY = "INTERNAL_ONLY"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


LEGACY_STATUS_ADAPTER: dict[str, FinalStatus] = {
    "proof_ready": FinalStatus.INCONCLUSIVE,
    "safe_boundary_ready": FinalStatus.INCONCLUSIVE,
    "boundary_ready": FinalStatus.INCONCLUSIVE,
    "deterministic_proof_ready": FinalStatus.INCONCLUSIVE,
    "confirmed_contract": FinalStatus.INCONCLUSIVE,
}


@dataclass(frozen=True)
class EvidenceRef:
    ref_id: str
    kind: str = "generic"
    path: str | None = None
    hash: str | None = None
    private: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EngineDecisionSignals:
    """Non-final engine output consumed by DecisionEngine.

    Engines, hunters, proof adapters and reporters should emit these signals
    instead of terminal verdicts. DecisionEngine is the only component allowed
    to convert signals into a final VerificationDecision.
    """

    probe_result: dict[str, Any] = field(default_factory=dict)
    execution_result: dict[str, Any] = field(default_factory=dict)
    evidence_refs: list[EvidenceRef] = field(default_factory=list)
    markers: dict[str, Any] = field(default_factory=dict)
    executed_check: bool = False
    impact: str = ""
    reproducibility: str = "unknown"
    safety_classification: str = "unknown"

    def to_attempt(self, *, attempt_id: str, engine: str) -> "VerificationAttempt":
        return VerificationAttempt(
            attempt_id=attempt_id,
            engine=engine,
            executed_check=self.executed_check,
            status=FinalStatus.INCONCLUSIVE,
            evidence_refs=list(self.evidence_refs),
            reproducibility=self.reproducibility,
            safety_classification=self.safety_classification,
            details={
                "probe_result": self.probe_result,
                "execution_result": self.execution_result,
                "markers": self.markers,
                "decision_signals": {**self.probe_result, **self.execution_result, **self.markers},
            },
        )


@dataclass(frozen=True)
class VerificationAttempt:
    attempt_id: str
    engine: str
    executed_check: bool = False
    status: FinalStatus = FinalStatus.INCONCLUSIVE
    evidence_refs: list[EvidenceRef] = field(default_factory=list)
    reproducibility: str = "unknown"
    safety_classification: str = "unknown"
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["evidence_refs"] = [ref.to_dict() for ref in self.evidence_refs]
        return data


@dataclass
class FindingCandidate:
    candidate_id: str
    title: str = ""
    source: str = "unknown"
    target: dict[str, Any] = field(default_factory=dict)
    hypothesis: str = ""
    impact: str = ""
    safety_classification: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationDecision:
    status: FinalStatus
    candidate_id: str
    reason: str = ""
    evidence_refs: list[EvidenceRef] = field(default_factory=list)
    attempts: list[VerificationAttempt] = field(default_factory=list)
    impact: str = ""
    reproducibility: str = "unknown"
    safety_classification: str = "unknown"
    executed_check: bool = False
    missing_requirements: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    final_authority: str = ""
    offensive_verdict: str = ""
    reporting_verdict: str = ""
    created_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if isinstance(self.status, str):
            self.status = FinalStatus(self.status.upper())
        if not self.offensive_verdict:
            self.offensive_verdict = offensive_verdict_for_status(self.status)  # type: ignore[misc]
        if not self.reporting_verdict:
            self.reporting_verdict = reporting_verdict_for_status(self.status)  # type: ignore[misc]
        if self.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}:
            missing = confirmed_missing_requirements(self)
            if self.final_authority != DECISION_ENGINE_AUTHORITY:
                missing.append("final_authority")
            if missing:
                raise ValueError("CONFIRMED requires DecisionEngine authority, executable verification and evidence: " + ", ".join(missing))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["evidence_refs"] = [ref.to_dict() for ref in self.evidence_refs]
        data["attempts"] = [attempt.to_dict() for attempt in self.attempts]
        return data


def offensive_verdict_for_status(status: FinalStatus | str) -> str:
    final_status = status if isinstance(status, FinalStatus) else FinalStatus(str(status).upper())
    if final_status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}:
        return OffensiveVerdict.CONFIRMED.value
    if final_status == FinalStatus.REFUTED:
        return OffensiveVerdict.REFUTED.value
    if final_status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY}:
        return OffensiveVerdict.BLOCKED.value
    if final_status == FinalStatus.ERROR:
        return OffensiveVerdict.ERROR.value
    return OffensiveVerdict.INCONCLUSIVE.value


def reporting_verdict_for_status(status: FinalStatus | str) -> str:
    final_status = status if isinstance(status, FinalStatus) else FinalStatus(str(status).upper())
    if final_status == FinalStatus.CONFIRMED:
        return ReportingVerdict.REPORT_READY.value
    if final_status == FinalStatus.CONFIRMED_HIGH_CONFIDENCE:
        return ReportingVerdict.NEEDS_MORE_EVIDENCE.value
    if final_status == FinalStatus.REFUTED:
        return ReportingVerdict.INTERNAL_ONLY.value
    if final_status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY}:
        return ReportingVerdict.BLOCKED.value
    if final_status == FinalStatus.ERROR:
        return ReportingVerdict.ERROR.value
    return ReportingVerdict.NEEDS_MORE_EVIDENCE.value


def stable_id(seed: Any, prefix: str = "dc") -> str:
    raw = json.dumps(seed, sort_keys=True, ensure_ascii=False, default=str)
    return f"{prefix}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:20]}"


def adapt_legacy_status(status: str, *, executed_proof: bool = False) -> FinalStatus:
    normalized = str(status or "").strip().lower()
    if normalized == "deterministic_proof_ready" and not executed_proof:
        return FinalStatus.INCONCLUSIVE
    if normalized in LEGACY_STATUS_ADAPTER:
        return LEGACY_STATUS_ADAPTER[normalized]
    upper = normalized.upper()
    if upper in FinalStatus.__members__:
        return FinalStatus[upper]
    return FinalStatus.INCONCLUSIVE


def confirmed_missing_requirements(decision: VerificationDecision) -> list[str]:
    missing: list[str] = []
    if not decision.executed_check:
        missing.append("executed_check")
    if not decision.evidence_refs:
        missing.append("evidence_refs")
    if not str(decision.impact or "").strip():
        missing.append("impact")
    if str(decision.reproducibility or "").strip().lower() in {"", "unknown", "none", "not_checked"}:
        missing.append("reproducibility")
    if str(decision.safety_classification or "").strip().lower() in {"", "unknown", "unclassified", "none"}:
        missing.append("safety_classification")
    return missing


def make_decision(
    *,
    candidate: FindingCandidate | str,
    status: str | FinalStatus,
    reason: str = "",
    evidence_refs: Iterable[EvidenceRef] | None = None,
    attempts: Iterable[VerificationAttempt] | None = None,
    impact: str = "",
    reproducibility: str = "unknown",
    safety_classification: str = "unknown",
    executed_check: bool = False,
    final_authority: str = "",
) -> VerificationDecision:
    candidate_id = candidate.candidate_id if isinstance(candidate, FindingCandidate) else str(candidate)
    refs = list(evidence_refs or [])
    attempt_list = list(attempts or [])
    final_status = status if isinstance(status, FinalStatus) else adapt_legacy_status(str(status))
    decision = VerificationDecision(
        status=final_status,
        candidate_id=candidate_id,
        reason=reason,
        evidence_refs=refs,
        attempts=attempt_list,
        impact=impact,
        reproducibility=reproducibility,
        safety_classification=safety_classification,
        executed_check=executed_check,
        final_authority=final_authority,
    )
    decision.missing_requirements = confirmed_missing_requirements(decision)
    return decision
