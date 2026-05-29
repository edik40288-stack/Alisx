from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Callable

from .proof_contract import ProofContract


@dataclass(frozen=True)
class VerifierEngineResult:
    engine: str
    passed: bool
    reason: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _breach_type(contract: ProofContract) -> str:
    return str(contract.security_boundary_breach.get("type") or contract.security_boundary_breach.get("breach_type") or "").lower()


def _live_replay_pair_engine(contract: ProofContract) -> VerifierEngineResult:
    live = contract.live_replay_attacker_victim or {}
    passed = bool(live.get("attacker") and live.get("victim"))
    return VerifierEngineResult(
        "live_replay_pair_engine",
        passed,
        "attacker/victim live replay contexts present" if passed else "missing attacker/victim live replay pair",
        {"has_attacker": bool(live.get("attacker")), "has_victim": bool(live.get("victim"))},
    )


def _boundary_breach_engine(contract: ProofContract) -> VerifierEngineResult:
    breach = contract.security_boundary_breach or {}
    breach_type = _breach_type(contract)
    marker = bool(breach.get("owner_marker_breach") or breach.get("capability_marker_breach") or breach.get("state_transition_bypass"))
    passed = breach_type in {"forced_foreign_object", "forbidden_transition", "owner_marker_breach", "capability_marker_breach", "state_transition_bypass"} or marker
    return VerifierEngineResult(
        "boundary_breach_engine",
        passed,
        "forced foreign object / forbidden transition / marker breach proven" if passed else "no security boundary breach proven",
        {"breach_type": breach_type or None, "marker_breach": marker},
    )


def _repeatability_engine(contract: ProofContract) -> VerifierEngineResult:
    repeatability = int(contract.repeatability or 0)
    passed = repeatability >= 2
    return VerifierEngineResult(
        "repeatability_engine",
        passed,
        "repeatability >= 2" if passed else "repeatability below 2",
        {"repeatability": repeatability},
    )


def _safety_gate_engine(contract: ProofContract) -> VerifierEngineResult:
    safety = str(contract.safety_classification or "").upper()
    blocked = safety in {"BLOCKED_BY_SAFETY", "UNSAFE", "SAFETY_BLOCKED"}
    passed = bool(safety and safety not in {"UNKNOWN", "UNCLASSIFIED"}) and not blocked
    return VerifierEngineResult(
        "safety_gate_engine",
        passed,
        "safety classification allows bounded verification" if passed else "missing or blocking safety classification",
        {"safety_classification": contract.safety_classification},
    )


def _evidence_integrity_engine(contract: ProofContract) -> VerifierEngineResult:
    passed = bool(contract.evidence_refs)
    return VerifierEngineResult(
        "evidence_integrity_engine",
        passed,
        "evidence refs present" if passed else "missing evidence refs",
        {"evidence_ref_count": len(contract.evidence_refs or [])},
    )


def _impact_engine(contract: ProofContract) -> VerifierEngineResult:
    impact = str(contract.impact or "").strip()
    passed = bool(impact) and impact.lower() != "unknown"
    return VerifierEngineResult(
        "impact_engine",
        passed,
        "impact is described" if passed else "impact missing",
        {"impact": contract.impact},
    )


VERIFIER_ENGINES: tuple[Callable[[ProofContract], VerifierEngineResult], ...] = (
    _live_replay_pair_engine,
    _boundary_breach_engine,
    _repeatability_engine,
    _safety_gate_engine,
    _evidence_integrity_engine,
    _impact_engine,
)


def run_verifier_engines(contract: ProofContract) -> list[VerifierEngineResult]:
    """Internal ALISX verifier engines.

    These replace external mini-verifier truth decisions. Legacy reports may feed
    evidence into the contract, but only these engines can support final decision.
    """
    return [engine(contract) for engine in VERIFIER_ENGINES]
