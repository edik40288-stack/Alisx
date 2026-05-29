from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any
import warnings

from .proof_contract import FINAL_DECISIONS, ProofContract
from .verifier_engines import run_verifier_engines
from alisx.nexus.role_policy import forbidden_sources_in

TARGET_PIPELINE = (
    "capture",
    "model",
    "probe_planning",
    "safety_gate",
    "execution",
    "replay_validation",
    "evidence",
    "final_decision",
    "report",
)


@dataclass(frozen=True)
class DecisionResult:
    verdict: str
    reason: str
    verifier_results: list[dict[str, Any]]
    external_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def decide_contract(contract: ProofContract) -> DecisionResult:
    """Deprecated proof_v3 compatibility adapter.

    Canonical final-decision authority is alisx.decisions.decision_engine.DecisionEngine.
    This function preserves legacy ProofContract behavior only for old callers;
    canonical pipeline/reporting must not treat this module as an authority.
    """
    warnings.warn(
        "alisx.nexus.proof_v3.decision_engine is compat-only; use alisx.decisions.decision_engine",
        DeprecationWarning,
        stacklevel=2,
    )
    external_hint = str(contract.external_decision_hint or "").upper() or None
    verifier_results = run_verifier_engines(contract)
    result_dicts = [r.to_dict() for r in verifier_results]

    safety = str(contract.safety_classification or "").upper()
    forbidden_sources = forbidden_sources_in(contract.sources)
    if forbidden_sources and external_hint == "CONFIRMED":
        verdict = "INCONCLUSIVE"
        reason = "hypothesis-only sources cannot promote to CONFIRMED: " + ",".join(forbidden_sources)
    elif safety in {"BLOCKED_BY_SAFETY", "UNSAFE", "SAFETY_BLOCKED"}:
        verdict = "BLOCKED_BY_SAFETY"
        reason = "safety gate blocked verification"
    elif external_hint == "BLOCKED_BY_SCOPE":
        verdict = "BLOCKED_BY_SCOPE"
        reason = "scope gate blocked verification"
    elif external_hint == "ERROR":
        verdict = "ERROR"
        reason = "upstream execution/verifier reported error"
    elif external_hint == "REFUTED":
        verdict = "REFUTED"
        reason = "upstream evidence refuted the hypothesis"
    elif all(r.passed for r in verifier_results):
        verdict = "INCONCLUSIVE"
        reason = "legacy proof_v3 adapter is verification-ready only; canonical DecisionEngine must issue final CONFIRMED"
    else:
        verdict = "INCONCLUSIVE"
        failed = [r.engine for r in verifier_results if not r.passed]
        reason = "legacy proof_v3 adapter missing verification signals: " + ",".join(failed)

    if verdict not in FINAL_DECISIONS:
        verdict = "ERROR"
        reason = "DecisionEngine produced non-final verdict"

    contract.decision_engine_verdict = verdict
    contract.decision_trace = result_dicts
    contract.pipeline_stage = "final_decision"
    return DecisionResult(verdict, reason, result_dicts, external_hint)
