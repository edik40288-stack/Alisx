from __future__ import annotations

import pytest

from alisx.core.decision_contract import (
    DECISION_ENGINE_AUTHORITY,
    EngineDecisionSignals,
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    adapt_legacy_status,
    make_decision,
)


def test_legacy_statuses_never_promote_to_confirmed():
    for status in [
        "proof_ready",
        "safe_boundary_ready",
        "boundary_ready",
        "deterministic_proof_ready",
        "confirmed_contract",
    ]:
        assert adapt_legacy_status(status) == FinalStatus.INCONCLUSIVE


def test_confirmed_requires_executed_check_evidence_impact_reproducibility_and_safety():
    with pytest.raises(ValueError) as err:
        VerificationDecision(status=FinalStatus.CONFIRMED, candidate_id="cand-1")
    message = str(err.value)
    assert "executed_check" in message
    assert "evidence_refs" in message
    assert "impact" in message
    assert "reproducibility" in message
    assert "safety_classification" in message
    assert "final_authority" in message


def test_direct_confirmed_decision_is_rejected_even_with_full_evidence():
    ref = EvidenceRef(ref_id="ev-1", kind="replay", hash="abc")
    attempt = VerificationAttempt(
        attempt_id="att-1",
        engine="live_replay",
        executed_check=True,
        status=FinalStatus.CONFIRMED,
        evidence_refs=[ref],
        reproducibility="repeatable_ge_2",
        safety_classification="SAFE_AUTHORIZED_SCOPE",
    )
    with pytest.raises(ValueError) as err:
        make_decision(
        candidate=FindingCandidate(candidate_id="cand-1", impact="foreign object read"),
        status="CONFIRMED",
        executed_check=True,
        evidence_refs=[ref],
        attempts=[attempt],
        impact="foreign object read",
        reproducibility="repeatable_ge_2",
        safety_classification="SAFE_AUTHORIZED_SCOPE",
        )
    assert "final_authority" in str(err.value)


def test_decision_engine_authority_can_create_valid_confirmed_decision():
    ref = EvidenceRef(ref_id="ev-1", kind="replay", hash="abc")
    attempt = VerificationAttempt(
        attempt_id="att-1",
        engine="live_replay",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[ref],
        reproducibility="repeatable_ge_2",
        safety_classification="SAFE_AUTHORIZED_SCOPE",
    )
    decision = make_decision(
        candidate=FindingCandidate(candidate_id="cand-1", impact="foreign object read"),
        status="CONFIRMED",
        executed_check=True,
        evidence_refs=[ref],
        attempts=[attempt],
        impact="foreign object read",
        reproducibility="repeatable_ge_2",
        safety_classification="SAFE_AUTHORIZED_SCOPE",
        final_authority=DECISION_ENGINE_AUTHORITY,
    )
    assert decision.status == FinalStatus.CONFIRMED
    assert decision.missing_requirements == []
    assert decision.to_dict()["status"] == "CONFIRMED"


def test_confirmed_contract_adapter_is_inconclusive_even_when_name_sounds_final():
    decision = make_decision(candidate="cand-legacy", status="confirmed_contract")
    assert decision.status == FinalStatus.INCONCLUSIVE


def test_engine_decision_signals_convert_to_non_final_attempt():
    ref = EvidenceRef(ref_id="ev-signal")
    signals = EngineDecisionSignals(
        probe_result={"candidate": True},
        execution_result={"actual_unauthorized_access": True},
        evidence_refs=[ref],
        markers={"owner_marker_observed": True},
        executed_check=True,
        reproducibility="replay_stable",
        safety_classification="SAFE_READ",
    )
    attempt = signals.to_attempt(attempt_id="att-signal", engine="unit")
    assert attempt.status == FinalStatus.INCONCLUSIVE
    assert attempt.executed_check is True
    assert attempt.evidence_refs == [ref]
    assert attempt.details["decision_signals"]["owner_marker_observed"] is True
