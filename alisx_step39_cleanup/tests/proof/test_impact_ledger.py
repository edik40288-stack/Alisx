from alisx.core.decision_contract import EvidenceRef, FindingCandidate, VerificationAttempt, FinalStatus
from alisx.decisions.decision_engine import DecisionEngine
from alisx.proof.impact_ledger import build_impact_ledger
from alisx.proof.proof_core_v3 import ProofCoreV3


def test_impact_ledger_binds_owner_state_and_readback():
    ledger = build_impact_ledger({
        "attacker_identity": "attacker-1",
        "victim_identity": "victim-9",
        "object_id": "invoice-55",
        "object_owner": "victim-9",
        "expected_policy": "deny",
        "evidence_refs": ["before.json", "after.json"],
        "before": {"id": "invoice-55", "owner_id": "victim-9", "status": "draft"},
        "after_readback": {"id": "invoice-55", "owner_id": "victim-9", "status": "approved"},
    })
    assert ledger.signals["attacker_ne_owner"] is True
    assert ledger.signals["object_belongs_to_victim"] is True
    assert ledger.signals["readback_verified"] is True
    assert ledger.signals["state_changed"] is True
    assert ledger.signals["state_bypass"] is True
    assert "status" in ledger.material_diff_keys


def test_proof_core_confirms_full_before_after_cross_owner_proof():
    proof = ProofCoreV3().evaluate({
        "attacker_identity": "attacker-1",
        "victim_identity": "victim-9",
        "foreign_object_id": "invoice-55",
        "object_owner": "victim-9",
        "expected_policy": "deny",
        "actual_result": "allowed",
        "status_code": 200,
        "response_marker": "victim private invoice approved",
        "repeatability": "stable",
        "impact": "state change",
        "evidence_refs": ["before.json", "after.json"],
        "before": {"id": "invoice-55", "owner_id": "victim-9", "status": "draft"},
        "after_readback": {"id": "invoice-55", "owner_id": "victim-9", "status": "approved"},
    })
    assert proof["verdict"] == "CONFIRMED"
    assert proof["impact_ledger"]["signals"]["state_bypass"] is True


def test_decision_engine_uses_impact_ledger_signals_from_attempt_details():
    candidate = FindingCandidate(
        candidate_id="cand-ledger-1",
        title="cross-owner state change",
        impact="state change",
        safety_classification="authorized_lab_boundary",
    )
    attempt = VerificationAttempt(
        attempt_id="a1",
        engine="ledger_test",
        executed_check=True,
        evidence_refs=[EvidenceRef("before-after", kind="readback")],
        reproducibility="stable",
        safety_classification="authorized_lab_boundary",
        details={
            "observation": {
                "attacker_identity": "attacker-1",
                "victim_identity": "victim-9",
                "object_id": "invoice-55",
                "object_owner": "victim-9",
                "expected_policy": "deny",
                "before": {"id": "invoice-55", "owner_id": "victim-9", "status": "draft"},
                "after_readback": {"id": "invoice-55", "owner_id": "victim-9", "status": "approved"},
            }
        },
    )
    decision = DecisionEngine().decide(candidate, [attempt] * 7, expected_policy="deny", impact="state change")
    assert decision.status == FinalStatus.CONFIRMED
    assert decision.metadata["confidence"]["score"] >= 0
