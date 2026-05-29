from __future__ import annotations

from alisx.authority import can_issue_final_decision, is_legacy_proof_adapter
from alisx.legacy_proof_migration import migrate_legacy_proof_status
from alisx.nexus.proof_v3.proof_contract import ProofContract
from alisx.nexus.proof_v3.decision_engine import decide_contract


def test_legacy_confirmed_labels_are_downgraded_to_signals():
    assert migrate_legacy_proof_status("CONFIRMED").migrated_status == "LEGACY_ACCESS_SIGNAL"
    assert migrate_legacy_proof_status("IMPACT_CONFIRMED").migrated_status == "LEGACY_IMPACT_SIGNAL"
    assert migrate_legacy_proof_status("OWNERSHIP_IMPACT_CONFIRMED").migrated_status == "LEGACY_OWNERSHIP_IMPACT_SIGNAL"
    assert not migrate_legacy_proof_status("CONFIRMED").final_decision_allowed


def test_only_canonical_decision_engine_can_issue_final_decision():
    assert can_issue_final_decision("alisx.decisions.decision_engine")
    assert not can_issue_final_decision("alisx.nexus.proof_v3.decision_engine")
    assert is_legacy_proof_adapter("alisx.nexus.proof_v3.decision_engine")


def test_proof_v3_decision_adapter_never_confirms_even_when_structural_signals_pass():
    contract = ProofContract(
        contract_id="legacy-proof",
        impact="private wallet exposure",
        live_replay_attacker_victim={"attacker": "a", "victim": "v"},
        security_boundary_breach={"type": "forced_foreign_object", "owner_marker_breach": True},
        repeatability=2,
        safety_classification="SAFE_READ",
        evidence_refs=["ev-1"],
    )
    result = decide_contract(contract)
    assert result.verdict == "INCONCLUSIVE"
    assert "legacy proof_v3 adapter" in result.reason
