from __future__ import annotations

import json
from pathlib import Path

from alisx.core.decision_contract import FinalStatus
from alisx.decisions.decision_engine import DecisionEngine
from alisx.proof.proof_contracts import build_proof_contract
from alisx.proof.proof_core_v3 import ProofCoreV3
from alisx.reporting.runtime_confirmation_bridge import synthesize_runtime_confirmed_decisions


def test_polygon_flag_file_without_execution_does_not_confirm(tmp_path: Path) -> None:
    (tmp_path / "polygon_flags_runtime.json").write_text(
        json.dumps({"BUG_1_JWT_CLAIM_INJECTION": True, "BUG_2_NEGATIVE_TRANSFER_RACE": False}),
        encoding="utf-8",
    )

    decisions = synthesize_runtime_confirmed_decisions(tmp_path)

    assert decisions == []


def test_nested_runtime_observation_requires_live_execution_and_readback() -> None:
    contract = build_proof_contract({
        "observation": {
            "project_runtime_confirmed": True,
            "actual_unauthorized_access": True,
        },
        "evidence_refs": ["runtime.json"],
        "impact": "victim private data exposed",
        "repeatability": 2,
    })

    proof = ProofCoreV3().evaluate(contract)
    decision = DecisionEngine().decide_proof_contract(contract)

    assert proof["verdict"] == "INCONCLUSIVE"
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert "execution" in decision.reason or "readback" in decision.reason


def test_live_runtime_receipt_with_readback_becomes_confirmed_decision(tmp_path: Path) -> None:
    (tmp_path / "runtime_execution.json").write_text(
        json.dumps({
            "receipt_id": "BUG_1_JWT_CLAIM_INJECTION",
            "project_runtime_confirmed": True,
            "live_executed": True,
            "executed_check": True,
            "readback_verified": True,
            "state_changed": True,
            "actual_unauthorized_access": True,
            "expected_deny": True,
            "owner_marker_observed": True,
            "private_marker_observed": True,
            "evidence_refs": ["runtime_execution.json"],
            "impact": "victim private data exposed",
            "repeatability": 2,
        }),
        encoding="utf-8",
    )

    decisions = synthesize_runtime_confirmed_decisions(tmp_path)

    assert [d.candidate_id for d in decisions] == ["runtime_BUG_1_JWT_CLAIM_INJECTION"]
    assert decisions[0].status == FinalStatus.CONFIRMED


def test_non_executed_or_false_flag_does_not_confirm(tmp_path: Path) -> None:
    (tmp_path / "polygon_flags_runtime.json").write_text(
        json.dumps({"BUG_1_JWT_CLAIM_INJECTION": False}),
        encoding="utf-8",
    )

    assert synthesize_runtime_confirmed_decisions(tmp_path) == []
