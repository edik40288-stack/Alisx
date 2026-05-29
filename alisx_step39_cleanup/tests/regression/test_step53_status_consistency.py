from pathlib import Path

from alisx.core.evidence_contract import load_contracts, sync_execution_results, sync_proof_contracts, sync_replay_results
from alisx.nexus.proof_v3 import run_proof_core_v3
from alisx.reporting.runtime_confirmation_bridge import synthesize_runtime_confirmed_decisions


def test_confirmed_candidate_cannot_have_proof_confirmed_false(tmp_path: Path):
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    reports.mkdir(); proofs.mkdir()
    mutation_id = "mut_status_consistency"
    execution_id = "exec_status_consistency"
    replay_id = "replay_status_consistency"

    sync_execution_results(reports, [{
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "candidate_id": "cand_status_consistency",
        "target_url": "http://127.0.0.1:8000/graphql",
        "method": "POST",
        "status": "EXECUTED",
        "dry_run": False,
        "response": {"status_code": 200, "body_preview": "victim private secret FLAG{STATUS_SYNC}"},
        "request": {"url": "http://127.0.0.1:8000/graphql", "method": "POST"},
        "expected_signal": "foreign object private marker",
        "required_actor": "attacker",
    }])
    sync_replay_results(reports, [{
        "replay_id": replay_id,
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "status": "STABLE",
        "stable": True,
    }])
    sync_proof_contracts(reports, [{
        "contract_id": "proof_status_consistency",
        "mutation_id": mutation_id,
        "execution_id": execution_id,
        "replay_id": replay_id,
        "impact": "GraphQL exposed victim private secret",
        "safety_classification": "authorized_lab_boundary",
        "security_boundary_breach": {"type": "forced_foreign_object"},
        "live_replay_attacker_victim": {"attacker": "attacker", "victim": "victim"},
        "repeatability": 2,
        "evidence_refs": ["EVIDENCE_CONTRACTS.json#mut_status_consistency"],
    }])

    proof = run_proof_core_v3(reports_dir=reports, proofs_dir=proofs, top=10)
    assert proof["confirmed_count"] == 1
    decisions = synthesize_runtime_confirmed_decisions(reports)
    assert decisions

    payload = load_contracts(reports)
    rows = payload["contracts"]
    confirmed_rows = [r for r in rows if r.get("decision_status") in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}]
    assert confirmed_rows
    for row in confirmed_rows:
        assert row.get("proof_confirmed") is True
        assert row.get("unified_status") == "CONFIRMED"
        assert row.get("verification_stage") == "CONFIRMED"


def test_evidence_contract_progresses_through_single_status_flow(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    mutation_id = "mut_progress"
    execution_id = "exec_progress"

    sync_execution_results(reports, [{
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "target_url": "http://127.0.0.1:8000/graphql",
        "method": "POST",
        "status": "EXECUTED",
        "dry_run": False,
        "response": {"status_code": 200, "body_preview": "ok"},
    }])
    row = load_contracts(reports)["contracts"][0]
    assert row["unified_status"] == "EXECUTED"

    sync_replay_results(reports, [{
        "replay_id": "replay_progress",
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "status": "STABLE",
        "stable": True,
    }])
    row = load_contracts(reports)["contracts"][0]
    assert row["unified_status"] == "REPLAY_STABLE"
