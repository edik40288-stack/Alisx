from pathlib import Path

from alisx.core.evidence_contract import sync_execution_results, sync_replay_results, sync_proof_contracts
from alisx.nexus.proof_v3 import run_proof_core_v3


def test_ready_evidence_contract_becomes_confirmed_replay_backed_proof_contract(tmp_path: Path):
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    reports.mkdir(); proofs.mkdir()
    mutation_id = "mut_victim_project_secret"
    execution_id = "exec_victim_project_secret"
    replay_id = "replay_victim_project_secret"

    sync_execution_results(reports, [{
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "candidate_id": "cand_graphql_secret",
        "target_url": "http://127.0.0.1:8000/graphql",
        "method": "POST",
        "status": "EXECUTED",
        "dry_run": False,
        "response": {"status_code": 200, "body_preview": "victim payroll private project secret FLAG{GRAPHQL_AUTHZ}"},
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
        "contract_id": "proof_graphql_secret",
        "mutation_id": mutation_id,
        "execution_id": execution_id,
        "replay_id": replay_id,
        "impact": "GraphQL exposed victim private project secret",
        "safety_classification": "authorized_lab_boundary",
        "security_boundary_breach": {"type": "forced_foreign_object"},
        "live_replay_attacker_victim": {"attacker": "attacker", "victim": "victim"},
        "repeatability": 2,
        "evidence_refs": ["EVIDENCE_CONTRACTS.json#mut_victim_project_secret"],
    }])

    result = run_proof_core_v3(reports_dir=reports, proofs_dir=proofs, top=20)

    assert result["confirmed_count"] == 1
    confirmed = result["confirmed_contracts"][0]
    assert confirmed["verdict"] == "CONFIRMED"
    assert confirmed["replay_proof"]["execution_id"] == execution_id
    assert confirmed["replay_proof"]["replay_id"] == replay_id
    assert confirmed["evidence_refs"]
