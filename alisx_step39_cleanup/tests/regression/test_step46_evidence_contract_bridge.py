from pathlib import Path

from alisx.core.evidence_contract import (
    load_contracts,
    sync_execution_results,
    sync_replay_results,
    sync_proof_contracts,
)
from alisx.reporting.runtime_confirmation_bridge import synthesize_runtime_confirmed_decisions


def test_evidence_contract_links_execution_replay_proof_to_decision(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    mutation_id = "mut_graphql_secret_1"
    execution_id = "exec_1"
    replay_id = "replay_1"
    sync_execution_results(reports, [{
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "target_url": "http://127.0.0.1:8000/graphql",
        "method": "POST",
        "status": "EXECUTED",
        "dry_run": False,
        "response": {"status_code": 200, "body_preview": "FLAG{VICTIM_PRIVATE_SECRET} victim payroll private"},
        "request": {"url": "http://127.0.0.1:8000/graphql", "method": "POST"},
        "expected_signal": "foreign_object_private_marker",
        "required_actor": "attacker",
        "proof_requirements": {"cross_account_required": True},
    }])
    sync_replay_results(reports, [{
        "replay_id": replay_id,
        "execution_id": execution_id,
        "mutation_id": mutation_id,
        "target_url": "http://127.0.0.1:8000/graphql",
        "status": "STABLE",
        "stable": True,
        "replay_proof": {"replay_id": replay_id, "execution_id": execution_id, "mutation_id": mutation_id},
    }])
    sync_proof_contracts(reports, [{
        "contract_id": "proof_1",
        "mutation_id": mutation_id,
        "execution_id": execution_id,
        "replay_id": replay_id,
        "impact": "GraphQL exposed victim private secret",
        "safety_classification": "authorized_lab_boundary",
        "security_boundary_breach": {"type": "forced_foreign_object"},
        "live_replay_attacker_victim": {"attacker": "attacker", "victim": "victim"},
        "repeatability": 2,
        "evidence_refs": ["PROOF_CORE_V3.json#proof_1"],
    }])
    payload = load_contracts(reports)
    assert payload["contracts"][0]["ready_for_decision"] is True
    decisions = synthesize_runtime_confirmed_decisions(reports)
    assert decisions
    assert decisions[0].status.value in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}
    assert decisions[0].attempts
    assert decisions[0].evidence_refs


def test_evidence_contract_does_not_confirm_without_replay(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    sync_execution_results(reports, [{
        "execution_id": "exec_only",
        "mutation_id": "mut_only",
        "target_url": "http://127.0.0.1:8000/graphql",
        "method": "POST",
        "status": "EXECUTED",
        "dry_run": False,
        "response": {"status_code": 200, "body_preview": "FLAG{VICTIM_PRIVATE_SECRET}"},
    }])
    decisions = synthesize_runtime_confirmed_decisions(reports)
    assert decisions == []
