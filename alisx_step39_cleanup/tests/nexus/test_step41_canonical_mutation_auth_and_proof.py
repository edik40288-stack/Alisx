from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.mutation import run_mutation_engine
from alisx.nexus.executor import run_guarded_executor
from alisx.nexus.proof_v3.proof_contract import ProofContract
from alisx.nexus.proof_v3.engine import _apply_canonical_proof_flow


def _capture(path: Path, *, role="attacker", status=200, cookie="lab_session=attacker", body=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "capture_role": role,
        "request": {
            "method": "POST",
            "url": "http://127.0.0.1:8000/graphql",
            "headers": {"cookie": cookie, "x-tenant-ctx": "tenant-a", "x-remember-hint": role, "content-type": "application/json"},
            "body": body or {"query": "query Me { me { id } }", "variables": {"id": "A1"}},
        },
        "response": {"status": status, "body": {"ok": True}},
    }), encoding="utf-8")


def test_mutation_engine_preserves_auth_envelope_on_mutated_requests(tmp_path):
    input_dir = tmp_path / "input"
    reports = tmp_path / "reports"
    _capture(input_dir / "attacker_graphql.json")
    result = run_mutation_engine(input_dir=input_dir, reports_dir=reports, top=20)
    data = result.to_dict()
    assert data["candidates"], "expected mutation candidates"
    executable = [c for c in data["candidates"] if (c.get("mutated_request") or {}).get("url")]
    assert executable
    for c in executable:
        headers = (c.get("mutated_request") or {}).get("headers") or {}
        gate = ((c.get("evidence") or {}).get("stage_gate") or {})
        assert headers.get("cookie") == "lab_session=attacker"
        assert gate.get("has_auth_envelope") is True
        assert "NO_AUTH_ENVELOPE" not in gate.get("kill_reasons", [])


def test_guarded_executor_blocks_candidate_with_missing_auth_envelope(tmp_path):
    reports = tmp_path / "reports"; proofs = tmp_path / "proofs"; input_dir = tmp_path / "input"
    reports.mkdir(); proofs.mkdir(); input_dir.mkdir()
    (reports / "MUTATION_ENGINE.json").write_text(json.dumps({"candidates": [{
        "mutation_id": "m-no-auth",
        "family": "parameter",
        "operator": "x",
        "mutation_reason": "test ownership boundary",
        "target": {"request_id": "r1", "endpoint": "http://127.0.0.1:8000/api/private", "method": "POST", "role": "attacker"},
        "mutated_request": {"url": "http://127.0.0.1:8000/api/private", "method": "POST", "headers": {}, "body": {"id": "ALISX_FOREIGN_OBJECT_REF"}},
        "evidence": {"stage_gate": {"stage": "mutation_engine", "allowed": False, "kill_reasons": ["NO_AUTH_ENVELOPE"]}},
        "execution_policy": {"allow_state_changing": True},
        "proof_requirements": {"minimum_replay_count": 2},
    }]}), encoding="utf-8")
    report = run_guarded_executor(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=5)
    data = report.to_dict()
    assert data["blocked_count"] == 1
    assert data["results"][0]["reason"] == "NO_AUTH_ENVELOPE"
    assert data["results"][0]["checks"]["blocked_before_network"] is True


def test_canonical_proof_flow_records_reasons_when_proof_cannot_finish():
    c = ProofContract(
        contract_id="p1",
        baseline={"status": 200},
        mutation={"status": 401},
        observed_difference={},
        state_impact={},
        impact="unknown",
    )
    _apply_canonical_proof_flow(c, {"response": {"status_code": 401}}, {"evidence": {"stage_gate": {"allowed": False, "kill_reasons": ["MUTATION_401"]}}}, {})
    assert "MUTATION_401" in c.stage_kill_reasons
    assert "NO_IMPACT_EVIDENCE" in c.stage_kill_reasons
    assert c.canonical_proof_flow["can_promote_to_decision"] is False
