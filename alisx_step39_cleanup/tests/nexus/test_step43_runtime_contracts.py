from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.hypothesis_pool import run_hypothesis_pool
from alisx.nexus.organism_action_gate import run_organism_action_gate
from alisx.nexus.mutation.header_mutator import generate_header_mutations
from alisx.nexus.mutation.mutation_plan import MutationTarget, enrich_candidate_contract
from alisx.nexus.proof_convergence_engine import run_proof_convergence_engine


def _write(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_proof_convergence_demotes_ready_without_execution_replay(tmp_path: Path):
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    ep = "http://127.0.0.1:8000/api/payouts/1/profile"
    _write(reports / "PROOF_THREAD_STRENGTHENER.json", {"elite_proof_threads": [{"endpoint": ep, "method": "POST", "family": "withdraw", "strength_score": 950, "state_path": ["a"], "capability_path": ["b"]}]})
    _write(reports / "OWNERSHIP_PRECISION_FILTER.json", {"rows": [{"endpoint": ep, "precision_score": 100, "status": "KEEP_DETERMINISTIC"}]})
    _write(reports / "OWNERSHIP_LINEAGE_ENGINE.json", {"rows": [{"endpoint": ep, "lineage_score": 100, "status": "LINEAGE_STRONG"}]})
    _write(reports / "DETERMINISTIC_REPLAY_CORE.json", {"signals": [{"endpoint": ep, "confidence": 100, "status": "DETERMINISTIC_REPLAY_READY"}]})
    _write(reports / "EXECUTION_RESULTS.json", {"results": [], "executed_count": 0, "blocked_count": 1})
    _write(reports / "REPLAY_HARNESS.json", {"case_count": 0, "stable_count": 0, "results": []})

    result = run_proof_convergence_engine(reports_dir=reports, proofs_dir=proofs, top=5)
    data = result if isinstance(result, dict) else result.__dict__
    assert data["confirmed_ready_count"] == 0
    rows = json.loads((reports / "CONVERGED_PROOF_THREADS.json").read_text())
    assert rows[0]["verdict"] == "BLOCKED_NO_EXECUTION"
    assert rows[0]["evidence_contract"]["execution_replay_gate"]["reason"] == "BLOCKED_NO_EXECUTION"


def test_hypothesis_pool_keeps_hypotheses_but_limits_execution_batch(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    reports = tmp_path / "reports"
    tasks = [{"target_url": f"http://127.0.0.1:8000/api/x/{i}", "method": "GET", "priority": 100 - i, "title": f"t{i}"} for i in range(12)]
    _write(reports / "ACTIVE_HANDS.json", {"tasks": tasks})
    out = run_hypothesis_pool(reports_dir=reports, input_dir=tmp_path / "input", proofs_dir=tmp_path / "proofs", top=20)
    assert out["total_items"] >= 12
    assert len(out["top_hypotheses"]) >= 12
    assert len(out["executable_tasks"]) == 3
    assert out["execution_contract"]["hypothesis_expansion_preserved"] is True


def test_multipart_content_type_mutations_are_not_generated_and_gate_blocks_bad_pair():
    target = MutationTarget(
        request_id="r1",
        source="test",
        endpoint="http://127.0.0.1:8000/api/uploads",
        method="POST",
        role="attacker",
        status=200,
        baseline_request={
            "method": "POST",
            "url": "http://127.0.0.1:8000/api/uploads",
            "headers": {"Content-Type": "multipart/form-data; boundary=ABC", "Cookie": "s=1"},
            "body": "--ABC\r\nfile\r\n--ABC--",
        },
        auth_context={"role": "attacker", "has_cookie": True},
    )
    mutations = generate_header_mutations(target, target.baseline_request["headers"])
    assert all(not m.operator.startswith("content_type_") for m in mutations)

    bad = mutations[0]
    bad.mutated_request["body"] = "--XYZ\r\nfile\r\n--XYZ--"
    enrich_candidate_contract(bad)
    gate = bad.evidence["stage_gate"]
    assert gate["allowed"] is False
    assert "UNSAFE_MULTIPART_BODY_MUTATION" in gate["kill_reasons"]


def test_action_gate_human_paces_after_execution_replay_failure(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    reports = tmp_path / "reports"
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    _write(input_dir / "_capture_summary.json", {"attacker": 5, "victim": 5})
    _write(reports / "PAIRED_CAPTURE_GUARD.json", {"verdict": "PAIRING_READY", "score": 100, "paired_routes": 5, "roles": {"attacker": 5, "victim": 5}})
    _write(reports / "PIPELINE_AUDIT.json", {"request_count": 10, "roles": {"attacker": 5, "victim": 5}})
    _write(reports / "EXECUTION_RESULTS.json", {"executed_count": 0, "blocked_count": 100})
    _write(reports / "REPLAY_HARNESS.json", {"case_count": 100, "stable_count": 0})
    _write(reports / "HYPOTHESIS_INTUITION_ENGINE.json", {"hypothesis_count": 24, "top_hypotheses": [{}] * 24})
    out = run_organism_action_gate(reports_dir=reports, input_dir=input_dir)
    assert out["mode"] == "controlled_human_execution"
    unified = next(p for p in out["permissions"] if p["stage"] == "unified_executor")
    assert unified["max_targets"] == 3
