from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.executor.engine import _repair_plan_before_block
from alisx.nexus.executor.execution_plan import ExecutionPlan
from alisx.nexus.hypothesis_pool import run_hypothesis_pool
from alisx.nexus.mutation.header_mutator import generate_header_mutations
from alisx.nexus.mutation.mutation_plan import MutationTarget, enrich_candidate_contract
from alisx.nexus.organism_action_gate import run_organism_action_gate
from alisx.nexus.proof_convergence_engine import run_proof_convergence_engine
from alisx.nexus.replay.engine import run_replay_harness


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def test_01_mutation_keeps_auth_binding_and_blocks_body_loss() -> None:
    target = MutationTarget(
        request_id="req-attacker-1",
        source="unit",
        endpoint="http://127.0.0.1:8000/graphql",
        method="POST",
        role="attacker",
        status=200,
        baseline_request={
            "method": "POST",
            "url": "http://127.0.0.1:8000/graphql",
            "headers": {"Cookie": "session=attacker123", "X-CSRF-Token": "csrf-a", "Content-Type": "application/json"},
            "body": {"query": "query Me { me { id } }", "variables": {"id": "victim-object"}},
            "role": "attacker",
        },
        auth_context={"role": "attacker", "has_cookie": True, "tenant_id": "t1"},
    )
    mutations = generate_header_mutations(target, target.baseline_request["headers"])
    assert mutations, "header mutations should be generated for a normal JSON/GraphQL request"
    candidate = mutations[0]
    enrich_candidate_contract(candidate)

    mutated = candidate.mutated_request
    assert mutated["source_request_id"] == "req-attacker-1"
    assert mutated["headers"].get("Cookie") == "session=attacker123"
    assert mutated["headers"].get("X-CSRF-Token") == "csrf-a"
    assert mutated["auth_binding"]["binding_id"]
    assert candidate.evidence["stage_gate"]["allowed"] is False
    assert "BODY_LOST_IN_EXECUTABLE_STAGE" in candidate.evidence["stage_gate"]["kill_reasons"]


def test_02_executor_repairs_missing_auth_before_blocking() -> None:
    plan = ExecutionPlan(
        execution_id="exec-1",
        mutation_id="mut-1",
        target_url="http://127.0.0.1:8000/api/payouts/1/profile",
        method="POST",
        headers={"Content-Type": "application/json"},
        body={"note": "x"},
        required_actor="attacker",
        source_request_id="req-attacker-1",
        evidence={
            "baseline_request": {
                "source_request_id": "req-attacker-1",
                "role": "attacker",
                "headers": {"Cookie": "session=attacker123", "X-CSRF-Token": "csrf-a"},
                "body": {"note": "original"},
            },
            "auth_binding": {},
        },
    )
    gate = {"allowed": False, "kill_reasons": ["NO_AUTH_ENVELOPE", "NO_AUTH_BINDING"]}
    repaired = _repair_plan_before_block(plan, gate)
    assert repaired["repaired"] is True
    fixed = repaired["plan"]
    assert fixed.headers["Cookie"] == "session=attacker123"
    assert fixed.evidence["auth_binding"]["binding_id"].startswith("executor_repaired:")
    assert repaired["stage_gate"]["allowed"] is True


def test_03_replay_skips_blocked_candidates_when_executor_report_exists(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    input_dir = tmp_path / "input"
    input_dir.mkdir(parents=True)
    _write(reports / "MUTATION_ENGINE.json", {"candidates": [{"mutation_id": "mut-1", "target": {"endpoint": "http://127.0.0.1:8000/graphql", "method": "POST"}, "mutated_request": {"url": "http://127.0.0.1:8000/graphql", "method": "POST", "headers": {"Cookie": "s=1"}, "body": {"query": "query { me { id } }"}}}]})
    _write(reports / "EXECUTION_RESULTS.json", {"generated_at": 1, "results": [{"execution_id": "exec-1", "mutation_id": "mut-1", "status": "BLOCKED", "reason": "NO_AUTH_ENVELOPE"}], "executed_count": 0, "blocked_count": 1})

    out = run_replay_harness(input_dir=input_dir, reports_dir=reports, proofs_dir=tmp_path / "proofs", top=10)
    assert out["case_count"] == 0
    assert out["skipped_no_execution_count"] == 1
    assert "EXECUTION_RESULTS.status == EXECUTED only" in out["replay_input_contract"]


def test_04_proof_demotes_ready_without_execution_and_stable_replay(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    ep = "http://127.0.0.1:8000/api/payouts/1/profile"
    _write(reports / "PROOF_THREAD_STRENGTHENER.json", {"elite_proof_threads": [{"endpoint": ep, "method": "POST", "family": "withdraw", "strength_score": 999, "state_path": ["a"], "capability_path": ["b"]}]})
    _write(reports / "OWNERSHIP_PRECISION_FILTER.json", {"rows": [{"endpoint": ep, "precision_score": 100, "status": "KEEP_DETERMINISTIC"}]})
    _write(reports / "OWNERSHIP_LINEAGE_ENGINE.json", {"rows": [{"endpoint": ep, "lineage_score": 100, "status": "LINEAGE_STRONG"}]})
    _write(reports / "DETERMINISTIC_REPLAY_CORE.json", {"signals": [{"endpoint": ep, "confidence": 100, "status": "DETERMINISTIC_REPLAY_READY"}]})
    _write(reports / "EXECUTION_RESULTS.json", {"results": [], "executed_count": 0, "blocked_count": 100})
    _write(reports / "REPLAY_HARNESS.json", {"case_count": 0, "stable_count": 0, "results": []})

    out = run_proof_convergence_engine(reports_dir=reports, proofs_dir=proofs, top=3)
    assert out.confirmed_ready_count == 0
    rows = json.loads((reports / "CONVERGED_PROOF_THREADS.json").read_text(encoding="utf-8"))
    assert rows[0]["verdict"] == "BLOCKED_NO_EXECUTION"


def test_05_hypotheses_expand_but_execution_batch_is_human_paced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    reports = tmp_path / "reports"
    tasks = [{"target_url": f"http://127.0.0.1:8000/api/x/{i}", "method": "GET", "priority": 100 - i, "title": f"task {i}"} for i in range(20)]
    _write(reports / "ACTIVE_HANDS.json", {"tasks": tasks})

    out = run_hypothesis_pool(reports_dir=reports, input_dir=tmp_path / "input", proofs_dir=tmp_path / "proofs", top=20)
    assert len(out["top_hypotheses"]) >= 20
    assert len(out["executable_tasks"]) == 3
    assert out["execution_contract"]["hypothesis_expansion_preserved"] is True


def test_06_multipart_boundary_mutation_is_blocked_before_network() -> None:
    target = MutationTarget(
        request_id="upload-1",
        source="unit",
        endpoint="http://127.0.0.1:8000/api/uploads",
        method="POST",
        role="attacker",
        status=200,
        baseline_request={
            "method": "POST",
            "url": "http://127.0.0.1:8000/api/uploads",
            "headers": {"Content-Type": "multipart/form-data; boundary=ABC", "Cookie": "session=attacker123"},
            "body": "--ABC\r\nfile\r\n--ABC--",
        },
        auth_context={"role": "attacker", "has_cookie": True},
    )
    candidate = generate_header_mutations(target, {"X-Test": "1"})[0]
    candidate.mutated_request["headers"] = {"Content-Type": "multipart/form-data; boundary=ABC", "Cookie": "session=attacker123"}
    candidate.mutated_request["body"] = "--XYZ\r\nfile\r\n--XYZ--"
    enrich_candidate_contract(candidate)
    gate = candidate.evidence["stage_gate"]
    assert gate["allowed"] is False
    assert "UNSAFE_MULTIPART_BODY_MUTATION" in gate["kill_reasons"]


def test_07_action_gate_keeps_hypotheses_but_throttles_after_failed_execution_replay(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    reports = tmp_path / "reports"
    input_dir = tmp_path / "input"
    input_dir.mkdir(parents=True)
    _write(input_dir / "_capture_summary.json", {"attacker": 80, "victim": 99})
    _write(reports / "PAIRED_CAPTURE_GUARD.json", {"verdict": "PAIRING_READY", "score": 100, "paired_routes": 28, "roles": {"attacker": 80, "victim": 99}})
    _write(reports / "PIPELINE_AUDIT.json", {"request_count": 179, "roles": {"attacker": 80, "victim": 99}})
    _write(reports / "EXECUTION_RESULTS.json", {"executed_count": 0, "blocked_count": 100})
    _write(reports / "REPLAY_HARNESS.json", {"case_count": 100, "stable_count": 0})
    _write(reports / "HYPOTHESIS_INTUITION_ENGINE.json", {"hypothesis_count": 24, "top_hypotheses": [{}] * 24})

    out = run_organism_action_gate(reports_dir=reports, input_dir=input_dir)
    assert out["mode"] == "controlled_human_execution"
    unified = next(p for p in out["permissions"] if p["stage"] == "unified_executor")
    assert unified["permission"] == "ALLOW"
    assert unified["max_targets"] == 3
