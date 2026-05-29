from __future__ import annotations

import json
from pathlib import Path


def _candidate(i: int) -> dict:
    return {
        "mutation_id": f"m{i}",
        "family": "knowledge_object",
        "operator": "readback_probe",
        "mutation_reason": "knowledge_object_boundary",
        "priority": 100 - i,
        "target": {"request_id": f"r{i}", "endpoint": f"http://127.0.0.1:8000/api/items/{i}", "method": "GET", "role": "attacker"},
        "mutated_request": {"url": f"http://127.0.0.1:8000/api/items/{i}", "method": "GET", "headers": {"cookie": "lab_session=attacker"}, "body": None},
        "evidence": {"stage_gate": {"stage": "mutation_engine", "allowed": True, "kill_reasons": [], "has_auth_envelope": True}},
        "execution_policy": {"allow_state_changing": False},
        "proof_requirements": {"minimum_replay_count": 1, "cross_account_required": False},
    }


def test_guarded_executor_keeps_full_coverage_but_paces_each_request(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_MIN_DELAY_MS", "1800")

    from alisx.nexus.executor import engine as executor_engine
    from alisx.nexus.executor.execution_result import ResponseObservation

    waited = []
    monkeypatch.setattr(executor_engine.RateLimiter, "wait_for", lambda self, host: waited.append(self.min_interval_seconds) or 0.0)
    monkeypatch.setattr(executor_engine, "execute_http", lambda plan, timeout=10: ResponseObservation(status_code=200, body_preview="ok", body_hash=str(plan.execution_id)))

    reports = tmp_path / "reports"; proofs = tmp_path / "proofs"; input_dir = tmp_path / "input"
    reports.mkdir(); proofs.mkdir(); input_dir.mkdir()
    (reports / "MUTATION_ENGINE.json").write_text(json.dumps({"candidates": [_candidate(i) for i in range(20)]}), encoding="utf-8")

    report = executor_engine.run_guarded_executor(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=20)
    data = report.to_dict()
    assert data["plan_count"] == 20
    assert data["executed_count"] == 20
    assert data["policy"]["human_paced"] is True
    assert data["policy"]["human_min_interval_seconds"] >= 1.8
    assert len(waited) == 20
    assert all(x >= 1.8 for x in waited)


def test_replay_harness_full_coverage_is_human_paced_not_top5_cut(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_MIN_DELAY_MS", "1800")
    monkeypatch.setenv("ALISX_REPLAY_ACTIVE_BUDGET", "5")

    from alisx.nexus.replay import engine as replay_engine
    from alisx.nexus.replay.replay_case import ReplayCaseResult

    paced = []
    monkeypatch.setattr(replay_engine, "_pace_replay_case", lambda idx, interval: paced.append((idx, interval)) or (interval if idx > 0 else 0.0))
    monkeypatch.setattr(replay_engine, "_run_case", lambda case, live, timeout: ReplayCaseResult(replay_id=case.replay_id, execution_id=case.execution_id, mutation_id=case.mutation_id, target_url=case.target_url, status="STABLE", stable=True, replay_proof={"replay_id": case.replay_id, "execution_id": case.execution_id, "status": "STABLE"}, confidence=1.0))

    reports = tmp_path / "reports"; proofs = tmp_path / "proofs"; input_dir = tmp_path / "input"
    reports.mkdir(); proofs.mkdir(); input_dir.mkdir()
    candidates = [_candidate(i) for i in range(20)]
    for c in candidates:
        c["safe_replay_count"] = 1
        c["proof_requirements"] = {"minimum_replay_count": 1, "cross_account_required": False}
    results = []
    for c in candidates:
        results.append({
            "execution_id": f"e-{c['mutation_id']}",
            "mutation_id": c["mutation_id"],
            "target_url": c["mutated_request"]["url"],
            "method": "GET",
            "status": "EXECUTED",
            "response": {"status_code": 200, "body_preview": "ok"},
            "request": c["mutated_request"],
        })
    (reports / "MUTATION_ENGINE.json").write_text(json.dumps({"candidates": candidates}), encoding="utf-8")
    (reports / "EXECUTION_RESULTS.json").write_text(json.dumps({"results": results}), encoding="utf-8")

    out = replay_engine.run_replay_harness(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=20)
    assert out["active_replay_budget"] == 5
    assert out["case_count"] == 20
    assert out["replay_total_eligible_count"] == 20
    assert out["human_paced"] is True
    assert out["human_replay_interval_seconds"] >= 1.8
    assert len(paced) == 20
    assert all(interval >= 1.8 for idx, interval in paced if idx > 0)


def test_hypothesis_router_approves_only_active_human_batch(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    from alisx.nexus.hypothesis_pool import run_hypothesis_pool
    from alisx.nexus.brain_to_hands_router import run_brain_to_hands_router

    reports = tmp_path / "reports"; proofs = tmp_path / "proofs"; input_dir = tmp_path / "input"
    reports.mkdir(); proofs.mkdir(); input_dir.mkdir()
    tasks = [{"module": "x", "hand_id": f"h{i}", "target_url": f"http://127.0.0.1:8000/api/{i}", "method": "GET", "priority": 100-i, "reason": "safe read"} for i in range(50)]
    (reports / "ORGANISM_TASK_QUEUE.json").write_text(json.dumps({"tasks": tasks}), encoding="utf-8")
    pool = run_hypothesis_pool(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=50)
    active = json.loads((reports / "HYPOTHESIS_POOL_ACTIVE_TASKS.json").read_text())
    routed = run_brain_to_hands_router(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=50)
    assert pool["execution_contract"]["coverage_task_count"] == 50
    assert len(active) == 3
    assert routed["approved_count"] <= 3
