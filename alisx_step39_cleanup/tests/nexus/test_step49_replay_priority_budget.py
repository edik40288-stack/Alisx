from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.replay.engine import run_replay_harness


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_replay_budget_keeps_full_coverage_with_active_window(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "false")
    monkeypatch.setenv("ALISX_REPLAY_HARNESS_LIVE", "false")
    monkeypatch.setenv("ALISX_REPLAY_ACTIVE_BUDGET", "5")
    reports = tmp_path / "reports"
    input_dir = tmp_path / "input"
    proofs = tmp_path / "proofs"
    reports.mkdir(); input_dir.mkdir(); proofs.mkdir()

    results = []
    candidates = []
    for i in range(94):
        mutation_id = f"mut_{i:03d}"
        response_body = "ordinary"
        if i in {10, 20, 30, 40, 50}:
            response_body = f"FLAG{{impact_{i}}} victim private secret"
        results.append({
            "status": "EXECUTED",
            "execution_id": f"exec_{i:03d}",
            "mutation_id": mutation_id,
            "method": "GET",
            "target_url": f"http://127.0.0.1:8000/api/object/{i}",
            "response": {"status": 200, "body": response_body},
        })
        candidates.append({
            "mutation_id": mutation_id,
            "mutation_reason": "knowledge_object" if i in {10,20,30,40,50} else "parameter",
            "expected_signal": "private_marker" if i in {10,20,30,40,50} else "status_delta",
            "mutated_request": {"method": "GET", "url": f"http://127.0.0.1:8000/api/object/{i}"},
            "proof_requirements": {"readback_required": i in {10,20,30,40,50}},
        })

    _write(reports / "EXECUTION_RESULTS.json", {"results": results, "generated_at": 1})
    _write(reports / "MUTATION_ENGINE.json", {"candidates": candidates})
    _write(reports / "DIFFERENTIAL_ENGINE.json", {"findings": [{"signal_type": "object_id_leakage_delta"}]})

    report = run_replay_harness(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=100)

    # Coverage is not cut anymore: the budget is an active-window hint,
    # not a cap over the whole useful replay set.
    assert report["case_count"] == 94
    assert report["active_replay_budget"] == 5
    assert report["replay_coverage_policy"] == "FULL_USEFUL_COVERAGE_WITH_HUMAN_PACED_ACTIVE_WINDOW"
    assert report["deferred_by_replay_budget_count"] == 0
    active_ids = [case["execution_id"] for case in report["cases"][:5]]
    assert set(active_ids) == {"exec_010", "exec_020", "exec_030", "exec_040", "exec_050"}
