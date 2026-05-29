from __future__ import annotations

from alisx.nexus.task_lifecycle import ExecutableFindingTask, _task_confirmed_impact, _task_confirmed_proof


def test_lifecycle_confirm_counters_require_live_execution():
    task = ExecutableFindingTask(task_id="t1")
    task.decision = {"status": "CONFIRMED"}
    task.proof = {"verdict": "CONFIRMED", "evidence_refs": ["e1"]}
    task.execution = {"executed_check": False, "status": "DRY_RUN"}
    assert _task_confirmed_impact(task) is False
    assert _task_confirmed_proof(task) is False

    task.execution = {"executed_check": True, "status": "EXECUTED"}
    assert _task_confirmed_impact(task) is True
    assert _task_confirmed_proof(task) is True
