from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.hypothesis_pool import run_hypothesis_pool
from alisx.nexus.bug_class_playbooks import run_bug_class_playbooks, TEN_BUG_CLASSES


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_max_power_keeps_bugclass_coverage_but_limits_active_execution_batch(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    input_dir = tmp_path / "input"
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    input_dir.mkdir(); reports.mkdir(); proofs.mkdir()

    run_bug_class_playbooks(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs)
    out = run_hypothesis_pool(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=200)

    visible_classes = {t.get("bug_class") or (t.get("meta") or {}).get("class_playbook") for t in out["executable_tasks"]}
    assert set(TEN_BUG_CLASSES).issubset(visible_classes)

    active = json.loads((reports / "HYPOTHESIS_POOL_ACTIVE_TASKS.json").read_text(encoding="utf-8"))
    assert len(active) <= 3
    assert all((t.get("meta") or {}).get("active_execution_task") is True for t in active)
    assert out["execution_contract"]["active_execution_batch_limit"] == 3
    assert out["execution_contract"]["max_power_depth_enabled"] is True


def test_human_like_governor_caps_generic_active_tasks_even_with_max_power(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")
    reports = tmp_path / "reports"
    tasks = [{"target_url": f"http://127.0.0.1:8000/api/noise/{i}", "method": "GET", "priority": 500 - i, "title": f"noise {i}"} for i in range(200)]
    _write(reports / "ACTIVE_HANDS.json", {"tasks": tasks})

    out = run_hypothesis_pool(reports_dir=reports, input_dir=tmp_path / "input", proofs_dir=tmp_path / "proofs", top=200)
    active = json.loads((reports / "HYPOTHESIS_POOL_ACTIVE_TASKS.json").read_text(encoding="utf-8"))

    assert len(out["top_hypotheses"]) == 200
    assert len(active) == 3
    assert len(out["executable_tasks"]) == 3
