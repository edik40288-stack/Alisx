import json
from pathlib import Path

from alisx.nexus.bug_class_playbooks import TEN_BUG_CLASSES, run_bug_class_playbooks
from alisx.nexus.hypothesis_pool import run_hypothesis_pool
from alisx.nexus.task_lifecycle import discover_candidate_records, build_materialization_index


def test_all_10_bug_classes_reach_hypothesis_pool_and_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_HUMAN_PACE", "true")
    monkeypatch.setenv("ALISX_HUMAN_EXECUTION_BATCH", "3")

    input_dir = tmp_path / "input"
    reports_dir = tmp_path / "reports"
    proofs_dir = tmp_path / "proofs"
    input_dir.mkdir(); reports_dir.mkdir(); proofs_dir.mkdir()

    run_bug_class_playbooks(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=300)
    pool = run_hypothesis_pool(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=200)

    pool_classes = {t.get("bug_class") or (t.get("meta") or {}).get("class_playbook") for t in pool.get("executable_tasks", [])}
    assert set(TEN_BUG_CLASSES).issubset(pool_classes)

    active = json.loads((reports_dir / "HYPOTHESIS_POOL_ACTIVE_TASKS.json").read_text(encoding="utf-8"))
    assert len(active) <= 3

    index = build_materialization_index(input_dir=input_dir, reports_dir=reports_dir)
    lifecycle_candidates = discover_candidate_records(input_dir=input_dir, reports_dir=reports_dir, top=20, materialization_index=index)
    lifecycle_classes = {r.get("bug_class") or (r.get("meta") or {}).get("class_playbook") for r in lifecycle_candidates}
    assert set(TEN_BUG_CLASSES).issubset(lifecycle_classes)
