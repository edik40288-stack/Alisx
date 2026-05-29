from pathlib import Path
import json

from alisx.nexus.bug_class_playbooks import TEN_BUG_CLASSES, run_bug_class_playbooks
from alisx.core.execution_artifacts import classify_executable
from alisx.nexus.task_lifecycle import build_task, materialize_task, execution_mode_for


def test_bug_class_playbooks_cover_all_10_and_are_executable(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    input_dir = tmp_path / "input"; reports_dir = tmp_path / "reports"; proofs_dir = tmp_path / "proofs"
    input_dir.mkdir(); reports_dir.mkdir(); proofs_dir.mkdir()
    result = run_bug_class_playbooks(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir)
    assert set(result["coverage"]) == set(TEN_BUG_CLASSES)
    assert result["ready_classes"] == 10
    assert result["task_count"] >= 30
    for task in result["tasks"]:
        c = classify_executable(task)
        assert c.executable, (task.get("bug_class"), c.reason, task.get("target_url"))
        if task.get("method") in {"POST", "PUT", "PATCH", "DELETE"}:
            assert task.get("body") not in (None, "", {}, [])


def test_bug_class_tasks_materialize_without_body_or_scheme_blockers(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    input_dir = tmp_path / "input"; reports_dir = tmp_path / "reports"; proofs_dir = tmp_path / "proofs"
    input_dir.mkdir(); reports_dir.mkdir(); proofs_dir.mkdir()
    result = run_bug_class_playbooks(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir)
    for idx, task in enumerate(result["tasks"][:80]):
        t = build_task(task, idx=idx)
        materialize_task(t, base_dir=tmp_path, materialization_index={})
        non_session_blockers = [b for b in t.blockers if b != "BLOCKED_SESSION_MISSING"]
        assert non_session_blockers == [], (task.get("bug_class"), task.get("target_url"), t.blockers)
        mode = execution_mode_for(t.envelope)
        if str(task.get("target_url")).startswith(("ws://", "wss://")):
            assert mode == "websocket-metadata"
        if "graphql" in str(task.get("target_url")):
            assert mode in {"graphql-replay", "raw-http"}


def test_bug_class_source_is_ingested_by_hypothesis_pool(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    input_dir = tmp_path / "input"; reports_dir = tmp_path / "reports"; proofs_dir = tmp_path / "proofs"
    input_dir.mkdir(); reports_dir.mkdir(); proofs_dir.mkdir()
    run_bug_class_playbooks(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir)
    from alisx.nexus.hypothesis_pool import run_hypothesis_pool
    pool = run_hypothesis_pool(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=200)
    assert pool["sources"].get("bug_class_playbooks", 0) >= 10
    classes = {t.get("bug_class") or (t.get("meta") or {}).get("class_playbook") for t in pool["executable_tasks"]}
    assert set(TEN_BUG_CLASSES).issubset(classes)
