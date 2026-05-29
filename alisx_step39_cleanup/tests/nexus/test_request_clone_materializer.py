from pathlib import Path
import json

from alisx.nexus.task_lifecycle import (
    ExecutableFindingTask,
    TaskState,
    build_materialization_index,
    materialize_task,
)


def _write_capture(base: Path, *, role: str = "attacker", path: str, body=None, headers=None, data_key: str = "body") -> None:
    base.mkdir(parents=True, exist_ok=True)
    req = {
        "method": "POST",
        "url": f"http://lab.local{path}",
        "role": role,
        "capture_role": role,
        "auth_context_id": f"auth_{role}",
        "session_id": f"session_{role}",
        "tenant_ctx": f"tenant-{role}",
        "remember_hint": f"remember-{role}",
        "headers": headers or {
            "Content-Type": "application/json",
            "Cookie": f"lab_session={role}-cookie; other=1",
            "X-Tenant-Ctx": f"tenant-{role}",
            "X-Remember-Hint": f"remember-{role}",
        },
    }
    if body is not None:
        req[data_key] = body
    (base / f"{role}_{path.strip('/').replace('/', '_') or 'root'}.json").write_text(
        json.dumps({"request": req}, ensure_ascii=False), encoding="utf-8"
    )


def _index(tmp_path: Path):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(exist_ok=True)
    return build_materialization_index(input_dir=tmp_path / "input", reports_dir=reports_dir)


def _materialize(tmp_path: Path, hypothesis: dict) -> ExecutableFindingTask:
    task = ExecutableFindingTask(task_id="t2", hypothesis=hypothesis)
    materialize_task(task, base_dir=tmp_path / "reports", materialization_index=_index(tmp_path))
    return task


def test_materializer_clones_original_body(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    original = {"invoice_id": 1, "status": "draft", "amount": 99, "metadata": {"note": "keep"}}
    _write_capture(tmp_path / "input", path="/api/invoices", body=original)

    task = _materialize(tmp_path, {"method": "POST", "url": "http://lab.local/api/invoices", "role": "attacker", "body": {"id": 1}})

    assert task.state == TaskState.MATERIALIZED
    assert task.envelope["materialization_status"] == "cloned_from_captured_request"
    assert task.envelope["body"] == original
    assert task.envelope["body"] != {"id": 1}


def test_materializer_preserves_content_type_form(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Cookie": "lab_session=attacker-cookie",
        "X-Tenant-Ctx": "tenant-attacker",
        "X-Remember-Hint": "remember-attacker",
    }
    _write_capture(tmp_path / "input", path="/api/workspace/switch", body="workspace_id=1&tenant=alpha&csrf=token", headers=headers)

    task = _materialize(tmp_path, {"method": "POST", "url": "http://lab.local/api/workspace/switch", "role": "attacker"})

    assert task.state == TaskState.MATERIALIZED
    assert task.envelope["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert task.envelope["body"] == "workspace_id=1&tenant=alpha&csrf=token"


def test_materializer_preserves_content_type_json(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cookie": "lab_session=attacker-cookie",
        "X-Tenant-Ctx": "tenant-attacker",
        "X-Remember-Hint": "remember-attacker",
    }
    _write_capture(tmp_path / "input", path="/api/payouts", body={"amount": 10, "currency": "USD"}, headers=headers)

    task = _materialize(tmp_path, {"method": "POST", "url": "http://lab.local/api/payouts", "role": "attacker", "body": {"amount": 1}})

    assert task.state == TaskState.MATERIALIZED
    assert task.envelope["headers"]["Content-Type"] == "application/json; charset=utf-8"
    assert task.envelope["body"] == {"amount": 10, "currency": "USD"}


def test_materializer_mutates_only_target_field(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    _write_capture(
        tmp_path / "input",
        path="/api/invoices/1/transition",
        body={"invoice_id": 1, "status": "draft", "amount": 99, "nested": {"keep": True}},
    )

    task = _materialize(
        tmp_path,
        {
            "method": "POST",
            "url": "http://lab.local/api/invoices/1/transition",
            "role": "attacker",
            "target_field": "status",
            "target_value": "approved",
            "body": {"status": "approved"},
        },
    )

    assert task.state == TaskState.MATERIALIZED
    assert task.envelope["body"] == {"invoice_id": 1, "status": "approved", "amount": 99, "nested": {"keep": True}}


def test_no_state_changing_execution_without_body(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    headers = {
        "Content-Type": "application/json",
        "Cookie": "lab_session=attacker-cookie",
        "X-Tenant-Ctx": "tenant-attacker",
        "X-Remember-Hint": "remember-attacker",
    }
    _write_capture(tmp_path / "input", path="/api/admin/promote", body=None, headers=headers)

    task = _materialize(tmp_path, {"method": "POST", "url": "http://lab.local/api/admin/promote", "role": "attacker"})

    class FakeExecutor:
        called = False
        def execute(self, *args, **kwargs):  # pragma: no cover - must not happen
            self.called = True
            raise AssertionError("executor must not run without a cloned state-changing body")

    executor = FakeExecutor()
    if task.state == TaskState.MATERIALIZED:
        executor.execute({"request": task.envelope})

    assert task.state == TaskState.MATERIALIZATION_BLOCKED
    assert "missing_body_for_mutating_request" in task.blockers
    assert executor.called is False
