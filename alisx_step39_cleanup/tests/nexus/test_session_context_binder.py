from pathlib import Path

from alisx.nexus.task_lifecycle import (
    ExecutableFindingTask,
    TaskState,
    build_materialization_index,
    materialize_task,
)


def _write_capture(base: Path, *, role: str, path: str, body: dict | None = None) -> None:
    base.mkdir(parents=True, exist_ok=True)
    (base / f"{role}_{path.strip('/').replace('/', '_') or 'root'}.json").write_text(
        __import__("json").dumps(
            {
                "request": {
                    "method": "POST",
                    "url": f"http://lab.local{path}",
                    "role": role,
                    "capture_role": role,
                    "auth_context_id": f"auth_{role}",
                    "session_id": f"session_{role}",
                    "tenant_ctx": f"tenant-{role}",
                    "remember_hint": f"remember-{role}",
                    "headers": {
                        "Content-Type": "application/json",
                        "Cookie": f"lab_session={role}-cookie; other=1",
                        "X-Tenant-Ctx": f"tenant-{role}",
                        "X-Remember-Hint": f"remember-{role}",
                    },
                    "body": body or {"ok": True},
                }
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def _index(tmp_path: Path):
    input_dir = tmp_path / "input"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(exist_ok=True)
    return build_materialization_index(input_dir=input_dir, reports_dir=reports_dir)


def _materialize(tmp_path: Path, hypothesis: dict) -> ExecutableFindingTask:
    task = ExecutableFindingTask(task_id="t1", hypothesis=hypothesis)
    materialize_task(task, base_dir=tmp_path / "reports", materialization_index=_index(tmp_path))
    return task


def test_session_binding_attacker_cookie_preserved(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    _write_capture(tmp_path / "input", role="attacker", path="/graphql", body={"query": "query { node(id:\"1\") { id } }"})
    _write_capture(tmp_path / "input", role="attacker", path="/api/payouts", body={"amount": 100})

    graphql = _materialize(
        tmp_path,
        {"method": "POST", "url": "http://lab.local/graphql", "role": "attacker", "graphql": {"query": "query { node(id:\"1\") { id } }"}},
    )
    payouts = _materialize(
        tmp_path,
        {"method": "POST", "url": "http://lab.local/api/payouts", "role": "attacker", "body": {"amount": 100}},
    )

    for task in (graphql, payouts):
        assert task.state == TaskState.MATERIALIZED
        headers = task.envelope["headers"]
        assert "lab_session=attacker-cookie" in headers["Cookie"]
        assert headers["X-Tenant-Ctx"] == "tenant-attacker"
        assert headers["X-Remember-Hint"] == "remember-attacker"
        assert task.envelope["session_binding_actor"] == "attacker"
        assert task.envelope["session_binding_status"] in {"already_bound", "bound_from_capture"}


def test_session_binding_victim_cookie_preserved(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    _write_capture(tmp_path / "input", role="attacker", path="/api/invoices", body={"status": "draft"})
    _write_capture(tmp_path / "input", role="victim", path="/api/invoices", body={"status": "draft"})

    task = _materialize(
        tmp_path,
        {"method": "POST", "url": "http://lab.local/api/invoices", "role": "victim", "body": {"status": "draft"}},
    )

    assert task.state == TaskState.MATERIALIZED
    headers = task.envelope["headers"]
    assert "lab_session=victim-cookie" in headers["Cookie"]
    assert "lab_session=attacker-cookie" not in headers["Cookie"]
    assert headers["X-Tenant-Ctx"] == "tenant-victim"
    assert headers["X-Remember-Hint"] == "remember-victim"
    assert task.envelope["session_binding_actor"] == "victim"


def test_no_execution_without_required_session(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    # Only victim context exists. An attacker task for the same endpoint must not
    # borrow it and must not be sent live as a guaranteed 401.
    _write_capture(tmp_path / "input", role="victim", path="/api/invoices", body={"status": "draft"})
    task = _materialize(
        tmp_path,
        {"method": "POST", "url": "http://lab.local/api/invoices", "role": "attacker", "body": {"status": "draft"}},
    )

    class FakeExecutor:
        called = False
        def execute(self, *args, **kwargs):  # pragma: no cover - must not happen
            self.called = True
            raise AssertionError("executor must not be called without required session")

    executor = FakeExecutor()
    if task.state == TaskState.MATERIALIZED:
        executor.execute({"request": task.envelope})

    assert task.state == TaskState.BLOCKED_SESSION_MISSING
    assert "BLOCKED_SESSION_MISSING" in task.blockers
    assert task.envelope["session_binding_status"] == "missing_required_session"
    assert executor.called is False
