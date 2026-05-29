from pathlib import Path
import json

from alisx.nexus.task_lifecycle import (
    ExecutableFindingTask,
    TaskState,
    build_materialization_index,
    materialize_task,
)
from alisx.core.impact_readback import build_readback_probes


def _write_capture(base: Path, *, role: str = "attacker", path: str, method: str = "POST", body=None, headers=None) -> None:
    base.mkdir(parents=True, exist_ok=True)
    req = {
        "method": method,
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
        req["body"] = body
    (base / f"{role}_{path.strip('/').replace('/', '_') or 'root'}.json").write_text(
        json.dumps({"request": req}, ensure_ascii=False), encoding="utf-8"
    )


def _index(tmp_path: Path):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(exist_ok=True)
    return build_materialization_index(input_dir=tmp_path / "input", reports_dir=reports_dir)


def _materialize(tmp_path: Path, hypothesis: dict) -> ExecutableFindingTask:
    task = ExecutableFindingTask(task_id="t3", hypothesis=hypothesis)
    materialize_task(task, base_dir=tmp_path / "reports", materialization_index=_index(tmp_path))
    return task


def test_post_endpoint_never_downgraded_to_get(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    _write_capture(tmp_path / "input", path="/api/invoices", method="POST", body={"invoice_id": 1, "status": "draft"})

    # The hypothesis only knows the endpoint. The captured wire request must
    # remain authoritative and must not become GET, which would produce 405.
    task = _materialize(tmp_path, {"url": "http://lab.local/api/invoices", "role": "attacker"})

    assert task.state == TaskState.MATERIALIZED
    assert task.envelope["method"] == "POST"
    assert task.envelope["captured_method"] == "POST"
    assert task.envelope["mutation_method_preserved"] is True
    assert task.envelope["body"] == {"invoice_id": 1, "status": "draft"}


def test_graphql_never_replayed_as_get(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    gql_body = {"query": "query GetNode { node(id: \"1\") { id } }", "variables": {}}
    _write_capture(tmp_path / "input", path="/graphql", method="POST", body=gql_body)

    task = _materialize(
        tmp_path,
        {
            "method": "GET",  # bad report/hypothesis fallback must be corrected for GraphQL
            "url": "http://lab.local/graphql",
            "role": "attacker",
            "graphql": gql_body,
        },
    )

    assert task.state == TaskState.MATERIALIZED
    assert task.envelope["method"] == "POST"
    assert task.envelope["captured_method"] == "POST"
    assert task.envelope["graphql"]["query"] == gql_body["query"]
    assert task.envelope["graphql"]["variables"] == gql_body["variables"]


def test_readback_get_separate_from_mutation_post(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    _write_capture(tmp_path / "input", path="/api/invoices/1/transition", method="POST", body={"invoice_id": 1, "status": "approved"})
    task = _materialize(tmp_path, {"url": "http://lab.local/api/invoices/1/transition", "role": "attacker"})

    assert task.state == TaskState.MATERIALIZED
    mutation_request = dict(task.envelope)
    assert mutation_request["method"] == "POST"

    probes = build_readback_probes(mutation_request, {"executed_check": True, "output": {"adapter_result": {"response_metadata": {"status_code": 200}}}})

    assert mutation_request["method"] == "POST"
    assert probes
    assert all(probe.get("purpose") == "impact_readback" for probe in probes)
    assert any(probe["method"] == "GET" and probe["url"].endswith("/api/invoices/1/transition") for probe in probes)
    assert all(not (probe["method"] == "GET" and probe.get("url") == mutation_request["url"] and probe.get("body")) for probe in probes)
