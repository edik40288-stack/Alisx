from __future__ import annotations

from alisx.nexus.task_lifecycle import (
    discover_candidate_records,
    normalize_envelope,
    validate_materialized_envelope,
    _attach_retry_profile,
)


def test_normalize_repairs_schemeless_target_url(monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    env = normalize_envelope({"url": "127.0.0.1:8000/graphql", "method": "POST", "body": {"query": "{me}"}})
    assert env["url"] == "http://127.0.0.1:8000/graphql"
    assert "missing_url_or_graphql" not in validate_materialized_envelope(env)


def test_normalize_repairs_plain_graphql_endpoint(monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    env = normalize_envelope({"endpoint": "graphql", "query": "query SecretNode { me { id } }"})
    assert env["url"] == "http://127.0.0.1:8000/graphql"
    assert env["method"] == "POST"
    assert env.get("graphql")


def test_discovery_skips_mutating_candidate_without_body(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    reports = tmp_path / "reports"
    inputs = tmp_path / "input"
    reports.mkdir()
    inputs.mkdir()
    (reports / "CANDIDATES.json").write_text(
        '{"candidates":[{"url":"/api/delete","method":"POST","title":"no body"},{"url":"/api/me","method":"GET","title":"ok"}]}',
        encoding="utf-8",
    )
    rows = discover_candidate_records(input_dir=inputs, reports_dir=reports, top=10)
    assert len(rows) == 1
    assert rows[0]["title"] == "ok"


def test_retry_profile_attached_for_request_error():
    execution = {"reason": "request_error", "errors": ["ConnectError: refused"], "output": {}}
    envelope = {"method": "GET", "url": "http://127.0.0.1:8000/api/me"}
    _attach_retry_profile(execution, envelope)
    assert execution["retry_profile"]["retryable"] is True
    assert execution["retry_profile"]["reason"] == "request_error"
    assert execution["retry_profile"]["max_retries"] == 2
