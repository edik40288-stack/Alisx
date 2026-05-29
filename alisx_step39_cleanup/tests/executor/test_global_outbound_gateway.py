from __future__ import annotations

import json
from pathlib import Path

from alisx.executor.http_executor import HttpReplayExecutor
from alisx.executor.outbound_gateway import reset_outbound_gateway_cache


class _Response200:
    status_code = 200
    headers = {}
    content = b'{"ok":true}'
    is_redirect = False
    url = "http://lab.local/api/invoices"


class _CapturingClient:
    calls = []
    def __init__(self, *args, **kwargs): pass
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def request(self, method, url, headers=None, content=None):
        type(self).calls.append({"method": method, "url": url, "headers": dict(headers or {}), "content": content})
        return _Response200()


def _write_capture(input_dir: Path, *, role: str, path: str, method: str = "POST", body=None, content_type="application/json") -> None:
    input_dir.mkdir(parents=True, exist_ok=True)
    payload = body if body is not None else {"status": "draft", "invoice_id": 1, "note": "captured"}
    (input_dir / f"{role}_{path.strip('/').replace('/', '_')}.json").write_text(json.dumps({
        "request": {
            "method": method,
            "url": f"http://lab.local{path}",
            "role": role,
            "capture_role": role,
            "auth_context_id": f"auth_{role}",
            "tenant_ctx": f"tenant-{role}",
            "remember_hint": f"remember-{role}",
            "headers": {
                "Content-Type": content_type,
                "Cookie": f"lab_session={role}-cookie",
                "X-Tenant-Ctx": f"tenant-{role}",
                "X-Remember-Hint": f"remember-{role}",
            },
            "body": payload,
        }
    }), encoding="utf-8")


def test_gateway_repairs_mutation_before_raw_http_send(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_INPUT_DIR", str(tmp_path / "input"))
    monkeypatch.setenv("ALISX_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "false")
    (tmp_path / "reports").mkdir()
    reset_outbound_gateway_cache()
    _write_capture(tmp_path / "input", role="attacker", path="/api/invoices")

    import alisx.executor.http_executor as http_executor
    monkeypatch.setattr(http_executor.httpx, "Client", _CapturingClient)
    _CapturingClient.calls = []

    result = HttpReplayExecutor().raw_http_replay({
        "method": "POST",
        "url": "http://lab.local/api/invoices",
        "role": "attacker",
        "body": {"invoice_id": 2},
        "_gateway_strict": True,
        "body_mutations": {"invoice_id": 2},
    }, dry_run=False)

    assert result.live_executed is True
    sent = _CapturingClient.calls[0]
    assert "lab_session=attacker-cookie" in sent["headers"]["Cookie"]
    assert sent["headers"]["X-Tenant-Ctx"] == "tenant-attacker"
    assert sent["headers"]["X-Remember-Hint"] == "remember-attacker"
    assert b'"invoice_id": 2' in sent["content"]


def test_gateway_blocks_protected_mutation_without_killing_public_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_INPUT_DIR", str(tmp_path / "input"))
    monkeypatch.setenv("ALISX_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "false")
    (tmp_path / "input").mkdir(); (tmp_path / "reports").mkdir()
    reset_outbound_gateway_cache()

    import alisx.executor.http_executor as http_executor
    monkeypatch.setattr(http_executor.httpx, "Client", _CapturingClient)
    _CapturingClient.calls = []

    blocked = HttpReplayExecutor().raw_http_replay({
        "method": "POST",
        "url": "http://lab.local/api/invoices",
        "role": "attacker",
        "body": {"invoice_id": 2},
        "_gateway_strict": True,
        "require_session": True,
    }, dry_run=False)
    assert blocked.live_executed is False
    assert "BLOCKED_SESSION_MISSING" in blocked.reason
    assert _CapturingClient.calls == []

    public = HttpReplayExecutor().raw_http_replay({
        "method": "GET",
        "url": "http://lab.local/api/client-manifest",
        "_gateway_strict": True,
    }, dry_run=False)
    assert public.live_executed is True
    assert len(_CapturingClient.calls) == 1


def test_gateway_repairs_graphql_identity_before_post(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_INPUT_DIR", str(tmp_path / "input"))
    monkeypatch.setenv("ALISX_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALISX_TARGET_URL", "http://lab.local")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "false")
    (tmp_path / "reports").mkdir()
    reset_outbound_gateway_cache()
    _write_capture(tmp_path / "input", role="attacker", path="/graphql", body={"query": "query { node(id:\"1\") { id } }"})

    import alisx.executor.http_executor as http_executor
    monkeypatch.setattr(http_executor.httpx, "Client", _CapturingClient)
    _CapturingClient.calls = []

    result = HttpReplayExecutor().raw_http_replay({
        "method": "POST",
        "url": "http://lab.local/graphql",
        "role": "attacker",
        "json": {"query": "query { node(id:\"1\") { id } }"},
        "_gateway_strict": True,
    }, dry_run=False)
    assert result.live_executed is True
    sent = _CapturingClient.calls[0]
    assert sent["method"] == "POST"
    assert "lab_session=attacker-cookie" in sent["headers"]["Cookie"]
