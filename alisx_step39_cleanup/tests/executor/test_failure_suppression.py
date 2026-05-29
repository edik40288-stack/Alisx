from __future__ import annotations

from alisx.core.failure_suppression import failure_preflight, record_failure_result, reset_failure_suppression
from alisx.executor.http_executor import HttpReplayExecutor


class _Response:
    status_code = 422
    headers = {}
    content = b'{"error":"bad"}'
    is_redirect = False
    url = "http://127.0.0.1:8000/api/access-requests"


class _Client:
    calls = 0

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def request(self, *args, **kwargs):
        type(self).calls += 1
        return _Response()


def test_failure_suppression_closes_same_body_actor_object_state(monkeypatch):
    reset_failure_suppression()
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_SAME_STATUS", "2")
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_ENDPOINT", "9")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "false")
    import alisx.executor.http_executor as http_executor
    monkeypatch.setattr(http_executor.httpx, "Client", _Client)
    _Client.calls = 0

    req = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/access-requests",
        "body": {"rid": "same"},
        "actor": "attacker",
        "object_id": "req-1",
    }
    ex = HttpReplayExecutor()
    assert ex.raw_http_replay(req, dry_run=False).live_executed is True
    assert ex.raw_http_replay(req, dry_run=False).live_executed is True
    third = ex.raw_http_replay(req, dry_run=False)
    assert third.live_executed is False
    assert third.success is False
    assert "suppressed_repeated_terminal_status:422" in third.reason
    assert _Client.calls == 2


def test_failure_preflight_allows_new_body_context_after_terminal_failures():
    reset_failure_suppression()
    req1 = {"method": "GET", "url": "http://127.0.0.1:8000/a", "actor": "attacker", "body": {"x": 1}}
    req2 = {"method": "GET", "url": "http://127.0.0.1:8000/a", "actor": "attacker", "body": {"x": 2}}
    record_failure_result(req1, status_code=404, reason="http_status", success=True)
    record_failure_result(req1, status_code=404, reason="http_status", success=True)
    assert failure_preflight(req1)[0] is False
    assert failure_preflight(req2)[0] is True
