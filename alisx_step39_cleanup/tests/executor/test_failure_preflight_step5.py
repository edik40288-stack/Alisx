from __future__ import annotations

from alisx.core.failure_suppression import failure_preflight, record_failure_result, reset_failure_suppression
from alisx.executor.http_executor import HttpReplayExecutor


class _Response401:
    status_code = 401
    headers = {}
    content = b'{"error":"unauthorized"}'
    is_redirect = False
    url = "http://127.0.0.1:8000/api/payouts"


class _Response422:
    status_code = 422
    headers = {}
    content = b'{"error":"unprocessable"}'
    is_redirect = False
    url = "http://127.0.0.1:8000/api/invoices"


class _Client401:
    calls = 0
    def __init__(self, *args, **kwargs): pass
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def request(self, *args, **kwargs):
        type(self).calls += 1
        return _Response401()


class _Client422:
    calls = 0
    def __init__(self, *args, **kwargs): pass
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def request(self, *args, **kwargs):
        type(self).calls += 1
        return _Response422()


def test_two_identical_401_closes_branch(monkeypatch):
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_SAME_STATUS", "2")
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_ENDPOINT", "9")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "false")
    reset_failure_suppression()
    import alisx.executor.http_executor as http_executor
    monkeypatch.setattr(http_executor.httpx, "Client", _Client401)
    _Client401.calls = 0
    req = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/payouts",
        "body": {"amount": 100},
        "actor": "attacker",
        "object_id": "pay-1",
    }
    ex = HttpReplayExecutor()
    assert ex.raw_http_replay(req, dry_run=False).live_executed is True
    assert ex.raw_http_replay(req, dry_run=False).live_executed is True
    third = ex.raw_http_replay(req, dry_run=False)
    assert third.live_executed is False
    assert "suppressed_repeated_terminal_status:401" in third.reason
    assert _Client401.calls == 2


def test_two_identical_422_closes_branch(monkeypatch):
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_SAME_STATUS", "2")
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_ENDPOINT", "9")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "false")
    reset_failure_suppression()
    import alisx.executor.http_executor as http_executor
    monkeypatch.setattr(http_executor.httpx, "Client", _Client422)
    _Client422.calls = 0
    req = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/invoices",
        "body": {"status": "approve", "invoice_id": 1},
        "actor": "manager",
        "object_id": "inv-1",
    }
    ex = HttpReplayExecutor()
    assert ex.raw_http_replay(req, dry_run=False).live_executed is True
    assert ex.raw_http_replay(req, dry_run=False).live_executed is True
    third = ex.raw_http_replay(req, dry_run=False)
    assert third.live_executed is False
    assert "suppressed_repeated_terminal_status:422" in third.reason
    assert _Client422.calls == 2


def test_changed_body_allows_retry(monkeypatch):
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_SAME_STATUS", "2")
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_ENDPOINT", "9")
    reset_failure_suppression()
    req = {"method": "POST", "url": "http://127.0.0.1:8000/api/invoices", "actor": "manager", "body": {"status": "bad"}, "object_id": "inv-1"}
    changed = {**req, "body": {"status": "approved"}}
    record_failure_result(req, status_code=422, reason="http_status", success=True)
    record_failure_result(req, status_code=422, reason="http_status", success=True)
    assert failure_preflight(req)[0] is False
    assert failure_preflight(changed)[0] is True


def test_changed_actor_allows_retry(monkeypatch):
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_SAME_STATUS", "2")
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_ENDPOINT", "9")
    reset_failure_suppression()
    req = {"method": "POST", "url": "http://127.0.0.1:8000/api/payouts", "actor": "attacker", "body": {"amount": 1}, "object_id": "pay-1"}
    changed = {**req, "actor": "manager"}
    record_failure_result(req, status_code=401, reason="http_status", success=True)
    record_failure_result(req, status_code=401, reason="http_status", success=True)
    assert failure_preflight(req)[0] is False
    assert failure_preflight(changed)[0] is True


def test_same_endpoint_failure_does_not_repeat(monkeypatch):
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_SAME_STATUS", "9")
    monkeypatch.setenv("ALISX_FAILURE_SUPPRESS_ENDPOINT", "2")
    reset_failure_suppression()
    req1 = {"method": "GET", "url": "http://127.0.0.1:8000/graphql", "actor": "attacker", "body": None}
    req2 = {"method": "GET", "url": "http://127.0.0.1:8000/graphql", "actor": "victim", "body": None}
    record_failure_result(req1, status_code=405, reason="http_status", success=True)
    record_failure_result(req2, status_code=405, reason="http_status", success=True)
    allowed, reason = failure_preflight(req1)
    assert allowed is False
    assert "suppressed_endpoint_failure_pressure" in reason
