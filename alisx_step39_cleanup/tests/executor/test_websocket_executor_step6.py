from __future__ import annotations

import json

from alisx.executor import websocket_executor
from alisx.executor.websocket_executor import WebSocketReplayExecutor, _payloads


class _FakeWS:
    sent: list[str] = []
    messages: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def send(self, payload):
        type(self).sent.append(payload)

    async def recv(self):
        if type(self).messages:
            return type(self).messages.pop(0)
        import asyncio
        raise asyncio.TimeoutError()


class _FakeWebsockets:
    urls: list[str] = []
    @staticmethod
    def connect(url, **kwargs):
        _FakeWebsockets.urls.append(url)
        return _FakeWS()


def test_ws_uses_websocket_protocol_not_http(monkeypatch):
    _FakeWS.sent = []
    _FakeWS.messages = [json.dumps({"type": "event", "tenant": "victim"})]
    _FakeWebsockets.urls = []
    monkeypatch.setattr(websocket_executor, "websockets", _FakeWebsockets)
    result = WebSocketReplayExecutor().websocket_replay({
        "url": "http://127.0.0.1:8000/realtime",
        "family": "websocket",
        "channel": "payroll-q4-v2",
    }, timeout_s=0.1)
    assert result.live_executed is True
    assert _FakeWebsockets.urls == ["ws://127.0.0.1:8000/ws"]
    assert result.request_metadata["protocol"] == "websocket"


def test_ws_subscribe_sends_valid_json(monkeypatch):
    _FakeWS.sent = []
    _FakeWS.messages = [json.dumps({"type": "ack", "tenant": "attacker"})]
    _FakeWebsockets.urls = []
    monkeypatch.setattr(websocket_executor, "websockets", _FakeWebsockets)
    result = WebSocketReplayExecutor().websocket_replay({
        "url": "ws://127.0.0.1:8000/ws",
        "channel": "payroll-q4-v2",
    }, timeout_s=0.1)
    assert result.live_executed is True
    assert _FakeWS.sent
    payload = json.loads(_FakeWS.sent[0])
    assert payload == {"type": "subscribe", "channel": "payroll-q4-v2"}
    assert all(isinstance(json.loads(p), dict) for p in _FakeWS.sent)


def test_ws_receives_event_before_confirm(monkeypatch):
    _FakeWS.sent = []
    _FakeWS.messages = []
    _FakeWebsockets.urls = []
    monkeypatch.setattr(websocket_executor, "websockets", _FakeWebsockets)
    no_event = WebSocketReplayExecutor().websocket_replay({
        "url": "ws://127.0.0.1:8000/ws",
        "channel": "payroll-q4-v2",
    }, timeout_s=0.1)
    assert no_event.live_executed is True
    assert no_event.success is False
    assert no_event.to_dict()["proof_eligible"] is False
    assert no_event.to_dict()["websocket_event_observed"] is False

    _FakeWS.messages = [json.dumps({"type": "payroll", "tenant": "attacker"})]
    event = WebSocketReplayExecutor().websocket_replay({
        "url": "ws://127.0.0.1:8000/ws",
        "channel": "payroll-q4-v2",
    }, timeout_s=0.1)
    assert event.success is True
    assert event.to_dict()["proof_eligible"] is True
    assert event.to_dict()["websocket_event_observed"] is True


def test_ws_cross_tenant_requires_rest_ws_context_mismatch(monkeypatch):
    _FakeWS.sent = []
    _FakeWebsockets.urls = []
    monkeypatch.setattr(websocket_executor, "websockets", _FakeWebsockets)

    _FakeWS.messages = [json.dumps({"type": "payroll", "tenant": "attacker"})]
    same_context = WebSocketReplayExecutor().websocket_replay({
        "url": "ws://127.0.0.1:8000/ws",
        "channel": "payroll-q4-v2",
        "tenant_ctx": "attacker",
        "ws_tenant": "attacker",
        "requires_rest_ws_context_mismatch": True,
    }, timeout_s=0.1)
    assert same_context.success is False
    assert same_context.to_dict()["proof_eligible"] is False

    _FakeWS.messages = [json.dumps({"type": "payroll", "tenant": "victim"})]
    mismatch = WebSocketReplayExecutor().websocket_replay({
        "url": "ws://127.0.0.1:8000/ws",
        "channel": "payroll-q4-v2",
        "tenant_ctx": "attacker",
        "ws_tenant": "victim",
        "requires_rest_ws_context_mismatch": True,
    }, timeout_s=0.1)
    assert mismatch.success is True
    assert mismatch.to_dict()["cross_tenant_context_mismatch"] is True
    assert mismatch.to_dict()["proof_eligible"] is True
