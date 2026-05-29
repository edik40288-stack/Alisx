from __future__ import annotations

"""Minimal live WebSocket replay adapter for authorized lab runs.

It is deliberately conservative: connect through a real ws:// or wss://
handshake, send valid JSON subscription payloads, keep the socket open long
enough to observe server events, and return evidence.  It never routes WS
checks through the HTTP executor and never treats connection-only as proof.
"""

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, urlunparse

from alisx.executor.outbound_gateway import prepare_outbound_request

try:
    import websockets
except Exception:  # pragma: no cover
    websockets = None  # type: ignore


@dataclass(frozen=True)
class WebSocketReplayResult:
    mode: str = "websocket"
    success: bool = False
    reason: str = "not_run"
    request_metadata: dict[str, Any] = field(default_factory=dict)
    response_metadata: dict[str, Any] = field(default_factory=dict)
    messages: list[str] = field(default_factory=list)
    live_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "success": self.success,
            "reason": self.reason,
            "request_metadata": dict(self.request_metadata),
            "response_metadata": dict(self.response_metadata),
            "messages": list(self.messages),
            "body_sample": "\n".join(self.messages[:5]),
            "live_executed": self.live_executed,
            "websocket_event_observed": bool(self.messages),
            "cross_tenant_context_mismatch": bool(self.response_metadata.get("cross_tenant_context_mismatch")),
            "proof_eligible": bool(self.messages) and (
                not self.request_metadata.get("requires_rest_ws_context_mismatch")
                or bool(self.response_metadata.get("cross_tenant_context_mismatch"))
            ),
        }


class WebSocketReplayExecutor:
    def websocket_replay(self, request: dict[str, Any], *, dry_run: bool = False, timeout_s: float | None = None) -> WebSocketReplayResult:
        gateway = prepare_outbound_request(dict(request or {}), strict=bool((request or {}).get("_gateway_strict") or (request or {}).get("outbound_gateway_required")), source="websocket_executor")
        request = gateway.request
        if not gateway.allowed:
            return WebSocketReplayResult(success=False, reason=gateway.reason, request_metadata={"outbound_gateway": gateway.metadata, "blocked": True}, live_executed=False)
        original_url = str(request.get("url") or request.get("endpoint") or "")
        url = _normalize_ws_url(original_url, request)
        timeout = float(timeout_s if timeout_s is not None else request.get("timeout_s") or 5.0)
        send_payloads = _payloads(request)
        meta = {
            "url": url,
            "original_url": original_url,
            "timeout_s": timeout,
            "role": request.get("role"),
            "actor": request.get("actor"),
            "protocol": "websocket" if url.startswith(("ws://", "wss://")) else "invalid",
            "payload_count": len(send_payloads),
            "requires_rest_ws_context_mismatch": bool(request.get("requires_rest_ws_context_mismatch")),
        }
        if not url.startswith(("ws://", "wss://")):
            return WebSocketReplayResult(success=False, reason="missing_websocket_url", request_metadata=meta)
        if dry_run or request.get("dry_run") or request.get("offline"):
            return WebSocketReplayResult(success=True, reason="dry_run_websocket_envelope_replayable", request_metadata=meta, live_executed=False)
        if websockets is None:
            return WebSocketReplayResult(success=False, reason="websockets_dependency_missing", request_metadata=meta)
        try:
            return asyncio.run(_run_ws(url, request, timeout, meta, send_payloads))
        except RuntimeError:
            loop = asyncio.new_event_loop()
            try:
                return loop.run_until_complete(_run_ws(url, request, timeout, meta, send_payloads))
            finally:
                loop.close()
        except Exception as exc:
            return WebSocketReplayResult(success=False, reason="websocket_request_error", request_metadata=meta, response_metadata={"error": f"{type(exc).__name__}: {exc}"})


async def _run_ws(url: str, request: dict[str, Any], timeout: float, meta: dict[str, Any], send_payloads: list[str]) -> WebSocketReplayResult:
    started = time.time()
    messages: list[str] = []
    headers = _extra_headers(request)
    async with websockets.connect(url, open_timeout=timeout, close_timeout=1, extra_headers=headers or None) as ws:  # type: ignore[attr-defined]
        for payload in send_payloads[:3]:
            await ws.send(payload)
        deadline = time.time() + timeout
        while time.time() < deadline and len(messages) < 5:
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=max(0.2, min(1.0, deadline - time.time())))
                messages.append(str(msg)[:4000])
            except asyncio.TimeoutError:
                break
    mismatch = _cross_tenant_context_mismatch(request, messages)
    requires_mismatch = bool(request.get("requires_rest_ws_context_mismatch"))
    if not messages:
        reason = "live_websocket_connected_no_event"
        success = False if request.get("require_event_before_confirm", True) else True
    elif requires_mismatch and not mismatch:
        reason = "websocket_event_observed_without_rest_ws_context_mismatch"
        success = False
    else:
        reason = "live_websocket_event_observed"
        success = True
    return WebSocketReplayResult(
        success=success,
        reason=reason,
        request_metadata=meta,
        response_metadata={
            "elapsed_ms": int((time.time() - started) * 1000),
            "message_count": len(messages),
            "cross_tenant_context_mismatch": mismatch,
            "sent_payload_count": len(send_payloads[:3]),
        },
        messages=messages,
        live_executed=True,
    )


def _normalize_ws_url(url: str, request: dict[str, Any]) -> str:
    if url.startswith(("ws://", "wss://")):
        return url
    if not url.startswith(("http://", "https://")):
        return url
    parsed = urlparse(url)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    path = parsed.path or "/"
    if request.get("ws_path"):
        path = str(request.get("ws_path"))
    elif path.rstrip("/") == "/realtime" or request.get("family") == "websocket" or request.get("type") == "websocket":
        path = "/ws"
    return urlunparse((scheme, parsed.netloc, path, "", parsed.query, ""))


def _payloads(request: dict[str, Any]) -> list[str]:
    raw = request.get("body") or request.get("json") or request.get("message") or request.get("subscription") or request.get("payload")
    if raw in (None, "", {}, []):
        channel = request.get("channel") or request.get("topic") or request.get("object_hint")
        if channel:
            raw = {"type": "subscribe", "channel": channel}
    if raw in (None, "", {}, []):
        return []
    if isinstance(raw, list):
        return [_valid_json_payload(x) for x in raw]
    return [_valid_json_payload(raw)]


def _valid_json_payload(raw: Any) -> str:
    if isinstance(raw, str):
        try:
            json.loads(raw)
            return raw
        except Exception:
            return json.dumps({"type": "subscribe", "channel": raw}, ensure_ascii=False, default=str)
    return json.dumps(raw, ensure_ascii=False, default=str)


def _extra_headers(request: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in (request.get("headers") or request.get("request_headers") or {}).items():
        lower = str(key).lower()
        if lower in {"cookie", "authorization", "x-tenant-ctx", "x-csrf-token", "x-xsrf-token"} or lower.startswith("sec-websocket"):
            headers[str(key)] = str(value)
    if request.get("cookie") and not any(k.lower() == "cookie" for k in headers):
        headers["Cookie"] = str(request.get("cookie"))
    return headers


def _cross_tenant_context_mismatch(request: dict[str, Any], messages: list[str]) -> bool:
    rest_tenant = str(request.get("rest_tenant") or request.get("tenant_ctx") or request.get("tenant_id") or "").strip()
    ws_tenant = str(request.get("ws_tenant") or request.get("socket_tenant") or "").strip()
    event_tenants: set[str] = set()
    for msg in messages:
        try:
            parsed = json.loads(msg)
        except Exception:
            parsed = {}
        for key in ("tenant", "tenant_id", "tenantCtx", "tenant_ctx", "workspace", "workspace_id"):
            val = parsed.get(key) if isinstance(parsed, dict) else None
            if val not in (None, "", [], {}):
                event_tenants.add(str(val))
    if rest_tenant and ws_tenant and rest_tenant != ws_tenant:
        return True
    if rest_tenant and any(t != rest_tenant for t in event_tenants):
        return True
    return False
