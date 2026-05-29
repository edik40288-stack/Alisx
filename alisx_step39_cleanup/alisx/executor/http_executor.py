from __future__ import annotations

"""Raw HTTP live executor for ALISX.

This module is the canonical raw HTTP execution adapter used by
``UnifiedExecutor``.  It is not a verifier and never emits CONFIRMED/REFUTED.
It sends requests only after the caller has passed Scope/SafetyGate checks.
Dry-run/readiness mode is explicit and is reported as not live-executed.
"""

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

try:
    from alisx.core.rate_control import wait_for_slot, backoff_after_response
except Exception:
    def wait_for_slot(*args, **kwargs): return None
    def backoff_after_response(*args, **kwargs): return None

from alisx.core.evidence_store import redact_mapping, redact_text
from alisx.core.env_policy import lab_max_power_enabled, lab_force_live_for_url
from alisx.core.failure_suppression import failure_preflight, record_failure_result
from alisx.executor.outbound_gateway import prepare_outbound_request

HOP_BY_HOP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
    # HTTP/2 pseudo-headers must never be replayed through httpx/http1.
    # Captures can contain them, but live adapters must reconstruct them from
    # method/url instead of sending literal :authority/:method/:path/:scheme.
    ":authority",
    ":method",
    ":path",
    ":scheme",
}


@dataclass(frozen=True)
class HttpReplayResult:
    mode: str
    success: bool
    reason: str
    metadata: dict[str, Any] = field(default_factory=dict)
    request_metadata: dict[str, Any] = field(default_factory=dict)
    response_metadata: dict[str, Any] = field(default_factory=dict)
    body_sample: str = ""
    body_sha256: str = ""
    live_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "success": self.success,
            "reason": self.reason,
            "metadata": dict(self.metadata),
            "request_metadata": dict(self.request_metadata),
            "response_metadata": dict(self.response_metadata),
            "body_sample": self.body_sample,
            "body_sha256": self.body_sha256,
            "live_executed": self.live_executed,
        }


class HttpReplayExecutor:
    """Execute a normalized HTTP request.

    ``dry_run=True`` validates replay shape only and returns ``live_executed``
    false.  Otherwise this method performs a real HTTP request using httpx.
    Scope and safety enforcement deliberately live one layer above in
    ``UnifiedExecutor`` so engines cannot bypass them.
    """

    def raw_http_replay(self, request: dict[str, Any], *, dry_run: bool = False, timeout_s: float | None = None) -> HttpReplayResult:
        gateway = prepare_outbound_request(dict(request or {}), strict=bool((request or {}).get("_gateway_strict") or (request or {}).get("outbound_gateway_required")), source="http_executor")
        request = gateway.request
        if not gateway.allowed:
            request_meta = {"url": str((request or {}).get("url") or (request or {}).get("endpoint") or ""), "method": str((request or {}).get("method") or "GET").upper(), "headers": redact_mapping((request or {}).get("headers") or {}), "body_present": _request_body(request) is not None, "outbound_gateway": gateway.metadata}
            return HttpReplayResult("raw-http", False, gateway.reason, {"outbound_gateway": gateway.metadata, "blocked": True}, request_metadata=request_meta, live_executed=False)
        url = str((request or {}).get("url") or (request or {}).get("endpoint") or "")
        explicit_dry_run = bool((request or {}).get("dry_run") or (request or {}).get("offline"))
        if lab_force_live_for_url(url) and not explicit_dry_run and not bool((request or {}).get("fixture_replay")):
            dry_run = False
            request = dict(request or {})
            request["dry_run"] = False
            request["offline"] = False
        method = str(request.get("method") or "GET").upper()
        headers = _clean_outbound_headers(request.get("headers") or request.get("request_headers") or {})
        timeout = float(timeout_s if timeout_s is not None else request.get("timeout_s") or request.get("timeout") or 10.0)
        body = _request_body(request)

        readiness_error = _validate_envelope(url=url, method=method, request=request)
        request_meta = {
            "url": url,
            "method": method,
            "headers": redact_mapping(headers),
            "timeout_s": timeout,
            "body_present": body is not None,
        }
        if readiness_error:
            return HttpReplayResult("raw-http", False, readiness_error, request_metadata=request_meta)
        if dry_run or request.get("dry_run") or request.get("offline"):
            return HttpReplayResult(
                "raw-http",
                True,
                "dry_run_http_envelope_replayable",
                {"url": url, "method": method, "header_count": len(headers)},
                request_metadata=request_meta,
                live_executed=False,
            )

        allowed, suppression_reason = failure_preflight({**dict(request or {}), "url": url, "method": method})
        if not allowed:
            return HttpReplayResult(
                "raw-http",
                False,
                suppression_reason,
                {"suppressed": True, "url": url, "method": method},
                request_metadata=request_meta,
                live_executed=False,
            )

        started = time.time()
        try:
            wait_for_slot(url, reason="raw_http_executor")
            with httpx.Client(timeout=timeout, follow_redirects=False) as client:
                response = client.request(method, url, headers=headers, content=body)
            backoff_after_response(str(response.url), response.status_code, dict(response.headers))
            elapsed_ms = int((time.time() - started) * 1000)
            raw_body = response.content or b""
            sample = raw_body[:4000].decode("utf-8", errors="replace")
            response_meta = {
                "status_code": response.status_code,
                "headers": redact_mapping(dict(response.headers)),
                "elapsed_ms": elapsed_ms,
                "content_length": len(raw_body),
                "url": str(response.url),
                "is_redirect": response.is_redirect,
            }
            record_failure_result({**dict(request or {}), "url": url, "method": method}, status_code=response.status_code, reason="http_status", success=True)
            return HttpReplayResult(
                "raw-http",
                True,
                "live_http_executed",
                {"url": url, "method": method, "header_count": len(headers)},
                request_metadata=request_meta,
                response_metadata=response_meta,
                body_sample=redact_text(sample),
                body_sha256=hashlib.sha256(raw_body).hexdigest(),
                live_executed=True,
            )
        except httpx.TimeoutException as exc:
            record_failure_result({**dict(request or {}), "url": url, "method": method}, reason="timeout", success=False)
            return _transport_error("timeout", exc, request_meta, started)
        except httpx.RequestError as exc:
            record_failure_result({**dict(request or {}), "url": url, "method": method}, reason="request_error", success=False)
            return _transport_error("request_error", exc, request_meta, started)
        except Exception as exc:  # defensive: executor converts this to ERROR upstream
            record_failure_result({**dict(request or {}), "url": url, "method": method}, reason="unexpected_error", success=False)
            return _transport_error("unexpected_error", exc, request_meta, started)


def _validate_envelope(*, url: str, method: str, request: dict[str, Any]) -> str:
    if not url:
        return "missing_url"
    if method in {"POST", "PUT", "PATCH"} and request.get("body") is None and request.get("json") is None and request.get("data") is None:
        return "missing_body_for_stateful_method"
    return ""


def _request_body(request: dict[str, Any]) -> bytes | None:
    if "json" in request and request.get("json") is not None:
        return json.dumps(request.get("json"), ensure_ascii=False, default=str).encode("utf-8")
    if "body" in request and request.get("body") is not None:
        body = request.get("body")
    elif "data" in request and request.get("data") is not None:
        body = request.get("data")
    else:
        return None
    if isinstance(body, bytes):
        return body
    if isinstance(body, (dict, list)):
        return json.dumps(body, ensure_ascii=False, default=str).encode("utf-8")
    return str(body).encode("utf-8")


def _clean_outbound_headers(headers: dict[str, Any]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lower = str(key).lower().strip()
        if lower.startswith(":") or lower in HOP_BY_HOP_HEADERS:
            continue
        cleaned[str(key)] = str(value)
    if not any(k.lower() == "user-agent" for k in cleaned):
        cleaned["User-Agent"] = "ALISX-UnifiedExecutor/1.0"
    return cleaned


def _transport_error(kind: str, exc: Exception, request_meta: dict[str, Any], started: float) -> HttpReplayResult:
    retryable = kind in {"request_error", "timeout"}
    return HttpReplayResult(
        "raw-http",
        False,
        kind,
        {
            "error": redact_text(f"{type(exc).__name__}: {exc}"),
            "elapsed_ms": int((time.time() - started) * 1000),
            "retry_profile": {
                "reason": kind,
                "retryable": retryable,
                "max_retries": 2 if retryable else 0,
                "backoff_seconds": [1, 3] if retryable else [],
            },
        },
        request_metadata=request_meta,
        live_executed=False,
    )
