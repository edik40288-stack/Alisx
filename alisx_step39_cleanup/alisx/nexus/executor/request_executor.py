from __future__ import annotations

import hashlib
import json
import os
from alisx.nexus.env_policy import lab_max_power_enabled
import time
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError
from .execution_plan import ExecutionPlan
from .execution_result import ResponseObservation

try:
    from alisx.core.rate_control import wait_for_slot, backoff_after_response
except Exception:  # compatibility if rate_control is disabled
    def wait_for_slot(*args, **kwargs): return None
    def backoff_after_response(*args, **kwargs): return None

SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", ":authority", ":method", ":path", ":scheme"}


def _lab_max_power() -> bool:
    return lab_max_power_enabled()


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    keep_secrets = _lab_max_power() or os.getenv("ALISX_CAPTURE_KEEP_SECRETS", "").strip().lower() in {"1", "true", "yes", "on"}
    for k, v in (headers or {}).items():
        lk = str(k).lower().strip()
        if lk.startswith(":") or lk in HOP_HEADERS:
            continue
        if lk in SECRET_HEADERS and not keep_secrets:
            continue
        out[str(k)] = str(v)
    out.setdefault("User-Agent", "ALISX-GuardedExecutor/1.0")
    return out


def execute_http(plan: ExecutionPlan, *, timeout: float = 10.0) -> ResponseObservation:
    started = time.time()
    data = None
    headers = sanitize_headers(plan.headers)
    if plan.body is not None:
        if isinstance(plan.body, (dict, list)):
            data = json.dumps(plan.body, ensure_ascii=False, default=str).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(plan.body, str):
            data = plan.body.encode("utf-8")
        elif isinstance(plan.body, bytes):
            data = plan.body
        else:
            data = str(plan.body).encode("utf-8")
    req = urlrequest.Request(plan.target_url, data=data, method=plan.method.upper(), headers=headers)
    wait_for_slot(plan.target_url, reason="guarded_executor")
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            elapsed = (time.time() - started) * 1000
            backoff_after_response(plan.target_url, resp.status, dict(resp.headers))
            return _observation(resp.status, dict(resp.headers), body, elapsed)
    except HTTPError as e:
        body = e.read(65536)
        elapsed = (time.time() - started) * 1000
        backoff_after_response(plan.target_url, e.code, dict(e.headers))
        return _observation(e.code, dict(e.headers), body, elapsed)
    except URLError as e:
        elapsed = (time.time() - started) * 1000
        return ResponseObservation(status_code=None, error=str(e.reason), elapsed_ms=elapsed)
    except Exception as e:
        elapsed = (time.time() - started) * 1000
        return ResponseObservation(status_code=None, error=f"{type(e).__name__}: {e}", elapsed_ms=elapsed)


def dry_run_observation(plan: ExecutionPlan) -> ResponseObservation:
    raw = json.dumps(plan.to_dict(), sort_keys=True, ensure_ascii=False, default=str)
    return ResponseObservation(
        status_code=None,
        headers={},
        body_preview="DRY_RUN: request not sent; guard approved plan shape only",
        body_hash=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        elapsed_ms=0.0,
        error="",
    )


def _observation(status: int, headers: dict[str, str], body: bytes, elapsed_ms: float) -> ResponseObservation:
    text = body.decode("utf-8", errors="replace")
    return ResponseObservation(
        status_code=status,
        headers={str(k): str(v) for k, v in headers.items()},
        body_preview=text[:4000],
        body_hash=hashlib.sha256(body).hexdigest(),
        elapsed_ms=elapsed_ms,
        error="",
    )
