from __future__ import annotations

"""Process-wide suppression for repeated dead replay branches.

This is not a proof/safety layer. It prevents ALISX from behaving like a bot by
closing a branch after repeated identical terminal failures such as 401/403/404/
405/422/429. MAX_POWER expands authorization, but it must not keep retrying the
same body/actor/object/state when the target is already returning the same
failure.
"""

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, parse_qsl

TERMINAL_STATUS_CODES = {401, 403, 404, 405, 409, 412, 422, 429}


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


def _bool_env(name: str, default: bool = True) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _body_fingerprint(request: dict[str, Any]) -> str:
    body = request.get("body") if "body" in request else request.get("json") if "json" in request else request.get("data") if "data" in request else request.get("graphql")
    try:
        payload = json.dumps(body, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        payload = str(body)
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:16]


def _object_state_fingerprint(request: dict[str, Any]) -> str:
    interesting: dict[str, Any] = {}
    for key in (
        "role", "actor", "capture_role", "identity_profile", "auth_context_id",
        "object_id", "object_ids", "owner", "owner_id", "tenant_id", "workspace_id",
        "state", "source_state", "target_state", "capability", "operationName",
    ):
        val = request.get(key)
        if val not in (None, "", [], {}):
            interesting[key] = val
    try:
        parsed = urlparse(str(request.get("url") or request.get("endpoint") or ""))
        query = {k: v for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() in {"id", "object", "object_id", "tenant", "tenant_id", "workspace", "workspace_id", "state", "status", "step", "action"}}
        if query:
            interesting["query"] = query
    except Exception:
        pass
    try:
        payload = json.dumps(interesting, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        payload = str(interesting)
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:16]


def semantic_request_key(request: dict[str, Any]) -> str:
    parsed = urlparse(str(request.get("url") or request.get("endpoint") or ""))
    method = str(request.get("method") or "GET").upper()
    host_path = f"{parsed.netloc.lower()}{parsed.path or '/'}"
    return f"{method} {host_path} body={_body_fingerprint(request)} ctx={_object_state_fingerprint(request)}"


def endpoint_key(request: dict[str, Any]) -> str:
    parsed = urlparse(str(request.get("url") or request.get("endpoint") or ""))
    method = str(request.get("method") or "GET").upper()
    return f"{method} {parsed.netloc.lower()}{parsed.path or '/'}"


@dataclass
class FailureRecord:
    count: int = 0
    last_status: int | None = None
    last_reason: str = ""
    updated_at: float = 0.0


@dataclass
class FailureSuppressionController:
    terminal_status_limit: int = field(default_factory=lambda: max(1, _int_env("ALISX_FAILURE_SUPPRESS_SAME_STATUS", 2)))
    endpoint_failure_limit: int = field(default_factory=lambda: max(1, _int_env("ALISX_FAILURE_SUPPRESS_ENDPOINT", 4)))
    enabled: bool = field(default_factory=lambda: _bool_env("ALISX_FAILURE_SUPPRESSION_ENABLED", True))
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _semantic_status: dict[tuple[str, int], FailureRecord] = field(default_factory=dict)
    _endpoint_failures: dict[str, FailureRecord] = field(default_factory=dict)

    def reset(self) -> None:
        """Clear recorded failures and re-read suppression knobs.

        Tests and long-running lab sessions change these limits between
        campaigns.  Preflight must use the active policy before the next
        request is sent, not stale process-start defaults.
        """
        with self._lock:
            self.terminal_status_limit = max(1, _int_env("ALISX_FAILURE_SUPPRESS_SAME_STATUS", 2))
            self.endpoint_failure_limit = max(1, _int_env("ALISX_FAILURE_SUPPRESS_ENDPOINT", 4))
            self.enabled = _bool_env("ALISX_FAILURE_SUPPRESSION_ENABLED", True)
            self._semantic_status.clear()
            self._endpoint_failures.clear()

    def preflight(self, request: dict[str, Any]) -> tuple[bool, str]:
        if not self.enabled:
            return True, "failure_suppression_disabled"
        s_key = semantic_request_key(request)
        e_key = endpoint_key(request)
        with self._lock:
            for (stored_key, status), rec in self._semantic_status.items():
                if stored_key == s_key and status in TERMINAL_STATUS_CODES and rec.count >= self.terminal_status_limit:
                    return False, f"suppressed_repeated_terminal_status:{status}:same_body_actor_object_state"
            erec = self._endpoint_failures.get(e_key)
            if erec and erec.count >= self.endpoint_failure_limit:
                return False, f"suppressed_endpoint_failure_pressure:{erec.count}:last_status={erec.last_status}"
        return True, "allowed"

    def record(self, request: dict[str, Any], *, status_code: int | None = None, reason: str = "", success: bool | None = None) -> None:
        if not self.enabled:
            return
        terminal = False
        if status_code in TERMINAL_STATUS_CODES:
            terminal = True
        if reason in {"timeout", "request_error", "unexpected_error"}:
            terminal = True
        if success is False and status_code is None:
            terminal = True
        if not terminal:
            return
        s_key = semantic_request_key(request)
        e_key = endpoint_key(request)
        now = time.time()
        with self._lock:
            if status_code is not None:
                rec = self._semantic_status.setdefault((s_key, int(status_code)), FailureRecord())
                rec.count += 1
                rec.last_status = int(status_code)
                rec.last_reason = reason or rec.last_reason
                rec.updated_at = now
            erec = self._endpoint_failures.setdefault(e_key, FailureRecord())
            erec.count += 1
            erec.last_status = int(status_code) if status_code is not None else erec.last_status
            erec.last_reason = reason or erec.last_reason
            erec.updated_at = now


GLOBAL_FAILURE_SUPPRESSOR = FailureSuppressionController()


def reset_failure_suppression() -> None:
    GLOBAL_FAILURE_SUPPRESSOR.reset()


def failure_preflight(request: dict[str, Any]) -> tuple[bool, str]:
    return GLOBAL_FAILURE_SUPPRESSOR.preflight(request or {})


def record_failure_result(request: dict[str, Any], *, status_code: int | None = None, reason: str = "", success: bool | None = None) -> None:
    GLOBAL_FAILURE_SUPPRESSOR.record(request or {}, status_code=status_code, reason=reason, success=success)
