from __future__ import annotations

"""Shared outbound HTTP context for ALISX live target runs.

This is deliberately not a new scanner/proof layer.  It is a small common
utility used by the existing capture/bootstrap/executor hands so they keep
using their own logic while sharing the same session material, pacing and HTTP
method resolution.

Operator model:
- no automatic login is performed;
- if the operator logs in manually and captures traffic, Cookie/Authorization/
  CSRF headers already present in existing captured artifacts are reused;
- ALISX_TARGET_URL is still the only source of target truth;
- OpenAPI/observed capture methods beat generic GET fallback.
"""

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from alisx.core.rate_control import backoff_after_response, wait_for_slot
from alisx.core.env_policy import env_host_allowed_for_target, env_target_url

SECRET_HEADER_NAMES = {
    "authorization", "cookie", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrf", "x-xsrf"
}
HOP_BY_HOP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "transfer-encoding",
    "upgrade", "proxy-connection", "keep-alive", "te", "trailer",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
BODY_METHODS = {"POST", "PUT", "PATCH"}
KNOWN_METHODS = SAFE_METHODS | BODY_METHODS | {"DELETE"}


def target_url_from_env() -> str:
    return env_target_url()


def same_origin(target: str, url: str) -> bool:
    """Return True for the env target origin or an approved moved target host."""
    t = urlparse(target)
    u = urlparse(url)
    if not (u.scheme in {"http", "https"} and u.netloc):
        return False
    if t.netloc and u.netloc.lower() == t.netloc.lower():
        return True
    return env_host_allowed_for_target(u.hostname or "")


def canonical_url(url: str) -> str:
    parsed = urlparse(str(url or ""))
    path = parsed.path or "/"
    return f"{parsed.scheme}://{parsed.netloc}{path}".rstrip("/") or str(url or "")


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _extract_request(obj: dict[str, Any]) -> dict[str, Any]:
    req = obj.get("request") if isinstance(obj.get("request"), dict) else obj
    return req if isinstance(req, dict) else {}


def _headers_from_artifact(obj: dict[str, Any]) -> dict[str, str]:
    req = _extract_request(obj)
    headers = req.get("headers") or req.get("request_headers") or obj.get("headers") or {}
    if not isinstance(headers, dict):
        return {}
    return {str(k): str(v) for k, v in headers.items() if v is not None}


def _body_present(obj: dict[str, Any]) -> bool:
    req = _extract_request(obj)
    for key in ("body", "json", "data"):
        if key in req and req.get(key) not in (None, "", {}, []):
            return True
        if key in obj and obj.get(key) not in (None, "", {}, []):
            return True
    return False


@dataclass(slots=True)
class MethodDecision:
    method: str
    reason: str
    confidence: float = 0.0
    needs_body: bool = False
    executable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "reason": self.reason,
            "confidence": self.confidence,
            "needs_body": self.needs_body,
            "executable": self.executable,
        }


@dataclass
class SharedHttpContext:
    target_url: str = field(default_factory=target_url_from_env)
    input_dir: Path = field(default_factory=lambda: Path(os.getenv("ALISX_INPUT_DIR", "data/input")))
    reports_dir: Path = field(default_factory=lambda: Path(os.getenv("ALISX_REPORTS_DIR", "data/reports")))
    default_headers: dict[str, str] = field(default_factory=dict)
    method_map: dict[str, set[str]] = field(default_factory=dict)
    observed_map: dict[str, set[str]] = field(default_factory=dict)
    body_ready_map: set[tuple[str, str]] = field(default_factory=set)
    loaded: bool = False

    def load(self) -> "SharedHttpContext":
        if self.loaded:
            return self
        self.target_url = self.target_url or target_url_from_env()
        self.default_headers.update(self._load_operator_session_headers())
        self._load_method_maps()
        self.loaded = True
        return self

    @property
    def target_host(self) -> str:
        return urlparse(self.target_url).netloc.lower()

    def _iter_input_artifacts(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        roots = [self.input_dir, Path("data/input"), Path("captures"), Path("data/captures")]
        seen: set[Path] = set()
        for root in roots:
            if not root.exists():
                continue
            files = [root] if root.is_file() else list(root.rglob("*.json"))
            for f in files:
                if f in seen or "__pycache__" in f.parts:
                    continue
                seen.add(f)
                data = _load_json(f)
                items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
                for item in items:
                    if isinstance(item, dict):
                        out.append(item)
        return out

    def _load_operator_session_headers(self) -> dict[str, str]:
        """Reuse captured manual-session headers; never logs in or invents tokens."""
        headers: dict[str, str] = {}
        for item in self._iter_input_artifacts():
            req = _extract_request(item)
            url = str(req.get("url") or item.get("url") or item.get("endpoint") or "")
            if self.target_url and url and not same_origin(self.target_url, url):
                continue
            h = _headers_from_artifact(item)
            for k, v in h.items():
                lk = k.lower()
                if lk in SECRET_HEADER_NAMES or lk in {"referer", "origin"}:
                    headers[k] = v
        # optional private evidence generated by existing session_capture
        for private_root in (Path("data/evidence/private_evidence"), Path("private_evidence")):
            if not private_root.exists():
                continue
            for f in private_root.glob("*.json"):
                data = _load_json(f)
                if not isinstance(data, dict):
                    continue
                for block_name in ("cookies", "authorization_csrf"):
                    block = data.get(block_name)
                    if isinstance(block, dict):
                        for k, v in block.items():
                            if v:
                                headers[str(k)] = str(v)
        return headers

    def _load_method_maps(self) -> None:
        for item in self._iter_input_artifacts():
            req = _extract_request(item)
            url = str(req.get("url") or item.get("url") or item.get("endpoint") or "")
            if not url:
                continue
            if self.target_url and not same_origin(self.target_url, url):
                continue
            method = str(req.get("method") or item.get("method") or "").upper()
            if method not in KNOWN_METHODS:
                continue
            key = canonical_url(url)
            source = str(item.get("source") or "")
            if source == "openapi_method_inventory" or item.get("do_not_guess_method"):
                self.method_map.setdefault(key, set()).add(method)
            else:
                self.observed_map.setdefault(key, set()).add(method)
            if _body_present(item):
                self.body_ready_map.add((key, method))

    def resolve_method(self, url: str, requested: str | None = None, *, has_body: bool = False, allow_fallback_get: bool = True) -> MethodDecision:
        self.load()
        key = canonical_url(url)
        req = str(requested or "").upper()
        openapi_methods = self.method_map.get(key, set())
        observed_methods = self.observed_map.get(key, set())
        candidates: list[tuple[str, str, float]] = []
        for m in sorted(openapi_methods):
            candidates.append((m, "openapi_declared_method", 0.95))
        for m in sorted(observed_methods):
            candidates.append((m, "observed_capture_method", 0.9))
        if req in KNOWN_METHODS:
            candidates.append((req, "request_declared_method", 0.7))
        if not candidates and allow_fallback_get:
            candidates.extend([("HEAD", "safe_probe_fallback", 0.35), ("OPTIONS", "safe_probe_fallback", 0.3), ("GET", "last_resort_safe_read", 0.2)])
        if not candidates:
            return MethodDecision(req or "GET", "no_method_available", 0.0, executable=False)
        for method, reason, confidence in candidates:
            needs_body = method in BODY_METHODS
            body_ready = has_body or ((key, method) in self.body_ready_map)
            if needs_body and not body_ready:
                return MethodDecision(method, reason + ":body_required_not_invented", confidence, needs_body=True, executable=False)
            return MethodDecision(method, reason, confidence, needs_body=needs_body, executable=True)
        return MethodDecision("GET", "unreachable_fallback", 0.0)

    def merge_headers(self, url: str, headers: dict[str, Any] | None = None, *, allow_secret_reuse: bool = True) -> dict[str, str]:
        self.load()
        merged: dict[str, str] = {}
        if allow_secret_reuse and (not self.target_url or same_origin(self.target_url, url)):
            merged.update(self.default_headers)
        for k, v in (headers or {}).items():
            if v is None:
                continue
            merged[str(k)] = str(v)
        return clean_outbound_headers(merged)

    def request(self, method: str, url: str, *, headers: dict[str, Any] | None = None, content: bytes | str | None = None,
                timeout: float = 10.0, follow_redirects: bool = False, reason: str = "shared_http_context") -> httpx.Response:
        self.load()
        out_headers = self.merge_headers(url, headers)
        wait_for_slot(url, reason=reason)
        with httpx.Client(timeout=timeout, follow_redirects=follow_redirects) as client:
            resp = client.request(method.upper(), url, headers=out_headers, content=content)
        backoff_after_response(str(resp.url), resp.status_code, dict(resp.headers))
        return resp


def clean_outbound_headers(headers: dict[str, Any]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if key is None or value is None:
            continue
        name = str(key).strip()
        if not name:
            continue
        lower = name.lower()
        if lower in HOP_BY_HOP_HEADERS or lower.startswith(":"):
            continue
        cleaned[name] = str(value)
    if not any(k.lower() == "user-agent" for k in cleaned):
        cleaned["User-Agent"] = os.getenv("ALISX_USER_AGENT", "ALISX-UnifiedExecutor/1.0")
    return cleaned


_CONTEXT: SharedHttpContext | None = None


def get_http_context(*, target_url: str | None = None, input_dir: str | Path | None = None, reports_dir: str | Path | None = None) -> SharedHttpContext:
    global _CONTEXT
    if _CONTEXT is None:
        _CONTEXT = SharedHttpContext(
            target_url=target_url or target_url_from_env(),
            input_dir=Path(input_dir) if input_dir else Path(os.getenv("ALISX_INPUT_DIR", "data/input")),
            reports_dir=Path(reports_dir) if reports_dir else Path(os.getenv("ALISX_REPORTS_DIR", "data/reports")),
        ).load()
    else:
        changed = False
        if target_url and target_url != _CONTEXT.target_url:
            _CONTEXT.target_url = target_url; changed = True
        if input_dir and Path(input_dir) != _CONTEXT.input_dir:
            _CONTEXT.input_dir = Path(input_dir); changed = True
        if reports_dir and Path(reports_dir) != _CONTEXT.reports_dir:
            _CONTEXT.reports_dir = Path(reports_dir); changed = True
        if changed:
            _CONTEXT.loaded = False
            _CONTEXT.default_headers.clear(); _CONTEXT.method_map.clear(); _CONTEXT.observed_map.clear(); _CONTEXT.body_ready_map.clear()
            _CONTEXT.load()
    return _CONTEXT


def reset_http_context() -> None:
    global _CONTEXT
    _CONTEXT = None
