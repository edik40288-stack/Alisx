from __future__ import annotations

import hashlib
import json
import re
from http.cookies import SimpleCookie
from typing import Any

from .models import CacheProfile, ResponseFingerprint, TimingProfile

_VOLATILE_JSON_KEYS = {
    "timestamp", "time", "date", "createdAt", "updatedAt", "expiresAt", "nonce",
    "csrf", "csrfToken", "token", "accessToken", "refreshToken", "signature",
    "requestId", "traceId", "spanId", "uuid", "idempotencyKey",
}
_IMPORTANT_HEADERS = {
    "content-type", "location", "etag", "cache-control", "age", "vary", "set-cookie",
    "www-authenticate", "x-cache", "x-served-by", "x-request-id", "x-trace-id",
    "cf-cache-status", "server", "x-frame-options", "content-security-policy",
}
_OBJECT_RE = re.compile(r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Z0-9]{16,}|[0-9]{6,})\b", re.I)
_PRIV_RE = re.compile(r"\b(admin|owner|role|permission|scope|privilege|tenant|workspace|organization|orgId|accountId|userId|isAdmin|superuser|staff)\b", re.I)
_ERROR_RE = re.compile(r"\b(error|exception|traceback|forbidden|unauthorized|denied|invalid|not allowed|stack|sql|graphql|panic)\b", re.I)


def _headers(obj: Any) -> dict[str, str]:
    h = getattr(obj, "headers", None)
    if h is None and isinstance(obj, dict):
        h = obj.get("headers") or obj.get("response_headers")
    if not isinstance(h, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in h.items()}


def _body(obj: Any) -> str:
    for name in ("response_body", "body", "text", "content"):
        val = getattr(obj, name, None)
        if val is None and isinstance(obj, dict):
            val = obj.get(name)
        if val is not None:
            if isinstance(val, (dict, list)):
                return json.dumps(val, sort_keys=True, ensure_ascii=False, default=str)
            if isinstance(val, bytes):
                return val.decode("utf-8", errors="replace")
            return str(val)
    return ""


def _status(obj: Any) -> int:
    for name in ("status_code", "status", "response_status"):
        val = getattr(obj, name, None)
        if val is None and isinstance(obj, dict):
            val = obj.get(name)
        try:
            if val is not None:
                return int(val)
        except Exception:
            pass
    return 0


def _redirect_chain(obj: Any, headers: dict[str, str]) -> list[str]:
    val = getattr(obj, "redirect_chain", None)
    if val is None and isinstance(obj, dict):
        val = obj.get("redirect_chain") or obj.get("redirects")
    if isinstance(val, list):
        return [str(x) for x in val]
    if headers.get("location"):
        return [headers["location"]]
    return []


def _stable_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _stable_json(v) for k, v in sorted(value.items()) if str(k) not in _VOLATILE_JSON_KEYS}
    if isinstance(value, list):
        return [_stable_json(v) for v in value[:100]]
    if isinstance(value, str):
        value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<UUID>", value, flags=re.I)
        value = re.sub(r"\b\d{10,}\b", "<LONG_NUMBER>", value)
        return value[:1000]
    return value


def _semantic_body(body: str) -> str:
    try:
        parsed = json.loads(body)
        return json.dumps(_stable_json(parsed), sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        compact = re.sub(r"\s+", " ", body)
        compact = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<UUID>", compact, flags=re.I)
        compact = re.sub(r"\b\d{10,}\b", "<LONG_NUMBER>", compact)
        return compact[:50000]


def _cookies(headers: dict[str, str]) -> dict[str, str]:
    raw = headers.get("set-cookie", "")
    if not raw:
        return {}
    cookie = SimpleCookie()
    try:
        cookie.load(raw)
    except Exception:
        return {"raw_set_cookie_hash": hashlib.sha256(raw.encode()).hexdigest()[:16]}
    return {k: hashlib.sha256(str(m.value).encode()).hexdigest()[:16] for k, m in cookie.items()}


def _timing(obj: Any) -> TimingProfile:
    for name in ("elapsed_ms", "duration_ms", "response_time_ms", "timing_ms", "latency_ms"):
        val = getattr(obj, name, None)
        if val is None and isinstance(obj, dict):
            val = obj.get(name)
        try:
            if val is not None:
                ms = float(val)
                bucket = "fast" if ms < 150 else "normal" if ms < 800 else "slow" if ms < 2500 else "very_slow"
                return TimingProfile(observed_ms=ms, source=name, bucket=bucket)
        except Exception:
            pass
    return TimingProfile()


def _cache(headers: dict[str, str]) -> CacheProfile:
    cc = headers.get("cache-control")
    etag = headers.get("etag")
    age = headers.get("age")
    vary = headers.get("vary")
    x_cache = headers.get("x-cache")
    cf = headers.get("cf-cache-status")
    surrogate = headers.get("surrogate-key")
    cacheable = bool(etag or age or x_cache or cf or (cc and "no-store" not in cc.lower()))
    ttl_hint = None
    if cc:
        m = re.search(r"(?:s-maxage|max-age)=(\d+)", cc)
        ttl_hint = m.group(1) if m else None
    return CacheProfile(cc, etag, age, vary, x_cache, cf, surrogate, ttl_hint, cacheable)


def fingerprint_response(obj: Any) -> ResponseFingerprint:
    headers = _headers(obj)
    body = _body(obj)
    semantic = _semantic_body(body)
    important = {k: v for k, v in headers.items() if k in _IMPORTANT_HEADERS or k.startswith("x-") or k.startswith("cf-")}
    content_type = headers.get("content-type")
    err_match = _ERROR_RE.search(body[:20000])
    return ResponseFingerprint(
        status_code=_status(obj),
        body_hash=hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest(),
        semantic_body_hash=hashlib.sha256(semantic.encode("utf-8", errors="replace")).hexdigest(),
        header_fingerprint=important,
        cookie_fingerprint=_cookies(headers),
        redirect_chain=_redirect_chain(obj, headers),
        timing_profile=_timing(obj),
        cache_profile=_cache(headers),
        object_mentions=sorted(set(_OBJECT_RE.findall(body)))[:80],
        privilege_markers=sorted(set(x.lower() for x in _PRIV_RE.findall(body)))[:40],
        error_signature=err_match.group(0).lower() if err_match else None,
        body_length=len(body),
        content_type=content_type,
        raw_summary={"header_count": len(headers), "body_preview": body[:240]},
    )
