from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any
from urllib.parse import urlparse

from .target_memory import CacheProfile, EndpointFingerprint, KnownObject, KnownRole, ResponsePattern, TargetMemoryStore, endpoint_key, infer_family, stable_id

_OBJECT_RE = re.compile(r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{27,36}|[A-Z0-9]{16,}|[0-9]{6,})\b", re.I)
_ROLE_RE = re.compile(r"\b(admin|owner|member|guest|viewer|editor|staff|support|billing|manager|operator|user)\b", re.I)
_CACHE_HEADERS = ("cache-control", "etag", "vary", "age", "x-cache", "cf-cache-status")


def _headers(obj: Any) -> dict[str, str]:
    h = getattr(obj, "headers", None)
    if h is None and isinstance(obj, dict):
        h = obj.get("headers") or obj.get("response_headers") or {}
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


def _method_url(obj: Any) -> tuple[str, str]:
    method = getattr(obj, "method", None)
    url = getattr(obj, "url", None)
    if isinstance(obj, dict):
        method = method or obj.get("method") or obj.get("http_method")
        url = url or obj.get("url") or obj.get("endpoint") or obj.get("target") or obj.get("route")
    return str(method or "GET").upper(), str(url or "")


def _hash(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str) if not isinstance(value, str) else value
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:20]


def _semantic_body_hash(body: str) -> str:
    try:
        parsed = json.loads(body)
        raw = json.dumps(parsed, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        raw = re.sub(r"\s+", " ", body)[:50000]
    raw = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{27,36}\b", "<UUID>", raw, flags=re.I)
    raw = re.sub(r"\b\d{6,}\b", "<NUM>", raw)
    return _hash(raw)


def ingest_request_like(store: TargetMemoryStore, obj: Any, *, source: str = "capture") -> str:
    now = time.time()
    method, url = _method_url(obj)
    key, method, endpoint, host = endpoint_key(method, url)
    headers = _headers(obj)
    body = _body(obj)
    role = getattr(obj, "role", None)
    if isinstance(obj, dict):
        role = role or obj.get("role") or obj.get("actor") or obj.get("identity")
    if hasattr(role, "value"):
        role = role.value
    auth_hint = "bearer" if "authorization" in headers and "bearer" in headers.get("authorization", "").lower() else "cookie" if "cookie" in headers else "unknown"
    store.upsert_endpoint(key, method, endpoint, host, object_family=infer_family(" ".join([url, body[:500]])), auth_hint=auth_hint, roles=[str(role)] if role else [], sources=[source], seen_at=now)
    status = _status(obj)
    if status or body or headers:
        pattern = ResponsePattern(
            key=stable_id(key, status, _hash(headers), _semantic_body_hash(body), source),
            endpoint_key=key,
            status_code=status,
            body_hash=_hash(body),
            semantic_body_hash=_semantic_body_hash(body),
            header_hash=_hash(headers),
            error_signature=_extract_error(body),
            source=source,
            seen_at=now,
        )
        store.add_response_pattern(pattern)
    for object_id in _OBJECT_RE.findall(" ".join([url, body[:10000]]))[:25]:
        store.add_object(KnownObject(object_id=str(object_id), object_type=infer_family(url + " " + body[:500]), endpoint_key=key, source=source, seen_at=now))
    for role_match in _ROLE_RE.findall(" ".join([url, body[:10000]]))[:20]:
        store.add_role(KnownRole(role=str(role_match).lower(), endpoint_key=key, account_hint=str(role or ""), source=source, seen_at=now))
    return key


def _extract_error(body: str) -> str:
    low = (body or "").lower()
    for token in ("forbidden", "unauthorized", "not allowed", "exception", "traceback", "graphql", "permission", "denied"):
        if token in low:
            return token
    return ""


def build_timing_profiles(patterns: list[dict[str, Any]], endpoint_keys: list[str]) -> list[Any]:
    from .target_memory import TimingProfile
    by_key: dict[str, list[float]] = {k: [] for k in endpoint_keys}
    for row in patterns:
        key = str(row.get("endpoint_key") or "")
        for field in ("elapsed_ms", "duration_ms", "response_time_ms", "latency_ms", "observed_ms"):
            try:
                if row.get(field) is not None:
                    by_key.setdefault(key, []).append(float(row[field]))
            except Exception:
                pass
    out = []
    for key, vals in by_key.items():
        if not vals:
            continue
        vals = sorted(vals)
        med = vals[len(vals)//2]
        p95 = vals[int(min(len(vals)-1, max(0, round(len(vals)*0.95)-1)))]
        bucket = "fast" if med < 150 else "normal" if med < 800 else "slow" if med < 2500 else "very_slow"
        out.append(TimingProfile(endpoint_key=key, samples=vals[:50], median_ms=round(med, 3), p95_ms=round(p95, 3), bucket=bucket))
    return out


def cache_profile_from_patterns(patterns: list[ResponsePattern]) -> list[CacheProfile]:
    # ResponsePattern stores a header hash, so this summarizes cache variance from report payloads in engine too.
    seen: dict[str, CacheProfile] = {}
    for p in patterns:
        seen.setdefault(p.endpoint_key, CacheProfile(endpoint_key=p.endpoint_key))
    return list(seen.values())
