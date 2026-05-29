from __future__ import annotations

"""Canonical request corpus for ALISX.

This is the STEP 06 authority layer.  It turns mixed HAR/input/browser/legacy
request artifacts into stable replay-safe records so downstream models do not
reason over subtly different shapes of the same request.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_VOLATILE_HEADER_RE = re.compile(r"^(date|etag|if-none-match|x-request-id|x-correlation-id|traceparent|tracestate|cf-ray|x-amzn-trace-id)$", re.I)
_SECRET_HEADER_RE = re.compile(r"(authorization|cookie|set-cookie|token|secret|api[-_]?key|x-csrf|csrf)", re.I)
_VOLATILE_QUERY_KEYS = {"_", "cache", "cachebuster", "nonce", "ts", "timestamp", "t", "buildid", "buildId", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"}
_JSON_CONTENT_TYPES = {"application/json", "application/graphql+json"}
_ID_SEGMENT_RE = re.compile(r"^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z]+_[A-Za-z0-9_-]+)$", re.I)


@dataclass(frozen=True)
class CanonicalRequest:
    request_id: str
    method: str
    url: str
    scheme: str
    host: str
    path: str
    query: dict[str, list[str]] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    body_sha256: str | None = None
    body_schema_hint: dict[str, Any] = field(default_factory=dict)
    role: str = "unknown"
    source_artifact: str | None = None
    replay_mode: str = "raw-http"
    replay_safe: bool = True
    state_changing: bool = False
    family: str = "generic"
    family_key: str = ""
    fingerprint: str = ""
    dedupe_key: str = ""
    original_request: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "id": self.request_id,
            "method": self.method,
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "path": self.path,
            "query": {k: list(v) for k, v in self.query.items()},
            "headers": dict(self.headers),
            "request_headers": dict(self.headers),
            "body": self.body,
            "body_sha256": self.body_sha256,
            "body_schema_hint": dict(self.body_schema_hint),
            "role": self.role,
            "source_artifact": self.source_artifact,
            "replay_mode": self.replay_mode,
            "replay_safe": self.replay_safe,
            "state_changing": self.state_changing,
            "family": self.family,
            "family_key": self.family_key,
            "fingerprint": self.fingerprint,
            "dedupe_key": self.dedupe_key,
            "metadata": dict(self.metadata),
            # Preserve response-side fields used by existing models.
            "status": self.original_request.get("status") or self.original_request.get("response_status"),
            "response_headers": self.original_request.get("response_headers", {}),
            "response_body": self.original_request.get("response_body") or self.original_request.get("response") or self.original_request.get("body_sample") or "",
            "owner_id": self.original_request.get("owner_id"),
            # Keep role-bound browser/session facts at the top level too.  They
            # already live in metadata, but downstream candidate builders and
            # multi-account replay code often read plain dict fields.  Losing
            # them here makes attacker/victim separation depend on ad-hoc
            # metadata lookups and can reintroduce session mixing.
            "session_id": self.metadata.get("session_id") or self.original_request.get("session_id") or self.original_request.get("auth_context_id"),
            "profile_id": self.metadata.get("profile_id") or self.original_request.get("profile_id"),
            "capture_role": self.metadata.get("capture_role") or self.role,
            # Preserve first-layer KEEP/SHADOW/DROP classification through the
            # canonical corpus.  Without this, downstream layers and reports can
            # no longer explain why a request was kept, shadowed, or dropped,
            # and audits see every canonical request as triage=MISSING.
            "triage_bucket": self.metadata.get("triage_bucket"),
            "triage": dict(self.metadata.get("triage") or {}),
            "business_score": self.metadata.get("business_score"),
            "noise": bool(self.metadata.get("triage_bucket") == "DROP" or self.original_request.get("noise", False)),
            "dry_run": self.original_request.get("dry_run", False),
            "offline": self.original_request.get("offline", False),
        }

    def replay_envelope(self) -> dict[str, Any]:
        envelope = {
            "method": self.method,
            "url": self.url,
            "headers": dict(self.headers),
            "body": self.body,
            "body_sha256": self.body_sha256,
            "replay_mode": self.replay_mode,
            "replay_safe": self.replay_safe,
            "state_changing": self.state_changing,
            "fingerprint": self.fingerprint,
        }
        if self.replay_mode == "graphql-aware":
            payload = self.body if isinstance(self.body, dict) else {}
            headers = dict(self.headers)
            op = str(payload.get("operationName") or "")
            if op:
                headers.setdefault("x-apollo-operation-name", op)
            headers.setdefault("content-type", "application/json")
            headers.setdefault("apollo-require-preflight", "true")
            envelope["graphql"] = {
                "operationName": op,
                "query": payload.get("query", ""),
                "variables": payload.get("variables", {}),
                "headers": headers,
            }
            envelope["headers"] = headers
        return envelope


@dataclass(frozen=True)
class CorpusCanonicalizationResult:
    requests: list[CanonicalRequest]
    duplicates_removed: int
    family_map: dict[str, list[str]]
    metrics: dict[str, Any]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "requests": [r.to_dict() for r in self.requests],
            "duplicates_removed": self.duplicates_removed,
            "family_map": {k: list(v) for k, v in self.family_map.items()},
            "metrics": dict(self.metrics),
            "warnings": list(self.warnings),
        }


def canonicalize_corpus(requests: Iterable[dict[str, Any]], *, dedupe: bool = True) -> CorpusCanonicalizationResult:
    canonical: list[CanonicalRequest] = []
    seen: set[str] = set()
    duplicates = 0
    warnings: list[str] = []
    for idx, request in enumerate(requests or []):
        if not isinstance(request, dict):
            warnings.append(f"non_dict_request:{idx}")
            continue
        try:
            row = canonicalize_request(request, index=idx)
        except Exception as exc:
            warnings.append(f"canonicalize_failed:{idx}:{type(exc).__name__}:{exc}")
            continue
        if dedupe and row.dedupe_key in seen:
            duplicates += 1
            continue
        seen.add(row.dedupe_key)
        canonical.append(row)
    family_map: dict[str, list[str]] = {}
    for row in canonical:
        family_map.setdefault(row.family_key, []).append(row.request_id)
    metrics = {
        "canonical_request_count": len(canonical),
        "duplicates_removed": duplicates,
        "request_family_count": len(family_map),
        "replay_safe_count": sum(1 for r in canonical if r.replay_safe),
        "state_changing_count": sum(1 for r in canonical if r.state_changing),
        "graphql_request_count": sum(1 for r in canonical if r.replay_mode == "graphql-aware"),
    }
    return CorpusCanonicalizationResult(canonical, duplicates, family_map, metrics, warnings)


def canonicalize_request(request: dict[str, Any], *, index: int = 0) -> CanonicalRequest:
    method = str(request.get("method") or "GET").upper()
    raw_url = str(request.get("url") or request.get("endpoint") or request.get("request_url") or "")
    if not raw_url:
        raw_url = "http://missing.local/"
    split = urlsplit(raw_url)
    scheme = (split.scheme or "https").lower()
    host = (split.netloc or request.get("host") or "").lower()
    path = _normalize_path(split.path or "/")
    query = _canonical_query(split.query, request.get("params"))
    url = urlunsplit((scheme, host, path, urlencode(_flatten_query(query), doseq=True), ""))
    headers = _canonical_headers(request.get("headers") or request.get("request_headers") or {})
    body = _canonical_body(request)
    body_sha = _body_hash(body)
    state_changing = _state_changing(method, path, body)
    replay_mode = _replay_mode(url, body, request)
    family = _family(path, url, body)
    family_key = f"{method}:{host}:{_family_path(path)}:{family}"
    fingerprint_payload = {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "replay_mode": replay_mode,
    }
    fingerprint = _stable_hash(fingerprint_payload, prefix="req")
    role = _request_role(request)
    dedupe_key = _stable_hash({"method": method, "url": url, "body_sha256": body_sha, "role": role}, prefix="dedupe")
    request_id = str(request.get("id") or request.get("request_id") or fingerprint)
    try:
        from alisx.core.env_policy import lab_max_power_enabled
        replay_safe = True if lab_max_power_enabled() else bool(request.get("replay_safe", not state_changing))
    except Exception:
        replay_safe = bool(request.get("replay_safe", not state_changing))
    try:
        from alisx.core.request_triage import triage_request
        triage = triage_request(url, method, headers, body, request.get("resource_type"))
        triage_dict = triage.to_dict()
    except Exception:
        triage = None
        triage_dict = {}
    return CanonicalRequest(
        request_id=request_id,
        method=method,
        url=url,
        scheme=scheme,
        host=host,
        path=path,
        query=query,
        headers=headers,
        body=body,
        body_sha256=body_sha,
        body_schema_hint=_schema_hint(body),
        role=role,
        source_artifact=str(request.get("source_artifact") or request.get("id") or f"input:{index}"),
        replay_mode=replay_mode,
        replay_safe=replay_safe,
        state_changing=state_changing,
        family=family,
        family_key=family_key,
        fingerprint=fingerprint,
        dedupe_key=dedupe_key,
        original_request=dict(request),
        metadata={
            "canonicalizer": "alisx.corpus.request_canonicalizer",
            "original_url": raw_url,
            "volatile_query_removed": sorted(set(_query_keys(split.query)) & _VOLATILE_QUERY_KEYS),
            "headers_redacted": sorted(k for k in (request.get("headers") or request.get("request_headers") or {}) if _SECRET_HEADER_RE.search(str(k))),
            "capture_role": role,
            "session_id": request.get("session_id") or request.get("auth_context_id"),
            "profile_id": request.get("profile_id"),
            "triage_bucket": triage_dict.get("bucket"),
            "triage": triage_dict,
            "business_score": triage_dict.get("score"),
        },
    )


def write_canonical_corpus(result: CorpusCanonicalizationResult, root: str | Path) -> dict[str, str]:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    corpus_path = root / "canonical_requests.jsonl"
    replay_path = root / "replay_envelopes.jsonl"
    families_path = root / "request_families.json"
    corpus_path.write_text("\n".join(json.dumps(r.to_dict(), ensure_ascii=False, sort_keys=True) for r in result.requests), encoding="utf-8")
    replay_path.write_text("\n".join(json.dumps(r.replay_envelope(), ensure_ascii=False, sort_keys=True) for r in result.requests), encoding="utf-8")
    families_path.write_text(json.dumps(result.family_map, indent=2, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    return {"canonical_requests": str(corpus_path), "replay_envelopes": str(replay_path), "request_families": str(families_path)}


def _request_role(request: dict[str, Any]) -> str:
    role = request.get("role") or request.get("capture_role") or (request.get("capture_context") or {}).get("role")
    text = str(role or "unknown").strip().lower()
    if text in {"attacker", "victim", "anonymous", "bad_auth"}:
        return text
    if "attacker" in text:
        return "attacker"
    if "victim" in text:
        return "victim"
    return "unknown"


def _normalize_path(path: str) -> str:
    parts = [p for p in str(path or "/").split("/") if p]
    return "/" + "/".join(parts)


def _family_path(path: str) -> str:
    parts = []
    for part in str(path or "/").split("/"):
        if not part:
            continue
        parts.append("{id}" if _ID_SEGMENT_RE.match(part) else part.lower())
    return "/" + "/".join(parts)


def _query_keys(query: str) -> list[str]:
    return [k for k, _ in parse_qsl(query or "", keep_blank_values=True)]


def _canonical_query(query: str, params: Any = None) -> dict[str, list[str]]:
    pairs = parse_qsl(query or "", keep_blank_values=True)
    if isinstance(params, dict):
        for key, value in params.items():
            if isinstance(value, list):
                pairs.extend((str(key), str(v)) for v in value)
            else:
                pairs.append((str(key), str(value)))
    out: dict[str, list[str]] = {}
    for key, value in pairs:
        if key in _VOLATILE_QUERY_KEYS:
            continue
        out.setdefault(key, []).append(value)
    return {k: sorted(v) for k, v in sorted(out.items())}


def _flatten_query(query: dict[str, list[str]]) -> list[tuple[str, str]]:
    return [(k, v) for k in sorted(query) for v in query[k]]


def _canonical_headers(headers: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in dict(headers or {}).items():
        low = str(key).lower()
        if _VOLATILE_HEADER_RE.match(low):
            continue
        if _SECRET_HEADER_RE.search(low):
            out[low] = "<redacted>"
        elif value is not None:
            out[low] = str(value).strip()
    return {k: out[k] for k in sorted(out)}


def _canonical_body(request: dict[str, Any]) -> Any:
    body = request.get("json") if "json" in request else request.get("body")
    if body is None:
        body = request.get("postData") or request.get("graphql")
    if isinstance(body, dict) and "text" in body and isinstance(body.get("text"), str):
        body = body["text"]
    if isinstance(body, str):
        stripped = body.strip()
        if not stripped:
            return None
        try:
            parsed = json.loads(stripped)
            return _sort_json(parsed)
        except Exception:
            return stripped
    return _sort_json(body)


def _sort_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _sort_json(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [_sort_json(v) for v in value]
    return value


def _body_hash(body: Any) -> str | None:
    if body is None:
        return None
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def _stable_hash(value: Any, *, prefix: str) -> str:
    digest = hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:20]
    return f"{prefix}_{digest}"


def _schema_hint(body: Any) -> dict[str, Any]:
    if isinstance(body, dict):
        return {k: type(v).__name__ for k, v in body.items()}
    if isinstance(body, list):
        return {"type": "array", "length": len(body)}
    if body is None:
        return {}
    return {"type": type(body).__name__}


def _state_changing(method: str, path: str, body: Any) -> bool:
    text = f"{method} {path} {json.dumps(body, default=str) if body is not None else ''}".lower()
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        safe_keywords = ("/preview", "/quote", "/validate", "/search", "/graphql")
        if any(k in text for k in safe_keywords) and not any(k in text for k in ("withdraw", "transfer", "delete", "reset", "kyc", "approve")):
            return False
        return True
    return any(k in text for k in ("withdraw", "transfer", "reset-password", "approve-kyc"))


def _replay_mode(url: str, body: Any, request: dict[str, Any]) -> str:
    if str(url).lower().startswith(("ws://", "wss://")) or request.get("websocket"):
        return "websocket-metadata"
    if "graphql" in url.lower() or request.get("graphql_query") or (isinstance(body, dict) and ("query" in body or "operationName" in body)):
        return "graphql-aware"
    if request.get("browser_context") or request.get("cdp_target") or request.get("frame_url"):
        return "browser-native"
    return "raw-http"


def _family(path: str, url: str, body: Any) -> str:
    low = f"{path} {url} {json.dumps(body, default=str) if body is not None else ''}".lower()
    if "graphql" in low:
        return "graphql"
    if any(k in low for k in ("wallet", "transaction", "withdraw", "balance")):
        return "financial"
    if any(k in low for k in ("kyc", "verify")):
        return "kyc"
    if any(k in low for k in ("session", "oauth", "login", "logout", "mfa")):
        return "session_auth"
    if any(k in low for k in ("admin", "actuator", "debug", "metrics")):
        return "admin_misconfig"
    return "generic"
