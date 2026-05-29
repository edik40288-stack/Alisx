from __future__ import annotations

"""Noise control for ALISX.

This module strips volatile tokens from comparisons and assigns queue priority.
It is not a decision source; it only prevents noisy artifacts from becoming
high-priority verification work.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

VOLATILE_KEYS = {
    "nonce", "csrf", "csrf_token", "_csrf", "xsrf", "xsrf_token", "buildid",
    "build_id", "timestamp", "ts", "time", "date", "uuid", "requestid",
    "request_id", "traceid", "trace_id", "rum", "ga", "utm_source", "utm_medium",
    "utm_campaign", "utm_content", "utm_term", "fbclid", "gclid",
}
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I)
HASH_RE = re.compile(r"(?<=\.|-|_)[0-9a-f]{8,64}(?=\.|-|_|$)", re.I)
NEXT_DATA_RE = re.compile(r"<script[^>]+id=[\"']__NEXT_DATA__[\"'][\s\S]*?</script>", re.I)
STATIC_EXT_RE = re.compile(r"\.(?:css|js|mjs|map|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot)(?:$|\?)", re.I)


class SurfaceClass(str, Enum):
    PUBLIC_PAGE = "PUBLIC_PAGE"
    AUTH_PAGE = "AUTH_PAGE"
    APP_SHELL = "APP_SHELL"
    STATEFUL_API = "STATEFUL_API"
    OWNER_OBJECT_API = "OWNER_OBJECT_API"
    MONEY_FLOW = "MONEY_FLOW"
    KYC_FLOW = "KYC_FLOW"
    SESSION_FLOW = "SESSION_FLOW"


@dataclass(frozen=True)
class NoiseAssessment:
    surface_class: SurfaceClass
    priority: int
    queue: str
    only_nonce_diff: bool = False
    should_create_finding: bool = True
    reasons: list[str] = field(default_factory=list)
    normalized_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "surface_class": self.surface_class.value,
            "priority": self.priority,
            "queue": self.queue,
            "only_nonce_diff": self.only_nonce_diff,
            "should_create_finding": self.should_create_finding,
            "reasons": list(self.reasons),
            "normalized_hash": self.normalized_hash,
        }


def normalize_for_diff(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            norm_key = _normalize_key(key)
            if norm_key in VOLATILE_KEYS or "csrf" in norm_key or "nonce" in norm_key:
                continue
            out[str(key)] = normalize_for_diff(item)
        return out
    if isinstance(value, list):
        return [normalize_for_diff(item) for item in value]
    if isinstance(value, str):
        s = NEXT_DATA_RE.sub("", value)
        s = UUID_RE.sub("<uuid>", s)
        s = re.sub(r"(?is)<input\b(?=[^>]*(?:name|id)=[\"'][^\"']*(?:csrf|xsrf|nonce)[^\"']*[\"'])[^>]*>", "<volatile-input>", s)
        s = re.sub(r"(?i)(nonce|csrf|xsrf)[\w-]*=[\"'][^\"']+[\"']", r"\1=<volatile>", s)
        s = re.sub(r"(?i)(buildId|build_id)[\"']?\s*[:=]\s*[\"'][^\"']+[\"']", "buildId=<volatile>", s)
        s = re.sub(r"\b\d{10,13}\b", "<timestamp>", s)
        s = HASH_RE.sub("<hash>", s)
        return s
    return value


def canonicalize_url(url: str) -> str:
    parsed = urlparse(url or "")
    filtered = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        nk = _normalize_key(key)
        if nk in VOLATILE_KEYS or nk.startswith("utm_") or nk in {"gclid", "fbclid"}:
            continue
        filtered.append((key, value))
    query = urlencode(sorted(filtered))
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", query, ""))


def normalized_hash(payload: Any) -> str:
    normalized = normalize_for_diff(payload)
    raw = json.dumps(normalized, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def is_nonce_only_diff(before: Any, after: Any) -> bool:
    if before == after:
        return False
    return normalize_for_diff(before) == normalize_for_diff(after)


def classify_surface(artifact: dict[str, Any]) -> SurfaceClass:
    url = str(artifact.get("url") or artifact.get("endpoint") or "")
    path = urlparse(url).path.lower()
    method = str(artifact.get("method") or "GET").upper()
    body = artifact.get("json") or artifact.get("body") or {}
    blob = " ".join([url, path, json.dumps(body, default=str).lower()])
    if any(t in blob for t in ("withdraw", "payout", "payment", "transfer", "bank", "iban")):
        return SurfaceClass.MONEY_FLOW
    if any(t in blob for t in ("kyc", "verification", "passport", "identity", "document")):
        return SurfaceClass.KYC_FLOW
    if any(t in blob for t in ("session", "csrf", "token", "logout", "refresh")):
        return SurfaceClass.SESSION_FLOW
    if any(t in blob for t in ("wallet", "account_id", "user_id", "profile_id", "order", "transaction", "tenant", "org")):
        return SurfaceClass.OWNER_OBJECT_API
    if path.startswith("/api") or "graphql" in blob or method not in {"GET", "HEAD", "OPTIONS"}:
        return SurfaceClass.STATEFUL_API
    if any(t in path for t in ("login", "signup", "register", "oauth", "idpresponse")):
        return SurfaceClass.AUTH_PAGE
    if STATIC_EXT_RE.search(path) or any(t in path for t in ("/_next/", "/static/", "/assets/")):
        return SurfaceClass.APP_SHELL
    return SurfaceClass.PUBLIC_PAGE


def assess_candidate(candidate: dict[str, Any], *, diff: dict[str, Any] | None = None) -> NoiseAssessment:
    surface = classify_surface(candidate)
    reasons: list[str] = []
    priority = 50
    should_create = True
    only_nonce = bool(diff and diff.get("only_nonce_diff"))

    if candidate.get("executable") or candidate.get("executable_request"):
        priority += 20; reasons.append("executable_candidate")
    if candidate.get("owner_linked") or candidate.get("owner_markers") or candidate.get("foreign_owner_marker_visible"):
        priority += 20; reasons.append("owner_linked")
    if candidate.get("authenticated") or candidate.get("auth_required_hint"):
        priority += 10; reasons.append("authenticated_api")
    if candidate.get("graphql_variables") or candidate.get("variables"):
        priority += 10; reasons.append("graphql_variables")
    if candidate.get("workflow_preconditions") or candidate.get("state_transition_available"):
        priority += 15; reasons.append("workflow_transition_preconditions")

    if surface in {SurfaceClass.AUTH_PAGE, SurfaceClass.PUBLIC_PAGE, SurfaceClass.APP_SHELL}:
        priority -= 35; reasons.append("public_or_static_or_auth_surface")
    if only_nonce:
        priority -= 50; should_create = False; reasons.append("nonce_only_diff")
    if candidate.get("redirect_only"):
        priority -= 25; reasons.append("redirect_only")
    if candidate.get("same_response_repeated"):
        priority -= 25; reasons.append("same_response_repeated")
    if not (candidate.get("owner_markers") or candidate.get("capability_markers") or candidate.get("owner_linked")):
        priority -= 15; reasons.append("missing_owner_or_capability_markers")
    if not (candidate.get("executable") or candidate.get("executable_request")):
        priority -= 15; reasons.append("no_executable_probe")

    priority = max(0, min(100, priority))
    queue = "high" if priority >= 75 and should_create else "normal" if priority >= 40 and should_create else "low"
    return NoiseAssessment(surface, priority, queue, only_nonce, should_create, reasons, normalized_hash(candidate))


def filter_high_priority(candidates: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for candidate in candidates:
        assessment = assess_candidate(candidate)
        enriched = dict(candidate)
        enriched["noise_assessment"] = assessment.to_dict()
        if assessment.queue == "high" and assessment.should_create_finding:
            out.append(enriched)
    return out


def _normalize_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", str(key).strip().lower())
