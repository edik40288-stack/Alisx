from __future__ import annotations

"""Chain-aware request triage.

This module classifies captured traffic into three baskets:
- KEEP: business/API traffic worth direct candidate generation.
- SHADOW: low-priority support traffic that may be needed as chain context.
- DROP: static/telemetry noise that should not enter verification.

The key rule is deliberate: low score does not mean delete. Only hard static or
telemetry surfaces go to DROP; token/session/readback/transition crumbs stay in
SHADOW so multi-step chains can still use them.
"""

import json
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".js", ".mjs",
    ".map", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm",
    ".avif", ".webp",
)
STATIC_PATH_MARKERS = (
    "/_next/", "/static/", "/assets/", "/cdn/", "/images/", "/img/", "/fonts/",
    "/favicon", "/build/", "/dist/",
)
TELEMETRY_MARKERS = (
    "analytics", "google-analytics", "googletagmanager", "gtm", "hotjar", "segment",
    "mixpanel", "amplitude", "datadog", "sentry", "newrelic", "nr-data", "monorail",
    "otlp", "/v1/traces", "/v1/logs", "/rum", "/beacon", "telemetry", "metrics",
    "prometheus", "statsd", "collect", "bat.bing", "clarity.ms",
)
BUSINESS_MARKERS = (
    "api", "graphql", "account", "user", "profile", "settings", "security", "session",
    "wallet", "balance", "transaction", "order", "invoice", "payment", "payout", "transfer",
    "tenant", "workspace", "org", "team", "project", "admin", "role", "permission",
    "kyc", "verification", "document", "upload", "export", "webhook", "token", "apikey",
)
CHAIN_SUPPORT_MARKERS = (
    "csrf", "xsrf", "token", "nonce", "state", "step", "flow", "wizard", "redirect",
    "callback", "continue", "next", "return", "refresh", "me", "current", "session",
)
STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ID_KEY_RE = re.compile(r"(^id$|_id$|Id$|uuid|object|owner|tenant|workspace|account|user|order|invoice|project)")
ID_PATH_RE = re.compile(r"/(?:[0-9]{2,}|[0-9a-f]{8,}|[A-Za-z0-9_-]{10,})(?:/|$)")


class TriageBucket(str, Enum):
    KEEP = "KEEP"
    SHADOW = "SHADOW"
    DROP = "DROP"


@dataclass(frozen=True)
class RequestTriage:
    bucket: TriageBucket
    score: int
    reasons: list[str] = field(default_factory=list)
    hard_noise: bool = False
    chain_support: bool = False
    state_changing: bool = False
    has_object_hint: bool = False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["bucket"] = self.bucket.value
        return d


def _content_type(headers: dict[str, Any] | None) -> str:
    h = headers or {}
    return str(h.get("content-type") or h.get("Content-Type") or "").lower()


def _body_text(body: Any) -> str:
    if body in (None, ""):
        return ""
    try:
        return json.dumps(body, ensure_ascii=False, default=str).lower()
    except Exception:
        return str(body).lower()


def _has_object_hint(value: Any) -> bool:
    if isinstance(value, dict):
        for k, v in value.items():
            if ID_KEY_RE.search(str(k)) and isinstance(v, (str, int)) and str(v).strip():
                return True
            if _has_object_hint(v):
                return True
    elif isinstance(value, list):
        return any(_has_object_hint(v) for v in value)
    return False


def triage_request(url: str, method: str = "GET", headers: dict[str, Any] | None = None, body: Any = None, resource_type: str = "") -> RequestTriage:
    method = (method or "GET").upper()
    low_url = (url or "").lower()
    path = urlparse(url or "").path.lower()
    ct = _content_type(headers)
    body_blob = _body_text(body)
    blob = " ".join([low_url, path, ct, body_blob])
    reasons: list[str] = []
    score = 0

    hard_static = resource_type in {"image", "font", "stylesheet", "media"} or path.endswith(STATIC_EXTENSIONS) or any(m in low_url for m in STATIC_PATH_MARKERS) or "image/" in ct or "font/" in ct
    telemetry = any(m in blob for m in TELEMETRY_MARKERS)
    state_changing = method in STATE_METHODS
    has_object = bool(ID_PATH_RE.search(path) or _has_object_hint(body))
    business = any(m in blob for m in BUSINESS_MARKERS)
    chain_support = any(m in blob for m in CHAIN_SUPPORT_MARKERS)
    authenticated_hint = bool(headers and any(str(k).lower() in {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"} for k in headers))

    if hard_static:
        score -= 80; reasons.append("static_asset")
    if telemetry:
        score -= 90; reasons.append("telemetry_or_observability")
    if state_changing:
        score += 45; reasons.append("state_changing_method")
    if business:
        score += 35; reasons.append("business_surface")
    if has_object:
        score += 25; reasons.append("object_hint")
    if authenticated_hint:
        score += 15; reasons.append("authenticated_context")
    if chain_support:
        score += 12; reasons.append("chain_support_crumb")
    if "graphql" in blob:
        score += 20; reasons.append("graphql_surface")
    if method == "GET" and business and (has_object or chain_support):
        score += 10; reasons.append("readback_or_chain_candidate")

    hard_noise = bool(hard_static or telemetry)
    if hard_noise and not (state_changing or has_object or chain_support or business):
        bucket = TriageBucket.DROP
    elif score >= 45 or (state_changing and (business or has_object)):
        bucket = TriageBucket.KEEP
    elif hard_noise:
        # Keep only as side-channel context if it still carries business/chain hints.
        bucket = TriageBucket.SHADOW if (has_object or chain_support or business) else TriageBucket.DROP
    else:
        bucket = TriageBucket.SHADOW

    return RequestTriage(
        bucket=bucket,
        score=max(0, min(100, score)),
        reasons=reasons or ["generic_low_signal"],
        hard_noise=hard_noise,
        chain_support=chain_support,
        state_changing=state_changing,
        has_object_hint=has_object,
    )


def is_drop_noise(url: str, headers: dict[str, Any] | None = None, resource_type: str = "", *, method: str = "GET", body: Any = None) -> bool:
    return triage_request(url, method, headers, body, resource_type).bucket == TriageBucket.DROP
