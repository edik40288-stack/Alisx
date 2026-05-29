from __future__ import annotations

"""First-party API discovery and lane planning for env-target runs.

ALISX_TARGET_URL remains the only root selected by the operator.  This module
promotes API hosts observed from that root into explicit per-host lanes when the
relationship is supported by capture evidence (same registrable domain,
redirect/CORS/referrer/origin/script-config/relative app calls).  It also does
active, in-system API discovery from already authorized target artifacts such as
HTML/JS/config/OpenAPI hints, so related API hosts are not missed merely because
the operator did not click the exact UI path that uses them.
"""

from dataclasses import dataclass, field
import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urljoin, urlparse

from alisx.core.env_policy import _registrable_domain, env_target_url


API_HOST_HINTS = ("api", "graphql", "gql", "auth", "checkout", "mobile", "app", "edge")
THIRD_PARTY_DENY_HINTS = (
    "google-analytics", "googletagmanager", "doubleclick", "sentry", "datadog",
    "segment", "mixpanel", "amplitude", "intercom", "hotjar", "cloudflareinsights",
    "stripe.com", "paypal.com", "facebook", "twitter", "linkedin", "newrelic",
)
BUSINESS_PATH_HINTS = (
    "/api", "/graphql", "/gql", "/auth", "/oauth", "/checkout", "/cart",
    "/orders", "/invoice", "/payment", "/profile", "/users", "/tenant", "/workspace",
    "/swagger", "/openapi", "/redoc", "/.well-known",
)
CONFIG_KEY_HINTS = (
    "apiurl", "api_url", "baseurl", "base_url", "graphqlurl", "graphql_url",
    "authurl", "auth_url", "checkouturl", "checkout_url", "vite_api", "next_public_api",
    "apiendpoint", "api_endpoint", "window.__config__", "__app_config__",
)
COMMON_API_PATHS = (
    "/api", "/api/v1", "/api/v2", "/graphql", "/gql", "/swagger.json",
    "/openapi.json", "/api-docs", "/.well-known/openid-configuration",
)


@dataclass(frozen=True)
class ApiLane:
    host: str
    lane_id: str
    confidence: float
    reasons: tuple[str, ...] = field(default_factory=tuple)
    endpoints: int = 0
    state_changing: int = 0
    graphql: int = 0
    websocket: int = 0
    roles: tuple[str, ...] = field(default_factory=tuple)
    discovered_endpoints: tuple[str, ...] = field(default_factory=tuple)
    active_discovery: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "lane_id": self.lane_id,
            "confidence": round(float(self.confidence), 3),
            "reasons": list(self.reasons),
            "endpoints": int(self.endpoints),
            "state_changing": int(self.state_changing),
            "graphql": int(self.graphql),
            "websocket": int(self.websocket),
            "roles": list(self.roles),
            "discovered_endpoints": list(self.discovered_endpoints),
            "active_discovery": bool(self.active_discovery),
        }


@dataclass(frozen=True)
class ApiDiscoveryCandidate:
    url: str
    host: str
    source: str
    confidence: float
    reason: str
    parent_url: str = ""

    def to_request_evidence(self) -> dict[str, Any]:
        return {
            "id": "active_api_discovery:" + self.url,
            "method": "GET",
            "url": self.url,
            "source_type": "active_api_discovery",
            "source": self.source,
            "parent_url": self.parent_url,
            "headers": {"Referer": self.parent_url} if self.parent_url else {},
            "metadata": {
                "active_api_discovery": True,
                "discovery_reason": self.reason,
                "discovery_confidence": self.confidence,
                "parent_url": self.parent_url,
            },
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "host": self.host,
            "source": self.source,
            "confidence": round(float(self.confidence), 3),
            "reason": self.reason,
            "parent_url": self.parent_url,
        }


def host_from_url(value: str | None) -> str:
    try:
        return (urlparse(str(value or "")).hostname or "").lower().strip("[]")
    except Exception:
        return ""


def _path_from_url(value: str | None) -> str:
    try:
        return urlparse(str(value or "")).path or "/"
    except Exception:
        return "/"


def _headers(req: dict[str, Any]) -> dict[str, str]:
    raw = req.get("headers") or req.get("request_headers") or {}
    if isinstance(raw, list):
        out = {}
        for item in raw:
            if isinstance(item, dict) and item.get("name"):
                out[str(item.get("name")).lower()] = str(item.get("value") or "")
        return out
    if isinstance(raw, dict):
        return {str(k).lower(): str(v) for k, v in raw.items()}
    return {}


def _method(req: dict[str, Any]) -> str:
    return str(req.get("method") or req.get("request", {}).get("method") or "GET").upper()


def _url(req: dict[str, Any]) -> str:
    if not isinstance(req, dict):
        return ""
    nested = req.get("request") if isinstance(req.get("request"), dict) else {}
    return str(req.get("url") or req.get("endpoint") or req.get("request_url") or nested.get("url") or "")


def _role(req: dict[str, Any]) -> str:
    meta = req.get("metadata") if isinstance(req.get("metadata"), dict) else {}
    return str(req.get("role") or req.get("capture_role") or meta.get("role") or meta.get("capture_role") or "").lower()


def _body_text(req: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("body", "response_body", "text", "content", "html", "script", "json", "response", "metadata"):
        val = req.get(key)
        if val is None:
            continue
        if isinstance(val, (dict, list)):
            try:
                parts.append(json.dumps(val, ensure_ascii=False, default=str))
            except Exception:
                pass
        else:
            parts.append(str(val))
    return "\n".join(parts)[:250000]


def _is_third_party_noise(host: str) -> bool:
    h = (host or "").lower()
    return any(x in h for x in THIRD_PARTY_DENY_HINTS)


def _same_registrable_root(host: str, root_host: str) -> bool:
    return bool(host and root_host and _registrable_domain(host) == _registrable_domain(root_host))


def _business_path(path: str) -> bool:
    p = (path or "/").lower()
    return any(h in p for h in BUSINESS_PATH_HINTS)


def _is_api_like(host: str, path: str) -> bool:
    h = (host or "").lower()
    p = (path or "/").lower()
    return any(x in h.split(".")[0] or x in h for x in API_HOST_HINTS) or _business_path(p)


def _looks_like_config_or_script(req: dict[str, Any]) -> bool:
    url = _url(req).lower()
    path = _path_from_url(url).lower()
    headers = _headers(req)
    ctype = (headers.get("content-type") or headers.get("accept") or "").lower()
    src = str(req.get("source") or req.get("source_type") or "").lower()
    return (
        path.endswith((".js", ".mjs", ".json", ".html"))
        or "javascript" in ctype or "json" in ctype or "html" in ctype
        or "script" in src or "config" in src or "asset" in src
        or any(k in _body_text(req).lower() for k in CONFIG_KEY_HINTS)
    )


def _normalize_candidate_url(raw: str, *, base_url: str, root_host: str) -> str:
    value = (raw or "").strip().strip('"\'`<> )')
    if not value or value.startswith(("javascript:", "data:", "mailto:", "tel:")):
        return ""
    if value.startswith("//"):
        value = "https:" + value
    if value.startswith("/"):
        value = urljoin(base_url, value)
    if not value.startswith(("http://", "https://", "ws://", "wss://")):
        # Accept config fragments like api/v1 only when they are obvious API paths.
        if value.startswith(("api/", "graphql", "gql", "auth/", "checkout/")):
            value = urljoin(base_url.rstrip("/") + "/", value)
        else:
            return ""
    host = host_from_url(value)
    if not host or _is_third_party_noise(host):
        return ""
    if not (host == root_host or _same_registrable_root(host, root_host)):
        return ""
    if not _is_api_like(host, _path_from_url(value)):
        return ""
    return value


def extract_api_candidates_from_requests(requests: Iterable[dict[str, Any]], *, target_url: str | None = None) -> list[ApiDiscoveryCandidate]:
    """Actively mine first-party API candidates from captured target artifacts.

    This is intentionally part of scope/capture planning, not a separate optional
    scanner: extracted API endpoints feed the same API-lane and scheduler logic as
    endpoints directly observed in network traffic.
    """
    root = target_url or env_target_url()
    root_host = host_from_url(root)
    if not root_host:
        return []
    seen: set[str] = set()
    out: list[ApiDiscoveryCandidate] = []
    absolute_re = re.compile(r"(?:https?:|wss?:)?//[^\s\"'<>\\)]+", re.I)
    relative_re = re.compile(r"[\"'`](/(?:api|graphql|gql|auth|oauth|checkout|cart|orders|invoice|payment|profile|users|tenant|workspace|swagger|openapi)[^\"'`<>\s]*)[\"'`]", re.I)
    kv_re = re.compile(r"(?:apiUrl|api_url|baseURL|base_url|graphqlUrl|graphql_url|authUrl|auth_url|checkoutUrl|checkout_url|NEXT_PUBLIC_[A-Z0-9_]*API[A-Z0-9_]*|VITE_[A-Z0-9_]*API[A-Z0-9_]*)\s*[:=]\s*[\"'`]([^\"'`]+)", re.I)

    for req in requests or []:
        if not isinstance(req, dict):
            continue
        parent = _url(req) or root
        parent_host = host_from_url(parent)
        if parent_host and not (parent_host == root_host or _same_registrable_root(parent_host, root_host)):
            continue
        if not _looks_like_config_or_script(req):
            continue
        text = _body_text(req)
        raw_values: list[tuple[str, str, float]] = []
        raw_values.extend((m.group(0), "absolute_url_in_target_artifact", 0.75) for m in absolute_re.finditer(text))
        raw_values.extend((m.group(1), "relative_api_path_in_target_artifact", 0.65) for m in relative_re.finditer(text))
        raw_values.extend((m.group(1), "config_key_api_endpoint", 0.9) for m in kv_re.finditer(text))
        for raw, reason, conf in raw_values:
            url = _normalize_candidate_url(raw, base_url=parent or root, root_host=root_host)
            if not url or url in seen:
                continue
            seen.add(url)
            out.append(ApiDiscoveryCandidate(url=url, host=host_from_url(url), source="active_artifact_mining", confidence=conf, reason=reason, parent_url=parent))

    # Root-relative well-known API hints are not enough to authorize another host,
    # but they are useful root-lane probes. They enter as low-risk candidates only
    # when active discovery is enabled (default true).
    for path in COMMON_API_PATHS:
        url = urljoin(root.rstrip("/") + "/", path.lstrip("/"))
        if url not in seen:
            seen.add(url)
            out.append(ApiDiscoveryCandidate(url=url, host=root_host, source="active_common_api_hint", confidence=0.45, reason="common_first_party_api_path", parent_url=root))
    return out


def _relationship_reasons(req: dict[str, Any], host: str, root_host: str) -> list[str]:
    reasons: list[str] = []
    url = _url(req)
    path = _path_from_url(url)
    headers = _headers(req)
    meta = req.get("metadata") if isinstance(req.get("metadata"), dict) else {}
    if host == root_host:
        reasons.append("root_target")
    if _same_registrable_root(host, root_host):
        reasons.append("same_registrable_domain")
    if _is_api_like(host, path):
        reasons.append("api_or_business_surface")
    origin = host_from_url(headers.get("origin"))
    ref = host_from_url(headers.get("referer") or headers.get("referrer"))
    if origin and _same_registrable_root(origin, root_host):
        reasons.append("origin_from_target_family")
    if ref and _same_registrable_root(ref, root_host):
        reasons.append("referrer_from_target_family")
    if str(req.get("source_type") or req.get("source") or "").lower() in {"redirect", "asset_parse", "script_config", "cors", "capture", "active_api_discovery", "active_artifact_mining", "active_common_api_hint"}:
        reasons.append("observed_from_capture")
    if meta.get("active_api_discovery"):
        reasons.append("active_api_discovery")
    if req.get("redirect") or req.get("redirects") or req.get("final_url"):
        reasons.append("redirect_observed")
    body = json.dumps(req, ensure_ascii=False, default=str)[:20000]
    if root_host and re.search(r"https?://[^\s\"']+" + re.escape(_registrable_domain(root_host)), body, re.I):
        reasons.append("config_mentions_target_family")
    return list(dict.fromkeys(reasons))


def _expanded_request_evidence(requests: Iterable[dict[str, Any]], *, target_url: str | None = None) -> tuple[list[dict[str, Any]], list[ApiDiscoveryCandidate]]:
    base = [r for r in (requests or []) if isinstance(r, dict)]
    candidates = extract_api_candidates_from_requests(base, target_url=target_url)
    return base + [c.to_request_evidence() for c in candidates], candidates


def discover_api_lanes(requests: Iterable[dict[str, Any]], *, target_url: str | None = None) -> list[ApiLane]:
    root = target_url or env_target_url()
    root_host = host_from_url(root)
    if not root_host:
        return []
    evidence, candidates = _expanded_request_evidence(requests, target_url=target_url)
    by_discovered: dict[str, set[str]] = {}
    for c in candidates:
        by_discovered.setdefault(c.host, set()).add(c.url)
    stats: dict[str, dict[str, Any]] = {}
    for req in evidence:
        if not isinstance(req, dict):
            continue
        url = _url(req)
        host = host_from_url(url)
        if not host or _is_third_party_noise(host):
            continue
        reasons = _relationship_reasons(req, host, root_host)
        if not reasons:
            continue
        allowed_relation = host == root_host or _same_registrable_root(host, root_host) or "redirect_observed" in reasons
        if not allowed_relation:
            continue
        st = stats.setdefault(host, {"reasons": set(), "endpoints": 0, "state_changing": 0, "graphql": 0, "websocket": 0, "roles": set(), "active": False})
        st["reasons"].update(reasons)
        st["endpoints"] += 1
        if "active_api_discovery" in reasons:
            st["active"] = True
        method = _method(req)
        if method in {"POST", "PATCH", "PUT", "DELETE"}:
            st["state_changing"] += 1
        path = _path_from_url(url).lower()
        if "graphql" in path or "gql" in path or "graphql" in json.dumps(req, default=str).lower()[:5000]:
            st["graphql"] += 1
        if str(url).lower().startswith(("ws://", "wss://")):
            st["websocket"] += 1
        role = _role(req)
        if role:
            st["roles"].add(role)
    lanes: list[ApiLane] = []
    for host, st in sorted(stats.items()):
        reasons = sorted(st["reasons"])
        confidence = 0.25
        if host == root_host: confidence += 0.35
        if "same_registrable_domain" in reasons: confidence += 0.25
        if "api_or_business_surface" in reasons: confidence += 0.2
        if "origin_from_target_family" in reasons or "referrer_from_target_family" in reasons: confidence += 0.15
        if "active_api_discovery" in reasons: confidence += 0.15
        if st["state_changing"]: confidence += 0.1
        if st["graphql"] or st["websocket"]: confidence += 0.05
        confidence = min(confidence, 1.0)
        lanes.append(ApiLane(
            host=host,
            lane_id="api_lane:" + host,
            confidence=confidence,
            reasons=tuple(reasons),
            endpoints=st["endpoints"],
            state_changing=st["state_changing"],
            graphql=st["graphql"],
            websocket=st["websocket"],
            roles=tuple(sorted(st["roles"])),
            discovered_endpoints=tuple(sorted(by_discovered.get(host, set()))[:80]),
            active_discovery=bool(st.get("active")),
        ))
    return lanes


def discovered_allowed_api_hosts(requests: Iterable[dict[str, Any]], *, target_url: str | None = None, min_confidence: float = 0.55) -> set[str]:
    return {lane.host for lane in discover_api_lanes(requests, target_url=target_url) if lane.confidence >= min_confidence}


def materialize_discovered_api_requests(requests: Iterable[dict[str, Any]], *, target_url: str | None = None) -> list[dict[str, Any]]:
    """Return synthetic request envelopes for active API discoveries.

    The canonical pipeline can merge these into its corpus so discovered APIs are
    scheduled like normal traffic rather than merely reported as side notes.
    """
    return [c.to_request_evidence() for c in extract_api_candidates_from_requests(requests, target_url=target_url) if c.confidence >= 0.55]


def write_api_lane_report(requests: Iterable[dict[str, Any]], reports_dir: str | Path = "data/reports", *, target_url: str | None = None) -> list[ApiLane]:
    base = [r for r in (requests or []) if isinstance(r, dict)]
    candidates = extract_api_candidates_from_requests(base, target_url=target_url)
    lanes = discover_api_lanes(base, target_url=target_url)
    rd = Path(reports_dir)
    rd.mkdir(parents=True, exist_ok=True)
    payload = {
        "source_env_target_url": target_url or env_target_url(),
        "policy": "ALISX_TARGET_URL is the root; directly observed and actively mined first-party API hosts become full scheduler lanes when target artifacts link them to the root.",
        "allowed_api_hosts": [lane.host for lane in lanes if lane.confidence >= 0.55],
        "lanes": [lane.to_dict() for lane in lanes],
        "active_discovery_candidates": [c.to_dict() for c in candidates],
    }
    (rd / "TARGET_API_LANES.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return lanes


def env_discovered_api_hosts() -> set[str]:
    """Read persisted API lanes from reports to expand env_host_allowed_for_target."""
    hosts: set[str] = set()
    roots = [Path(__import__("os").getenv("ALISX_REPORTS_DIR", "data/reports")), Path("data/reports"), Path("reports")]
    seen: set[Path] = set()
    for root in roots:
        p = root / "TARGET_API_LANES.json"
        if p in seen:
            continue
        seen.add(p)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            for value in data.get("allowed_api_hosts") or []:
                h = host_from_url(str(value)) or str(value).strip().lower().strip("[]")
                if h:
                    hosts.add(h)
        except Exception:
            continue
    return hosts
