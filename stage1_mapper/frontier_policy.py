from __future__ import annotations

"""Semantic/canonical graph policy for Stage 1.

This module is intentionally the single place that decides how raw browser
observations become graph vertices and crawl decisions.

Core rule:
    raw URL != graph vertex

Raw URLs are evidence.  Traversal is done by canonical semantic nodes so a loop
like /login -> /login?redirect=... -> /login#... cannot consume the crawl.
"""

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .normalizer import normalize_url

NOISE_QUERY_KEYS = {
    "ajs_aid", "ajs_uid", "ajs_event", "ajs_prop", "ajs_trait",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "msclkid", "yclid", "_gl", "_ga", "_gid",
    "_", "cache", "ts", "t", "ref", "source",
}

# Parameters that normally describe how the user arrived at an auth screen.
# They are evidence for an edge, not a separate login vertex.
AUTH_CONTEXT_QUERY_KEYS = {
    "redirect", "return", "return_to", "returnUrl", "return_url", "next",
    "continue", "callback", "callback_url", "redirect_uri",
}

STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".css", ".map",
    ".mp4", ".mp3", ".avi", ".mov", ".pdf", ".zip", ".gz",
)

AUTH_EXACT_PATHS = {
    "/login", "/signin", "/sign-in", "/signup", "/sign-up",
    "/signup/upload", "/logout", "/signout", "/sign-out",
    "/oauth/timeout", "/auth/timeout",
}

AUTH_PREFIXES = (
    "/login/", "/signin/", "/sign-in/", "/signup/", "/sign-up/",
    "/logout/", "/signout/", "/sign-out/", "/oauth/", "/auth/",
)

HIGH_VALUE_ROLES = {"app_page", "api_endpoint", "graphql_endpoint", "form_endpoint"}
LOW_VALUE_ROLES = {"auth_gateway", "auth_keepalive", "logout", "static_asset"}


@dataclass(frozen=True)
class SemanticIdentity:
    raw_url: str
    canonical_url: str
    canonical_template: str
    visit_key: str
    role: str
    cluster_id: str
    crawl_allowed: bool
    priority_delta: int
    reason: str


@dataclass(frozen=True)
class FrontierDecision:
    role: str
    canonical_url: str
    canonical_template: str
    visit_key: str
    cluster_id: str
    enqueue: bool
    priority_delta: int
    reason: str


def _clean_pairs(url: str, drop_auth_context: bool) -> list[tuple[str, str]]:
    parsed = urlparse(url)
    out: list[tuple[str, str]] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        lk = k.lower()
        if lk in {x.lower() for x in NOISE_QUERY_KEYS} or lk.startswith("utm_"):
            continue
        if drop_auth_context and (k in AUTH_CONTEXT_QUERY_KEYS or lk in {x.lower() for x in AUTH_CONTEXT_QUERY_KEYS}):
            continue
        out.append((k, v))
    return out


def classify_url(url: str, content_type: str | None = None, method: str | None = None) -> str:
    try:
        parsed = urlparse(url)
        path = (parsed.path or "/").lower()
        clean_path = path.rstrip("/") or "/"
        ct = (content_type or "").lower()
    except Exception:
        return "unknown"

    if clean_path in AUTH_EXACT_PATHS or any(path.startswith(prefix) for prefix in AUTH_PREFIXES):
        if "logout" in clean_path or "signout" in clean_path or "sign-out" in clean_path:
            return "logout"
        if "timeout" in clean_path:
            return "auth_keepalive"
        return "auth_gateway"

    if clean_path.endswith(".js"):
        return "js_bundle"
    if clean_path.endswith(STATIC_EXTENSIONS):
        return "static_asset"
    if "/graphql" in clean_path:
        return "graphql_endpoint"
    if clean_path.startswith("/api/") or clean_path == "/api" or "json" in ct:
        return "api_endpoint"
    if (method or "GET").upper() not in {"GET", "HEAD", "OPTIONS"}:
        return "api_endpoint"
    if "text/html" in ct or clean_path == "/" or "." not in clean_path.rsplit("/", 1)[-1]:
        return "app_page"
    return "unknown"


def canonicalize_semantic_url(url: str, role: str | None = None, content_type: str | None = None, method: str | None = None) -> str:
    """Canonical URL used for semantic graph identity and traversal.

    Raw observations stay in node.metadata['raw_observations'].
    """
    try:
        parsed = urlparse(url)
        role = role or classify_url(url, content_type, method)
        scheme = (parsed.scheme or "https").lower()
        netloc = parsed.netloc.lower()
        path = parsed.path or "/"
        clean_path = path.rstrip("/") or "/"

        # Auth query parameters are arrival context. They belong on edges/evidence.
        drop_auth_context = role in {"auth_gateway", "auth_keepalive", "logout"}
        pairs = _clean_pairs(url, drop_auth_context=drop_auth_context)

        # Fragments are never a new graph vertex.
        query = urlencode(pairs, doseq=True)
        return urlunparse((scheme, netloc, clean_path, "", query, ""))
    except Exception:
        return url


def semantic_template(url: str, role: str | None = None, content_type: str | None = None, method: str | None = None) -> str:
    return normalize_url(canonicalize_semantic_url(url, role=role, content_type=content_type, method=method))


def cluster_for(canonical_url: str, role: str) -> str:
    parsed = urlparse(canonical_url)
    path = (parsed.path or "/").lower()
    if role in {"auth_gateway", "auth_keepalive", "logout"}:
        return f"auth:{parsed.netloc}"
    if role in {"graphql_endpoint"}:
        return f"graphql:{parsed.netloc}{path}"
    if role in {"api_endpoint"}:
        parts = [p for p in path.split("/") if p]
        prefix = "/" + "/".join(parts[:2]) if parts else "/api"
        return f"api:{parsed.netloc}{prefix}"
    if role == "js_bundle":
        return f"js:{parsed.netloc}"
    if role == "static_asset":
        return f"static:{parsed.netloc}"
    return f"page:{parsed.netloc}"


def identity_for(url: str, method: str = "GET", kind: str = "unknown", content_type: str | None = None, graphql_operation: str | None = None) -> SemanticIdentity:
    role = classify_url(url, content_type, method)
    canonical_url = canonicalize_semantic_url(url, role=role, content_type=content_type, method=method)
    canonical_tpl = semantic_template(canonical_url, role=role, content_type=content_type, method=method)
    cluster = cluster_for(canonical_url, role)
    method_u = method.upper()
    op = f":op={graphql_operation}" if graphql_operation else ""
    visit_key = f"{kind}:{method_u}:{role}:{canonical_tpl}{op}"

    crawl_allowed = role not in LOW_VALUE_ROLES
    if role == "js_bundle":
        crawl_allowed = True  # parsed once as a route source, not as an app page.

    if role in {"graphql_endpoint", "api_endpoint"}:
        delta = -40
    elif role == "app_page":
        delta = -25
    elif role == "js_bundle":
        delta = -5
    elif role in LOW_VALUE_ROLES:
        delta = 80
    else:
        delta = 0

    reason = "semantic crawl candidate" if crawl_allowed else "semantic evidence only"
    return SemanticIdentity(url, canonical_url, canonical_tpl, visit_key, role, cluster, crawl_allowed, delta, reason)


def semantic_node_key(method: str, url: str, kind: str, content_type: str | None = None, graphql_operation: str | None = None) -> str:
    ident = identity_for(url, method=method, kind=kind, content_type=content_type, graphql_operation=graphql_operation)
    return ident.visit_key


def is_auth_boundary(url: str, content_type: str | None = None) -> bool:
    return classify_url(url, content_type) in {"auth_gateway", "auth_keepalive", "logout"}


def is_same_semantic_node(a: str, b: str, content_type: str | None = None, method: str = "GET", kind: str = "page") -> bool:
    return identity_for(a, method=method, kind=kind, content_type=content_type).visit_key == identity_for(b, method=method, kind=kind, content_type=content_type).visit_key


def frontier_decision(url: str, reason: str = "seed", content_type: str | None = None, method: str = "GET", kind: str = "page") -> FrontierDecision:
    ident = identity_for(url, method=method, kind=kind, content_type=content_type)
    enqueue = ident.crawl_allowed

    # Raw auth URLs still become graph nodes/edges. They do not become crawl work.
    if ident.role in {"auth_gateway", "auth_keepalive", "logout", "static_asset"}:
        enqueue = False

    # Network observed API/GraphQL endpoints are confirmed by CDP and can be used by Stage 2.
    # Stage 1 should not browser-navigate POST/API endpoints as if they were pages.
    if reason in {"ajax", "network", "graphql_introspection"} and ident.role in {"api_endpoint", "graphql_endpoint"}:
        enqueue = False

    delta = ident.priority_delta
    if reason in {"seed", "link", "interaction"} and ident.role == "app_page":
        delta -= 10
    if reason == "js_path" and ident.role == "app_page":
        delta += 10  # candidate, below confirmed pages.

    return FrontierDecision(ident.role, ident.canonical_url, ident.canonical_template, ident.visit_key, ident.cluster_id, enqueue, delta, ident.reason)
