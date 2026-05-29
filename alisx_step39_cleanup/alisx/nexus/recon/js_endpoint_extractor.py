from __future__ import annotations

import re
from typing import Any
from .surface_asset import SurfaceAsset, make_asset, normalize_endpoint, normalize_host

URL_RE = re.compile(r"https?://[^\s'\"<>`]+")
PATH_RE = re.compile(r"['\"]((?:/api|/v\d+|/graphql|/ws|/socket|/admin|/billing|/invite|/upload|/export|/members|/roles|/webhook)[^'\"\s<>`]{0,220})['\"]")


def extract_js_endpoints(reports: dict[str, Any], default_hosts: list[str]) -> list[SurfaceAsset]:
    assets: list[SurfaceAsset] = []
    text = _collect_text(reports)[:1000000]
    hosts = [h for h in default_hosts if h]
    default_host = hosts[0] if hosts else "unknown.local"
    for url in URL_RE.findall(text):
        host = normalize_host(url)
        ep = normalize_endpoint(url)
        if host and ep != "/":
            assets.append(make_asset(host=host, endpoint=ep, service=_service(ep), technology="javascript-discovered", confidence=0.65, source="js_endpoint_extractor", kind="endpoint", tags=_tags(ep), evidence={"url": url[:300]}))
    for path in PATH_RE.findall(text):
        assets.append(make_asset(host=default_host, endpoint=path, service=_service(path), technology="javascript-discovered", confidence=0.55, source="js_endpoint_extractor", kind="endpoint", tags=_tags(path), evidence={"path": path[:300]}))
    return assets


def _service(endpoint: str) -> str:
    e = endpoint.lower()
    if "graphql" in e:
        return "graphql"
    if e.startswith("/ws") or "websocket" in e or "socket" in e:
        return "websocket"
    return "api" if "/api" in e or re.search(r"/v\d+", e) else "web"


def _tags(endpoint: str) -> list[str]:
    e = endpoint.lower()
    tags = []
    for t in ("admin", "billing", "invite", "upload", "export", "members", "roles", "webhook", "graphql", "mobile", "internal"):
        if t in e:
            tags.append(t)
    if re.search(r"/v\d+", e):
        tags.append("api_version")
    return tags


def _collect_text(obj: Any) -> str:
    try:
        import json
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)
