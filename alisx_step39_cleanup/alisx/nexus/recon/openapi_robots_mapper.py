from __future__ import annotations

import re
from typing import Any
from .surface_asset import SurfaceAsset, make_asset, normalize_host

OPENAPI_HINTS = ("openapi", "swagger", "/swagger", "/api-docs", "swagger.json", "openapi.json")
ROBOTS_HINTS = ("robots.txt", "sitemap.xml")


def map_openapi_robots_sitemap(reports: dict[str, Any], default_hosts: list[str]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    text = _stringify(reports)[:1000000]
    host = next((h for h in default_hosts if h), "unknown.local")
    for hint in OPENAPI_HINTS:
        if hint.lower() in text.lower():
            ep = hint if hint.startswith("/") else "/" + hint
            out.append(make_asset(host=host, endpoint=ep, service="api_documentation", technology="OpenAPI/Swagger", auth_required="unknown", confidence=0.7, source="openapi_mapper", kind="endpoint", tags=["openapi", "swagger"], evidence={"hint": hint}))
    for hint in ROBOTS_HINTS:
        if hint.lower() in text.lower():
            ep = "/" + hint
            out.append(make_asset(host=host, endpoint=ep, service="discovery_metadata", technology=hint, auth_required="no", confidence=0.72, source="robots_sitemap_mapper", kind="endpoint", tags=[hint.replace(".", "_")], evidence={"hint": hint}))
    for path in re.findall(r"/(?:swagger|api-docs|openapi|robots\.txt|sitemap\.xml)[^'\"\s<>`]{0,120}", text, re.I):
        out.append(make_asset(host=host, endpoint=path, service="api_documentation" if "swagger" in path.lower() or "openapi" in path.lower() else "discovery_metadata", technology="discovery-hint", auth_required="unknown", confidence=0.62, source="openapi_robots_mapper", kind="endpoint", tags=["discovery_metadata"], evidence={"path": path[:200]}))
    return out


def _stringify(obj: Any) -> str:
    try:
        import json
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)
