from __future__ import annotations

from .surface_asset import SurfaceAsset, make_asset

OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/api-docs", "/v1/openapi.json", "/v2/openapi.json")


def plan_openapi_probes(assets: list[SurfaceAsset], *, max_per_host: int = 3) -> list[SurfaceAsset]:
    hosts = []
    for asset in assets:
        if asset.host and asset.host not in hosts and asset.service in {"api", "web", "graphql"}:
            hosts.append(asset.host)
    out: list[SurfaceAsset] = []
    for host in hosts:
        for path in OPENAPI_PATHS[: max(1, max_per_host)]:
            out.append(make_asset(host=host, endpoint=path, service="api", technology="OpenAPI/Swagger", auth_required="unknown", confidence=0.42, source="controlled_openapi_probe_plan", kind="probe_plan", method="GET", tags=["openapi", "controlled_probe"], evidence={"probe_type": "openapi", "active": False, "rule": "budgeted safe GET/HEAD only"}))
    return out
