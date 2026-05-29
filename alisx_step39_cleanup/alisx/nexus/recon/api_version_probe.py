from __future__ import annotations

import re

from .surface_asset import SurfaceAsset, make_asset

_VERSION_RE = re.compile(r"/(v\d+|api/v\d+)(?:/|$)", re.I)


def plan_api_version_probes(assets: list[SurfaceAsset], *, versions: tuple[str, ...] = ("v1", "v2", "v3", "beta", "legacy")) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    hosts = sorted({a.host for a in assets if a.host and (a.service == "api" or "/api" in (a.endpoint or "").lower())})
    existing = {(a.host, a.endpoint) for a in assets}
    for host in hosts:
        for version in versions:
            ep = f"/api/{version}"
            if (host, ep) in existing:
                continue
            out.append(make_asset(host=host, endpoint=ep, service="api", technology="unknown", auth_required="unknown", confidence=0.34, source="controlled_api_version_probe_plan", kind="probe_plan", method="GET", tags=["api_version", "controlled_probe", version], evidence={"probe_type": "api_version", "active": False, "derived_from_existing_api_host": True}))
    for a in assets:
        if _VERSION_RE.search(a.endpoint or ""):
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service=a.service or "api", technology=a.technology, auth_required=a.auth_required, confidence=min(1.0, a.confidence + 0.03), source="controlled_api_version_confirmed", kind=a.kind, method=a.method, tags=list(a.tags) + ["api_version"], evidence={"matched_versioned_route": a.endpoint, "source_asset_id": a.asset_id}))
    return out
