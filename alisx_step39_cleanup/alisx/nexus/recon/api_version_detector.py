from __future__ import annotations

import re
from .surface_asset import SurfaceAsset, make_asset

VERSION_RE = re.compile(r"/(?:api/)?(v\d+|v\d+\.\d+|beta|alpha|legacy|old)(?:/|$)", re.I)


def detect_api_versions(assets: list[SurfaceAsset]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    for a in assets:
        m = VERSION_RE.search(a.endpoint or "")
        host_hints = [x for x in ("dev", "staging", "stage", "test", "qa", "old", "legacy", "beta") if x in a.host.lower().split(".") or x in a.host.lower()]
        tags = list(a.tags)
        evidence = {"derived_from": a.asset_id}
        if m:
            tags += ["api_version", m.group(1).lower()]
            evidence["api_version"] = m.group(1).lower()
        if host_hints:
            tags += host_hints
            evidence["environment_hints"] = host_hints
        if m or host_hints:
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service=a.service or "api", technology=a.technology, auth_required=a.auth_required, confidence=max(a.confidence, 0.62), source="api_version_detector", kind=a.kind, method=a.method, ip=a.ip, asn=a.asn, cdn=a.cdn, cloud=a.cloud, tags=tags, evidence=evidence))
    return out
