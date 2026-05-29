from __future__ import annotations

from typing import Any
from .surface_asset import SurfaceAsset, make_asset

MOBILE_HINTS = ("mobile", "android", "ios", "iphone", "apk", "ipa", "react-native", "cordova", "expo")


def map_mobile_apis(assets: list[SurfaceAsset], reports: dict[str, Any]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    text = _stringify(reports).lower()[:1000000]
    report_has_mobile = any(h in text for h in MOBILE_HINTS)
    for a in assets:
        low = f"{a.host} {a.endpoint} {' '.join(a.tags)}".lower()
        if report_has_mobile or any(h in low for h in MOBILE_HINTS):
            tags = list(a.tags) + ["mobile_api"]
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service=a.service if a.service != "web" else "mobile_api", technology=a.technology, auth_required=a.auth_required, confidence=max(a.confidence, 0.58), source="mobile_api_mapper", kind=a.kind, method=a.method, ip=a.ip, asn=a.asn, cloud=a.cloud, cdn=a.cdn, tags=tags, evidence={"derived_from": a.asset_id, "mobile_context": report_has_mobile}))
    return out


def _stringify(obj: Any) -> str:
    try:
        import json
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)
