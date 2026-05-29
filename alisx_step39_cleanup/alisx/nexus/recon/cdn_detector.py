from __future__ import annotations

from typing import Any
from .surface_asset import SurfaceAsset, make_asset

CDN_HEADER_HINTS = {
    "cf-cache-status": "Cloudflare",
    "cf-ray": "Cloudflare",
    "x-cache": "Generic CDN",
    "x-served-by": "Fastly",
    "x-amz-cf-id": "AWS CloudFront",
    "x-akamai": "Akamai",
    "server-timing": "CDN/Edge",
}
CDN_HOST_HINTS = {
    "cloudfront.net": "AWS CloudFront",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "cloudflare": "Cloudflare",
    "cdn": "Generic CDN",
}


def detect_cdn(assets: list[SurfaceAsset], envs: list[Any]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    header_cdn_by_host: dict[str, str] = {}
    for env in envs:
        headers = {str(k).lower(): str(v) for k, v in (getattr(env, "headers", {}) or {}).items()}
        cdn = None
        for hk, name in CDN_HEADER_HINTS.items():
            if hk in headers:
                cdn = name
                break
        if cdn:
            from .surface_asset import normalize_host
            host = normalize_host(getattr(env, "url", ""))
            if host:
                header_cdn_by_host[host] = cdn
    for a in assets:
        cdn = header_cdn_by_host.get(a.host) or _host_cdn(a.host) or a.cdn
        if cdn:
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service=a.service, technology=a.technology, auth_required=a.auth_required, confidence=max(a.confidence, 0.68), source="cdn_detector", kind=a.kind, method=a.method, ip=a.ip, asn=a.asn, cloud=a.cloud, cdn=cdn, tags=list(a.tags) + ["cdn"], evidence={"derived_from": a.asset_id, "cdn": cdn}))
    return out


def _host_cdn(host: str) -> str | None:
    low = host.lower()
    for hint, name in CDN_HOST_HINTS.items():
        if hint in low:
            return name
    return None
