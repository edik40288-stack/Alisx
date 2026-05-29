from __future__ import annotations

from .surface_asset import SurfaceAsset, make_asset

KNOWN_CLOUD_ASN_HINTS = {
    "amazonaws.com": ("AWS", "AS16509"),
    "cloudfront.net": ("AWS CloudFront", "AS16509"),
    "azurewebsites.net": ("Azure", "AS8075"),
    "trafficmanager.net": ("Azure", "AS8075"),
    "googleusercontent.com": ("Google Cloud", "AS15169"),
    "appspot.com": ("Google Cloud", "AS15169"),
    "cloudflare.com": ("Cloudflare", "AS13335"),
    "fastly.net": ("Fastly", "AS54113"),
    "vercel.app": ("Vercel", "AS16509"),
    "herokuapp.com": ("Heroku", "AS14618"),
}


def map_asn_cloud(assets: list[SurfaceAsset]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    for a in assets:
        cloud, asn = _infer(a.host)
        if cloud or asn:
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service=a.service, technology=a.technology, auth_required=a.auth_required, confidence=max(a.confidence, 0.6), source="asn_cloud_mapper", kind=a.kind, method=a.method, ip=a.ip, asn=asn, cloud=cloud, cdn=a.cdn, tags=list(a.tags) + (["cloud"] if cloud else []), evidence={"derived_from": a.asset_id, "cloud_hint": cloud, "asn_hint": asn}))
    return out


def _infer(host: str) -> tuple[str | None, str | None]:
    for suffix, pair in KNOWN_CLOUD_ASN_HINTS.items():
        if host.endswith(suffix) or suffix in host:
            return pair
    return None, None
