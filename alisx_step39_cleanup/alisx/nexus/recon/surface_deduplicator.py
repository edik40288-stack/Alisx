from __future__ import annotations

from .surface_asset import SurfaceAsset, make_asset, stable_id


def deduplicate_surfaces(assets: list[SurfaceAsset]) -> list[SurfaceAsset]:
    merged: dict[tuple[str, str, str, str], SurfaceAsset] = {}
    for a in assets:
        if not a.host:
            continue
        key = (a.kind, a.method.upper(), a.host, a.endpoint)
        prev = merged.get(key)
        if not prev:
            merged[key] = a
            continue
        tags = sorted(set(prev.tags) | set(a.tags))
        evidence = dict(prev.evidence)
        evidence.setdefault("merged_sources", [])
        if isinstance(evidence["merged_sources"], list):
            evidence["merged_sources"].extend([prev.source, a.source])
        evidence.update({k: v for k, v in a.evidence.items() if k not in evidence and v not in (None, "", [], {})})
        merged[key] = make_asset(
            host=prev.host,
            endpoint=prev.endpoint,
            service=_prefer(prev.service, a.service),
            technology=_prefer(prev.technology, a.technology),
            auth_required=_prefer_auth(prev.auth_required, a.auth_required),
            confidence=max(prev.confidence, a.confidence),
            source=",".join(sorted(set((prev.source + "," + a.source).split(","))))[:240],
            kind=prev.kind,
            method=prev.method,
            ip=prev.ip or a.ip,
            asn=prev.asn or a.asn,
            cdn=prev.cdn or a.cdn,
            cloud=prev.cloud or a.cloud,
            tags=tags,
            evidence=evidence,
        )
    return sorted(merged.values(), key=lambda x: (x.confidence, len(x.tags), x.host, x.endpoint), reverse=True)


def _prefer(a: str, b: str) -> str:
    return b if a in ("", "unknown", "web") and b not in ("", "unknown") else a


def _prefer_auth(a: str, b: str) -> str:
    order = {"likely": 3, "yes": 3, "no": 2, "unknown": 1, "": 0}
    return b if order.get(str(b).lower(), 0) > order.get(str(a).lower(), 0) else a
