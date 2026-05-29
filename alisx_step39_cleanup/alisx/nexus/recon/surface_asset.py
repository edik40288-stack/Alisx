from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class SurfaceAsset:
    """Canonical recon inventory item.

    Recon owns surface mapping only. It does not execute attacks or replace
    browser/runtime/threat-graph logic. Every downstream layer should consume
    this normalized shape instead of inventing another surface schema.
    """

    asset_id: str
    host: str
    service: str = "web"
    endpoint: str = "/"
    technology: str = "unknown"
    auth_required: str = "unknown"
    confidence: float = 0.5
    source: str = "unknown"
    kind: str = "endpoint"
    method: str = "GET"
    ip: str | None = None
    asn: str | None = None
    cdn: str | None = None
    cloud: str | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)
    evidence: dict[str, Any] = field(default_factory=dict)
    discovered_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def stable_id(*parts: Any) -> str:
    raw = "|".join(str(p or "") for p in parts)
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:20]


def normalize_host(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    if "://" in value:
        return (urlparse(value).hostname or "").lower().strip(".")
    return value.split("/")[0].split(":")[0].lower().strip(".")


def normalize_endpoint(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return "/"
    if "://" in value:
        p = urlparse(value)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        return path
    if not value.startswith("/"):
        return "/" + value
    return value


def make_asset(
    *,
    host: str,
    endpoint: str = "/",
    service: str = "web",
    technology: str = "unknown",
    auth_required: str = "unknown",
    confidence: float = 0.5,
    source: str = "unknown",
    kind: str = "endpoint",
    method: str = "GET",
    ip: str | None = None,
    asn: str | None = None,
    cdn: str | None = None,
    cloud: str | None = None,
    tags: list[str] | tuple[str, ...] | None = None,
    evidence: dict[str, Any] | None = None,
) -> SurfaceAsset:
    h = normalize_host(host)
    ep = normalize_endpoint(endpoint)
    asset_id = "surface:" + stable_id(kind, method.upper(), h, ep, source)
    return SurfaceAsset(
        asset_id=asset_id,
        host=h,
        service=service or "web",
        endpoint=ep,
        technology=technology or "unknown",
        auth_required=auth_required or "unknown",
        confidence=max(0.0, min(1.0, float(confidence))),
        source=source or "unknown",
        kind=kind or "endpoint",
        method=(method or "GET").upper(),
        ip=ip,
        asn=asn,
        cdn=cdn,
        cloud=cloud,
        tags=tuple(sorted(set(tags or ()))),
        evidence=evidence or {},
    )
