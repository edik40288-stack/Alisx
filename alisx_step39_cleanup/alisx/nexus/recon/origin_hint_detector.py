from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .surface_asset import SurfaceAsset, make_asset, normalize_host

HEADER_HINTS = ("x-origin", "x-backend", "x-cache", "via", "server", "cf-ray", "x-served-by", "x-amz-cf-id")


@dataclass(frozen=True)
class OriginHint:
    host: str
    hint_type: str
    value: str
    confidence: float
    source: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_origin_hints(assets: list[SurfaceAsset], reports: dict[str, Any] | None = None) -> tuple[list[SurfaceAsset], list[OriginHint]]:
    out_assets: list[SurfaceAsset] = []
    hints: list[OriginHint] = []
    for a in assets:
        ev = a.evidence or {}
        headers = ev.get("headers") or ev.get("response_headers") or {}
        if not isinstance(headers, dict):
            continue
        for k, v in headers.items():
            kl = str(k).lower()
            if kl not in HEADER_HINTS:
                continue
            val = str(v)[:160]
            hints.append(OriginHint(a.host, kl, val, 0.58, a.asset_id))
            maybe_host = normalize_host(val)
            if maybe_host and "." in maybe_host and maybe_host != a.host:
                out_assets.append(make_asset(host=maybe_host, endpoint="/", service="origin_hint", technology="unknown", auth_required="unknown", confidence=0.37, source="origin_hint_detector", kind="host_hint", method="GET", tags=["origin_hint", "controlled_review"], evidence={"source_asset_id": a.asset_id, "header": kl, "raw_value": val, "active": False}))
    return out_assets, hints
