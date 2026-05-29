from __future__ import annotations

from typing import Any
from .surface_asset import SurfaceAsset, make_asset


def resolve_dns_from_capture(assets: list[SurfaceAsset], envs: list[Any], reports: dict[str, Any]) -> list[SurfaceAsset]:
    """Passive DNS resolver.

    Uses IPs already present in captures/reports. It intentionally avoids live DNS
    queries so recon stays a surface inventory layer, not a scanner.
    """
    out: list[SurfaceAsset] = []
    host_to_ip: dict[str, str] = {}
    for report in reports.values():
        if isinstance(report, dict):
            for item in report.get("surface_assets", []) or report.get("assets", []) or []:
                if isinstance(item, dict) and item.get("host") and item.get("ip"):
                    host_to_ip[str(item["host"])] = str(item["ip"])
    for asset in assets:
        ip = host_to_ip.get(asset.host) or asset.ip
        if ip:
            out.append(make_asset(host=asset.host, endpoint=asset.endpoint, service=asset.service, technology=asset.technology, confidence=max(asset.confidence, 0.65), source="passive_dns", kind=asset.kind, method=asset.method, ip=ip, tags=list(asset.tags), evidence={"derived_from": asset.asset_id, "ip": ip}))
    return out
