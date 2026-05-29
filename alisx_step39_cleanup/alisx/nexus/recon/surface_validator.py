from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .surface_asset import SurfaceAsset


@dataclass(frozen=True)
class SurfaceValidation:
    asset_id: str
    status: str
    confidence_delta: float
    reason: str
    probe_allowed: bool = False
    planned_probe: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
HIGH_RISK_TAGS = {"admin", "internal", "billing", "roles", "webhook"}


def validate_surfaces(assets: list[SurfaceAsset], *, scope_hosts: set[str] | None = None, budget: int = 40) -> list[SurfaceValidation]:
    """Controlled validation planner for SurfaceAsset records.

    This function does not brute-force and does not port scan. It only marks
    already-known surfaces as validated/plannable and emits a small budgeted set
    of safe probe plans for allowed hosts and safe methods.
    """
    scope_hosts = {h.lower() for h in (scope_hosts or set()) if h}
    out: list[SurfaceValidation] = []
    used = 0
    for asset in assets:
        method = (asset.method or "GET").upper()
        in_scope = not scope_hosts or asset.host.lower() in scope_hosts
        safe_method = method in SAFE_METHODS
        has_evidence = bool(asset.evidence)
        high_risk = bool(set(asset.tags) & HIGH_RISK_TAGS)
        if not asset.host:
            out.append(SurfaceValidation(asset.asset_id, "rejected", -0.2, "missing host", False))
            continue
        if not in_scope:
            out.append(SurfaceValidation(asset.asset_id, "out_of_scope", -0.15, "host not in allowed scope", False))
            continue
        if has_evidence:
            out.append(SurfaceValidation(asset.asset_id, "evidence_confirmed", 0.05, "observed in capture/report evidence", False))
            continue
        if used < max(0, budget) and safe_method and not high_risk:
            used += 1
            out.append(SurfaceValidation(asset.asset_id, "probe_planned", 0.02, "safe budgeted validation probe planned only", True, {"method": "HEAD" if method == "GET" else method, "host": asset.host, "endpoint": asset.endpoint, "purpose": "surface existence validation"}))
        else:
            reason = "budget exhausted" if used >= budget else "unsafe/high-risk surface requires operator review"
            out.append(SurfaceValidation(asset.asset_id, "deferred", 0.0, reason, False))
    return out
