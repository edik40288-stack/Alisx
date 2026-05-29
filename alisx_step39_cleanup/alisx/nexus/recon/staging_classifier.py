from __future__ import annotations

from dataclasses import asdict, dataclass

from .surface_asset import SurfaceAsset, make_asset

STAGING_TERMS = ("dev", "staging", "stage", "test", "qa", "sandbox", "beta", "preprod", "uat", "old", "legacy")


@dataclass(frozen=True)
class StagingClassification:
    asset_id: str
    environment: str
    confidence: float
    reason: str

    def to_dict(self):
        return asdict(self)


def classify_staging_surfaces(assets: list[SurfaceAsset]) -> tuple[list[SurfaceAsset], list[StagingClassification]]:
    enriched: list[SurfaceAsset] = []
    classes: list[StagingClassification] = []
    for a in assets:
        text = f"{a.host} {a.endpoint} {' '.join(a.tags)}".lower()
        term = next((t for t in STAGING_TERMS if t in text), "")
        if not term:
            continue
        env = "legacy" if term in {"old", "legacy"} else "non_prod"
        classes.append(StagingClassification(a.asset_id, env, 0.72, f"matched environment marker: {term}"))
        enriched.append(make_asset(host=a.host, endpoint=a.endpoint, service=a.service, technology=a.technology, auth_required=a.auth_required, confidence=min(1.0, a.confidence + 0.06), source="staging_classifier", kind=a.kind, method=a.method, tags=list(a.tags) + [env, term], evidence={"source_asset_id": a.asset_id, "environment_marker": term}))
    return enriched, classes
