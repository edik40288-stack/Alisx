from __future__ import annotations

from typing import Any

from .models import ResponseFingerprint


def timing_delta(a: ResponseFingerprint, b: ResponseFingerprint) -> dict[str, Any]:
    av = a.timing_profile.observed_ms
    bv = b.timing_profile.observed_ms
    if av is None or bv is None:
        return {"available": False, "baseline_ms": av, "mutated_ms": bv, "drift_ms": None, "drift_ratio": None}
    drift = bv - av
    ratio = (bv / av) if av > 0 else None
    return {
        "available": True,
        "baseline_ms": av,
        "mutated_ms": bv,
        "drift_ms": round(drift, 3),
        "drift_ratio": round(ratio, 4) if ratio is not None else None,
        "bucket_changed": a.timing_profile.bucket != b.timing_profile.bucket,
    }


def timing_is_anomalous(delta: dict[str, Any]) -> bool:
    if not delta.get("available"):
        return False
    drift = abs(float(delta.get("drift_ms") or 0))
    ratio = float(delta.get("drift_ratio") or 1)
    return drift >= 80 or ratio >= 1.75 or ratio <= 0.55 or bool(delta.get("bucket_changed"))
