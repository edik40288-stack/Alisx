from __future__ import annotations

from statistics import median
from typing import Any

from .models import ResponseFingerprint


def _bucket(ms: float | None) -> str:
    if ms is None:
        return "unknown"
    if ms < 150:
        return "p50_fast"
    if ms < 800:
        return "p75_normal"
    if ms < 2500:
        return "p90_slow"
    return "p99_very_slow"


def latency_percentile_delta(a: ResponseFingerprint, b: ResponseFingerprint, sample_ms: list[float] | None = None) -> dict[str, Any]:
    """Pair-level latency distribution signal.

    This module deliberately does not execute requests. It classifies already
    observed timings and, when a local sample is provided, estimates percentile
    movement inside that sample.
    """
    av = a.timing_profile.observed_ms
    bv = b.timing_profile.observed_ms
    if av is None or bv is None:
        return {"available": False, "baseline_ms": av, "mutated_ms": bv}

    samples = sorted(float(x) for x in (sample_ms or []) if x is not None)
    midpoint = median(samples) if samples else None

    def pct(value: float) -> float | None:
        if not samples:
            return None
        below = sum(1 for x in samples if x <= value)
        return round((below / len(samples)) * 100, 2)

    baseline_percentile = pct(float(av))
    mutated_percentile = pct(float(bv))
    percentile_drift = None
    if baseline_percentile is not None and mutated_percentile is not None:
        percentile_drift = round(mutated_percentile - baseline_percentile, 2)

    ratio = (float(bv) / float(av)) if av and av > 0 else None
    return {
        "available": True,
        "baseline_ms": float(av),
        "mutated_ms": float(bv),
        "baseline_bucket": _bucket(float(av)),
        "mutated_bucket": _bucket(float(bv)),
        "bucket_changed": _bucket(float(av)) != _bucket(float(bv)),
        "baseline_percentile": baseline_percentile,
        "mutated_percentile": mutated_percentile,
        "percentile_drift": percentile_drift,
        "median_ms": midpoint,
        "ratio": round(ratio, 4) if ratio is not None else None,
        "absolute_drift_ms": round(float(bv) - float(av), 3),
    }
