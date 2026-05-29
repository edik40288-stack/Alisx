from __future__ import annotations

from typing import Any


def side_effect_v2_delta(*, semantic: dict[str, Any], object_leak: dict[str, Any], permission_language: dict[str, Any], cache_anomaly: dict[str, Any], latency_distribution: dict[str, Any]) -> dict[str, Any]:
    score = 0
    reasons: list[str] = []
    if object_leak.get("suspected_cross_account_visibility"):
        score += 35
        reasons.append("cross-role object visibility changed")
    if permission_language.get("privilege_escalation_language"):
        score += 30
        reasons.append("permission language shifted toward privileged/allowed state")
    if semantic.get("added_keys"):
        score += min(15, len(semantic.get("added_keys") or []) * 2)
        reasons.append("semantic response shape gained fields")
    if cache_anomaly.get("anomaly_score", 0) >= 35:
        score += 20
        reasons.append("cache behavior changed around sensitive response")
    if latency_distribution.get("bucket_changed") or abs(float(latency_distribution.get("percentile_drift") or 0)) >= 35:
        score += 10
        reasons.append("latency distribution shifted")
    return {
        "composite_score": min(100, score),
        "reasons": reasons,
        "semantic": semantic,
        "object_leak": object_leak,
        "permission_language": permission_language,
        "cache_anomaly": cache_anomaly,
        "latency_distribution": latency_distribution,
    }
