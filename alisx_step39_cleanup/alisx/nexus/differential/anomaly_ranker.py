from __future__ import annotations

from typing import Any

from .models import DifferentialFinding


def severity_from_score(score: float) -> str:
    if score >= 85:
        return "critical_hint"
    if score >= 65:
        return "high_hint"
    if score >= 40:
        return "medium_hint"
    return "low_hint"


def rank_anomalies(*, endpoint: str, mutated_endpoint: str | None, account_context: dict[str, Any], body: dict[str, Any], headers: dict[str, Any], cookies: dict[str, Any], timing: dict[str, Any], cache: dict[str, Any], side_effects: dict[str, Any], semantic: dict[str, Any] | None = None, object_leak: dict[str, Any] | None = None, permission_language: dict[str, Any] | None = None, cache_anomaly: dict[str, Any] | None = None, latency_distribution: dict[str, Any] | None = None, side_effects_v2: dict[str, Any] | None = None) -> list[DifferentialFinding]:
    findings: list[DifferentialFinding] = []

    semantic = semantic or {}
    object_leak = object_leak or {}
    permission_language = permission_language or {}
    cache_anomaly = cache_anomaly or {}
    latency_distribution = latency_distribution or {}
    side_effects_v2 = side_effects_v2 or {}

    def add(signal_type: str, score: float, evidence: dict[str, Any], replay: bool = True) -> None:
        score = max(0.0, min(100.0, float(score)))
        findings.append(DifferentialFinding(
            signal_type=signal_type,
            confidence=round(score / 100.0, 3),
            severity_hint=severity_from_score(score),
            evidence=evidence,
            replay_required=replay,
            baseline_endpoint=endpoint,
            mutated_endpoint=mutated_endpoint or endpoint,
            account_context=account_context,
        ))

    if side_effects.get("status_changed"):
        score = 50
        if side_effects.get("mutated_status") in {200, 201, 202, 204} and side_effects.get("baseline_status") in {401, 403, 404}:
            score = 88
        add("status_transition", score, {"side_effects": side_effects})

    if body.get("new_object_mentions") or body.get("new_privilege_markers"):
        score = 55 + min(35, len(body.get("new_object_mentions") or []) * 3 + len(body.get("new_privilege_markers") or []) * 8)
        add("body_object_or_privilege_delta", score, {"body_delta": body})

    sim = float(body.get("similarity") or 0)
    if 0.92 <= sim < 1.0 and (headers.get("changed_count", 0) or cache.get("changed_count", 0)):
        add("near_identical_body_micro_header_delta", 62, {"body_delta": body, "header_delta": headers, "cache_delta": cache})

    if headers.get("changed_count", 0) >= 2:
        add("header_micro_delta", 45 + min(25, headers.get("changed_count", 0) * 4), {"header_delta": headers}, replay=False)

    if cookies.get("changed_count", 0):
        add("cookie_state_delta", 55 + min(25, cookies.get("changed_count", 0) * 7), {"cookie_delta": cookies})

    if cache.get("etag_changed") or cache.get("ttl_changed") or cache.get("changed_count", 0) >= 2:
        add("cache_profile_delta", 58 + min(25, cache.get("changed_count", 0) * 5), {"cache_delta": cache, "header_delta": headers})

    if timing.get("available"):
        drift = abs(float(timing.get("drift_ms") or 0))
        ratio = float(timing.get("drift_ratio") or 1)
        if drift >= 80 or ratio >= 1.75 or ratio <= 0.55 or timing.get("bucket_changed"):
            add("timing_drift", 48 + min(30, drift / 20), {"timing_delta": timing}, replay=True)

    if side_effects.get("redirect_changed"):
        add("redirect_chain_delta", 64, {"side_effects": side_effects})

    if side_effects.get("error_changed"):
        add("error_signature_delta", 52, {"side_effects": side_effects}, replay=False)


    if semantic.get("added_keys") or semantic.get("changed_value_count") or semantic.get("interesting_terms_added"):
        score = 50 + min(30, len(semantic.get("added_keys") or []) * 3 + int(semantic.get("changed_value_count") or 0) * 2 + len(semantic.get("interesting_terms_added") or []) * 5)
        add("semantic_body_delta", score, {"semantic_delta": semantic})

    if object_leak.get("new_object_count", 0) and object_leak.get("suspected_cross_account_visibility"):
        score = 70 + min(20, int(object_leak.get("new_object_count") or 0) * 4)
        add("object_id_leakage_delta", score, {"object_leak_delta": object_leak})
    elif object_leak.get("new_object_count", 0) >= 2:
        add("object_id_surface_delta", 55 + min(20, int(object_leak.get("new_object_count") or 0) * 3), {"object_leak_delta": object_leak})

    if permission_language.get("privilege_escalation_language") or permission_language.get("role_words_added"):
        score = 65 + min(25, len(permission_language.get("role_words_added") or []) * 8 + len(permission_language.get("allow_words_added") or []) * 5)
        add("permission_language_shift", score, {"permission_language_delta": permission_language})

    if cache_anomaly.get("anomaly_score", 0) >= 35:
        add("cache_anomaly_v2", 55 + min(30, float(cache_anomaly.get("anomaly_score") or 0) / 2), {"cache_anomaly_delta": cache_anomaly, "cache_delta": cache})

    if latency_distribution.get("available"):
        pdrift = abs(float(latency_distribution.get("percentile_drift") or 0))
        ratio = float(latency_distribution.get("ratio") or 1)
        if latency_distribution.get("bucket_changed") or pdrift >= 35 or ratio >= 2.0 or ratio <= 0.5:
            add("latency_percentile_drift", 50 + min(30, max(pdrift / 2, abs(float(latency_distribution.get("absolute_drift_ms") or 0)) / 25)), {"latency_distribution": latency_distribution})

    if side_effects_v2.get("composite_score", 0) >= 45:
        add("composite_weak_signal_delta", 60 + min(30, float(side_effects_v2.get("composite_score") or 0) / 2), {"side_effects_v2": side_effects_v2})

    findings.sort(key=lambda f: f.confidence, reverse=True)
    return findings
