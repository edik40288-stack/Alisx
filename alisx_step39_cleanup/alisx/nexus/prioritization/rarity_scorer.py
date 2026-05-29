from __future__ import annotations

from collections import Counter
from typing import Any


def anomaly_rarity(endpoint: str, all_endpoints: list[str], related_findings: list[str] | None = None, runtime_signals: list[str] | None = None) -> float:
    parts = [p for p in str(endpoint).lower().split("/") if p]
    counter = Counter()
    for ep in all_endpoints:
        counter.update([p for p in str(ep).lower().split("/") if p])
    rare = sum(1 for p in parts if counter[p] <= 2 and len(p) > 3)
    score = min(12.0, rare * 3.0)
    score += min(8.0, len(related_findings or []) * 3.0)
    score += min(5.0, len(runtime_signals or []) * 2.0)
    return min(score, 25.0)


def noise_score(endpoint: str, evidence: dict[str, Any] | None = None) -> float:
    text = str(endpoint).lower()
    noisy_markers = ["/static/", "/assets/", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", "font", "analytics", "telemetry", "beacon"]
    score = 0.0
    for marker in noisy_markers:
        if marker in text:
            score += 10
    if str((evidence or {}).get("content_type", "")).lower().startswith("image/"):
        score += 12
    if str((evidence or {}).get("method", "GET")).upper() == "OPTIONS":
        score += 8
    feedback = (evidence or {}).get("memory_feedback") if isinstance(evidence, dict) else {}
    if isinstance(feedback, dict):
        score += float(feedback.get("noise_score_delta") or 0.0)
    return min(score, 35.0)


def replay_instability(evidence: dict[str, Any] | None = None) -> float:
    text = str(evidence or {}).lower()
    score = 0.0
    for marker in ("timeout", "flaky", "unstable", "rate_limit", "429", "captcha", "csrf_mismatch", "expired"):
        if marker in text:
            score += 6
    feedback = (evidence or {}).get("memory_feedback") if isinstance(evidence, dict) else {}
    if isinstance(feedback, dict) and int(feedback.get("replay_count") or 2) >= 3:
        score += 3
    return min(score, 25.0)
