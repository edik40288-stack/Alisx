from __future__ import annotations

from typing import Any

OBJECT_WEIGHTS = {
    "user": 10, "account": 12, "profile": 8, "workspace": 14, "organization": 14,
    "org": 13, "tenant": 18, "project": 10, "member": 13, "role": 17,
    "permission": 17, "invite": 15, "token": 18, "session": 16, "billing": 18,
    "payment": 18, "invoice": 15, "file": 10, "upload": 11, "export": 14,
    "webhook": 14, "admin": 20, "internal": 20,
}


def score_object_sensitivity(endpoint: str, object_type: str | None = None, evidence: dict[str, Any] | None = None) -> float:
    text = " ".join([str(endpoint).lower(), str(object_type or "").lower(), str(evidence or {}).lower()])
    score = 0.0
    for marker, value in OBJECT_WEIGHTS.items():
        if marker in text:
            score += value
    if "{id}" in text or "_id" in text or "/id" in text:
        score += 8
    return min(score, 25.0)


def infer_object_type(endpoint: str, evidence: dict[str, Any] | None = None) -> str | None:
    text = " ".join([str(endpoint).lower(), str(evidence or {}).lower()])
    best = None
    best_weight = 0
    for marker, weight in OBJECT_WEIGHTS.items():
        if marker in text and weight > best_weight:
            best = marker
            best_weight = weight
    return best
