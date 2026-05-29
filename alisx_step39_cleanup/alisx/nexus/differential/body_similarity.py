from __future__ import annotations

import difflib
from typing import Any

from .models import ResponseFingerprint


def body_similarity(a: ResponseFingerprint, b: ResponseFingerprint) -> float:
    if a.body_hash == b.body_hash:
        return 1.0
    if a.semantic_body_hash == b.semantic_body_hash:
        return 0.985
    ap = str(a.raw_summary.get("body_preview", ""))
    bp = str(b.raw_summary.get("body_preview", ""))
    if not ap and not bp:
        return 1.0
    return round(difflib.SequenceMatcher(None, ap, bp).ratio(), 4)


def body_delta(a: ResponseFingerprint, b: ResponseFingerprint) -> dict[str, Any]:
    return {
        "same_body_hash": a.body_hash == b.body_hash,
        "same_semantic_hash": a.semantic_body_hash == b.semantic_body_hash,
        "similarity": body_similarity(a, b),
        "baseline_length": a.body_length,
        "mutated_length": b.body_length,
        "length_delta": b.body_length - a.body_length,
        "new_object_mentions": sorted(set(b.object_mentions) - set(a.object_mentions))[:40],
        "lost_object_mentions": sorted(set(a.object_mentions) - set(b.object_mentions))[:40],
        "new_privilege_markers": sorted(set(b.privilege_markers) - set(a.privilege_markers))[:40],
    }
