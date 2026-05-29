from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .models import ResponseFingerprint


def cache_delta(a: ResponseFingerprint, b: ResponseFingerprint) -> dict[str, Any]:
    ac = asdict(a.cache_profile)
    bc = asdict(b.cache_profile)
    keys = sorted(set(ac) | set(bc))
    changed = {k: {"baseline": ac.get(k), "mutated": bc.get(k)} for k in keys if ac.get(k) != bc.get(k)}
    return {
        "changed": changed,
        "changed_count": len(changed),
        "baseline_cacheable": a.cache_profile.cacheable,
        "mutated_cacheable": b.cache_profile.cacheable,
        "etag_changed": a.cache_profile.etag != b.cache_profile.etag,
        "ttl_changed": a.cache_profile.ttl_hint != b.cache_profile.ttl_hint,
    }


def cache_is_interesting(delta: dict[str, Any]) -> bool:
    return bool(delta.get("etag_changed") or delta.get("ttl_changed") or delta.get("changed_count", 0) >= 2)
