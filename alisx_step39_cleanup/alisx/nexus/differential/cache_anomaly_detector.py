from __future__ import annotations

from typing import Any


def cache_anomaly_delta(cache: dict[str, Any], headers: dict[str, Any]) -> dict[str, Any]:
    changed = cache.get("changed") or {}
    header_changed = headers.get("changed") or {}
    cacheability_flip = bool(cache.get("baseline_cacheable") != cache.get("mutated_cacheable"))
    etag_changed = bool(cache.get("etag_changed"))
    ttl_changed = bool(cache.get("ttl_changed"))
    set_cookie_changed = "set-cookie" in header_changed
    location_changed = "location" in header_changed
    cache_control = changed.get("cache_control") or changed.get("cache-control") or {}
    publicization = "public" in str(cache_control.get("mutated", "")).lower() and "private" in str(cache_control.get("baseline", "")).lower()
    return {
        "cacheability_flip": cacheability_flip,
        "etag_changed": etag_changed,
        "ttl_changed": ttl_changed,
        "set_cookie_with_cache_delta": bool(set_cookie_changed and (cacheability_flip or etag_changed or ttl_changed)),
        "redirect_cache_delta": bool(location_changed and (cacheability_flip or etag_changed or ttl_changed)),
        "publicization_hint": publicization,
        "anomaly_score": min(100, 20 * int(cacheability_flip) + 15 * int(etag_changed) + 15 * int(ttl_changed) + 25 * int(set_cookie_changed) + 20 * int(publicization)),
    }
