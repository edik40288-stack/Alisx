from __future__ import annotations

from typing import Any

from .models import ResponseFingerprint


def side_effect_delta(a: ResponseFingerprint, b: ResponseFingerprint) -> dict[str, Any]:
    new_objects = sorted(set(b.object_mentions) - set(a.object_mentions))[:40]
    new_privs = sorted(set(b.privilege_markers) - set(a.privilege_markers))[:40]
    status_changed = a.status_code != b.status_code
    redirect_changed = a.redirect_chain != b.redirect_chain
    error_changed = a.error_signature != b.error_signature
    return {
        "status_changed": status_changed,
        "baseline_status": a.status_code,
        "mutated_status": b.status_code,
        "redirect_changed": redirect_changed,
        "baseline_redirect_chain": a.redirect_chain,
        "mutated_redirect_chain": b.redirect_chain,
        "error_changed": error_changed,
        "baseline_error": a.error_signature,
        "mutated_error": b.error_signature,
        "new_object_mentions": new_objects,
        "new_privilege_markers": new_privs,
        "side_effect_score": min(100, len(new_objects) * 4 + len(new_privs) * 10 + (20 if status_changed else 0) + (20 if redirect_changed else 0) + (15 if error_changed else 0)),
    }


def has_side_effect(delta: dict[str, Any]) -> bool:
    return bool(delta.get("side_effect_score", 0) >= 20)
