from __future__ import annotations

import re
from typing import Any

from .models import ResponseFingerprint

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _classify(value: str) -> str:
    if _UUID_RE.match(value):
        return "uuid"
    if value.isdigit():
        return "numeric_id"
    if len(value) >= 24:
        return "opaque_token_or_id"
    return "identifier"


def object_leak_delta(a: ResponseFingerprint, b: ResponseFingerprint, account_context: dict[str, Any] | None = None) -> dict[str, Any]:
    baseline = set(a.object_mentions)
    mutated = set(b.object_mentions)
    new_objects = sorted(mutated - baseline)[:80]
    classes: dict[str, list[str]] = {}
    for obj in new_objects:
        classes.setdefault(_classify(obj), []).append(obj)
    cross_role = False
    if account_context:
        cross_role = account_context.get("baseline_role") != account_context.get("mutated_role")
    return {
        "new_object_ids": new_objects,
        "lost_object_ids": sorted(baseline - mutated)[:80],
        "new_object_count": len(new_objects),
        "classes": {k: v[:20] for k, v in classes.items()},
        "cross_role_pair": bool(cross_role),
        "suspected_cross_account_visibility": bool(cross_role and new_objects),
    }
