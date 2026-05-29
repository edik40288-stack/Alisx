from __future__ import annotations

from collections import defaultdict
from typing import Any

from .target_memory import ResponsePattern


def detect_regressions(patterns: list[ResponsePattern], histories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    regressions: list[dict[str, Any]] = []
    by_endpoint: dict[str, list[ResponsePattern]] = defaultdict(list)
    for p in patterns:
        by_endpoint[p.endpoint_key].append(p)
    for key, vals in by_endpoint.items():
        statuses = {p.status_code for p in vals if p.status_code}
        body_hashes = {p.semantic_body_hash for p in vals if p.semantic_body_hash}
        errors = {p.error_signature for p in vals if p.error_signature}
        if len(statuses) >= 2:
            regressions.append({"endpoint_key": key, "type": "status_pattern_changed", "statuses": sorted(statuses), "severity_hint": "medium"})
        if len(body_hashes) >= 3:
            regressions.append({"endpoint_key": key, "type": "semantic_body_variance", "pattern_count": len(body_hashes), "severity_hint": "medium"})
        if errors:
            regressions.append({"endpoint_key": key, "type": "new_error_signature", "errors": sorted(errors), "severity_hint": "low"})
    confirmed_by_key = {h.get("endpoint_key") for h in histories if str(h.get("status", "")).lower() in {"confirmed", "true_positive", "accepted"}}
    rejected_by_key = {h.get("endpoint_key") for h in histories if "reject" in str(h.get("status", "")).lower() or "false" in str(h.get("status", "")).lower()}
    for key in sorted(confirmed_by_key & rejected_by_key):
        if key:
            regressions.append({"endpoint_key": key, "type": "finding_verdict_conflict", "severity_hint": "high"})
    return regressions[:300]
