from __future__ import annotations

from typing import Any


def build_before_after(finding: dict[str, Any], mutation: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Extract baseline and after/observed snapshots without executing traffic."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    baseline = evidence.get("baseline") or evidence.get("before") or finding.get("baseline") or {}
    after = evidence.get("after") or evidence.get("observed") or finding.get("observed_difference") or {}
    if not baseline and mutation:
        target = mutation.get("target") or {}
        baseline = {
            "request_id": target.get("request_id"),
            "endpoint": target.get("endpoint"),
            "method": target.get("method"),
            "role": target.get("role"),
            "state_before": target.get("state_before"),
        }
    if not after:
        after = {
            "signal_type": finding.get("signal_type") or finding.get("type") or finding.get("category"),
            "confidence": finding.get("confidence"),
            "severity_hint": finding.get("severity_hint") or finding.get("severity"),
        }
    return baseline if isinstance(baseline, dict) else {"value": baseline}, after if isinstance(after, dict) else {"value": after}
