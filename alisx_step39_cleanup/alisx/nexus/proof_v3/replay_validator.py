from __future__ import annotations

from typing import Any


def validate_replay(contract: Any, replay_report: dict[str, Any] | None = None) -> tuple[bool, dict[str, Any], list[str]]:
    checks: list[str] = []
    replay_report = replay_report or {}
    has_steps = bool(getattr(contract, "replay_steps", []))
    has_report = bool(replay_report)
    stability = replay_report.get("replay_stability_signals") or replay_report.get("items") or replay_report.get("signals") or []
    results = replay_report.get("results") if isinstance(replay_report.get("results"), list) else []
    stable_results = [r for r in results if isinstance(r, dict) and (r.get("stable") or r.get("status") == "STABLE")]
    stable_hint = bool(stable_results) or bool(stability) or replay_report.get("status") in {"ok", "stable", "confirmed"}
    pending_hint = any(isinstance(r, dict) and str(r.get("status", "")).startswith("PENDING") for r in results)
    checks.append("replay_steps_present" if has_steps else "missing_replay_steps")
    checks.append("replay_report_present" if has_report else "missing_replay_report")
    checks.append("replay_harness_stable" if stable_results else "replay_harness_not_stable")
    if pending_hint:
        checks.append("replay_harness_pending_live_evidence")
    proof = {
        "has_steps": has_steps,
        "stable_hint": stable_hint,
        "stable_result_count": len(stable_results),
        "source": "proof_v3_replay_validator",
        "replay_report_layer": replay_report.get("layer") or "legacy_replay",
    }
    return bool(has_steps and (stable_hint or contract.replay_proof)), proof, checks
