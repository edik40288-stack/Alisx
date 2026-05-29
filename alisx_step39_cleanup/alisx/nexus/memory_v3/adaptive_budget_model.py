from __future__ import annotations

from collections import defaultdict
from typing import Any

from .target_memory import stable_id


def build_adaptive_budget_model(success: list[dict[str, Any]], noise: list[dict[str, Any]], role_mismatch: list[dict[str, Any]]) -> dict[str, Any]:
    """Convert learning models into canonical next-run directives.

    Output is intentionally simple JSON so Prioritization, Mutation Engine,
    Differential noise control and Replay Harness can consume it without
    importing Memory V3 internals.
    """
    merged: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "endpoint_key": "",
        "priority_delta": 0.0,
        "historical_success_delta": 0.0,
        "noise_score_delta": 0.0,
        "mutation_budget_multiplier": 1.0,
        "replay_count": 2,
        "noise_suppression": "normal",
        "preferred_mutation_families": [],
        "reasons": [],
        "evidence": [],
    })

    def row(key: str) -> dict[str, Any]:
        item = merged[key]
        item["endpoint_key"] = key
        return item

    for s in success or []:
        key = str(s.get("endpoint_key") or "")
        if not key:
            continue
        r = row(key)
        r["priority_delta"] += float(s.get("priority_delta") or 0.0)
        r["historical_success_delta"] += min(20.0, float(s.get("score") or 0.0) * 2.0)
        r["mutation_budget_multiplier"] *= float(s.get("mutation_budget_multiplier") or 1.0)
        r["preferred_mutation_families"] = list(dict.fromkeys(r["preferred_mutation_families"] + list(s.get("successful_families") or [])))[:8]
        r["reasons"].append("successful mutation/proof history")
        r["evidence"].append({"source": "mutation_success_model", "id": s.get("model_id"), "confidence": s.get("confidence")})

    for n in noise or []:
        key = str(n.get("endpoint_key") or "")
        if not key:
            continue
        r = row(key)
        r["noise_score_delta"] += float(n.get("noise_score_delta") or 0.0)
        r["mutation_budget_multiplier"] *= float(n.get("mutation_budget_multiplier") or 1.0)
        r["replay_count"] = max(int(r["replay_count"]), 2 + int(n.get("replay_count_delta") or 0))
        r["noise_suppression"] = "strict" if float(n.get("confidence") or 0) >= 0.55 else "watch"
        r["reasons"].append("noisy or unstable endpoint history")
        r["evidence"].append({"source": "endpoint_noise_model", "id": n.get("model_id"), "confidence": n.get("confidence")})

    for m in role_mismatch or []:
        key = str(m.get("endpoint_key") or "")
        if not key:
            continue
        r = row(key)
        r["priority_delta"] += float(m.get("priority_delta") or 0.0)
        r["mutation_budget_multiplier"] *= float(m.get("mutation_budget_multiplier") or 1.0)
        r["replay_count"] = max(int(r["replay_count"]), 2 + int(m.get("replay_count_delta") or 0))
        r["preferred_mutation_families"] = list(dict.fromkeys(r["preferred_mutation_families"] + ["parameter", "sequence", "structure"]))[:8]
        r["reasons"].append("role mismatch/state violation history")
        r["evidence"].append({"source": "role_mismatch_model", "id": m.get("model_id"), "confidence": m.get("confidence")})

    directives = []
    for key, r in merged.items():
        r["mutation_budget_multiplier"] = round(max(0.25, min(3.0, float(r["mutation_budget_multiplier"]))), 3)
        r["priority_delta"] = round(max(-25.0, min(35.0, float(r["priority_delta"]))), 3)
        r["historical_success_delta"] = round(max(0.0, min(25.0, float(r["historical_success_delta"]))), 3)
        r["noise_score_delta"] = round(max(0.0, min(25.0, float(r["noise_score_delta"]))), 3)
        r["replay_count"] = max(1, min(5, int(r["replay_count"])))
        r["reasons"] = list(dict.fromkeys(r["reasons"]))[:10]
        r["feedback_id"] = "feedback:" + stable_id(key, r["priority_delta"], r["noise_score_delta"], r["mutation_budget_multiplier"], r["replay_count"])
        directives.append(dict(r))
    directives.sort(key=lambda x: (float(x.get("priority_delta") or 0) - float(x.get("noise_score_delta") or 0), x.get("endpoint_key", "")), reverse=True)
    return {
        "version": "learning_loop_v2",
        "directive_count": len(directives),
        "directives": directives,
        "global_policy": {
            "priority_feedback": "enabled",
            "mutation_budget_feedback": "enabled",
            "noise_suppression_feedback": "enabled",
            "replay_count_feedback": "enabled",
            "ownership": "memory_v3",
        },
    }
