from __future__ import annotations

from typing import Any

from .prioritization_schema import PriorityDecision


def budget_for_decision(score: float) -> dict[str, Any]:
    if score >= 75:
        return {"tier": "p0", "mutation_budget": 8, "differential_pairs": 4, "proof_attempts": 2, "requires_human_review": True}
    if score >= 55:
        return {"tier": "p1", "mutation_budget": 4, "differential_pairs": 2, "proof_attempts": 1, "requires_human_review": False}
    if score >= 35:
        return {"tier": "p2", "mutation_budget": 1, "differential_pairs": 1, "proof_attempts": 0, "requires_human_review": False}
    return {"tier": "p3", "mutation_budget": 0, "differential_pairs": 0, "proof_attempts": 0, "requires_human_review": False}


def allocate_global_budget(decisions: list[PriorityDecision], max_targets: int = 80) -> dict[str, Any]:
    selected = decisions[:max_targets]
    totals = {"mutation_budget": 0, "differential_pairs": 0, "proof_attempts": 0}
    tiers: dict[str, int] = {}
    for d in selected:
        hint = d.budget_hint or {}
        tiers[hint.get("tier", "unknown")] = tiers.get(hint.get("tier", "unknown"), 0) + 1
        for key in totals:
            totals[key] += int(hint.get(key, 0) or 0)
    return {"selected_targets": len(selected), "tier_counts": tiers, "totals": totals, "note": "Planning only; execution remains in guarded runner/proof layers."}
