from __future__ import annotations

from collections import Counter, defaultdict
from .mutation_plan import MutationBudget, MutationCandidate


def apply_budget(candidates: list[MutationCandidate], budget: MutationBudget) -> list[MutationCandidate]:
    """Deterministically cap candidate volume while preserving family diversity."""
    if not candidates:
        return []
    ordered = sorted(candidates, key=lambda c: (c.priority, c.family, c.operator), reverse=True)
    family_counts: Counter[str] = Counter()
    endpoint_counts: defaultdict[str, int] = defaultdict(int)
    out: list[MutationCandidate] = []
    allowed = {
        "parameter": budget.allow_parameter,
        "structure": budget.allow_structure,
        "sequence": budget.allow_sequence,
        "header": budget.allow_header,
        "timing": budget.allow_timing,
    }
    for c in ordered:
        if not allowed.get(c.family, True):
            continue
        key = f"{c.target.method} {c.target.endpoint}"
        if endpoint_counts[key] >= budget.max_per_endpoint:
            continue
        if family_counts[c.family] >= budget.max_per_family:
            continue
        out.append(c)
        endpoint_counts[key] += 1
        family_counts[c.family] += 1
        if len(out) >= budget.max_candidates:
            break
    return out


def family_counts(candidates: list[MutationCandidate]) -> dict[str, int]:
    return dict(Counter(c.family for c in candidates))
