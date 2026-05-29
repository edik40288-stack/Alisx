from __future__ import annotations

from collections import Counter
from typing import Any

from .target_memory import EndpointFingerprint, LearningSignal, stable_id


def build_learning_signals(endpoints: list[EndpointFingerprint], working_mutations: list[dict[str, Any]], rejected_findings: list[dict[str, Any]], confirmed_findings: list[dict[str, Any]], regressions: list[dict[str, Any]]) -> list[LearningSignal]:
    signals: list[LearningSignal] = []
    endpoint_aliases = {ep.key: _aliases_for_endpoint(ep) for ep in endpoints}
    working_by_key = _counter_with_aliases(working_mutations, endpoint_aliases)
    rejected_by_key = _counter_with_aliases(rejected_findings, endpoint_aliases)
    confirmed_by_key = _counter_with_aliases(confirmed_findings, endpoint_aliases)
    regression_by_key = _counter_with_aliases(regressions, endpoint_aliases)
    for ep in endpoints:
        score = 0.0
        reasons: list[str] = []
        action = "observe"
        if confirmed_by_key[ep.key]:
            score += 0.45; reasons.append("confirmed finding history"); action = "regression_retest_before_more_mutation"
        if working_by_key[ep.key]:
            score += 0.25; reasons.append("working mutation history"); action = "reuse_successful_mutation_family"
        if regression_by_key[ep.key]:
            score += 0.2; reasons.append("changed response or verdict pattern"); action = "re-fingerprint_and_replay"
        if rejected_by_key[ep.key] >= 3:
            score -= 0.25; reasons.append("noisy rejected history"); action = "deprioritize_unless_new_signal"
        if ep.object_family in {"admin", "billing", "invite", "oauth", "graphql", "upload", "export", "members", "roles", "internal", "webhook", "security"}:
            score += 0.2; reasons.append(f"high-value family: {ep.object_family}")
        if ep.roles and len(ep.roles) >= 2:
            score += 0.1; reasons.append("multi-role coverage")
        confidence = round(max(0.0, min(1.0, score)), 3)
        if confidence <= 0 and not reasons:
            continue
        signals.append(LearningSignal(
            signal_id="learn:" + stable_id(ep.key, reasons, action),
            endpoint_key=ep.key,
            signal_type="target_learning_priority" if confidence >= 0.3 else "target_noise_or_watch",
            confidence=confidence,
            reason="; ".join(reasons) or "weak historical signal",
            recommended_action=action,
            evidence={"family": ep.object_family, "roles": ep.roles, "sources": ep.sources, "evidence_count": ep.evidence_count},
        ))
    signals.sort(key=lambda x: (-x.confidence, x.endpoint_key))
    return signals[:500]


def _aliases_for_endpoint(ep: EndpointFingerprint) -> set[str]:
    """Return canonical aliases so report-only endpoint paths match capture URLs.

    Capture-derived keys include the host (for example ``GET api.example.com/path``),
    while proof/mutation reports often only carry ``GET /path``. Learning memory is
    the single owner of history correlation, so aliases are resolved here instead
    of re-implementing fuzzy joins in proof, mutation or prioritization layers.
    """
    aliases = {str(ep.key or "").strip()}
    method = str(ep.method or "GET").upper()
    endpoint = str(ep.endpoint or "").strip()
    host = str(ep.host or "").strip()
    if endpoint:
        aliases.add(f"{method} {endpoint}")
    if host and endpoint:
        aliases.add(f"{method} {host}{endpoint}")
    return {x for x in aliases if x}


def _counter_with_aliases(rows: list[dict[str, Any]], endpoint_aliases: dict[str, set[str]]) -> Counter:
    raw = Counter(str(x.get("endpoint_key") or "").strip() for x in rows if str(x.get("endpoint_key") or "").strip())
    out: Counter = Counter()
    for canonical_key, aliases in endpoint_aliases.items():
        out[canonical_key] = sum(raw[a] for a in aliases)
    return out
