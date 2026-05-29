from __future__ import annotations

from typing import Any

from .state_rule import ForbiddenTransitionPlan, StateRule, stable_rule_id
from .transition_validator import _matches


def plan_forbidden_transitions(rules: list[StateRule], facts: list[dict[str, Any]], mutations: list[dict[str, Any]], executions: list[dict[str, Any]]) -> list[ForbiddenTransitionPlan]:
    mutation_by_request: dict[str, list[str]] = {}
    for m in mutations:
        target = m.get("target") or {}
        req = str(target.get("request_id") or m.get("source_request_id") or "")
        if req:
            mutation_by_request.setdefault(req, []).append(str(m.get("mutation_id") or ""))
    exec_by_mutation: dict[str, list[str]] = {}
    for e in executions:
        mid = str(e.get("mutation_id") or "")
        if mid:
            exec_by_mutation.setdefault(mid, []).append(str(e.get("execution_id") or ""))

    plans: list[ForbiddenTransitionPlan] = []
    for fact in facts:
        for rule in rules:
            ok, reasons = _matches(rule.forbidden_when, fact)
            # Also create plans for near-misses that match category/action but have no success yet.
            near = not ok and _near_miss(rule, fact)
            if not ok and not near:
                continue
            req = str(fact.get("request_id") or "")
            mids = list(dict.fromkeys(mutation_by_request.get(req, []) + list(fact.get("mutation_ids") or [])))
            eids = list(dict.fromkeys([eid for mid in mids for eid in exec_by_mutation.get(mid, [])] + list(fact.get("execution_ids") or [])))
            priority = _priority(rule, fact, matched=ok)
            plans.append(ForbiddenTransitionPlan(
                plan_id=stable_rule_id("forbidden_plan", rule.rule_id, req, fact.get("endpoint"), fact.get("actor_id"), fact.get("object_key")),
                rule_id=rule.rule_id, title=rule.description, actor_id=str(fact.get("actor_id") or ""),
                role=str(fact.get("role") or "unknown"), endpoint=str(fact.get("endpoint") or ""), method=str(fact.get("method") or ""),
                action_type=str(fact.get("action_type") or "unknown"), object_key=str(fact.get("object_key") or ""),
                required_state=str(rule.forbidden_when), observed_state=str(fact.get("state_after") or fact.get("lifecycle_state") or "unknown"),
                expected_denial=rule.expected_denial, mutation_ids=mids, execution_ids=eids,
                evidence={"matched": ok, "near_miss": near, "reasons": reasons, "request_id": req, "required_evidence": rule.required_evidence},
                priority=priority, replay_required=True,
            ))
    return _dedupe(plans)


def _near_miss(rule: StateRule, fact: dict[str, Any]) -> bool:
    cond = rule.forbidden_when
    if "action_any" in cond and str(fact.get("action_type") or "").lower() in {str(x).lower() for x in cond["action_any"]}:
        return True
    if "endpoint_contains_any" in cond:
        endpoint = str(fact.get("endpoint") or "").lower()
        return any(str(v).lower() in endpoint for v in cond["endpoint_contains_any"])
    if "object_type" in cond and str(fact.get("object_type") or "").lower() == str(cond["object_type"]).lower():
        return True
    if "lifecycle_state" in cond and str(fact.get("lifecycle_state") or "").lower() == str(cond["lifecycle_state"]).lower():
        return True
    return False


def _priority(rule: StateRule, fact: dict[str, Any], matched: bool) -> int:
    base = {"critical": 90, "high": 75, "medium": 55, "low": 35}.get(rule.severity_hint, 45)
    if matched:
        base += 15
    if fact.get("object_type") in {"api_key", "token", "invoice", "export", "workspace", "user"}:
        base += 8
    if fact.get("tenant_mismatch"):
        base += 12
    return min(100, base)


def _dedupe(plans: list[ForbiddenTransitionPlan]) -> list[ForbiddenTransitionPlan]:
    seen: set[str] = set(); out: list[ForbiddenTransitionPlan] = []
    for p in sorted(plans, key=lambda x: (x.priority, x.endpoint), reverse=True):
        if p.plan_id in seen:
            continue
        seen.add(p.plan_id); out.append(p)
    return out
