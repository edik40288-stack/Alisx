from __future__ import annotations

from typing import Any

from .state_rule import StateRule, StateViolationFinding, stable_rule_id


def validate_transitions(rules: list[StateRule], facts: list[dict[str, Any]]) -> list[StateViolationFinding]:
    findings: list[StateViolationFinding] = []
    for fact in facts:
        for rule in rules:
            ok, reasons = _matches(rule.forbidden_when, fact)
            if not ok:
                continue
            confidence = min(0.98, max(0.35, rule.confidence_weight + 0.05 * len(reasons)))
            finding_id = stable_rule_id("violation", rule.rule_id, fact.get("request_id"), fact.get("endpoint"), fact.get("actor_id"), fact.get("object_key"))
            findings.append(StateViolationFinding(
                finding_id=finding_id, rule_id=rule.rule_id, finding_type=rule.category,
                title=rule.description, severity_hint=rule.severity_hint, confidence=confidence,
                actor_id=str(fact.get("actor_id") or ""), role=str(fact.get("role") or "unknown"),
                endpoint=str(fact.get("endpoint") or ""), method=str(fact.get("method") or ""),
                action_type=str(fact.get("action_type") or "unknown"), object_key=str(fact.get("object_key") or ""),
                expected_behavior=rule.expected_denial,
                observed_behavior=str(fact.get("observed_behavior") or "successful forbidden-state transition"),
                state_impact=str(fact.get("state_impact") or _impact(rule, fact)),
                mutation_ids=list(fact.get("mutation_ids") or []), execution_ids=list(fact.get("execution_ids") or []),
                evidence={"matched_reasons": reasons, "fact": fact, "required_evidence": rule.required_evidence},
                replay_required=True, proof_required=True,
            ))
    return _dedupe_findings(findings)


def _matches(cond: dict[str, Any], fact: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    for key, expected in cond.items():
        if key.endswith("_any"):
            field = _field_alias(key[:-4])
            values = {str(v).lower() for v in expected}
            actual = fact.get(field)
            if isinstance(actual, list):
                if not values.intersection(str(v).lower() for v in actual):
                    return False, reasons
            elif str(actual).lower() not in values:
                return False, reasons
            reasons.append(f"{field} in {sorted(values)}")
        elif key.endswith("_contains_any"):
            field = _field_alias(key[:-13])
            text = str(fact.get(field) or "").lower()
            values = [str(v).lower() for v in expected]
            if not any(v in text for v in values):
                return False, reasons
            reasons.append(f"{field} contains one of {values}")
        elif key == "tenant_mismatch":
            if bool(fact.get("tenant_mismatch")) != bool(expected):
                return False, reasons
            reasons.append("tenant mismatch")
        else:
            actual = fact.get(key)
            if isinstance(expected, bool):
                if bool(actual) is not expected:
                    return False, reasons
            elif str(actual).lower() != str(expected).lower():
                return False, reasons
            reasons.append(f"{key}={expected}")
    return True, reasons


def _field_alias(field: str) -> str:
    return {"action": "action_type", "endpoint": "endpoint", "method": "method", "role": "role", "billing_state": "billing_state"}.get(field, field)

def _impact(rule: StateRule, fact: dict[str, Any]) -> str:
    if rule.category == "tenant_boundary":
        return "possible cross-tenant object access"
    if rule.category == "role_boundary":
        return "role boundary bypass candidate"
    if rule.category == "lifecycle":
        return "object lifecycle invariant broken"
    if rule.category == "business_state":
        return "business-state entitlement mismatch"
    return "forbidden state transition candidate"


def _dedupe_findings(findings: list[StateViolationFinding]) -> list[StateViolationFinding]:
    seen: set[str] = set(); out: list[StateViolationFinding] = []
    for f in findings:
        key = f.finding_id
        if key in seen:
            continue
        seen.add(key); out.append(f)
    return sorted(out, key=lambda f: (f.severity_hint, f.confidence, f.endpoint), reverse=True)
