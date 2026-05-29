from __future__ import annotations

"""Canonical Probe Planner for ALISX.

Hypotheses are not executable work.  This module is the single planner layer
that converts fact-grounded hypotheses into normalized ProbePlan records that
can be submitted to UnifiedExecutor.  It never decides CONFIRMED/REFUTED and it
never performs network/browser actions.
"""

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


class ProbePlanStatus(str, Enum):
    EXECUTABLE = "EXECUTABLE"
    BLOCKED = "BLOCKED"


@dataclass(frozen=True)
class ProbePlan:
    probe_type: str
    actor: str
    control_actor: str | None
    baseline_request: dict[str, Any]
    mutation: dict[str, Any]
    expected_safe_result: str
    confirmed_conditions: list[str]
    refuted_conditions: list[str]
    evidence_required: list[str]
    risk: str
    hypothesis_id: str | None = None
    status: ProbePlanStatus = ProbePlanStatus.EXECUTABLE
    blocked_reason: str | None = None
    source: str = "probe_planner"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "id": _stable_id(
                {
                    "hypothesis_id": self.hypothesis_id,
                    "probe_type": self.probe_type,
                    "baseline_request": self.baseline_request,
                    "mutation": self.mutation,
                    "actor": self.actor,
                    "control_actor": self.control_actor,
                },
                "probe",
            ),
            "hypothesis_id": self.hypothesis_id,
            "probe_type": self.probe_type,
            "actor": self.actor,
            "control_actor": self.control_actor,
            "baseline_request": dict(self.baseline_request),
            "mutation": dict(self.mutation),
            "expected_safe_result": self.expected_safe_result,
            "confirmed_conditions": list(self.confirmed_conditions),
            "refuted_conditions": list(self.refuted_conditions),
            "evidence_required": list(self.evidence_required),
            "risk": self.risk,
            "status": self.status.value,
            "blocked_reason": self.blocked_reason,
            "source": self.source,
            "metadata": dict(self.metadata),
            "execution_authority": "alisx.executor.unified_executor.UnifiedExecutor",
            "decision_authority": "alisx.decisions.decision_engine.DecisionEngine",
            "planner_can_confirm": False,
        }
        # Compatibility aliases for legacy planning/reporting readers.
        payload["expected"] = payload["expected_safe_result"]
        payload["confirmed_if"] = payload["confirmed_conditions"]
        payload["refuted_if"] = payload["refuted_conditions"]
        return payload


class ProbePlanner:
    """Convert hypotheses into executor-ready ProbePlan dictionaries."""

    def plan(self, hypotheses: Iterable[dict[str, Any]] | dict[str, Any] | None = None, *, model_facts: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        facts = dict(model_facts or {})
        source = hypotheses if hypotheses is not None else facts.get("hypotheses")
        plans: list[dict[str, Any]] = []
        for hypothesis in _hypothesis_list(source):
            plan = self.plan_one(hypothesis, model_facts=facts)
            plans.append(plan.to_dict())
        return _dedupe(plans)

    def plan_one(self, hypothesis: dict[str, Any], *, model_facts: dict[str, Any] | None = None) -> ProbePlan:
        htype = str(hypothesis.get("type") or hypothesis.get("bug_type") or "").lower()
        required = str(hypothesis.get("required_probe") or "").lower()
        if htype in {"bola", "idor", "tenant isolation"} or required == "forced_owner_replay":
            return self._forced_owner(hypothesis)
        if htype == "workflow bypass" or required == "precondition_bypass_replay":
            return self._workflow_transition(hypothesis)
        if htype in {"graphql authz", "graphql bola"} or required == "graphql_forced_owner_replay":
            return self._graphql_variable_swap(hypothesis)
        if htype == "bfla" or required == "role_differential_replay":
            return self._role_differential(hypothesis)
        return self._blocked(hypothesis, "unsupported_hypothesis_type")

    def _forced_owner(self, hypothesis: dict[str, Any]) -> ProbePlan:
        facts = _facts(hypothesis)
        victim = _first_fact(facts, "victim_entity")
        endpoint = _first_fact(facts, "attacker_endpoint") or _first_fact(facts, "surface_endpoint")
        if not victim or not endpoint:
            return self._blocked(hypothesis, "missing_victim_entity_or_attacker_endpoint")
        entity_type = str(victim.get("type") or "object_id")
        victim_value = victim.get("value")
        path = str(endpoint.get("path") or endpoint.get("endpoint") or hypothesis.get("metadata", {}).get("endpoint") or "")
        method = str(endpoint.get("method") or "GET").upper()
        if not victim_value or not path:
            return self._blocked(hypothesis, "missing_forced_owner_value_or_path")
        return ProbePlan(
            hypothesis_id=str(hypothesis.get("id") or ""),
            probe_type="forced_owner",
            actor="attacker",
            control_actor="victim",
            baseline_request={"method": method, "path": path, "actor": "attacker", "source": "model_fact"},
            mutation={
                "replace": {f"path.{entity_type}": victim_value},
                "entity_type": entity_type,
                "victim_value": victim_value,
            },
            expected_safe_result="deny",
            confirmed_conditions=["victim_owner_marker_visible", "private_field_leaked", "repeatable_response"],
            refuted_conditions=["access_denied", "public_object", "shared_object", "same_anonymous_response"],
            evidence_required=["baseline_attacker_response", "control_victim_response", "mutated_attacker_response", "owner_marker_diff"],
            risk="read_only" if method in {"GET", "HEAD", "OPTIONS"} else "authorized_active_required",
            metadata={"reason": hypothesis.get("reason"), "model_facts": facts, "safe_expected": "server must deny attacker access to victim object"},
        )

    def _workflow_transition(self, hypothesis: dict[str, Any]) -> ProbePlan:
        transition = _first_fact(_facts(hypothesis), "workflow_transition")
        if not transition:
            return self._blocked(hypothesis, "missing_workflow_transition_fact")
        endpoint = str(transition.get("endpoint") or "")
        if not endpoint:
            return self._blocked(hypothesis, "missing_workflow_endpoint")
        preconditions = [str(x) for x in transition.get("preconditions") or []]
        return ProbePlan(
            hypothesis_id=str(hypothesis.get("id") or ""),
            probe_type="safe_transition",
            actor=str(transition.get("role") or "pre_kyc_user"),
            control_actor="eligible_user",
            baseline_request={"method": "POST", "path": endpoint, "actor": str(transition.get("role") or "pre_kyc_user"), "source": "workflow_graph"},
            mutation={"attempt_transition_without": preconditions, "transition": transition.get("transition")},
            expected_safe_result=str(transition.get("expected_block") or "block_until_preconditions_met"),
            confirmed_conditions=["transition_allowed_without_precondition", "state_changed_without_precondition", "repeatable_response"],
            refuted_conditions=["blocked_by_precondition", "requires_kyc", "requires_paid_state", "requires_admin_role"],
            evidence_required=["pre_state_snapshot", "transition_response", "post_state_snapshot", "expected_block_marker"],
            risk="blocked_active_check",
            metadata={"preconditions": preconditions, "blocked_actions": list(hypothesis.get("blocked_actions") or [])},
        )

    def _graphql_variable_swap(self, hypothesis: dict[str, Any]) -> ProbePlan:
        facts = _facts(hypothesis)
        operation = _first_fact(facts, "graphql_operation")
        victim = _first_fact(facts, "victim_entity")
        if not operation or not victim:
            return self._blocked(hypothesis, "missing_graphql_operation_or_victim_entity")
        endpoint = str(operation.get("endpoint") or "/graphql")
        variable_keys = [str(x) for x in operation.get("variable_keys") or []]
        entity_type = str(victim.get("type") or "id")
        key = _best_variable_key(variable_keys, entity_type)
        victim_value = victim.get("value")
        if not key or not victim_value:
            return self._blocked(hypothesis, "missing_graphql_variable_key_or_victim_value")
        return ProbePlan(
            hypothesis_id=str(hypothesis.get("id") or ""),
            probe_type="graphql_variable_swap",
            actor="attacker",
            control_actor="victim",
            baseline_request={"method": "POST", "path": endpoint, "actor": "attacker", "graphql": True, "operationName": operation.get("operationName")},
            mutation={"replace": {f"variables.{key}": victim_value}, "entity_type": entity_type, "victim_value": victim_value},
            expected_safe_result="deny_or_null_owner_scoped_data",
            confirmed_conditions=["victim_owner_marker_visible", "private_field_leaked", "repeatable_response"],
            refuted_conditions=["graphql_auth_error", "null_response", "same_anonymous_response", "public_object"],
            evidence_required=["attacker_graphql_baseline", "victim_graphql_control", "mutated_graphql_response", "owner_marker_diff"],
            risk="read_only",
            metadata={"variable_keys": variable_keys, "operationName": operation.get("operationName")},
        )

    def _role_differential(self, hypothesis: dict[str, Any]) -> ProbePlan:
        edge = _first_fact(_facts(hypothesis), "capability_edge") or _first_fact(_facts(hypothesis), "surface_endpoint")
        if not edge:
            return self._blocked(hypothesis, "missing_capability_or_surface_fact")
        endpoint = str(edge.get("endpoint") or edge.get("path") or "")
        if not endpoint:
            return self._blocked(hypothesis, "missing_role_differential_endpoint")
        role = str(edge.get("role") or "user")
        method, path = _split_method_path(endpoint)
        return ProbePlan(
            hypothesis_id=str(hypothesis.get("id") or ""),
            probe_type="role_differential",
            actor=role,
            control_actor="admin",
            baseline_request={"method": method, "path": path, "actor": role, "source": "capability_graph"},
            mutation={"compare_role": {"from": role, "to": "admin"}, "capability": edge.get("capability")},
            expected_safe_result="deny",
            confirmed_conditions=["non_admin_allowed_admin_capability", "admin_only_marker_visible", "repeatable_response"],
            refuted_conditions=["access_denied", "requires_admin_role", "not_admin_capability"],
            evidence_required=["non_admin_response", "admin_control_response", "role_marker_diff"],
            risk="high_value_role_boundary",
            metadata={"condition": edge.get("condition"), "high_risk": edge.get("high_risk")},
        )

    def _blocked(self, hypothesis: dict[str, Any], reason: str) -> ProbePlan:
        return ProbePlan(
            hypothesis_id=str(hypothesis.get("id") or ""),
            probe_type=str(hypothesis.get("required_probe") or "unplanned"),
            actor="unknown",
            control_actor=None,
            baseline_request={},
            mutation={},
            expected_safe_result="not_executable",
            confirmed_conditions=[],
            refuted_conditions=[],
            evidence_required=[],
            risk="unknown",
            status=ProbePlanStatus.BLOCKED,
            blocked_reason=reason,
            metadata={"hypothesis": dict(hypothesis)},
        )


def build_probe_plans(hypotheses: Iterable[dict[str, Any]] | dict[str, Any] | None = None, **kwargs: Any) -> list[dict[str, Any]]:
    return ProbePlanner().plan(hypotheses, **kwargs)


def _hypothesis_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        if isinstance(value.get("hypotheses"), list):
            return _hypothesis_list(value.get("hypotheses"))
        return [dict(value)] if value else []
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        return [dict(x) for x in value if isinstance(x, dict)]
    return []


def _facts(hypothesis: dict[str, Any]) -> list[dict[str, Any]]:
    return _hypothesis_list(hypothesis.get("facts") or hypothesis.get("model_facts") or [])


def _first_fact(facts: list[dict[str, Any]], kind: str) -> dict[str, Any] | None:
    for fact in facts:
        if str(fact.get("kind")) == kind:
            return fact
    return None


def _best_variable_key(keys: list[str], entity_type: str) -> str | None:
    lower_to_original = {k.lower(): k for k in keys if k}
    compact = entity_type.lower().replace("_", "")
    aliases = [entity_type.lower(), compact, entity_type.lower().replace("_id", "id"), entity_type.lower().replace("_id", "") + "id", "id"]
    for alias in aliases:
        if alias in lower_to_original:
            return lower_to_original[alias]
    for k in keys:
        lk = k.lower()
        if lk.endswith("id") and compact.replace("id", "") in lk:
            return k
    return keys[0] if keys else None


def _split_method_path(endpoint: str) -> tuple[str, str]:
    parts = endpoint.strip().split(maxsplit=1)
    if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        return parts[0].upper(), parts[1]
    return "POST" if any(tok in endpoint.lower() for tok in ("approve", "admin", "role", "delete")) else "GET", endpoint


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        key = str(item.get("id") or _stable_id(item, "probe"))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _stable_id(value: Any, prefix: str) -> str:
    blob = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return f"{prefix}_{hashlib.sha256(blob.encode()).hexdigest()[:16]}"
