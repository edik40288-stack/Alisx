from __future__ import annotations

"""Fact-grounded hypothesis engine for ALISX.

This module converts already-observed model facts into probe hypotheses.  It is
not an executor and it is not a decision source: every emitted hypothesis must
carry the model facts that caused it, and no hypothesis is emitted from raw
string imagination alone.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

FORCEABLE_ENTITY_TYPES = {
    "wallet_id",
    "account_id",
    "order_id",
    "transaction_id",
    "invoice_id",
    "kyc_id",
    "profile_id",
    "user_id",
    "tenant_id",
    "org_id",
    "uuid",
    "numeric_id",
    "object_id",
}
NON_ADMIN_ROLES = {"user", "member", "customer", "pre_kyc_user", "attacker", "anonymous", "guest", "unknown"}
ADMIN_TOKENS = ("admin", "approve_kyc", "export_users", "role", "internal")
WITHDRAW_TOKENS = ("withdraw", "payout", "transfer")
GRAPHQL_VAR_KEYS = {"userid", "user_id", "walletid", "wallet_id", "accountid", "account_id", "id"}


@dataclass(frozen=True)
class Hypothesis:
    type: str
    reason: str
    confidence: float
    required_probe: str
    facts: list[dict[str, Any]] = field(default_factory=list)
    source: str = "hypothesis_engine"
    blocked_actions: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "id": _stable_id({"type": self.type, "reason": self.reason, "probe": self.required_probe, "facts": self.facts}, "hyp"),
            "type": self.type,
            "reason": self.reason,
            "confidence": round(float(self.confidence), 4),
            "required_probe": self.required_probe,
            "facts": list(self.facts),
            "source": self.source,
            "blocked_actions": list(self.blocked_actions),
            "metadata": dict(self.metadata),
        }
        # Compatibility aliases used by older planners/tests.
        payload["bug_type"] = payload["type"]
        payload["model_facts"] = payload["facts"]
        return payload


class HypothesisEngine:
    """Create candidate probe hypotheses from canonical model facts only."""

    def generate(
        self,
        *,
        surface_map: Iterable[dict[str, Any]] | None = None,
        ownership_graph: dict[str, Any] | None = None,
        entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
        capability_graph: dict[str, Any] | None = None,
        workflow_graph: dict[str, Any] | None = None,
        graphql_operations: Iterable[dict[str, Any]] | None = None,
        model_facts: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        facts = dict(model_facts or {})
        surface = _list_of_dicts(surface_map if surface_map is not None else facts.get("surface_map"))
        ownership = dict(ownership_graph or facts.get("ownership_graph") or {})
        entities = _entities_list(entity_warehouse if entity_warehouse is not None else facts.get("entity_warehouse") or ownership)
        capability = dict(capability_graph or facts.get("capability_graph") or {})
        workflow = dict(workflow_graph or facts.get("workflow_graph") or {})
        graphql_ops = _list_of_dicts(graphql_operations if graphql_operations is not None else facts.get("graphql_operations"))

        hypotheses: list[Hypothesis] = []
        hypotheses.extend(self._bola(surface, ownership, entities))
        hypotheses.extend(self._workflow(workflow))
        hypotheses.extend(self._graphql_bola(surface, entities, graphql_ops))
        hypotheses.extend(self._bfla(capability, surface))
        return _dedupe([h.to_dict() for h in hypotheses])

    def _bola(self, surface: list[dict[str, Any]], ownership: dict[str, Any], entities: list[dict[str, Any]]) -> list[Hypothesis]:
        candidates = _list_of_dicts(ownership.get("forced_owner_candidates"))
        if not candidates:
            candidates = _forced_owner_candidates_from_entities(entities)
        if not candidates or not surface:
            return []
        out: list[Hypothesis] = []
        for cand in candidates:
            entity_type = str(cand.get("entity_type") or cand.get("type") or "")
            victim_value = str(cand.get("victim_value") or cand.get("victim_entity", {}).get("value") or "")
            if entity_type not in FORCEABLE_ENTITY_TYPES or not victim_value:
                continue
            for endpoint in surface:
                if not _endpoint_matches_entity(endpoint, entity_type):
                    continue
                path = _endpoint_path(endpoint)
                out.append(Hypothesis(
                    type="BOLA" if entity_type not in {"tenant_id", "org_id"} else "tenant isolation",
                    reason=f"victim {entity_type} can fit attacker endpoint {path}",
                    confidence=min(0.92, max(0.55, float(cand.get("confidence", 0.72)) + 0.08)),
                    required_probe="forced_owner_replay",
                    blocked_actions=[],
                    facts=[
                        {"kind": "victim_entity", "type": entity_type, "value": victim_value, "source": cand.get("victim_entity", {}).get("source_response") or cand.get("source")},
                        {"kind": "attacker_endpoint", "method": endpoint.get("method"), "path": path, "entity_slots": endpoint.get("entity_slots") or []},
                    ],
                    metadata={"endpoint": path, "entity_type": entity_type, "safety": "requires_unified_executor"},
                ))
        return out

    def _workflow(self, workflow: dict[str, Any]) -> list[Hypothesis]:
        transitions = _list_of_dicts(workflow.get("workflow_transitions"))
        out: list[Hypothesis] = []
        for transition in transitions:
            preconditions = [str(x) for x in transition.get("preconditions") or []]
            endpoint = str(transition.get("endpoint") or "")
            role = str(transition.get("role") or transition.get("actor_role") or "")
            transition_name = str(transition.get("transition") or transition.get("capability") or "")
            blob = " ".join([endpoint, role, transition_name, " ".join(preconditions)]).lower()
            if "kyc_passed" in preconditions and any(tok in blob for tok in WITHDRAW_TOKENS):
                if role in {"pre_kyc_user", "user", "customer", "attacker", "unknown", ""} or "kyc" in blob:
                    out.append(Hypothesis(
                        type="workflow bypass",
                        reason="pre-KYC or unproven-KYC actor reaches withdraw transition requiring kyc_passed",
                        confidence=0.84,
                        required_probe="precondition_bypass_replay",
                        blocked_actions=["withdraw", "transfer", "payment"],
                        facts=[{"kind": "workflow_transition", "transition": transition_name, "endpoint": endpoint, "role": role, "preconditions": preconditions}],
                        metadata={"expected_block": transition.get("expected_block"), "condition": transition.get("condition")},
                    ))
        return out

    def _graphql_bola(self, surface: list[dict[str, Any]], entities: list[dict[str, Any]], graphql_ops: list[dict[str, Any]]) -> list[Hypothesis]:
        victim_entities = [e for e in entities if _owner(e) == "victim" and bool(e.get("safe_to_force", True)) and str(e.get("type")) in FORCEABLE_ENTITY_TYPES]
        if not victim_entities:
            return []
        gql_endpoints = [e for e in surface if e.get("graphql_endpoint") or "graphql" in _endpoint_path(e).lower()]
        gql_ops = list(graphql_ops)
        for endpoint in gql_endpoints:
            body_hint = endpoint.get("body_schema_hint") or endpoint.get("metadata", {}).get("body_schema_hint") or {}
            vars_hint = _flatten_keys(body_hint) | set(str(x).lower() for x in endpoint.get("entity_slots") or [])
            if vars_hint:
                gql_ops.append({"endpoint": _endpoint_path(endpoint), "variables": {k: "<model-fact>" for k in vars_hint}})
        out: list[Hypothesis] = []
        for op in gql_ops:
            keys = _graphql_variable_keys(op)
            if not keys or not (keys & GRAPHQL_VAR_KEYS or any(k.endswith("id") for k in keys)):
                continue
            for entity in victim_entities:
                etype = str(entity.get("type") or "")
                if not _graphql_key_matches_entity(keys, etype):
                    continue
                out.append(Hypothesis(
                    type="GraphQL authz",
                    reason=f"GraphQL variable can bind victim-owned {etype}",
                    confidence=min(0.9, max(0.68, float(entity.get("confidence", 0.7)) + 0.06)),
                    required_probe="graphql_forced_owner_replay",
                    facts=[
                        {"kind": "graphql_operation", "operationName": op.get("operationName"), "endpoint": op.get("endpoint") or "/graphql", "variable_keys": sorted(keys)},
                        {"kind": "victim_entity", "type": etype, "value": entity.get("value")},
                    ],
                    metadata={"operationName": op.get("operationName"), "entity_type": etype},
                ))
        return out

    def _bfla(self, capability: dict[str, Any], surface: list[dict[str, Any]]) -> list[Hypothesis]:
        edges = _list_of_dicts(capability.get("capability_edges"))
        out: list[Hypothesis] = []
        for edge in edges:
            role = str(edge.get("role") or "unknown")
            endpoint = str(edge.get("endpoint") or edge.get("metadata", {}).get("path") or "")
            cap = str(edge.get("capability") or "")
            blob = f"{role} {endpoint} {cap}".lower()
            if role not in NON_ADMIN_ROLES:
                continue
            if not (edge.get("high_risk") or any(tok in blob for tok in ADMIN_TOKENS)):
                continue
            out.append(Hypothesis(
                type="BFLA",
                reason=f"non-admin role {role} is related to admin-like capability {cap}",
                confidence=0.8 if edge.get("high_risk") else 0.72,
                required_probe="role_differential_replay",
                blocked_actions=["role mutation", "admin mutation"],
                facts=[{"kind": "capability_edge", "role": role, "capability": cap, "endpoint": endpoint, "condition": edge.get("condition"), "high_risk": edge.get("high_risk")}],
                metadata={"endpoint": endpoint, "role": role},
            ))
        if not edges:
            for endpoint in surface:
                path = _endpoint_path(endpoint)
                if any(tok in path.lower() for tok in ADMIN_TOKENS):
                    out.append(Hypothesis(
                        type="BFLA",
                        reason=f"admin-like endpoint {path} needs role differential verification",
                        confidence=0.66,
                        required_probe="role_differential_replay",
                        blocked_actions=["role mutation", "admin mutation"],
                        facts=[{"kind": "surface_endpoint", "method": endpoint.get("method"), "path": path, "risk_class": endpoint.get("risk_class")}],
                        metadata={"endpoint": path},
                    ))
        return out


def build_hypotheses(**kwargs: Any) -> list[dict[str, Any]]:
    return HypothesisEngine().generate(**kwargs)


def _endpoint_matches_entity(endpoint: dict[str, Any], entity_type: str) -> bool:
    slots = {str(x).lower() for x in endpoint.get("entity_slots") or []}
    path = _endpoint_path(endpoint).lower()
    normalized = entity_type.lower()
    aliases = {normalized, normalized.replace("_id", ""), normalized.replace("_", "")}
    if slots & aliases or normalized in slots:
        return True
    return any(alias and alias in path for alias in aliases)


def _endpoint_path(endpoint: dict[str, Any]) -> str:
    value = str(endpoint.get("path") or endpoint.get("endpoint") or endpoint.get("url") or "")
    return urlparse(value).path if value.startswith(("http://", "https://")) else value


def _entities_list(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        if isinstance(payload.get("entities"), list):
            return _list_of_dicts(payload.get("entities"))
        if isinstance(payload.get("groups"), dict):
            return [dict(x) for name in ("attacker_entities", "victim_entities", "shared_entities", "unknown_entities") for x in payload["groups"].get(name, []) if isinstance(x, dict)]
        return [dict(x) for name in ("attacker_entities", "victim_entities", "shared_entities", "unknown_entities") for x in payload.get(name, []) if isinstance(x, dict)]
    return _list_of_dicts(payload)


def _forced_owner_candidates_from_entities(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    attackers = [e for e in entities if _owner(e) == "attacker" and _forceable(e)]
    victims = [e for e in entities if _owner(e) == "victim" and _forceable(e)]
    out: list[dict[str, Any]] = []
    for attacker in attackers:
        for victim in victims:
            if str(attacker.get("type")) != str(victim.get("type")):
                continue
            out.append({
                "entity_type": victim.get("type"),
                "attacker_value": attacker.get("value"),
                "victim_value": victim.get("value"),
                "attacker_entity": attacker,
                "victim_entity": victim,
                "confidence": min(float(attacker.get("confidence", 0.5)), float(victim.get("confidence", 0.5))),
            })
    return out


def _forceable(entity: dict[str, Any]) -> bool:
    return bool(entity.get("safe_to_force", False)) and str(entity.get("type")) in FORCEABLE_ENTITY_TYPES


def _owner(entity: dict[str, Any]) -> str:
    return str(entity.get("owner") or entity.get("owner_role") or "unknown")


def _graphql_variable_keys(op: dict[str, Any]) -> set[str]:
    variables = op.get("variables") or op.get("graphql_variables") or op.get("body", {}).get("variables") if isinstance(op.get("body"), dict) else op.get("variables")
    keys = _flatten_keys(variables)
    keys.update(str(x).lower() for x in op.get("variable_keys") or [] if x)
    return keys


def _graphql_key_matches_entity(keys: set[str], entity_type: str) -> bool:
    compact = entity_type.lower().replace("_", "")
    aliases = {entity_type.lower(), compact, entity_type.lower().replace("_id", "id"), entity_type.lower().replace("_id", "") + "id"}
    return bool(keys & aliases or any(k.endswith("id") and (compact.replace("id", "") in k or k in aliases) for k in keys))


def _flatten_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            keys.add(str(k).lower())
            keys.update(_flatten_keys(v))
    elif isinstance(value, list):
        for item in value:
            keys.update(_flatten_keys(item))
    return keys


def _list_of_dicts(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    return [dict(x) for x in value if isinstance(x, dict)] if isinstance(value, Iterable) and not isinstance(value, (str, bytes, dict)) else []


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        key = item.get("id") or _stable_id(item, "hyp")
        if key in seen:
            continue
        seen.add(str(key))
        out.append(item)
    return sorted(out, key=lambda x: (str(x.get("type")), -float(x.get("confidence", 0)), str(x.get("reason"))))


def _stable_id(value: Any, prefix: str) -> str:
    blob = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return f"{prefix}_{hashlib.sha256(blob.encode()).hexdigest()[:16]}"
