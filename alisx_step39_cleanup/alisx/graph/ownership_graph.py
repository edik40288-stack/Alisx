from __future__ import annotations

"""Ownership graph view over Entity Warehouse 2.0 artifacts.

This is the canonical ownership brain: it groups extracted entities by role,
models role->entity edges, and exposes safe forced-owner probe candidates for
BOLA-style planners.  It never executes probes and never emits final decisions.
"""

from typing import Any, Iterable

from alisx.model.state_capability_graph import build_state_capability_graph

FORCEABLE_OBJECT_TYPES = {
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


def build_ownership_graph(*, entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any]) -> dict[str, Any]:
    entities = _entities_list(entity_warehouse)
    graph = build_state_capability_graph(entity_warehouse=entities)
    groups = _group_entities(entities)
    forced_owner_candidates = find_forced_owner_candidates(entity_warehouse=entities)
    tenant_markers = sorted({m for e in entities for m in (e.get("tenant_markers") or []) if m})
    owner_markers = sorted({m for e in entities for m in (e.get("owner_markers") or []) if m})
    return {
        "ownership_edges": graph.get("ownership_edges", []),
        "attacker_entities": groups["attacker_entities"],
        "victim_entities": groups["victim_entities"],
        "shared_entities": groups["shared_entities"],
        "unknown_entities": groups["unknown_entities"],
        "forced_owner_candidates": forced_owner_candidates,
        "tenant_markers": tenant_markers,
        "owner_markers": owner_markers,
        "metrics": {
            "ownership_edge_count": graph.get("metrics", {}).get("ownership_edge_count", 0),
            "forced_owner_candidate_count": len(forced_owner_candidates),
            "victim_owned_forceable_count": sum(1 for e in groups["victim_entities"] if _force_allowed(e)),
        },
    }


def find_forced_owner_candidates(*, entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any]) -> list[dict[str, Any]]:
    entities = _entities_list(entity_warehouse)
    attackers = [e for e in entities if _owner(e) == "attacker" and _force_allowed(e)]
    victims = [e for e in entities if _owner(e) == "victim" and _force_allowed(e)]
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for attacker in attackers:
        for victim in victims:
            if str(attacker.get("type")) != str(victim.get("type")):
                continue
            key = (str(attacker.get("value")), str(victim.get("value")), str(victim.get("type")))
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "probe_kind": "forced_owner",
                "bug_type": "BOLA" if str(victim.get("type")) not in {"tenant_id", "org_id"} else "tenant isolation",
                "attacker_value": attacker.get("value"),
                "victim_value": victim.get("value"),
                "entity_type": victim.get("type"),
                "attacker_entity": dict(attacker),
                "victim_entity": dict(victim),
                "safe_to_force": True,
                "confidence": min(float(attacker.get("confidence", 0.5)), float(victim.get("confidence", 0.5))),
            })
    return out


def _entities_list(entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(entity_warehouse, dict):
        if isinstance(entity_warehouse.get("groups"), dict) and "entities" not in entity_warehouse:
            groups = entity_warehouse["groups"]
            return [dict(x) for name in ("attacker_entities", "victim_entities", "shared_entities", "unknown_entities") for x in groups.get(name, []) if isinstance(x, dict)]
        return [dict(x) for x in entity_warehouse.get("entities", []) if isinstance(x, dict)]
    return [dict(x) for x in entity_warehouse if isinstance(x, dict)]


def _group_entities(entities: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups = {"attacker_entities": [], "victim_entities": [], "shared_entities": [], "unknown_entities": []}
    by_value_type: dict[tuple[str, str], set[str]] = {}
    for entity in entities:
        by_value_type.setdefault((str(entity.get("value")), str(entity.get("type"))), set()).add(_owner(entity))
    for entity in entities:
        item = dict(entity)
        key = (str(entity.get("value")), str(entity.get("type")))
        owners = by_value_type.get(key, set())
        if {"attacker", "victim"}.issubset(owners):
            groups["shared_entities"].append(item)
        elif _owner(entity) == "attacker":
            groups["attacker_entities"].append(item)
        elif _owner(entity) == "victim":
            groups["victim_entities"].append(item)
        else:
            groups["unknown_entities"].append(item)
    return groups


def _owner(entity: dict[str, Any]) -> str:
    return str(entity.get("owner") or entity.get("owner_role") or "unknown")


def _force_allowed(entity: dict[str, Any]) -> bool:
    if not bool(entity.get("safe_to_force", False)):
        return False
    if str(entity.get("type")) not in FORCEABLE_OBJECT_TYPES:
        return False
    return str(entity.get("type")) not in {"email", "session_id", "api_key_id"}
