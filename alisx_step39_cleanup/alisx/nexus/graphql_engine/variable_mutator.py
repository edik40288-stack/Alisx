from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from typing import Any

from .operation_catalog import GraphQLOperationRecord


@dataclass(slots=True)
class GraphQLVariableMutationPlan:
    plan_id: str
    operation_id: str
    endpoint: str
    role: str
    variable_path: str
    operator: str
    mutation_reason: str
    original_preview: str = ""
    mutated_preview: str = ""
    expected_signal: str = "graphql_field_or_object_access_delta"
    execution_policy: dict[str, Any] = field(default_factory=dict)
    proof_requirements: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def plan_variable_mutations(records: list[GraphQLOperationRecord], max_per_operation: int = 8) -> list[GraphQLVariableMutationPlan]:
    plans: list[GraphQLVariableMutationPlan] = []
    by_role_objects: dict[str, set[str]] = {}
    for rec in records:
        by_role_objects.setdefault(rec.role, set()).update(rec.object_refs)
    all_other_objects = lambda role: sorted(set().union(*(v for k, v in by_role_objects.items() if k != role)))[:20]
    for rec in records:
        count = 0
        for path, value in _walk_scalars(rec.variables):
            if count >= max_per_operation:
                break
            lower_path = path.lower()
            if any(x in lower_path for x in ("id", "user", "owner", "tenant", "workspace", "member", "invoice", "file", "token")):
                replacement = _choose_replacement(value, all_other_objects(rec.role))
                plans.append(GraphQLVariableMutationPlan(
                    plan_id=f"gqlmut_{rec.operation_id}_{abs(hash((path, str(value)))) & 0xffffffff:x}",
                    operation_id=rec.operation_id,
                    endpoint=rec.endpoint,
                    role=rec.role,
                    variable_path=path,
                    operator="object_ref_swap",
                    mutation_reason="test GraphQL object ownership boundary",
                    original_preview=_preview(value),
                    mutated_preview=_preview(replacement),
                    execution_policy=_policy_for(rec),
                    proof_requirements=_proof_requirements(),
                ))
                count += 1
            elif isinstance(value, bool):
                plans.append(GraphQLVariableMutationPlan(
                    plan_id=f"gqlmut_{rec.operation_id}_{abs(hash((path, 'bool_string'))) & 0xffffffff:x}",
                    operation_id=rec.operation_id,
                    endpoint=rec.endpoint,
                    role=rec.role,
                    variable_path=path,
                    operator="boolean_string_confusion",
                    mutation_reason="test GraphQL variable type confusion",
                    original_preview=_preview(value),
                    mutated_preview=_preview(str(value).lower()),
                    execution_policy=_policy_for(rec),
                    proof_requirements=_proof_requirements(),
                ))
                count += 1
    return plans


def _walk_scalars(value: Any, path: str = "variables"):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_scalars(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk_scalars(v, f"{path}[{i}]")
    else:
        yield path, value


def _choose_replacement(value: Any, other_objects: list[str]) -> Any:
    if other_objects:
        return other_objects[0]
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return [value]
    if value is None:
        return {"_alisx_null_probe": True}
    return value


def _policy_for(rec: GraphQLOperationRecord) -> dict[str, Any]:
    return {
        "mode": "guarded_graphql_experiment",
        "allowed_methods": ["POST"],
        "allow_state_changing": rec.kind == "mutation",
        "require_scope_approval": True,
        "require_replay_approval": True,
        "require_state_snapshot": True,
        "require_cross_account": True,
        "destructive_allowed": False,
    }


def _proof_requirements() -> dict[str, Any]:
    return {
        "required_evidence": ["baseline", "mutation", "observed_difference", "state_impact", "replay_proof", "cross_account_confirmation"],
        "minimum_replay_count": 2,
        "cross_account_required": True,
    }


def _preview(value: Any, limit: int = 120) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"
