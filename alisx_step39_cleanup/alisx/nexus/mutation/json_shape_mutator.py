from __future__ import annotations

from copy import deepcopy
from typing import Any

from .mutation_plan import MutationCandidate, MutationTarget, preview, stable_mutation_id

ADMIN_FIELDS = ["role", "is_admin", "admin", "owner", "permissions", "scopes", "tenant_id", "account_id", "workspace_id"]


def generate_json_shape_mutations(target: MutationTarget, body: Any, headers: dict[str, str] | None = None) -> list[MutationCandidate]:
    if not isinstance(body, dict):
        return []
    headers = headers or {}
    out: list[MutationCandidate] = []
    # Extra role/admin fields: mass-assignment/client-trust boundary planning.
    for field in ADMIN_FIELDS:
        if field not in body:
            mutated = deepcopy(body)
            mutated[field] = _field_probe_value(field)
            out.append(_candidate(target, "extra_privilege_field", "test role transition", field, None, mutated[field], mutated, headers, 82))
    # Nested object injection: catches strict/loose schema splits.
    for field in list(body.keys())[:20]:
        mutated = deepcopy(body)
        mutated[field] = {"value": body[field], "alisx_nested_probe": True}
        out.append(_candidate(target, "nested_object_injection", "test parser confusion", field, body[field], mutated[field], mutated, headers, 62))
    # Missing required-looking fields: step/state validation boundaries.
    for field in list(body.keys())[:20]:
        if _looks_required(field):
            mutated = deepcopy(body)
            original = mutated.pop(field, None)
            out.append(_candidate(target, "missing_required_field", "test validation boundary", field, original, "<removed>", mutated, headers, 66))
    # Duplicate key cannot be represented by dict; keep raw template instruction for guarded executor.
    for field in list(body.keys())[:12]:
        if _interesting_duplicate(field):
            mutated = deepcopy(body)
            out.append(MutationCandidate(
                mutation_id=stable_mutation_id(target, "structure", "duplicate_key_template", field, "test parser confusion"),
                family="structure",
                operator="duplicate_key_template",
                mutation_reason="test parser confusion",
                target=target,
                field_path=field,
                original_preview=preview(body.get(field)),
                mutated_preview="raw-json duplicate-key template required",
                mutated_request={
                    "method": target.method,
                    "url": target.endpoint,
                    "headers": {**headers, "Content-Type": "application/json"},
                    "body": mutated,
                    "raw_body_template": {"duplicate_key": field, "first": body.get(field), "second": "ALISX_DUPLICATE_KEY_PROBE"},
                },
                expected_signal="parser/backend discrepancy or validation delta",
                priority=76,
                evidence={"source": "json_shape_mutator", "note": "plan-only because duplicate keys require raw JSON serialization"},
            ))
    return out


def _field_probe_value(field: str) -> Any:
    f = field.lower()
    if f in {"role", "permissions", "scopes"}:
        return "ALISX_PRIVILEGE_BOUNDARY_PROBE"
    if f.startswith("is_") or f in {"admin", "owner"}:
        return True
    return "ALISX_FOREIGN_OBJECT_REF"


def _looks_required(field: str) -> bool:
    f = field.lower()
    return f in {"email", "user_id", "account_id", "workspace_id", "project_id", "name", "id", "token", "invite", "role"} or f.endswith("_id")


def _interesting_duplicate(field: str) -> bool:
    f = field.lower()
    return _looks_required(f) or f in {"role", "admin", "owner", "price", "amount", "status"}


def _candidate(target: MutationTarget, operator: str, reason: str, field_path: str, original: Any, mutated_value: Any, body: Any, headers: dict[str, str], priority: int) -> MutationCandidate:
    return MutationCandidate(
        mutation_id=stable_mutation_id(target, "structure", operator, field_path, reason),
        family="structure",
        operator=operator,
        mutation_reason=reason,
        target=target,
        field_path=field_path,
        original_preview=preview(original),
        mutated_preview=preview(mutated_value),
        mutated_request={"method": target.method, "url": target.endpoint, "headers": headers, "body": body},
        expected_signal="Differential Engine should compare validation/status/body/side-effect deltas",
        priority=priority,
        evidence={"source": "json_shape_mutator"},
    )
