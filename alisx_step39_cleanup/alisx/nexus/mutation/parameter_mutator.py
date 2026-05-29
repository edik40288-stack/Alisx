from __future__ import annotations

from copy import deepcopy
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .mutation_plan import MutationCandidate, MutationTarget, preview, stable_mutation_id

SENSITIVE_NAMES = {"id", "user_id", "account_id", "workspace_id", "project_id", "org_id", "tenant_id", "role", "owner", "admin", "email", "invite", "token"}


def generate_parameter_mutations(target: MutationTarget, body: Any, headers: dict[str, str] | None = None) -> list[MutationCandidate]:
    out: list[MutationCandidate] = []
    headers = headers or {}
    for path, value in _walk_scalars(body):
        lname = path.lower().split(".")[-1]
        interesting = lname in SENSITIVE_NAMES or lname.endswith("_id") or "id" == lname[-2:]
        if not interesting and len(out) > 20:
            continue
        for operator, mutated_value, reason, priority in _value_mutations(path, value, interesting):
            mutated = deepcopy(body)
            _set_path(mutated, path.split("."), mutated_value)
            out.append(_candidate(target, "parameter", operator, reason, path, value, mutated_value, body=mutated, headers=headers, priority=priority))
    out.extend(_query_parameter_mutations(target, headers))
    return out


def _value_mutations(path: str, value: Any, interesting: bool):
    lname = path.lower()
    base_priority = 72 if interesting else 42
    if isinstance(value, bool):
        yield "bool_to_string", "true" if value else "false", "test parser confusion", base_priority
        yield "bool_to_object", {"value": value}, "test type boundary", base_priority - 8
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield "number_to_string", str(value), "test type boundary", base_priority
        yield "number_to_array", [value], "test parser confusion", base_priority - 4
    elif value is None:
        yield "null_to_object", {"alisx_null_probe": True}, "test validation boundary", base_priority
    elif isinstance(value, str):
        if "id" in lname or lname in {"role", "owner", "admin"}:
            yield "string_to_foreign_marker", "ALISX_FOREIGN_OBJECT_REF", "test ownership boundary", base_priority + 14
        yield "string_to_array", [value], "test parser confusion", base_priority - 2
        yield "string_to_object", {"value": value}, "test type boundary", base_priority - 6


def _query_parameter_mutations(target: MutationTarget, headers: dict[str, str]) -> list[MutationCandidate]:
    parts = urlsplit(target.endpoint)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out: list[MutationCandidate] = []
    for key, value in pairs[:20]:
        lname = key.lower()
        if lname in SENSITIVE_NAMES or lname.endswith("_id") or "id" in lname:
            mutated_pairs = pairs + [(key, "ALISX_FOREIGN_OBJECT_REF")]
            mutated_endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated_pairs), parts.fragment))
            mutated_request = {"method": target.method, "url": mutated_endpoint, "headers": headers, "body": None}
            reason = "test ownership boundary"
            out.append(MutationCandidate(
                mutation_id=stable_mutation_id(target, "parameter", "duplicate_query_foreign_ref", key, reason),
                family="parameter",
                operator="duplicate_query_foreign_ref",
                mutation_reason=reason,
                target=target,
                field_path=f"query.{key}",
                original_preview=value,
                mutated_preview="duplicate + ALISX_FOREIGN_OBJECT_REF",
                mutated_request=mutated_request,
                expected_signal="status/body/object visibility differential",
                priority=86,
                evidence={"query_key": key},
            ))
    return out


def _candidate(target: MutationTarget, family: str, operator: str, reason: str, field_path: str, original: Any, mutated_value: Any, *, body: Any, headers: dict[str, str], priority: int) -> MutationCandidate:
    return MutationCandidate(
        mutation_id=stable_mutation_id(target, family, operator, field_path, reason),
        family=family,
        operator=operator,
        mutation_reason=reason,
        target=target,
        field_path=field_path,
        original_preview=preview(original),
        mutated_preview=preview(mutated_value),
        mutated_request={"method": target.method, "url": target.endpoint, "headers": headers, "body": body},
        expected_signal="Differential Engine should compare body/status/header/side-effect deltas",
        priority=priority,
        evidence={"source": "parameter_mutator"},
    )


def _walk_scalars(value: Any, prefix: str = ""):
    if isinstance(value, dict):
        for k, v in value.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            yield from _walk_scalars(v, path)
    elif isinstance(value, list):
        for i, v in enumerate(value[:8]):
            path = f"{prefix}.{i}" if prefix else str(i)
            yield from _walk_scalars(v, path)
    else:
        if prefix:
            yield prefix, value


def _set_path(root: Any, parts: list[str], value: Any) -> None:
    cur = root
    for part in parts[:-1]:
        if isinstance(cur, list):
            cur = cur[int(part)]
        else:
            cur = cur[part]
    last = parts[-1]
    if isinstance(cur, list):
        cur[int(last)] = value
    else:
        cur[last] = value
