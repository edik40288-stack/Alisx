from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .operation_catalog import GraphQLOperationRecord


@dataclass(slots=True)
class GraphQLBatchQueryPlan:
    plan_id: str
    operations: list[str]
    endpoint: str
    role: str
    risk_hint: str
    mutation_reason: str
    execution_policy: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def plan_batch_queries(records: list[GraphQLOperationRecord], max_plans: int = 80) -> list[GraphQLBatchQueryPlan]:
    by_endpoint_role: dict[tuple[str, str], list[GraphQLOperationRecord]] = {}
    for rec in records:
        by_endpoint_role.setdefault((rec.endpoint, rec.role), []).append(rec)
    plans: list[GraphQLBatchQueryPlan] = []
    for (endpoint, role), ops in sorted(by_endpoint_role.items()):
        read_ops = [o for o in ops if o.kind == "query"]
        write_ops = [o for o in ops if o.kind == "mutation" or "write" in o.risk]
        if len(read_ops) >= 2:
            plans.append(_plan(endpoint, role, read_ops[:3], "query_batching_review", "test GraphQL query batching access boundary"))
        if read_ops and write_ops:
            plans.append(_plan(endpoint, role, [read_ops[0], write_ops[0]], "mixed_batch_write_review", "test GraphQL mixed query/mutation batching boundary"))
        if len(plans) >= max_plans:
            break
    return plans[:max_plans]


def _plan(endpoint: str, role: str, ops: list[GraphQLOperationRecord], risk: str, reason: str) -> GraphQLBatchQueryPlan:
    return GraphQLBatchQueryPlan(
        plan_id="gqlbatch_" + str(abs(hash((endpoint, role, tuple(o.operation_id for o in ops)))) & 0xffffffff),
        operations=[o.operation_id for o in ops],
        endpoint=endpoint,
        role=role,
        risk_hint=risk,
        mutation_reason=reason,
        execution_policy={"mode": "guarded_graphql_batch_experiment", "allowed_methods": ["POST"], "require_scope_approval": True, "require_replay_approval": True, "destructive_allowed": False},
    )
