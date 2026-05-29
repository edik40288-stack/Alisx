from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .batch_query_tester import GraphQLBatchQueryPlan, plan_batch_queries
from .field_access_matrix import GraphQLFieldAccess, build_field_access_matrix
from .operation_catalog import GraphQLOperationRecord, build_operation_catalog
from .schema_inferer import GraphQLSchemaInference, infer_schema
from .variable_mutator import GraphQLVariableMutationPlan, plan_variable_mutations


@dataclass(slots=True)
class GraphQLEngineResult:
    generated_at: float
    layer: str
    operation_count: int
    schema_type_count: int
    field_access_count: int
    variable_mutation_plan_count: int
    batch_plan_count: int
    operations: list[GraphQLOperationRecord] = field(default_factory=list)
    inferred_schema: list[GraphQLSchemaInference] = field(default_factory=list)
    field_access_matrix: list[GraphQLFieldAccess] = field(default_factory=list)
    variable_mutation_plans: list[GraphQLVariableMutationPlan] = field(default_factory=list)
    batch_query_plans: list[GraphQLBatchQueryPlan] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    mutation_candidates: list[dict[str, Any]] = field(default_factory=list)
    next_best_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "layer": self.layer,
            "operation_count": self.operation_count,
            "schema_type_count": self.schema_type_count,
            "field_access_count": self.field_access_count,
            "variable_mutation_plan_count": self.variable_mutation_plan_count,
            "batch_plan_count": self.batch_plan_count,
            "operations": [x.to_dict() for x in self.operations],
            "inferred_schema": [x.to_dict() for x in self.inferred_schema],
            "field_access_matrix": [x.to_dict() for x in self.field_access_matrix],
            "variable_mutation_plans": [x.to_dict() for x in self.variable_mutation_plans],
            "batch_query_plans": [x.to_dict() for x in self.batch_query_plans],
            "findings": self.findings,
            "mutation_candidates": self.mutation_candidates,
            "next_best_actions": self.next_best_actions,
        }


def run_graphql_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 500) -> GraphQLEngineResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    reports = _load_reports(reports_dir)
    operations = build_operation_catalog(input_dir, reports, top=top)
    inferred = infer_schema(operations)
    access = build_field_access_matrix(operations)
    var_plans = plan_variable_mutations(operations, max_per_operation=8)
    batch_plans = plan_batch_queries(operations, max_plans=min(top, 120))
    findings = _findings(access, operations, batch_plans)
    mutation_candidates = _mutation_candidates(var_plans, batch_plans, operations)
    result = GraphQLEngineResult(
        generated_at=time.time(),
        layer="graphql_engine",
        operation_count=len(operations),
        schema_type_count=len(inferred),
        field_access_count=len(access),
        variable_mutation_plan_count=len(var_plans),
        batch_plan_count=len(batch_plans),
        operations=operations[:top],
        inferred_schema=inferred[:top],
        field_access_matrix=access[:top],
        variable_mutation_plans=var_plans[:top],
        batch_query_plans=batch_plans[:top],
        findings=findings[:top],
        mutation_candidates=mutation_candidates[:top],
        next_best_actions=_next_best_actions(operations, access, var_plans, batch_plans),
    )
    _write(result, reports_dir)
    return result


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    mapping = {
        "identity_lab": "IDENTITY_LAB.json",
        "object_tracker": "OBJECT_TRACKER.json",
        "workflow": "WORKFLOW_STATE_MACHINE.json",
        "recon": "RECON_SURFACE.json",
        "browser_runtime": "BROWSER_RUNTIME.json",
        "graphql_inventory": "GRAPHQL_OPERATION_INVENTORY.json",
    }
    out: dict[str, Any] = {}
    for key, name in mapping.items():
        p = reports_dir / name
        if p.exists():
            try:
                out[key] = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                out[key] = {}
        else:
            out[key] = {}
    return out


def _findings(access: list[GraphQLFieldAccess], operations: list[GraphQLOperationRecord], batch_plans: list[GraphQLBatchQueryPlan]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for row in access:
        if row.risk_hint:
            findings.append({
                "finding_type": row.risk_hint,
                "signal_type": "graphql_field_access",
                "field": row.field,
                "roles_seen": row.roles_seen,
                "operations": row.operations[:20],
                "object_refs": row.object_refs[:20],
                "confidence": row.confidence,
                "replay_required": True,
            })
    for rec in operations:
        if rec.kind == "mutation" and rec.role in {"anonymous", "guest", "attacker"}:
            findings.append({
                "finding_type": "graphql_mutation_available_to_low_trust_role",
                "signal_type": "graphql_operation_access",
                "operation_id": rec.operation_id,
                "operation": rec.name,
                "role": rec.role,
                "confidence": 0.74,
                "replay_required": True,
            })
    for plan in batch_plans:
        if plan.risk_hint == "mixed_batch_write_review":
            findings.append({
                "finding_type": "graphql_mixed_batch_requires_guarded_review",
                "signal_type": "graphql_batching",
                "operations": plan.operations,
                "role": plan.role,
                "confidence": 0.68,
                "replay_required": True,
            })
    return findings


def _mutation_candidates(var_plans: list[GraphQLVariableMutationPlan], batch_plans: list[GraphQLBatchQueryPlan], operations: list[GraphQLOperationRecord]) -> list[dict[str, Any]]:
    op_by_id = {o.operation_id: o for o in operations}
    out: list[dict[str, Any]] = []
    for plan in var_plans:
        op = op_by_id.get(plan.operation_id)
        out.append({
            "mutation_id": plan.plan_id,
            "family": "graphql_variable",
            "operator": plan.operator,
            "mutation_reason": plan.mutation_reason,
            "target": {
                "endpoint": plan.endpoint,
                "method": "POST",
                "role": plan.role,
                "operation_id": plan.operation_id,
                "operation_name": getattr(op, "name", ""),
                "headers": ((getattr(op, "evidence", {}) or {}).get("request_headers") or {}),
                "body": ((getattr(op, "evidence", {}) or {}).get("request_body") or {}),
                "query": ((getattr(op, "evidence", {}) or {}).get("query") or ""),
                "variables": getattr(op, "variables", {}) or {},
            },
            "headers": ((getattr(op, "evidence", {}) or {}).get("request_headers") or {}),
            "body": ((getattr(op, "evidence", {}) or {}).get("request_body") or {}),
            "field_path": plan.variable_path,
            "original_preview": plan.original_preview,
            "mutated_preview": plan.mutated_preview,
            "expected_signal": plan.expected_signal,
            "execution_policy": plan.execution_policy,
            "proof_requirements": plan.proof_requirements,
            "requires_replay_approval": True,
            "safety_profile": "graphql_guarded_plan_only",
        })
    for plan in batch_plans:
        out.append({
            "mutation_id": plan.plan_id,
            "family": "graphql_batch",
            "operator": "batch_operation",
            "mutation_reason": plan.mutation_reason,
            "target": {"endpoint": plan.endpoint, "method": "POST", "role": plan.role, "operation_ids": plan.operations},
            "headers": {},
            "body": {"batch_operations": plan.operations},
            "expected_signal": "graphql_batch_access_delta",
            "execution_policy": plan.execution_policy,
            "proof_requirements": {"required_evidence": ["baseline", "mutation", "observed_difference", "replay_proof"], "minimum_replay_count": 2},
            "requires_replay_approval": True,
            "safety_profile": "graphql_guarded_plan_only",
        })
    return out


def _next_best_actions(operations, access, var_plans, batch_plans) -> list[str]:
    actions = [
        "Feed GRAPHQL_ENGINE.mutation_candidates into Mutation Engine/Guarded Executor as GraphQL-specific guarded experiments.",
        "Use field_access_matrix for role/object boundary review before claiming GraphQL authorization impact.",
    ]
    if not operations:
        actions.append("Capture GraphQL POST bodies or persisted operationName/variables so the engine can infer operations instead of treating /graphql as black box.")
    if not var_plans:
        actions.append("Capture GraphQL variables containing object IDs to enable object ownership mutation plans.")
    if batch_plans:
        actions.append("Run only guarded replay-approved checks for GraphQL batching; never treat batch plans as confirmed findings without proof_v3.")
    return actions[:8]


def _write(result: GraphQLEngineResult, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "GRAPHQL_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "GRAPHQL_ENGINE.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# GraphQL Engine",
        "",
        "Canonical GraphQL layer: operation → variables → fields → role access → object access.",
        "",
        f"- operations: **{data.get('operation_count', 0)}**",
        f"- inferred schema types: **{data.get('schema_type_count', 0)}**",
        f"- field access rows: **{data.get('field_access_count', 0)}**",
        f"- variable mutation plans: **{data.get('variable_mutation_plan_count', 0)}**",
        f"- batch plans: **{data.get('batch_plan_count', 0)}**",
        "",
        "## Findings requiring proof",
    ]
    for f in (data.get("findings") or [])[:80]:
        lines.append(f"- `{f.get('finding_type')}` signal=`{f.get('signal_type')}` confidence={f.get('confidence')} replay_required={f.get('replay_required')}")
    lines += ["", "## Mutation candidates"]
    for c in (data.get("mutation_candidates") or [])[:80]:
        target = c.get("target") or {}
        lines.append(f"- `{c.get('mutation_id')}` family=`{c.get('family')}` op=`{c.get('operator')}` endpoint=`{target.get('endpoint')}` reason={c.get('mutation_reason')}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
