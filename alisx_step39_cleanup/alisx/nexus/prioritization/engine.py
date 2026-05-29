from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.loader import load_dir

from .budget_allocator import allocate_global_budget, budget_for_decision
from .endpoint_scorer import auth_sensitivity, business_impact, explicit_priority_reasons
from .impact_estimator import historical_success, next_actions_for_score, role_boundary_score
from .object_sensitivity import infer_object_type, score_object_sensitivity
from .prioritization_schema import PriorityBreakdown, PriorityDecision, PriorityTarget, now_result, stable_id, tier
from .rarity_scorer import anomaly_rarity, noise_score, replay_instability


def run_prioritization_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 120):
    """Build the canonical ALISX prioritization layer.

    This engine owns endpoint/surface prioritization. It decides where scarce
    mutation, differential and proof budget should go first. It is planning-only:
    it does not execute requests and it does not replace the existing
    execution_priority_planner, which still orders already-approved proof tasks.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    envs = load_dir(input_dir) if input_dir.exists() else []
    reports = _load_reports(reports_dir)
    targets = _collect_targets(envs, reports)
    all_endpoints = [t.endpoint for t in targets]
    decisions: list[PriorityDecision] = []
    for target in targets:
        br = _score_target(target, all_endpoints)
        score = br.total
        reasons = explicit_priority_reasons(target.endpoint, target.method)
        reasons.extend(_evidence_reasons(target))
        decision = PriorityDecision(
            decision_id="priority:" + stable_id(target.target_id, score, target.source),
            target=target,
            breakdown=br,
            priority_tier=tier(score),
            budget_hint=budget_for_decision(score),
            reasons=_dedupe(reasons)[:12],
            next_actions=next_actions_for_score(score, target.endpoint),
        )
        decisions.append(decision)

    decisions.sort(key=lambda d: (d.breakdown.total, len(d.reasons)), reverse=True)
    decisions = decisions[: max(1, top)]
    result = now_result(decisions, allocate_global_budget(decisions, max_targets=top), _next_best_actions(decisions))
    _write(result, reports_dir)
    return result


def _score_target(target: PriorityTarget, all_endpoints: list[str]) -> PriorityBreakdown:
    ev = target.evidence or {}
    return PriorityBreakdown(
        auth_sensitivity=auth_sensitivity(target.endpoint, target.method, ev),
        object_sensitivity=score_object_sensitivity(target.endpoint, target.object_type, ev),
        role_boundary_score=role_boundary_score(target.endpoint, target.trust_boundary, target.role, ev),
        anomaly_rarity=anomaly_rarity(target.endpoint, all_endpoints, target.related_findings, target.related_runtime_signals),
        business_impact=business_impact(target.endpoint, target.method),
        historical_success=historical_success(target.endpoint, target.related_findings, target.related_mutations, ev),
        noise_score=noise_score(target.endpoint, ev),
        replay_instability=replay_instability(ev),
    )


def _collect_targets(envs: list[Any], reports: dict[str, Any]) -> list[PriorityTarget]:
    by_key: dict[str, PriorityTarget] = {}

    def upsert(endpoint: str, method: str = "GET", source: str = "unknown", *, evidence: dict[str, Any] | None = None, role: str | None = None, trust_boundary: str | None = None, object_type: str | None = None, finding: str | None = None, mutation: str | None = None, runtime_signal: str | None = None) -> None:
        endpoint = str(endpoint or "").strip()
        if not endpoint:
            return
        method = str(method or "GET").upper()
        key = f"{method} {endpoint}"
        prev = by_key.get(key)
        evidence = evidence or {}
        if prev:
            merged = dict(prev.evidence)
            merged.update({k: v for k, v in evidence.items() if v not in (None, "", [], {})})
            by_key[key] = PriorityTarget(
                target_id=prev.target_id,
                endpoint=prev.endpoint,
                method=prev.method,
                source=prev.source if prev.source == source else f"{prev.source},{source}",
                object_type=prev.object_type or object_type or infer_object_type(endpoint, merged),
                role=prev.role or role,
                trust_boundary=prev.trust_boundary or trust_boundary,
                related_findings=_dedupe(prev.related_findings + ([finding] if finding else [])),
                related_mutations=_dedupe(prev.related_mutations + ([mutation] if mutation else [])),
                related_runtime_signals=_dedupe(prev.related_runtime_signals + ([runtime_signal] if runtime_signal else [])),
                evidence=merged,
            )
            return
        by_key[key] = PriorityTarget(
            target_id="target:" + stable_id(key),
            endpoint=endpoint,
            method=method,
            source=source,
            object_type=object_type or infer_object_type(endpoint, evidence),
            role=role,
            trust_boundary=trust_boundary,
            related_findings=[finding] if finding else [],
            related_mutations=[mutation] if mutation else [],
            related_runtime_signals=[runtime_signal] if runtime_signal else [],
            evidence=evidence,
        )

    for env in envs:
        url = str(getattr(env, "url", "") or "")
        method = str(getattr(env, "method", "GET") or "GET").upper()
        endpoint = normalize_endpoint(url) if url else ""
        role = str(getattr(getattr(env, "role", ""), "value", getattr(env, "role", "")) or "")
        headers = getattr(env, "headers", {}) or {}
        upsert(endpoint, method, "capture", evidence={"url": url, "headers": headers, "method": method}, role=role)

    graph = reports.get("threat_graph") or {}
    node_by_id = {n.get("node_id"): n for n in graph.get("nodes", []) if isinstance(n, dict)}
    boundary_by_endpoint: dict[str, str] = {}
    for edge in graph.get("edges", []) or []:
        if not isinstance(edge, dict):
            continue
        src = node_by_id.get(edge.get("source_id")) or {}
        dst = node_by_id.get(edge.get("target_id")) or {}
        labels = [src.get("label"), dst.get("label")]
        kinds = [src.get("kind"), dst.get("kind")]
        if "Endpoint" in kinds and "TrustBoundary" in kinds:
            ep = src.get("label") if src.get("kind") == "Endpoint" else dst.get("label")
            b = src.get("label") if src.get("kind") == "TrustBoundary" else dst.get("label")
            if ep and b:
                boundary_by_endpoint[str(ep)] = str(b)
    for node in graph.get("nodes", []) or []:
        if not isinstance(node, dict) or node.get("kind") != "Endpoint":
            continue
        label = str(node.get("label") or "")
        method, endpoint = _split_method_endpoint(label)
        upsert(endpoint, method, "threat_graph", evidence=node.get("properties") or {}, trust_boundary=boundary_by_endpoint.get(label) or boundary_by_endpoint.get(endpoint))
    for path in graph.get("risk_paths", []) or []:
        if not isinstance(path, dict):
            continue
        endpoint = path.get("source") or path.get("endpoint") or ""
        method, endpoint = _split_method_endpoint(str(endpoint))
        upsert(endpoint, method, "threat_graph_risk_path", evidence=path, trust_boundary=str(path.get("boundary") or ""), finding=str(path.get("risk") or "graph_risk"))

    mutation = reports.get("mutation") or {}
    for cand in mutation.get("candidates", []) or []:
        if not isinstance(cand, dict):
            continue
        req = cand.get("mutated_request") or {}
        target = cand.get("target") or {}
        endpoint = req.get("url") or target.get("endpoint") or cand.get("endpoint")
        method = req.get("method") or target.get("method") or "GET"
        upsert(endpoint, method, "mutation_engine", evidence=cand, mutation=str(cand.get("mutation_id") or cand.get("operator") or "mutation"))

    diff = reports.get("differential") or {}
    for finding in diff.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        label = finding.get("baseline_endpoint") or finding.get("mutated_endpoint") or finding.get("endpoint")
        method, endpoint = _split_method_endpoint(str(label or ""))
        upsert(endpoint, method, "differential_engine", evidence=finding, finding=str(finding.get("signal_type") or "differential"))

    workflow = reports.get("workflow") or {}
    for tr in (workflow.get("transitions") or workflow.get("workflow_transitions") or []):
        if not isinstance(tr, dict):
            continue
        endpoint = tr.get("endpoint") or tr.get("url") or tr.get("action")
        method = tr.get("method") or "POST"
        upsert(endpoint, method, "workflow_state_machine", evidence=tr, role=tr.get("role"), trust_boundary=tr.get("boundary") or tr.get("required_state"))
    for finding in workflow.get("broken_transition_findings", []) or []:
        if not isinstance(finding, dict):
            continue
        endpoint = finding.get("endpoint") or finding.get("action") or finding.get("transition")
        upsert(endpoint, finding.get("method") or "POST", "workflow_broken_transition", evidence=finding, finding=str(finding.get("type") or "broken_transition"))

    object_tracker = reports.get("object_tracker") or {}
    for row in object_tracker.get("visibility_matrix", []) or []:
        if not isinstance(row, dict):
            continue
        for endpoint_label in row.get("endpoints") or []:
            method, endpoint = _split_method_endpoint(str(endpoint_label))
            upsert(endpoint, method, "object_tracker_visibility", evidence=row, trust_boundary=row.get("risk_hint") or row.get("visibility"), object_type=row.get("object_type"), finding=row.get("risk_hint") or None)
    for obj in object_tracker.get("objects", []) or []:
        if not isinstance(obj, dict):
            continue
        for endpoint_label in obj.get("endpoints") or []:
            method, endpoint = _split_method_endpoint(str(endpoint_label))
            upsert(endpoint, method, "object_tracker", evidence=obj, role=obj.get("owner_role"), trust_boundary=obj.get("visibility"), object_type=obj.get("object_type"))

    recon = reports.get("recon") or {}
    for asset in recon.get("assets", []) or []:
        if not isinstance(asset, dict):
            continue
        endpoint = asset.get("endpoint") or "/"
        method = asset.get("method") or "GET"
        ev = dict(asset)
        ev["surface_tags"] = asset.get("tags") or []
        upsert(endpoint, method, "recon_surface_mapping", evidence=ev, trust_boundary=",".join(asset.get("tags") or []), object_type=asset.get("service"))

    graphql = reports.get("graphql_engine") or {}
    for op in graphql.get("operations", []) or []:
        if not isinstance(op, dict):
            continue
        upsert(op.get("endpoint") or "/graphql", "POST", "graphql_engine", evidence=op, role=op.get("role"), object_type="graphql_operation", trust_boundary=op.get("risk"), finding=None)
    for finding in graphql.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        endpoint = "/graphql"
        for op_id in finding.get("operations") or []:
            for op in graphql.get("operations", []) or []:
                if isinstance(op, dict) and op.get("operation_id") == op_id:
                    endpoint = op.get("endpoint") or endpoint
                    break
        upsert(endpoint, "POST", "graphql_engine_finding", evidence=finding, object_type="graphql_field", trust_boundary=str(finding.get("finding_type") or "graphql"), finding=str(finding.get("finding_type") or "graphql_finding"))
    for cand in graphql.get("mutation_candidates", []) or []:
        if not isinstance(cand, dict):
            continue
        target = cand.get("target") or {}
        upsert(target.get("endpoint") or "/graphql", "POST", "graphql_engine_mutation", evidence=cand, object_type="graphql_operation", mutation=str(cand.get("mutation_id") or cand.get("operator") or "graphql_mutation"))

    websocket = reports.get("websocket_engine") or {}
    for schema in websocket.get("message_schemas", []) or []:
        if not isinstance(schema, dict):
            continue
        upsert(schema.get("endpoint") or "", "WEBSOCKET", "websocket_engine", evidence=schema, role=schema.get("role"), object_type="websocket_message", trust_boundary=schema.get("state_hint"), runtime_signal=str(schema.get("message_type") or "websocket_message"))
    for finding in websocket.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        upsert(finding.get("endpoint") or "", "WEBSOCKET", "websocket_engine_finding", evidence=finding, object_type="websocket", trust_boundary=str(finding.get("finding_type") or "websocket"), finding=str(finding.get("finding_type") or "websocket_finding"))
    for cand in websocket.get("mutation_candidates", []) or []:
        if not isinstance(cand, dict):
            continue
        target = cand.get("target") or {}
        upsert(target.get("endpoint") or "", "WEBSOCKET", "websocket_engine_mutation", evidence=cand, object_type="websocket", mutation=str(cand.get("mutation_id") or cand.get("operator") or "websocket_mutation"))

    runtime = reports.get("browser_runtime") or {}
    for group in ("hidden_endpoints", "websocket_workflows", "frontend_routes", "frontend_auth_checks", "service_worker_signals", "source_map_signals"):
        for sig in runtime.get(group, []) or []:
            if not isinstance(sig, dict):
                continue
            endpoint = sig.get("related_endpoint") or (sig.get("evidence") or {}).get("url") or sig.get("summary")
            upsert(endpoint, "GET", "browser_runtime", evidence=sig, runtime_signal=str(sig.get("signal_type") or group))

    _apply_memory_feedback_to_targets(by_key, reports.get("memory_feedback") or reports.get("memory_v3") or {})
    return list(by_key.values())


def _feedback_directives(feedback: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(feedback, dict):
        return []
    if feedback.get("adaptive_budget"):
        return list((feedback.get("adaptive_budget") or {}).get("directives") or [])
    if feedback.get("feedback_loop"):
        return list(((feedback.get("feedback_loop") or {}).get("adaptive_budget") or {}).get("directives") or [])
    return list(feedback.get("directives") or [])


def _memory_aliases(method: str, endpoint: str) -> set[str]:
    method = str(method or "GET").upper()
    endpoint = str(endpoint or "").strip()
    aliases = {f"{method} {endpoint}"} if endpoint else set()
    try:
        from urllib.parse import urlparse
        p = urlparse(endpoint)
        if p.netloc:
            aliases.add(f"{method} {p.netloc}{p.path or '/'}")
            aliases.add(f"{method} {p.path or '/'}")
    except Exception:
        pass
    out = set()
    for alias in aliases:
        out.add(alias)
        out.add(re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}", "/{uuid}", alias))
        out.add(re.sub(r"/\d{4,}", "/{num}", alias))
    return {a for a in out if a.strip()}


def _apply_memory_feedback_to_targets(by_key: dict[str, PriorityTarget], feedback: dict[str, Any]) -> None:
    directives = _feedback_directives(feedback)
    if not directives:
        return
    by_endpoint_key = {str(d.get("endpoint_key")): d for d in directives if isinstance(d, dict) and d.get("endpoint_key")}
    for key, target in list(by_key.items()):
        matched = None
        for alias in _memory_aliases(target.method, target.endpoint):
            if alias in by_endpoint_key:
                matched = by_endpoint_key[alias]
                break
        if not matched:
            continue
        evidence = dict(target.evidence or {})
        evidence["memory_feedback"] = matched
        source = target.source if "memory_feedback" in target.source else f"{target.source},memory_feedback"
        by_key[key] = PriorityTarget(
            target_id=target.target_id, endpoint=target.endpoint, method=target.method, source=source, object_type=target.object_type,
            role=target.role, trust_boundary=target.trust_boundary, related_findings=target.related_findings,
            related_mutations=target.related_mutations, related_runtime_signals=target.related_runtime_signals, evidence=evidence,
        )


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    mapping = {
        "threat_graph": "THREAT_GRAPH.json",
        "mutation": "MUTATION_ENGINE.json",
        "differential": "DIFFERENTIAL_ENGINE.json",
        "workflow": "WORKFLOW_STATE_MACHINE.json",
        "object_tracker": "OBJECT_TRACKER.json",
        "browser_runtime": "BROWSER_RUNTIME.json",
        "graphql_engine": "GRAPHQL_ENGINE.json",
        "websocket_engine": "WEBSOCKET_ENGINE.json",
        "recon": "RECON_SURFACE.json",
        "proof": "PROOF_CORE_V3.json",
        "memory": "STRATEGIC_MEMORY.json",
        "memory_v3": "MEMORY_V3.json",
        "memory_feedback": "MEMORY_FEEDBACK.json",
        "noise": "NOISE_CONTROL.json",
    }
    out: dict[str, Any] = {}
    for key, name in mapping.items():
        path = reports_dir / name
        try:
            out[key] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        except Exception:
            out[key] = {}
    return out


def _split_method_endpoint(label: str) -> tuple[str, str]:
    parts = str(label or "").strip().split(" ", 1)
    if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
        return parts[0].upper(), parts[1]
    return "GET", str(label or "")


def _evidence_reasons(target: PriorityTarget) -> list[str]:
    reasons = []
    if target.trust_boundary:
        reasons.append(f"trust boundary: {target.trust_boundary}")
    if target.object_type:
        reasons.append(f"sensitive object: {target.object_type}")
    if target.related_findings:
        reasons.append(f"related findings: {len(target.related_findings)}")
    if target.related_mutations:
        reasons.append(f"related mutation plans: {len(target.related_mutations)}")
    if target.related_runtime_signals:
        reasons.append(f"runtime signals: {len(target.related_runtime_signals)}")
    feedback = (target.evidence or {}).get("memory_feedback") or {}
    if feedback:
        reasons.append(f"memory feedback: priority_delta={feedback.get('priority_delta')} budget×{feedback.get('mutation_budget_multiplier')} replay={feedback.get('replay_count')}")
    return reasons


def _next_best_actions(decisions: list[PriorityDecision]) -> list[str]:
    if not decisions:
        return ["Run capture plus Threat Graph, Differential, Workflow, Mutation and Browser Runtime before prioritization."]
    p0 = [d for d in decisions if d.priority_tier == "p0_hit_first"]
    p1 = [d for d in decisions if d.priority_tier == "p1_high_value"]
    return [
        f"Spend first budget on {len(p0)} P0 targets and then {len(p1)} P1 targets.",
        "Feed PRIORITIZATION_ENGINE.json into Mutation Engine budget selection and Proof Core replay queues.",
        "Consume MEMORY_FEEDBACK directives as the single learning-loop source for historical success, noise and replay hints.",
        "Do not duplicate endpoint scoring in hunters; consume this report as the single target-ranking source.",
    ]


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item)
        if s and s not in seen:
            seen.add(s); out.append(s)
    return out


def _write(result, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "PRIORITIZATION_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "PRIORITIZATION_ENGINE.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Prioritization Engine",
        "",
        "Canonical target-priority layer. It decides where mutation, differential and proof budget should go first; it does not execute requests.",
        "",
        f"- targets: **{data.get('target_count', 0)}**",
        f"- decisions: **{data.get('decision_count', 0)}**",
        f"- high priority: **{data.get('high_priority_count', 0)}**",
        "",
        "## Formula",
        f"`{data.get('formula')}`",
        "",
        "## Budget",
        f"```json\n{json.dumps(data.get('budget') or {}, indent=2, ensure_ascii=False)}\n```",
        "",
        "## Top decisions",
    ]
    for d in (data.get("decisions") or [])[:50]:
        target = d.get("target") or {}
        score = (d.get("breakdown") or {}).get("total")
        lines += [
            f"### {d.get('priority_tier')} — {score}",
            f"- `{target.get('method')}` `{target.get('endpoint')}`",
            f"- source: `{target.get('source')}`",
            f"- budget: `{(d.get('budget_hint') or {}).get('tier')}` mutation={(d.get('budget_hint') or {}).get('mutation_budget')}`",
        ]
        for r in d.get("reasons") or []:
            lines.append(f"  - {r}")
    lines += ["", "## Next best actions"]
    for action in data.get("next_best_actions") or []:
        lines.append(f"- {action}")
    return "\n".join(lines) + "\n"
