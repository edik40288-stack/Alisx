from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any
from alisx.nexus.env_policy import lab_max_power_enabled

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope
from .concurrency_runner import compile_concurrency_plans
from .header_mutator import generate_header_mutations
from .json_shape_mutator import generate_json_shape_mutations
from .knowledge_base import ATTACK_CARDS, generate_knowledge_base_mutations
from .mutation_budget import apply_budget, family_counts
from .mutation_plan import MutationBudget, MutationCandidate, MutationEngineResult, MutationTarget, empty_result, enrich_candidate_contract
from .parameter_mutator import generate_parameter_mutations
from .sequence_mutator import generate_sequence_mutations
from .timing_mutator import generate_timing_mutations


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _lab_max_power() -> bool:
    return lab_max_power_enabled()


def run_mutation_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 250) -> MutationEngineResult:
    """Build canonical mutation plans from captured evidence and workflow context.

    The engine is plan-only. It creates reasoned mutation candidates and bounded
    concurrency instructions; it never sends network traffic. This keeps execution
    centralized in guarded replay/proof layers and avoids duplicate executor logic.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    useful_envs = [env for env in envs if _is_mutation_useful_env(env)]
    if not useful_envs:
        result = empty_result(len(envs))
        _write(result, reports_dir, [])
        return result

    workflow = _load_workflow_report(reports_dir)
    identity = _load_identity_report(reports_dir)
    object_tracker = _load_object_tracker_report(reports_dir)
    graphql = _load_graphql_engine_report(reports_dir)
    websocket = _load_websocket_engine_report(reports_dir)
    memory_feedback = _load_memory_feedback_report(reports_dir)
    targets = _build_targets(useful_envs, workflow, identity, object_tracker)
    budget = MutationBudget(max_candidates=max(1, min(top, 1000)))
    # Full useful coverage contract: `top` may control ordering/active windows
    # downstream, but the mutation layer must not drop useful captured requests.
    # Every non-static/non-noise request that can produce a candidate must keep
    # at least one candidate in MUTATION_ENGINE.json.
    budget.max_candidates = max(int(budget.max_candidates or 0), len(useful_envs))
    if _lab_max_power():
        budget.dry_run_only = False

    candidates: list[MutationCandidate] = []
    for env in useful_envs:
        target = targets.get(env.stable_id) or _target_from_env(env, workflow.get("action_by_request", {}).get(env.stable_id), identity.get("profile_by_request", {}).get(env.stable_id))
        if budget.allow_parameter:
            candidates.extend(generate_parameter_mutations(target, env.body, env.headers))
        if budget.allow_structure:
            candidates.extend(generate_json_shape_mutations(target, env.body, env.headers))
        if budget.allow_header:
            candidates.extend(generate_header_mutations(target, env.headers))
    target_list = list(targets.values())
    if budget.allow_sequence:
        candidates.extend(generate_sequence_mutations(target_list))
    if budget.allow_timing:
        candidates.extend(generate_timing_mutations(target_list))
    candidates.extend(_graphql_candidates(graphql))
    candidates.extend(_websocket_candidates(websocket))
    candidates.extend(generate_knowledge_base_mutations(target_list, workflow=workflow, identity=identity, object_tracker=object_tracker, graphql=graphql))

    candidates = [enrich_candidate_contract(c) for c in candidates]
    candidates = _apply_memory_feedback(candidates, memory_feedback)
    candidates = _dedupe(candidates)
    all_candidates = list(candidates)
    candidates = apply_budget(candidates, budget)
    candidates = _ensure_useful_request_coverage(candidates, all_candidates, target_list)
    result = MutationEngineResult(
        generated_at=time.time(),
        request_count=len(envs),
        candidate_count=len(candidates),
        targets=target_list,
        candidates=candidates,
        budget=budget,
        family_counts=family_counts(candidates),
        next_best_actions=_next_best_actions(candidates),
    )
    _write(result, reports_dir, compile_concurrency_plans(candidates))
    return result



def _is_mutation_useful_env(env: RequestEnvelope) -> bool:
    """Return True for requests worth mutation planning.

    Static assets, icons and telemetry-like noise should not receive mutation
    coverage, but API/business/UI-action requests must not be dropped merely
    because they are outside a small top-N window.
    """
    url = str(env.url or "").lower()
    method = str(env.method or "GET").upper()
    static_ext = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map")
    if any(url.split("?")[0].endswith(ext) for ext in static_ext):
        return False
    if any(noise in url for noise in ("/favicon", "/static/", "/assets/", "/health", "/metrics")):
        return False
    if method not in {"GET", "HEAD", "OPTIONS"}:
        return True
    if env.body not in (None, "", {}, []):
        return True
    return any(marker in url for marker in (
        "/api/", "/graphql", "/admin", "/settings", "/team", "/invites",
        "/api-tokens", "/shadow", "/billing", "/projects", "/payouts",
        "/uploads", "/approvals", "/realtime", "/exports",
    ))


def _ensure_useful_request_coverage(
    selected: list[MutationCandidate],
    all_candidates: list[MutationCandidate],
    targets: list[MutationTarget],
) -> list[MutationCandidate]:
    """Keep at least one candidate per useful request when a candidate exists."""
    out = list(selected)
    seen_mutations = {c.mutation_id for c in out}
    covered_requests = {c.target.request_id for c in out}
    target_ids = [t.request_id for t in targets]
    by_request: dict[str, list[MutationCandidate]] = {}
    for c in sorted(all_candidates, key=lambda x: (x.priority, x.family, x.operator), reverse=True):
        by_request.setdefault(c.target.request_id, []).append(c)
    for request_id in target_ids:
        if request_id in covered_requests:
            continue
        for candidate in by_request.get(request_id, []):
            if candidate.mutation_id in seen_mutations:
                continue
            out.append(candidate)
            seen_mutations.add(candidate.mutation_id)
            covered_requests.add(request_id)
            break
    return out

def _load_workflow_report(reports_dir: Path) -> dict[str, Any]:
    path = reports_dir / "WORKFLOW_STATE_MACHINE.json"
    data: dict[str, Any] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    actions = data.get("actions") or []
    data["action_by_request"] = {a.get("request_id"): a for a in actions if a.get("request_id")}
    return data


def _load_object_tracker_report(reports_dir: Path) -> dict[str, Any]:
    path = reports_dir / "OBJECT_TRACKER.json"
    data: dict[str, Any] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    by_request: dict[str, list[str]] = {}
    for obj in data.get("objects") or []:
        if not isinstance(obj, dict):
            continue
        key = f"{obj.get('object_type') or 'object'}:{obj.get('object_id') or ''}"
        if key.endswith(":"):
            continue
        for rid in obj.get("source_request_ids") or []:
            by_request.setdefault(str(rid), []).append(key)
    data["objects_by_request"] = by_request
    return data


def _load_graphql_engine_report(reports_dir: Path) -> dict[str, Any]:
    path = reports_dir / "GRAPHQL_ENGINE.json"
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}



def _load_memory_feedback_report(reports_dir: Path) -> dict[str, Any]:
    for name in ("MEMORY_FEEDBACK.json", "MEMORY_V3.json"):
        path = reports_dir / name
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if name == "MEMORY_V3.json":
                    return ((data.get("feedback_loop") or {}).get("adaptive_budget") or {})
                return data.get("adaptive_budget") or data
            except Exception:
                return {}
    return {}


def _feedback_directives(feedback: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(feedback, dict):
        return {}
    return {str(d.get("endpoint_key")): d for d in feedback.get("directives", []) or [] if isinstance(d, dict) and d.get("endpoint_key")}


def _endpoint_aliases(method: str, endpoint: str) -> set[str]:
    method = str(method or "GET").upper()
    endpoint = str(endpoint or "")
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
    return out


def _apply_memory_feedback(candidates: list[MutationCandidate], feedback: dict[str, Any]) -> list[MutationCandidate]:
    directives = _feedback_directives(feedback)
    if not directives:
        return candidates
    out: list[MutationCandidate] = []
    for c in candidates:
        matched = None
        for alias in _endpoint_aliases(c.target.method, c.target.endpoint):
            if alias in directives:
                matched = directives[alias]
                break
        if matched:
            multiplier = float(matched.get("mutation_budget_multiplier") or 1.0)
            priority_delta = int(float(matched.get("priority_delta") or 0.0) - float(matched.get("noise_score_delta") or 0.0))
            c.priority += priority_delta
            c.safe_replay_count = max(c.safe_replay_count, int(matched.get("replay_count") or c.safe_replay_count or 2))
            if hasattr(c.proof_requirements, "minimum_replay_count"):
                c.proof_requirements.minimum_replay_count = max(c.proof_requirements.minimum_replay_count, c.safe_replay_count)
            preferred = set(matched.get("preferred_mutation_families") or [])
            if preferred and c.family in preferred:
                c.priority += int(10 * min(2.0, multiplier))
            if str(matched.get("noise_suppression") or "") == "strict" and c.priority < 20:
                c.evidence.setdefault("memory_feedback", matched)
                c.evidence["memory_suppressed"] = True
                continue
            c.evidence["memory_feedback"] = matched
        out.append(c)
    return out


def _load_websocket_engine_report(reports_dir: Path) -> dict[str, Any]:
    path = reports_dir / "WEBSOCKET_ENGINE.json"
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _websocket_candidates(report: dict[str, Any]) -> list[MutationCandidate]:
    out: list[MutationCandidate] = []
    if not isinstance(report, dict):
        return out
    for item in report.get("mutation_candidates", []) or []:
        if not isinstance(item, dict):
            continue
        target_info = item.get("target") if isinstance(item.get("target"), dict) else {}
        target = MutationTarget(
            request_id=str(item.get("mutation_id") or target_info.get("endpoint") or "websocket"),
            source="websocket_engine",
            endpoint=str(target_info.get("endpoint") or item.get("endpoint") or "wss://unknown"),
            method="WEBSOCKET",
            role=str(target_info.get("role") or item.get("required_actor") or "unknown"),
            actor_id=str(target_info.get("actor_id") or ""),
            action_type=str(item.get("operator") or "websocket_replay"),
            object_refs=list(target_info.get("object_refs") or [])[:40],
            state_before=str(item.get("required_state") or "captured_session"),
            state_after="websocket_observed",
            body_shape="websocket_message",
        )
        out.append(MutationCandidate(
            mutation_id=str(item.get("mutation_id") or f"websocket:{target.endpoint}"),
            family="websocket",
            operator=str(item.get("operator") or "websocket_replay"),
            mutation_reason=str(item.get("mutation_reason") or "test WebSocket authorization boundary"),
            target=target,
            expected_signal=str(item.get("expected_signal") or "websocket_access_delta"),
            safe_replay_count=int(item.get("safe_replay_count") or 2),
            safety_profile=str(item.get("safety_profile") or "websocket_guarded_plan_only"),
            priority=92,
            evidence={"source": "websocket_engine", "websocket_candidate": item},
        ))
    return out

def _graphql_candidates(graphql: dict[str, Any]) -> list[MutationCandidate]:
    out: list[MutationCandidate] = []
    if not isinstance(graphql, dict):
        return out
    for item in graphql.get("mutation_candidates", []) or []:
        if not isinstance(item, dict):
            continue
        target_info = item.get("target") if isinstance(item.get("target"), dict) else {}
        target = MutationTarget(
            request_id=str(target_info.get("operation_id") or item.get("mutation_id") or "graphql"),
            source="graphql_engine",
            endpoint=str(target_info.get("endpoint") or "/graphql"),
            method=str(target_info.get("method") or "POST").upper(),
            role=str(target_info.get("role") or "unknown"),
            action_type=str(target_info.get("operation_name") or target_info.get("operation_id") or "graphql_operation"),
            object_refs=list(target_info.get("operation_ids") or ([target_info.get("operation_id")] if target_info.get("operation_id") else []))[:20],
            body_shape="graphql",
        )
        op_body = _as_dict(target_info.get("body") or item.get("body") or item.get("request_body"))
        op_headers = _as_dict(target_info.get("headers") or item.get("headers") or item.get("request_headers"))
        if not op_body:
            op_body = {"operationName": target.action_type, "variables": target_info.get("variables") or item.get("variables") or {}, "query": target_info.get("query") or item.get("query") or ""}
        out.append(MutationCandidate(
            mutation_id=str(item.get("mutation_id") or item.get("plan_id") or f"graphql:{target.request_id}"),
            family=str(item.get("family") or "graphql"),
            operator=str(item.get("operator") or "graphql_operation"),
            mutation_reason=str(item.get("mutation_reason") or "test GraphQL authorization boundary"),
            target=target,
            field_path=str(item.get("field_path") or ""),
            original_preview=str(item.get("original_preview") or ""),
            mutated_preview=str(item.get("mutated_preview") or ""),
            mutated_request={"url": target.endpoint, "method": target.method, "headers": op_headers, "body": op_body},
            expected_signal=str(item.get("expected_signal") or "graphql_access_delta"),
            safety_profile=str(item.get("safety_profile") or "graphql_guarded_plan_only"),
            priority=95,
            evidence={"source": "graphql_engine", "graphql_candidate": item},
        ))
    return out


def _load_identity_report(reports_dir: Path) -> dict[str, Any]:
    path = reports_dir / "IDENTITY_LAB.json"
    data: dict[str, Any] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    profiles = {str(p.get("actor_id")): p for p in (data.get("profiles") or []) if isinstance(p, dict)}
    by_request = data.get("profile_by_request") or {}
    data["profile_by_request"] = {str(k): profiles.get(str(v), {}) for k, v in by_request.items()} if isinstance(by_request, dict) else {}
    return data


def _build_targets(envs: list[RequestEnvelope], workflow: dict[str, Any], identity: dict[str, Any], object_tracker: dict[str, Any] | None = None) -> dict[str, MutationTarget]:
    action_by_request = workflow.get("action_by_request", {}) if isinstance(workflow, dict) else {}
    profile_by_request = identity.get("profile_by_request", {}) if isinstance(identity, dict) else {}
    objects_by_request = (object_tracker or {}).get("objects_by_request", {}) if isinstance(object_tracker, dict) else {}
    out: dict[str, MutationTarget] = {}
    for env in envs:
        action = action_by_request.get(env.stable_id)
        profile = profile_by_request.get(env.stable_id)
        target = _target_from_env(env, action, profile)
        if objects_by_request.get(env.stable_id):
            target.object_refs = list(dict.fromkeys(list(target.object_refs or []) + list(objects_by_request.get(env.stable_id) or [])))[:30]
        out[env.stable_id] = target
    return out


def _target_from_env(env: RequestEnvelope, action: dict[str, Any] | None = None, profile: dict[str, Any] | None = None) -> MutationTarget:
    body_shape = "none"
    if isinstance(env.body, dict):
        body_shape = "json_object"
    elif isinstance(env.body, list):
        body_shape = "json_array"
    elif env.body is not None:
        body_shape = type(env.body).__name__
    headers = dict(env.headers or {})
    role = str((profile or {}).get("role") or getattr(env.role, "value", str(env.role)))
    baseline_request = {
        "source_request_id": env.stable_id,
        "source": env.source,
        "role": role,
        "actor_id": str((profile or {}).get("actor_id") or ""),
        "method": env.method.upper(),
        "url": env.url,
        "headers": headers,
        "body": env.body,
        "status": env.status,
    }
    auth_context = _auth_context_from_env(env, profile or {})
    quality_flags = []
    try:
        if int(env.status or 0) in {401, 403}:
            quality_flags.append("bad_auth_status")
    except Exception:
        pass
    if _requires_auth_for_env(env) and not (auth_context.get("has_cookie") or auth_context.get("has_authorization")):
        quality_flags.append("auth_envelope_missing")
    return MutationTarget(
        request_id=env.stable_id,
        source=env.source,
        endpoint=env.url,
        method=env.method.upper(),
        role=role,
        actor_id=str((profile or {}).get("actor_id") or ""),
        tenant_id=str((profile or {}).get("tenant_id") or ""),
        workspace_id=str((profile or {}).get("workspace_id") or ""),
        status=env.status,
        action_type=(action or {}).get("action_type", "unknown"),
        object_refs=list((action or {}).get("object_refs") or [])[:20],
        state_before=(action or {}).get("state_before", "unknown"),
        state_after=(action or {}).get("state_after", "unknown"),
        body_shape=body_shape,
        baseline_request=baseline_request,
        auth_context=auth_context,
        quality_flags=quality_flags,
    )


def _dedupe(candidates: list[MutationCandidate]) -> list[MutationCandidate]:
    seen: set[str] = set()
    out: list[MutationCandidate] = []
    for c in sorted(candidates, key=lambda x: (x.priority, x.family), reverse=True):
        if c.mutation_id in seen:
            continue
        seen.add(c.mutation_id)
        out.append(c)
    return out


def _next_best_actions(candidates: list[MutationCandidate]) -> list[str]:
    actions = [
        "Send Mutation Engine candidates through Guarded Executor → Differential Engine → Replay Harness → Proof Core v3; do not execute directly from this layer.",
        "Prioritize candidates with mutation_reason='test ownership boundary', 'test role transition', 'test parser confusion', or 'test async race'.",
        "Consume MEMORY_FEEDBACK.json for adaptive mutation budget, noise suppression and safe_replay_count hints.",
        "Use Mutation Knowledge Base attack-cards for object/role/state/tenant/GraphQL proof-first mutations; old mutators remain atomic hands.",
    ]
    families = family_counts(candidates)
    if families.get("timing", 0):
        actions.append("For timing plans, require before/after snapshots and bounded concurrency approval before replay.")
    if families.get("sequence", 0):
        actions.append("For sequence plans, replay captured legitimate workflow first, then test skipped/repeated/reordered transitions.")
    if families.get("structure", 0):
        actions.append("For structure plans, compare backend acceptance against frontend-visible constraints and role matrix expectations.")
    if not candidates:
        actions.append("Capture JSON bodies and ordered workflows to produce useful mutation candidates.")
    return list(dict.fromkeys(actions))[:8]


def _write(result: MutationEngineResult, reports_dir: Path, concurrency_plans: list[Any]) -> None:
    data = result.to_dict()
    data["concurrency_plans"] = [p.to_dict() if hasattr(p, "to_dict") else asdict(p) for p in concurrency_plans]
    data["mutation_knowledge_base"] = {"card_count": len(ATTACK_CARDS), "cards": [c.to_dict() for c in ATTACK_CARDS]}
    (reports_dir / "MUTATION_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "MUTATION_ENGINE.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Mutation Engine",
        "",
        "Canonical plan-only mutation layer. It creates bounded mutation candidates with explicit reasons and hands them to guarded proof/replay layers; it does not execute traffic.",
        "",
        f"- requests: **{data.get('request_count', 0)}**",
        f"- targets: **{len(data.get('targets') or [])}**",
        f"- candidates: **{data.get('candidate_count', 0)}**",
        "",
        "## Family counts",
    ]
    for k, v in sorted((data.get("family_counts") or {}).items()):
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Top candidates"]
    for c in (data.get("candidates") or [])[:40]:
        tgt = c.get("target") or {}
        policy = c.get("execution_policy") or {}
        proof = c.get("proof_requirements") or {}
        lines.append(f"- **{c.get('family')}** `{c.get('operator')}` reason={c.get('mutation_reason')} target={tgt.get('method')} {tgt.get('endpoint')} priority={c.get('priority')} policy={policy.get('mode')} replay={c.get('safe_replay_count')} proof={','.join(proof.get('required_evidence') or [])}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"



def _auth_context_from_env(env: RequestEnvelope, profile: dict[str, Any]) -> dict[str, Any]:
    headers = dict(env.headers or {})
    def h(name: str) -> str:
        wanted = name.lower().replace("_", "-")
        for k, v in headers.items():
            if str(k).lower().replace("_", "-") == wanted and v not in (None, ""):
                return str(v)
        return ""
    return {
        "source_request_id": env.stable_id,
        "role": str((profile or {}).get("role") or getattr(env.role, "value", str(env.role))),
        "actor_id": str((profile or {}).get("actor_id") or ""),
        "tenant_id": str((profile or {}).get("tenant_id") or h("x-tenant-ctx") or h("tenant-ctx") or ""),
        "workspace_id": str((profile or {}).get("workspace_id") or ""),
        "has_cookie": bool(h("cookie")),
        "has_authorization": bool(h("authorization")),
        "has_csrf": bool(h("x-csrf-token") or h("x-xsrf-token") or h("csrf-token")),
        "has_tenant_ctx": bool(h("x-tenant-ctx") or h("tenant-ctx")),
        "has_remember_hint": bool(h("x-remember-hint") or h("remember-hint")),
        "status": env.status,
    }


def _requires_auth_for_env(env: RequestEnvelope) -> bool:
    method = str(env.method or "GET").upper()
    url = str(env.url or "").lower()
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        return True
    return any(x in url for x in ("/graphql", "/api/", "/admin", "/settings", "/team", "/invites", "/api-tokens", "/shadow"))
