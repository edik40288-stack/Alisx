from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .execution_plan import ExecutionPlan, plan_from_candidate
from .execution_result import GuardedExecutionResult, GuardedExecutorReport
from .rate_limiter import RateLimiter
from .request_executor import dry_run_observation, execute_http
from .scope_guard import evaluate_scope, load_policy, mark_attempt
from alisx.core.evidence_contract import sync_execution_results


def run_guarded_executor(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 100,
) -> GuardedExecutorReport:
    """Execute approved Mutation Engine plans through one guarded policy gate.

    The default is dry-run. Live HTTP execution requires explicit environment
    opt-in and still respects scope, method, destructive-path, budget, and replay
    approval checks. This is the single canonical bridge from MutationPlan to
    GuardedExecutionResult; replay and final proof remain separate layers.
    """
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    mutation_report = _load_json(reports_dir / "MUTATION_ENGINE.json")
    priority_report = _load_json(reports_dir / "PRIORITIZATION_ENGINE.json")
    workflow_report = _load_json(reports_dir / "WORKFLOW_STATE_MACHINE.json")
    identity_report = _load_json(reports_dir / "IDENTITY_LAB.json")

    candidates = list((mutation_report.get("candidates") or []) if isinstance(mutation_report, dict) else [])
    priority_by_endpoint = _priority_by_endpoint(priority_report)
    workflow_by_request = _workflow_by_request(workflow_report)
    identity_by_request = _identity_by_request(identity_report)
    default_hosts = _hosts_from_candidates(candidates)
    policy = load_policy(reports_dir, default_hosts=default_hosts)

    plans: list[ExecutionPlan] = []
    for c in candidates:
        if not isinstance(c, dict):
            continue
        target = c.get("target") or {}
        endpoint = str((c.get("mutated_request") or {}).get("url") or target.get("endpoint") or "")
        priority_hint = priority_by_endpoint.get(_endpoint_key(endpoint), 0)
        plan = plan_from_candidate(c, priority_hint=priority_hint)
        if not plan:
            continue
        wf = workflow_by_request.get(plan.source_request_id) or {}
        if wf:
            plan.evidence["workflow_action"] = {k: wf.get(k) for k in ("action_type", "state_before", "state_after", "roles", "object_refs", "actor_id", "tenant_id", "workspace_id")}
        ident = identity_by_request.get(plan.source_request_id)
        if ident:
            plan.evidence["identity_profile"] = {k: ident.get(k) for k in ("actor_id", "role", "tenant_id", "workspace_id", "verified_email", "billing_state")}
            plan.required_actor = str(ident.get("actor_id") or plan.required_actor)
        plans.append(plan)

    plans = _dedupe_plans(plans)
    plans = sorted(plans, key=lambda p: (p.priority, p.mutation_family, p.execution_id), reverse=True)[: max(0, top)]

    limiter = RateLimiter(policy.min_interval_seconds)
    counters: dict[str, int] = {}
    pacing_waits: list[float] = []
    results: list[GuardedExecutionResult] = []
    for plan in plans:
        started = time.time()
        stage_gate = plan.evidence.get("stage_gate") if isinstance(plan.evidence, dict) else {}
        if isinstance(stage_gate, dict) and stage_gate and not stage_gate.get("allowed", True):
            repair = _repair_plan_before_block(plan, stage_gate)
            if repair.get("repaired"):
                plan = repair["plan"]
                stage_gate = repair.get("stage_gate") or {"allowed": True, "repair": repair}
            else:
                reasons = list(stage_gate.get("kill_reasons") or ["STAGE_GATE_BLOCKED"])
                checks = {"stage_gate": stage_gate, "blocked_before_network": True, "repair_attempts": repair.get("attempts") or []}
                results.append(GuardedExecutionResult(
                    execution_id=plan.execution_id,
                    mutation_id=plan.mutation_id,
                    target_url=plan.target_url,
                    method=plan.method,
                    guard_allowed=False,
                    dry_run=True,
                    status="BLOCKED",
                    reason=";".join(str(x) for x in reasons),
                    expected_signal=plan.expected_signal,
                    required_actor=plan.required_actor,
                    required_state=plan.required_state,
                    safe_replay_count=plan.safe_replay_count,
                    execution_policy=plan.execution_policy,
                    proof_requirements=plan.proof_requirements,
                    checks=checks,
                    request={"url": plan.target_url, "method": plan.method, "headers": plan.headers, "body": plan.body},
                    evidence=plan.evidence,
                    started_at=started,
                    finished_at=time.time(),
                ))
                continue
        decision = evaluate_scope(plan, policy, counters)
        if not decision.allowed:
            results.append(GuardedExecutionResult(
                execution_id=plan.execution_id,
                mutation_id=plan.mutation_id,
                target_url=plan.target_url,
                method=plan.method,
                guard_allowed=False,
                dry_run=True,
                status="BLOCKED",
                reason=decision.reason,
                expected_signal=plan.expected_signal,
                required_actor=plan.required_actor,
                required_state=plan.required_state,
                safe_replay_count=plan.safe_replay_count,
                execution_policy=plan.execution_policy,
                proof_requirements=plan.proof_requirements,
                checks=decision.checks,
                request={"url": plan.target_url, "method": plan.method, "headers": plan.headers, "body": plan.body},
                evidence=plan.evidence,
                started_at=started,
                finished_at=time.time(),
            ))
            continue
        mark_attempt(plan, counters)
        if decision.dry_run:
            response = dry_run_observation(plan)
            status = "DRY_RUN_APPROVED"
        else:
            waited = limiter.wait_for(plan.host)
            pacing_waits.append(waited)
            response = execute_http(plan, timeout=policy.timeout_seconds)
            status = "EXECUTED" if not response.error else "EXECUTION_ERROR"
        results.append(GuardedExecutionResult(
            execution_id=plan.execution_id,
            mutation_id=plan.mutation_id,
            target_url=plan.target_url,
            method=plan.method,
            guard_allowed=True,
            dry_run=decision.dry_run,
            status=status,
            reason=decision.reason,
            response=response,
            expected_signal=plan.expected_signal,
            required_actor=plan.required_actor,
            required_state=plan.required_state,
            safe_replay_count=plan.safe_replay_count,
            execution_policy=plan.execution_policy,
            proof_requirements=plan.proof_requirements,
            checks=decision.checks,
            request={"url": plan.target_url, "method": plan.method, "headers": plan.headers, "body": plan.body},
            evidence=plan.evidence,
            started_at=started,
            finished_at=time.time(),
        ))

    report = GuardedExecutorReport(
        generated_at=time.time(),
        plan_count=len(plans),
        attempted_count=len(results),
        allowed_count=sum(1 for r in results if r.guard_allowed),
        dry_run_count=sum(1 for r in results if r.dry_run and r.guard_allowed),
        executed_count=sum(1 for r in results if r.status == "EXECUTED"),
        blocked_count=sum(1 for r in results if not r.guard_allowed),
        results=results,
        policy={**policy.to_dict(), "human_paced": policy.min_interval_seconds > 0, "human_min_interval_seconds": policy.min_interval_seconds, "pacing_wait_count": len(pacing_waits), "pacing_wait_total_seconds": round(sum(pacing_waits), 3)},
        next_best_actions=_next_best_actions(results, policy.to_dict()),
    )
    _write(report, reports_dir)
    sync_execution_results(reports_dir, [r.to_dict() for r in results])
    return report


def _repair_plan_before_block(plan: ExecutionPlan, stage_gate: dict[str, Any]) -> dict[str, Any]:
    """Try one canonical in-place repair before declaring the candidate blocked.

    This is intentionally inside the existing guarded executor: it does not create
    a new auth layer.  It only restores the captured baseline envelope that the
    mutation engine already attached to the plan evidence.
    """
    reasons = {str(r) for r in (stage_gate.get("kill_reasons") or [])}
    attempts: list[dict[str, Any]] = []
    repairable = {"NO_AUTH_ENVELOPE", "NO_AUTH_BINDING", "NO_BASELINE_REQUEST"}
    if not reasons.intersection(repairable):
        return {"repaired": False, "attempts": [{"action": "skip_repair", "reason": "not_repairable", "kill_reasons": sorted(reasons)}]}
    evidence = plan.evidence if isinstance(plan.evidence, dict) else {}
    baseline = evidence.get("baseline_request") if isinstance(evidence.get("baseline_request"), dict) else {}
    auth_binding = evidence.get("auth_binding") if isinstance(evidence.get("auth_binding"), dict) else {}
    attempts.append({"action": "inspect_baseline_request", "has_baseline": bool(baseline), "has_auth_binding": bool(auth_binding.get("binding_id"))})
    if not baseline:
        return {"repaired": False, "attempts": attempts + [{"action": "repair_failed", "reason": "NO_BASELINE_REQUEST"}]}
    baseline_headers = baseline.get("headers") if isinstance(baseline.get("headers"), dict) else {}
    merged_headers = dict(baseline_headers)
    merged_headers.update({k: v for k, v in (plan.headers or {}).items() if k and v is not None})
    # Auth headers are authoritative from the captured baseline; mutation operators
    # may alter non-auth headers but not silently erase cookies/csrf/tenant context.
    for key, value in baseline_headers.items():
        if _is_auth_header(key) and value not in (None, ""):
            merged_headers[str(key)] = str(value)
    if _requires_identity(plan) and not (_lookup_header(merged_headers, "cookie") or _lookup_header(merged_headers, "authorization")):
        attempts.append({"action": "repair_failed", "reason": "NO_AUTH_ENVELOPE_IN_BASELINE"})
        return {"repaired": False, "attempts": attempts}
    actor = str(plan.required_actor or "")
    baseline_role = str(baseline.get("role") or "").lower()
    if actor.lower() in {"attacker", "victim"} and baseline_role in {"attacker", "victim"} and actor.lower() != baseline_role:
        attempts.append({"action": "repair_failed", "reason": "ACTOR_BASELINE_MISMATCH", "required_actor": actor, "baseline_role": baseline_role})
        return {"repaired": False, "attempts": attempts}
    plan.headers = {str(k): str(v) for k, v in merged_headers.items()}
    if plan.body in (None, "", {}, []) and "body" in baseline:
        plan.body = baseline.get("body")
    repaired_binding = dict(auth_binding)
    if not repaired_binding.get("binding_id"):
        repaired_binding = {
            "binding_id": f"executor_repaired:{plan.source_request_id or baseline.get('source_request_id') or plan.execution_id}",
            "source_request_id": plan.source_request_id or baseline.get("source_request_id"),
            "role": baseline.get("role") or plan.required_actor,
            "actor": plan.required_actor,
            "has_cookie": bool(_lookup_header(plan.headers, "cookie")),
            "has_authorization": bool(_lookup_header(plan.headers, "authorization")),
        }
    plan.evidence.setdefault("repair_attempts", []).extend(attempts + [{"action": "repair_succeeded", "repaired_fields": ["headers", "auth_binding"]}])
    plan.evidence["auth_binding"] = repaired_binding
    repaired_gate = dict(stage_gate)
    remaining = [r for r in (stage_gate.get("kill_reasons") or []) if str(r) not in repairable]
    repaired_gate["kill_reasons"] = remaining
    repaired_gate["allowed"] = not remaining
    repaired_gate["repair"] = {"status": "REPAIRED_BY_GUARDED_EXECUTOR", "attempts": plan.evidence.get("repair_attempts", [])}
    return {"repaired": not remaining, "plan": plan, "stage_gate": repaired_gate, "attempts": plan.evidence.get("repair_attempts", [])}


def _requires_identity(plan: ExecutionPlan) -> bool:
    method = str(plan.method or "GET").upper()
    url = str(plan.target_url or "").lower()
    return method in {"POST", "PUT", "PATCH", "DELETE"} or any(x in url for x in ("/graphql", "/api/", "/admin", "/settings", "/team", "/invites", "/api-tokens", "/shadow"))


def _is_auth_header(name: Any) -> bool:
    return str(name or "").lower().replace("_", "-") in {"cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-tenant-ctx", "tenant-ctx", "x-remember-hint", "remember-hint"}


def _lookup_header(headers: dict[str, Any], name: str) -> str:
    wanted = str(name or "").lower().replace("_", "-")
    for key, value in (headers or {}).items():
        if str(key).lower().replace("_", "-") == wanted and value not in (None, ""):
            return str(value)
    return ""


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _priority_by_endpoint(data: dict[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for key in ("decisions", "priority_decisions", "ranked_targets", "targets"):
        items = data.get(key) or []
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            endpoint = item.get("endpoint") or item.get("url") or item.get("target_url") or item.get("target")
            if not endpoint:
                continue
            score = item.get("priority") or item.get("score") or item.get("total_score") or 0
            try:
                score_i = int(float(score))
            except Exception:
                score_i = 0
            out[_endpoint_key(str(endpoint))] = max(out.get(_endpoint_key(str(endpoint)), 0), score_i)
    return out


def _identity_by_request(data: dict[str, Any]) -> dict[str, Any]:
    profiles = {str(p.get("actor_id")): p for p in (data.get("profiles") or []) if isinstance(p, dict)}
    mapping = data.get("profile_by_request") or {}
    if not isinstance(mapping, dict):
        return {}
    return {str(req): profiles.get(str(actor), {}) for req, actor in mapping.items()}


def _workflow_by_request(data: dict[str, Any]) -> dict[str, Any]:
    actions = data.get("actions") or []
    if not isinstance(actions, list):
        return {}
    return {str(a.get("request_id")): a for a in actions if isinstance(a, dict) and a.get("request_id")}


def _hosts_from_candidates(candidates: list[Any]) -> list[str]:
    hosts: set[str] = set()
    for c in candidates:
        if not isinstance(c, dict):
            continue
        target = c.get("target") or {}
        mutated = c.get("mutated_request") or {}
        url = mutated.get("url") or target.get("endpoint")
        if isinstance(url, str):
            host = urlparse(url).netloc.lower()
            if host:
                hosts.add(host)
    return sorted(hosts)


def _endpoint_key(url: str) -> str:
    try:
        p = urlparse(url)
        if p.scheme and p.netloc:
            return f"{p.netloc.lower()}{p.path}"
    except Exception:
        pass
    return url.lower()


def _dedupe_plans(plans: list[ExecutionPlan]) -> list[ExecutionPlan]:
    seen: set[str] = set()
    out: list[ExecutionPlan] = []
    for p in plans:
        if p.execution_id in seen:
            continue
        seen.add(p.execution_id)
        out.append(p)
    return out


def _next_best_actions(results: list[GuardedExecutionResult], policy: dict[str, Any]) -> list[str]:
    if not results:
        return [
            "Generate MUTATION_ENGINE.json before running Guarded Executor.",
            "Keep this layer as the only MutationPlan → GuardedExecutionResult bridge.",
        ]
    actions = [
        "Feed EXECUTION_RESULTS.json into Differential Engine v2 and Replay Harness before Proof Core confirms anything.",
        "Review BLOCKED results to tune scope/method/budget policy instead of bypassing guards.",
    ]
    if policy.get("dry_run_default"):
        actions.append("Dry-run mode is active; set ALISX_GUARDED_EXECUTOR_LIVE=true only in an authorized lab/scope after replay approval exists.")
    if any(r.reason == "state_changing_method_requires_explicit_policy" for r in results):
        actions.append("State-changing methods were blocked; enable them only for authorized, non-destructive lab scenarios with replay harness enabled.")
    if any(r.reason == "host_not_in_scope" for r in results):
        actions.append("Define ALISX_TARGET_URL in .env; live scope is derived only from that target.")
    return list(dict.fromkeys(actions))[:8]


def _write(report: GuardedExecutorReport, reports_dir: Path) -> None:
    data = report.to_dict()
    (reports_dir / "EXECUTION_RESULTS.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "EXECUTION_RESULTS.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Guarded Executor",
        "",
        "Canonical MutationPlan → GuardedExecutionResult bridge. It preserves execution_policy, expected_signal, safe_replay_count and proof_requirements before Differential/Replay/Proof consume the experiment.",
        "",
        f"- plans: **{data.get('plan_count', 0)}**",
        f"- allowed: **{data.get('allowed_count', 0)}**",
        f"- dry-run approved: **{data.get('dry_run_count', 0)}**",
        f"- executed live: **{data.get('executed_count', 0)}**",
        f"- blocked: **{data.get('blocked_count', 0)}**",
        "",
        "## Top results",
    ]
    for r in (data.get("results") or [])[:40]:
        lines.append(f"- `{r.get('status')}` {r.get('method')} {r.get('target_url')} reason={r.get('reason')} mutation={r.get('mutation_id')}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
