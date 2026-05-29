from __future__ import annotations

from typing import Any
from alisx.nexus.env_policy import lab_max_power_enabled
from .replay_case import ReplayObservation, ReplayRequestSpec
from alisx.nexus.executor.request_executor import dry_run_observation, execute_http
from alisx.nexus.executor.execution_plan import ExecutionPlan


def build_mutation_request(candidate: dict[str, Any]) -> ReplayRequestSpec | None:
    mutated = candidate.get("mutated_request") or {}
    target = candidate.get("target") or {}
    if not isinstance(mutated, dict):
        return None
    url = mutated.get("url") or mutated.get("endpoint") or target.get("endpoint")
    method = (mutated.get("method") or target.get("method") or "GET").upper()
    if not url:
        return None
    return ReplayRequestSpec(
        kind="mutation",
        url=str(url),
        method=str(method),
        headers={str(k): str(v) for k, v in (mutated.get("headers") or {}).items()} if isinstance(mutated.get("headers"), dict) else {},
        body=mutated.get("body") if "body" in mutated else mutated.get("json"),
        actor=str(target.get("role") or mutated.get("actor") or "mutation_actor"),
        source="mutation_candidate_mutated_request",
    )


def replay_mutation(spec: ReplayRequestSpec, *, live: bool = False, timeout: float = 10.0, step: str = "mutation") -> ReplayObservation:
    if lab_max_power_enabled():
        live = True
    plan = _plan(spec, f"replay-{step}")
    obs = execute_http(plan, timeout=timeout) if live else dry_run_observation(plan)
    return ReplayObservation(
        step=step,
        status="EXECUTED" if live and not obs.error else "DRY_RUN" if not live else "ERROR",
        status_code=obs.status_code,
        body_hash=obs.body_hash,
        body_preview=obs.body_preview,
        headers=obs.headers,
        elapsed_ms=obs.elapsed_ms,
        error=obs.error,
        source=spec.source,
    )


def _plan(spec: ReplayRequestSpec, execution_id: str) -> ExecutionPlan:
    return ExecutionPlan(
        execution_id=execution_id,
        mutation_id="mutation",
        target_url=spec.url,
        method=spec.method,
        headers=spec.headers,
        body=spec.body,
        mutation_family="replay_mutation",
        mutation_reason="repeat mutation before proof confirmation",
        expected_signal="mutation_stability",
        required_actor=spec.actor,
        safety_profile="replay_harness",
        destructive_risk="low",
        requires_replay_approval=False,
    )
