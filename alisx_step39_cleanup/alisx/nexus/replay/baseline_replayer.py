from __future__ import annotations

from typing import Any
from .envelope_resolver import CanonicalEnvelopeResolver
from alisx.nexus.env_policy import lab_max_power_enabled
from .replay_case import ReplayObservation, ReplayRequestSpec
from alisx.nexus.executor.request_executor import dry_run_observation, execute_http
from alisx.nexus.executor.execution_plan import ExecutionPlan


def build_baseline_request(candidate: dict[str, Any], execution_result: dict[str, Any] | None = None, resolver: CanonicalEnvelopeResolver | None = None) -> ReplayRequestSpec | None:
    """Build a baseline replay from the full captured/executed envelope.

    Critical invariant: baseline must never be a naked placeholder while the
    mutation has cookies/body. If the candidate lacks baseline_request, fall
    back to the guarded execution request and finally to the mutated request,
    then undo only the mutated field when possible. This preserves session,
    content-type and body shape so replay failures are real signal, not ALISX
    self-damage.
    """
    execution_result = execution_result if isinstance(execution_result, dict) else {}
    target = candidate.get("target") or {}
    guarded_request = execution_result.get("request") if isinstance(execution_result.get("request"), dict) else {}
    mutated = candidate.get("mutated_request") if isinstance(candidate.get("mutated_request"), dict) else {}
    if resolver is not None:
        original = resolver.recover_baseline(candidate=candidate, execution_result=execution_result, fallback=guarded_request or mutated)
    else:
        original = (
            candidate.get("baseline_request")
            or candidate.get("original_request")
            or candidate.get("request")
            or guarded_request
            or _baseline_from_mutation(candidate, mutated)
            or {}
        )
    if not isinstance(original, dict):
        original = {}
    url = original.get("url") or original.get("endpoint") or guarded_request.get("url") or guarded_request.get("endpoint") or mutated.get("url") or mutated.get("endpoint") or target.get("endpoint")
    method = (original.get("method") or guarded_request.get("method") or mutated.get("method") or target.get("method") or "GET").upper()
    if not url:
        return None
    headers = _merge_headers(original.get("headers"), guarded_request.get("headers"), mutated.get("headers"))
    body = original.get("body") if "body" in original else original.get("json") if "json" in original else guarded_request.get("body") if "body" in guarded_request else guarded_request.get("json") if "json" in guarded_request else mutated.get("body") if "body" in mutated else mutated.get("json")
    return ReplayRequestSpec(
        kind="baseline",
        url=str(url),
        method=str(method),
        headers=headers,
        body=body,
        actor=str(target.get("role") or original.get("actor") or guarded_request.get("actor") or mutated.get("actor") or "baseline_actor"),
        source=str(original.get("_recovery_source") or "baseline_full_envelope_preserved"),
    )


def _merge_headers(*items: Any) -> dict[str, str]:
    merged: dict[str, str] = {}
    for headers in items:
        if not isinstance(headers, dict):
            continue
        for k, v in headers.items():
            if k is None or v is None:
                continue
            merged[str(k)] = str(v)
    return merged


def _baseline_from_mutation(candidate: dict[str, Any], mutated: dict[str, Any]) -> dict[str, Any]:
    base = dict(mutated or {})
    evidence = candidate.get("evidence") if isinstance(candidate.get("evidence"), dict) else {}
    field_path = str(candidate.get("field_path") or evidence.get("field_path") or "")
    original = candidate.get("original_value", evidence.get("original_preview"))
    if field_path and "body" in base and original is not None:
        try:
            import copy
            body = copy.deepcopy(base.get("body"))
            _set_path(body, field_path, original)
            base["body"] = body
        except Exception:
            pass
    return base


def _set_path(obj: Any, dotted: str, value: Any) -> None:
    path = dotted.replace("[", ".").replace("]", "").split(".")
    cur = obj
    for part in path[:-1]:
        if part == "":
            continue
        if isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return
    last = path[-1] if path else ""
    if isinstance(cur, list) and last.isdigit():
        cur[int(last)] = value
    elif isinstance(cur, dict) and last in cur:
        cur[last] = value


def replay_baseline(spec: ReplayRequestSpec, *, live: bool = False, timeout: float = 10.0, step: str = "baseline") -> ReplayObservation:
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
        mutation_id="baseline",
        target_url=spec.url,
        method=spec.method,
        headers=spec.headers,
        body=spec.body,
        mutation_family="replay_baseline",
        mutation_reason="repeat baseline before trusting mutated observation",
        expected_signal="baseline_stability",
        required_actor=spec.actor,
        safety_profile="replay_harness",
        destructive_risk="low",
        requires_replay_approval=False,
    )
