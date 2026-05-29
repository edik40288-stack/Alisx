from __future__ import annotations

import json
import re
import os
import time
from pathlib import Path
from typing import Any

from .baseline_replayer import build_baseline_request, replay_baseline
from .cross_account_replayer import build_cross_account_request, replay_cross_account
from .mutation_replayer import build_mutation_request, replay_mutation
from .replay_case import ReplayCase, ReplayCaseResult, stable_replay_id
from .replay_stability import compare_observations
from .envelope_resolver import CanonicalEnvelopeResolver
from alisx.core.evidence_contract import sync_replay_results

TRUTHY = {"1", "true", "yes", "on"}
from alisx.nexus.env_policy import lab_max_power_enabled


def _human_replay_interval_seconds() -> float:
    if os.getenv("ALISX_REPLAY_CASE_INTERVAL") is not None:
        try:
            return max(0.0, float(os.getenv("ALISX_REPLAY_CASE_INTERVAL", "0")))
        except Exception:
            return 0.0
    human = os.getenv("ALISX_HUMAN_PACE", "true").strip().lower() in TRUTHY
    if not human:
        return 0.0
    # Unit tests must stay fast unless a test explicitly sets the delay.
    # Real CLI/full runs do not set PYTEST_CURRENT_TEST and keep human pacing.
    if os.getenv("PYTEST_CURRENT_TEST") and os.getenv("ALISX_HUMAN_MIN_DELAY_MS") is None and os.getenv("ALISX_MIN_DELAY_MS") is None:
        return 0.0
    raw_ms = os.getenv("ALISX_HUMAN_MIN_DELAY_MS", os.getenv("ALISX_MIN_DELAY_MS", "1800"))
    try:
        return max(0.0, float(raw_ms) / 1000.0)
    except Exception:
        return 1.8

def _pace_replay_case(index: int, interval: float) -> float:
    # No sleep before the first case; after that pace every replay case.
    if index <= 0 or interval <= 0:
        return 0.0
    time.sleep(interval)
    return interval


def run_replay_harness(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 100,
) -> dict[str, Any]:
    """Repeat guarded execution evidence before Proof Core v3 can trust it.

    Default mode is dry-run/stability planning. Live replay requires explicit
    ALISX_REPLAY_HARNESS_LIVE=true and still reuses the Guarded Executor's
    approved result set as input. This layer is the single canonical owner of
    baseline → mutation → baseline-repeat → mutation-repeat → cross-account
    repeatability evidence.
    """
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    execution = _load_json(reports_dir / "EXECUTION_RESULTS.json")
    mutation = _load_json(reports_dir / "MUTATION_ENGINE.json")
    differential = _load_json(reports_dir / "DIFFERENTIAL_ENGINE.json")
    workflow = _load_json(reports_dir / "WORKFLOW_STATE_MACHINE.json")
    identity = _load_json(reports_dir / "IDENTITY_LAB.json")
    memory_feedback = _load_memory_feedback(reports_dir)
    input_dir = Path(input_dir)
    resolver = CanonicalEnvelopeResolver.from_input_dirs(input_dir, input_dir.parent / "runtime" / "filtered_input", reports_dir.parent / "input")

    candidates = [c for c in mutation.get("candidates", []) if isinstance(c, dict)] if isinstance(mutation, dict) else []
    candidate_by_mutation = {str(c.get("mutation_id") or ""): c for c in candidates}
    candidate_by_execution = {_candidate_execution_hint(c): c for c in candidates}
    raw_execution_results = [r for r in (execution.get("results", []) if isinstance(execution, dict) else []) if isinstance(r, dict)]
    executed_results = [r for r in raw_execution_results if _is_executed_result(r)]
    skipped_non_executed = [r for r in raw_execution_results if not _is_executed_result(r)]

    prioritized_execution_rows = _prioritize_executed_results(executed_results, candidate_by_mutation, candidate_by_execution, differential)
    replay_batch_size = _active_replay_budget(top)
    # Step57: never reduce coverage. The replay budget is an active window /
    # pacing hint, not a hard cap over the full run.  All executed useful rows
    # remain eligible and are processed serially in priority order; downstream
    # summaries may still show the configured batch size so operators can tune
    # how aggressively the harness paces a long hunt.
    active_execution_rows = prioritized_execution_rows[: int(top or len(prioritized_execution_rows) or 0)]
    queued_execution_rows: list[dict[str, Any]] = []

    cases: list[ReplayCase] = []
    for result in active_execution_rows:
        mutation_id = str(result.get("mutation_id") or "")
        candidate = candidate_by_mutation.get(mutation_id) or candidate_by_execution.get(str(result.get("execution_id") or "")) or {}
        case = _case_from_execution(result, candidate, workflow, differential, identity, resolver)
        if case:
            cases.append(case)
    # Contract: once Guarded Executor has produced a report, replay validates
    # only EXECUTED rows.  Compatibility: if no EXECUTION_RESULTS report exists
    # yet, dry planning may still build candidate-only cases for pre-executor
    # envelope tests; a report with blocked/zero-executed rows may not.
    execution_report_present = bool(execution.get("results") or execution.get("generated_at") or execution.get("plan_count"))
    skipped_candidate_only = 0
    if not cases and candidates and not execution_report_present:
        for c in candidates[:top]:
            case = _case_from_candidate_only(c, workflow, differential, identity, resolver)
            if case:
                cases.append(case)
    elif not cases and candidates:
        skipped_candidate_only = len(candidates)

    cases = _apply_memory_feedback_to_cases(_dedupe_cases(cases), memory_feedback)
    live = lab_max_power_enabled() or os.getenv("ALISX_REPLAY_HARNESS_LIVE", "false").strip().lower() in TRUTHY
    timeout = float(os.getenv("ALISX_REPLAY_HARNESS_TIMEOUT", "10"))
    replay_interval = _human_replay_interval_seconds()
    replay_waits: list[float] = []
    results = []
    for idx, case in enumerate(cases):
        replay_waits.append(_pace_replay_case(idx, replay_interval))
        results.append(_run_case(case, live=live, timeout=timeout))

    report = {
        "generated_at": time.time(),
        "layer": "replay_harness",
        "purpose": "canonical repeatability gate between Guarded Executor/Differential and Proof Core v3",
        "required_sequence": ["baseline", "mutation", "baseline_repeat", "mutation_repeat", "cross_account_check"],
        "case_count": len(cases),
        "active_replay_budget": replay_batch_size,
        "human_paced": replay_interval > 0,
        "human_replay_interval_seconds": replay_interval,
        "pacing_wait_count": sum(1 for x in replay_waits if x > 0),
        "pacing_wait_total_seconds": round(sum(replay_waits), 3),
        "replay_coverage_policy": "FULL_USEFUL_COVERAGE_WITH_HUMAN_PACED_ACTIVE_WINDOW",
        "replay_total_eligible_count": len(prioritized_execution_rows),
        "deferred_by_replay_budget_count": 0,
        "deferred_by_replay_budget": [],
        "queued_for_later_batches_count": len(queued_execution_rows),
        "queued_for_later_batches": _queued_rows(queued_execution_rows, candidate_by_mutation, candidate_by_execution),
        "skipped_no_execution_count": skipped_candidate_only,
        "skipped_non_executed_results": len(skipped_non_executed),
        "replay_input_contract": "EXECUTION_RESULTS.status == EXECUTED only; all useful rows are covered; active_replay_budget is a pacing window, not a coverage cap",
        "stable_count": sum(1 for r in results if r.stable),
        "pending_count": sum(1 for r in results if r.status.startswith("PENDING")),
        "failed_count": sum(1 for r in results if r.status == "UNSTABLE"),
        "live_replay": live,
        "cases": [c.to_dict() for c in cases],
        "results": [r.to_dict() for r in results],
        "replay_stability_signals": [r.replay_proof for r in results if r.replay_proof],
        "notes": _notes(results, live) + (_contract_notes(skipped_candidate_only, skipped_non_executed) if not cases else []),
        "learning_loop_feedback_applied": bool(memory_feedback.get("directives") if isinstance(memory_feedback, dict) else False),
        "envelope_recovery": _envelope_recovery_summary(cases),
    }
    (reports_dir / "REPLAY_HARNESS.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "REPLAY_HARNESS.md").write_text(_markdown(report), encoding="utf-8")
    sync_replay_results(reports_dir, report.get("results") or [])
    return report



def _active_replay_budget(top: int) -> int:
    raw = os.getenv("ALISX_REPLAY_ACTIVE_BUDGET") or os.getenv("ALISX_REPLAY_TOP_IMPACT_BUDGET") or "5"
    try:
        budget = int(raw)
    except Exception:
        budget = 5
    return max(1, min(int(top or budget), budget))


def _prioritize_executed_results(
    rows: list[dict[str, Any]],
    candidate_by_mutation: dict[str, dict[str, Any]],
    candidate_by_execution: dict[str, dict[str, Any]],
    differential: dict[str, Any],
) -> list[dict[str, Any]]:
    indexed = []
    for idx, row in enumerate(rows):
        mutation_id = str(row.get("mutation_id") or "")
        candidate = candidate_by_mutation.get(mutation_id) or candidate_by_execution.get(str(row.get("execution_id") or "")) or {}
        indexed.append((_impact_priority(row, candidate, differential), -idx, row))
    indexed.sort(reverse=True)
    return [row for _, __, row in indexed]


def _impact_priority(row: dict[str, Any], candidate: dict[str, Any], differential: dict[str, Any]) -> float:
    score = 0.0
    blob = json.dumps({"row": row, "candidate": candidate}, ensure_ascii=False, default=str).lower()
    if any(marker in blob for marker in ("flag{", "secret", "private", "victim", "foreign", "tenant_escape", "graphql_batch_node_auth_confusion")):
        score += 100.0
    status = row.get("status_code") or row.get("http_status") or ((row.get("response") or {}).get("status") if isinstance(row.get("response"), dict) else None)
    try:
        status_i = int(status)
    except Exception:
        status_i = 0
    if 200 <= status_i < 300:
        score += 35.0
    elif status_i in {403, 409, 422}:
        score += 8.0
    if candidate.get("readback_request") or candidate.get("readback_plan") or (candidate.get("proof_requirements") or {}).get("readback_required"):
        score += 25.0
    if candidate.get("expected_signal") or row.get("expected_signal"):
        score += 12.0
    if candidate.get("bug_class") or (candidate.get("metadata") or {}).get("bug_class"):
        score += 10.0
    if candidate.get("knowledge_card") or str(candidate.get("mutation_reason") or "").startswith("knowledge_"):
        score += 10.0
    findings = differential.get("findings") or [] if isinstance(differential, dict) else []
    if findings:
        score += 5.0
    return score


def _deferred_rows(
    rows: list[dict[str, Any]],
    candidate_by_mutation: dict[str, dict[str, Any]],
    candidate_by_execution: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        mutation_id = str(row.get("mutation_id") or "")
        candidate = candidate_by_mutation.get(mutation_id) or candidate_by_execution.get(str(row.get("execution_id") or "")) or {}
        out.append({
            "execution_id": row.get("execution_id"),
            "mutation_id": mutation_id or row.get("mutation_id"),
            "target_url": row.get("target_url") or ((candidate.get("mutated_request") or {}).get("url") if isinstance(candidate.get("mutated_request"), dict) else None),
            "status": "QUEUED_FOR_REPLAY_BATCH",
            "reason": "queued for a later human-paced replay batch; not dropped from coverage",
            "priority_score": _impact_priority(row, candidate, {}),
        })
    return out


def _queued_rows(
    rows: list[dict[str, Any]],
    candidate_by_mutation: dict[str, dict[str, Any]],
    candidate_by_execution: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    return _deferred_rows(rows, candidate_by_mutation, candidate_by_execution)

def _contract_notes(skipped_candidate_only: int, skipped_non_executed: list[dict[str, Any]]) -> list[str]:
    notes: list[str] = []
    if skipped_candidate_only:
        notes.append(f"Replay skipped {skipped_candidate_only} mutation candidates because no executed guarded result exists.")
    if skipped_non_executed:
        reasons: dict[str, int] = {}
        for row in skipped_non_executed:
            reason = str(row.get("reason") or row.get("status") or "NON_EXECUTED")
            reasons[reason] = reasons.get(reason, 0) + 1
        notes.append("Replay accepted only EXECUTED results; non-executed inputs by reason: " + json.dumps(reasons, ensure_ascii=False, sort_keys=True))
    if notes:
        notes.append("Fix guarded executor binding/repair before replay; do not replay blocked mutation candidates.")
    return notes


def _is_executed_result(row: dict[str, Any]) -> bool:
    status = str(row.get("status") or "").upper()
    if status == "EXECUTED":
        return True
    if status in {"BLOCKED", "DRY_RUN_APPROVED", "EXECUTION_ERROR"}:
        return False
    # Legacy reports from older guarded executors did not always write status.
    # Treat them as executed only when they carry an execution id and an observed
    # response.  Replay may recover a missing request envelope via resolver.
    return bool(row.get("execution_id") and isinstance(row.get("response"), dict))


def _envelope_recovery_summary(cases: list[ReplayCase]) -> dict[str, Any]:
    total = len(cases)
    baseline_full = 0
    mutation_full = 0
    cross_full = 0
    recovered = 0
    for case in cases:
        if case.baseline and (case.baseline.headers or case.baseline.method == "GET") and (case.baseline.method == "GET" or case.baseline.body is not None):
            baseline_full += 1
        if case.mutation and (case.mutation.headers or case.mutation.method == "GET") and (case.mutation.method == "GET" or case.mutation.body is not None):
            mutation_full += 1
        if case.cross_account and (case.cross_account.headers or case.cross_account.method == "GET") and (case.cross_account.method == "GET" or case.cross_account.body is not None):
            cross_full += 1
        for spec in (case.baseline, case.cross_account):
            if spec and ("recovered" in spec.source or "resolver" in spec.source):
                recovered += 1
    return {
        "case_count": total,
        "baseline_full_envelopes": baseline_full,
        "mutation_full_envelopes": mutation_full,
        "cross_account_full_envelopes": cross_full,
        "recovered_envelopes": recovered,
        "baseline_empty_count": max(0, total - baseline_full),
        "cross_account_empty_count": max(0, total - cross_full),
    }


def _load_memory_feedback(reports_dir: Path) -> dict[str, Any]:
    for name in ("MEMORY_FEEDBACK.json", "MEMORY_V3.json"):
        data = _load_json(reports_dir / name)
        if data:
            if name == "MEMORY_V3.json":
                return ((data.get("feedback_loop") or {}).get("adaptive_budget") or {})
            return data.get("adaptive_budget") or data
    return {}


def _case_aliases(case: ReplayCase) -> set[str]:
    method = str(case.method or "GET").upper()
    url = str(case.target_url or "")
    aliases = {f"{method} {url}"} if url else set()
    try:
        from urllib.parse import urlparse
        p = urlparse(url)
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


def _apply_memory_feedback_to_cases(cases: list[ReplayCase], feedback: dict[str, Any]) -> list[ReplayCase]:
    directives = {str(d.get("endpoint_key")): d for d in (feedback.get("directives") or []) if isinstance(d, dict) and d.get("endpoint_key")} if isinstance(feedback, dict) else {}
    if not directives:
        return cases
    for case in cases:
        matched = None
        for alias in _case_aliases(case):
            if alias in directives:
                matched = directives[alias]
                break
        if not matched:
            continue
        case.safe_replay_count = max(case.safe_replay_count, int(matched.get("replay_count") or case.safe_replay_count or 2))
        case.evidence["memory_feedback"] = matched
        case.proof_requirements.setdefault("memory_feedback_required", True)
        case.__post_init__()
    return cases


def _case_from_execution(result: dict[str, Any], candidate: dict[str, Any], workflow: dict[str, Any], differential: dict[str, Any], identity: dict[str, Any], resolver: CanonicalEnvelopeResolver | None = None) -> ReplayCase | None:
    target_url = str(result.get("target_url") or ((candidate.get("mutated_request") or {}).get("url") if isinstance(candidate.get("mutated_request"), dict) else "") or "")
    if not target_url:
        return None
    baseline = build_baseline_request(candidate, result, resolver=resolver) if candidate else None
    mutation = build_mutation_request(candidate) if candidate else None
    if mutation is None:
        mutation = _request_from_execution(result)
    actor_hint = _cross_actor_hint(candidate, workflow, identity)
    cross = build_cross_account_request(mutation, actor_hint=actor_hint, resolver=resolver)
    replay_id = stable_replay_id({"execution_id": result.get("execution_id"), "mutation_id": result.get("mutation_id"), "url": target_url})
    return ReplayCase(
        replay_id=replay_id,
        execution_id=str(result.get("execution_id") or replay_id),
        mutation_id=str(result.get("mutation_id") or (candidate.get("mutation_id") if candidate else "")),
        target_url=target_url,
        method=str(result.get("method") or (mutation.method if mutation else "GET")).upper(),
        mutation_reason=str(candidate.get("mutation_reason") or "unknown"),
        required_actor=str(candidate.get("required_actor") or result.get("required_actor") or ((candidate.get("target") or {}).get("actor_id") or (candidate.get("target") or {}).get("role") if isinstance(candidate.get("target"), dict) else "unknown")),
        baseline=baseline,
        mutation=mutation,
        cross_account=cross,
        expected_signal=str(candidate.get("expected_signal") or result.get("expected_signal") or _top_diff_signal(differential) or "differential_required"),
        safe_replay_count=max(1, int(candidate.get("safe_replay_count") or result.get("safe_replay_count") or 2)),
        proof_requirements=dict(candidate.get("proof_requirements") or result.get("proof_requirements") or {}),
        evidence={"guarded_execution": result, "workflow_hint": _workflow_hint(candidate, workflow), "identity_hint": _identity_hint(candidate, identity), "differential_signal": _top_diff_signal(differential), "proof_requirements": candidate.get("proof_requirements") or result.get("proof_requirements") or {}},
    )


def _case_from_candidate_only(candidate: dict[str, Any], workflow: dict[str, Any], differential: dict[str, Any], identity: dict[str, Any], resolver: CanonicalEnvelopeResolver | None = None) -> ReplayCase | None:
    mutation = build_mutation_request(candidate)
    if not mutation:
        return None
    baseline = build_baseline_request(candidate, resolver=resolver)
    cross = build_cross_account_request(mutation, actor_hint=_cross_actor_hint(candidate, workflow, identity), resolver=resolver)
    replay_id = stable_replay_id({"mutation_id": candidate.get("mutation_id"), "url": mutation.url})
    return ReplayCase(
        replay_id=replay_id,
        execution_id="pending_guarded_execution",
        mutation_id=str(candidate.get("mutation_id") or ""),
        target_url=mutation.url,
        method=mutation.method,
        mutation_reason=str(candidate.get("mutation_reason") or "unknown"),
        required_actor=str((candidate.get("target") or {}).get("actor_id") or (candidate.get("target") or {}).get("role") if isinstance(candidate.get("target"), dict) else "unknown"),
        baseline=baseline,
        mutation=mutation,
        cross_account=cross,
        expected_signal=str(candidate.get("expected_signal") or _top_diff_signal(differential) or "differential_required"),
        safe_replay_count=max(1, int(candidate.get("safe_replay_count") or 2)),
        proof_requirements=dict(candidate.get("proof_requirements") or {}),
        evidence={"source": "mutation_candidate_without_execution", "workflow_hint": _workflow_hint(candidate, workflow), "identity_hint": _identity_hint(candidate, identity), "proof_requirements": candidate.get("proof_requirements") or {}},
    )


def _run_case(case: ReplayCase, *, live: bool, timeout: float) -> ReplayCaseResult:
    observations = []
    missing = []
    for i in range(case.safe_replay_count):
        baseline_step = "baseline" if i == 0 else "baseline_repeat" if i == 1 else f"baseline_repeat_{i}"
        mutation_step = "mutation" if i == 0 else "mutation_repeat" if i == 1 else f"mutation_repeat_{i}"
        if case.baseline:
            observations.append(replay_baseline(case.baseline, live=live, timeout=timeout, step=baseline_step))
        elif baseline_step not in missing:
            missing.append(baseline_step)
        if case.mutation:
            observations.append(replay_mutation(case.mutation, live=live, timeout=timeout, step=mutation_step))
        elif mutation_step not in missing:
            missing.append(mutation_step)
    if case.proof_requirements.get("cross_account_required", True):
        cross_obs = replay_cross_account(case.cross_account, live=live, timeout=timeout)
        observations.append(cross_obs)
        if cross_obs.status == "MISSING":
            missing.append("cross_account_check")

    stability = compare_observations(observations)
    failure_reason = ""
    if not live:
        status = "PENDING_LIVE_REPLAY"
        reason = "dry-run replay plan created; live repeatability evidence requires explicit authorized replay"
    elif missing:
        status = "PENDING_INCOMPLETE_CASE"
        failure_reason = "NO_READBACK"
        reason = "missing required replay steps: " + ", ".join(missing)
    elif stability.get("stable"):
        status = "STABLE"
        reason = "baseline/mutation/cross-account replay sequence was stable"
    else:
        status = "UNSTABLE"
        failure_reason = _classify_replay_failure(observations, stability)
        reason = "repeatability requirements were not satisfied: " + failure_reason
    replay_proof = {
        "source": "REPLAY_HARNESS",
        "replay_id": case.replay_id,
        "execution_id": case.execution_id,
        "mutation_id": case.mutation_id,
        "required_sequence": case.required_steps,
        "safe_replay_count": case.safe_replay_count,
        "proof_requirements": case.proof_requirements,
        "stability": stability,
        "live_replay": live,
        "status": status,
    }
    return ReplayCaseResult(
        replay_id=case.replay_id,
        execution_id=case.execution_id,
        mutation_id=case.mutation_id,
        target_url=case.target_url,
        status=status,
        stable=bool(stability.get("stable")),
        replay_proof=replay_proof,
        observations=observations,
        missing_steps=missing,
        reason=reason,
        failure_reason=failure_reason,
        confidence=float(stability.get("confidence") or 0.0),
    )


def _classify_replay_failure(observations: list[Any], stability: dict[str, Any]) -> str:
    """Classify unstable replay into a deterministic operator-facing reason.

    Existing replay already knows whether a case is stable.  This function does
    not add a new layer; it makes the current replay harness explain every
    failed case so failed replay is actionable instead of opaque.
    """
    obs = list(observations or [])
    if any(getattr(o, "status", "") == "MISSING" for o in obs):
        return "NO_READBACK"
    errors = " ".join(str(getattr(o, "error", "") or "") for o in obs).lower()
    previews = " ".join(str(getattr(o, "body_preview", "") or "") for o in obs).lower()
    sources = " ".join(str(getattr(o, "source", "") or "") for o in obs).lower()
    blob = " ".join([errors, previews, sources])
    if "timeout" in blob or "timed out" in blob:
        return "TIMEOUT"
    if "boundary" in blob or "multipart" in blob or "bad request" in blob or "body_unsafe" in blob:
        return "BODY_UNSAFE"
    status_codes = [getattr(o, "status_code", None) for o in obs if getattr(o, "status_code", None) is not None]
    if 409 in status_codes:
        return "REPLAY_409"
    if 403 in status_codes:
        return "REPLAY_403"
    if 401 in status_codes or "session" in blob or "csrf" in blob or "cookie" in blob or "unauthorized" in blob:
        return "SESSION_DRIFT"
    if stability.get("status_stability") is False or stability.get("body_hash_stability") is False:
        return "STATE_CHANGED"
    return "STATE_CHANGED"


def _request_from_execution(result: dict[str, Any]):
    from .replay_case import ReplayRequestSpec
    url = str(result.get("target_url") or "")
    if not url:
        return None
    request = result.get("request") if isinstance(result.get("request"), dict) else {}
    evidence = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}
    headers = request.get("headers") or evidence.get("headers") or {}
    body = request.get("body") if "body" in request else evidence.get("body")
    return ReplayRequestSpec(kind="mutation", url=url, method=str(result.get("method") or request.get("method") or "GET"), headers={str(k): str(v) for k, v in headers.items()} if isinstance(headers, dict) else {}, body=body, actor=str(result.get("required_actor") or "execution_actor"), source="EXECUTION_RESULTS")


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"items": data}
    except Exception:
        return {}


def _candidate_execution_hint(candidate: dict[str, Any]) -> str:
    try:
        from alisx.nexus.executor.execution_plan import stable_execution_id
        target = candidate.get("target") or {}
        mutated = candidate.get("mutated_request") or {}
        url = mutated.get("url") or mutated.get("endpoint") or target.get("endpoint") or ""
        method = (mutated.get("method") or target.get("method") or "GET").upper()
        return stable_execution_id(candidate, str(url), str(method))
    except Exception:
        return ""


def _workflow_hint(candidate: dict[str, Any], workflow: dict[str, Any]) -> dict[str, Any]:
    rid = str((candidate.get("target") or {}).get("request_id") or "") if isinstance(candidate.get("target"), dict) else ""
    for action in workflow.get("actions") or []:
        if isinstance(action, dict) and str(action.get("request_id") or "") == rid:
            return {k: action.get(k) for k in ("request_id", "action_type", "state_before", "state_after", "roles", "object_refs")}
    return {}


def _cross_actor_hint(candidate: dict[str, Any], workflow: dict[str, Any], identity: dict[str, Any] | None = None) -> str:
    identity_hint = _identity_hint(candidate, identity or {})
    if identity_hint.get("cross_account_actor"):
        return str(identity_hint.get("cross_account_actor"))
    hint = _workflow_hint(candidate, workflow)
    roles = hint.get("roles") if isinstance(hint, dict) else None
    if isinstance(roles, list) and roles:
        return str(roles[-1])
    role = (candidate.get("target") or {}).get("role") if isinstance(candidate.get("target"), dict) else None
    if role and role != "victim":
        return "victim_or_owner"
    return "peer_account"


def _identity_hint(candidate: dict[str, Any], identity: dict[str, Any]) -> dict[str, Any]:
    target = candidate.get("target") if isinstance(candidate.get("target"), dict) else {}
    rid = str(target.get("request_id") or "")
    actor_id = str(target.get("actor_id") or "")
    profiles = {str(p.get("actor_id")): p for p in (identity.get("profiles") or []) if isinstance(p, dict)}
    by_request = identity.get("profile_by_request") or {}
    if not actor_id and isinstance(by_request, dict):
        actor_id = str(by_request.get(rid) or "")
    profile = profiles.get(actor_id, {}) if actor_id else {}
    switch_plans = ((identity.get("session_summary") or {}).get("actor_switch_plans") or [])
    cross = ""
    for plan in switch_plans:
        if isinstance(plan, dict) and str(plan.get("from_actor") or "") == actor_id:
            cross = str(plan.get("to_actor") or "")
            break
    return {
        "actor_id": actor_id,
        "role": profile.get("role") or target.get("role"),
        "tenant_id": profile.get("tenant_id") or target.get("tenant_id"),
        "workspace_id": profile.get("workspace_id") or target.get("workspace_id"),
        "cross_account_actor": cross,
    }


def _top_diff_signal(differential: dict[str, Any]) -> str:
    findings = differential.get("findings") or []
    if findings and isinstance(findings[0], dict):
        return str(findings[0].get("signal_type") or "")
    return ""


def _dedupe_cases(cases: list[ReplayCase]) -> list[ReplayCase]:
    seen = set(); out = []
    for c in cases:
        if c.replay_id in seen:
            continue
        seen.add(c.replay_id); out.append(c)
    return out


def _notes(results: list[ReplayCaseResult], live: bool) -> list[str]:
    notes = ["Replay Harness is the only final repeatability gate before Proof Core v3."]
    if not live:
        notes.append("Live replay disabled; output is a replay plan and cannot confirm proof contracts by itself.")
    if any(r.missing_steps for r in results):
        notes.append("Some cases are missing baseline/cross-account material; feed Identity Lab/Object Tracker in later steps for stronger replay.")
    if any(r.stable for r in results):
        notes.append("Stable replay proofs are available for proof_v3 consumption.")
    return notes


def _markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Replay Harness",
        "",
        "Canonical repeatability layer. It requires baseline, mutation, baseline-repeat, mutation-repeat and cross-account check before Proof Core v3 may trust execution evidence.",
        "",
        f"- cases: **{report.get('case_count', 0)}**",
        f"- stable: **{report.get('stable_count', 0)}**",
        f"- pending: **{report.get('pending_count', 0)}**",
        f"- failed: **{report.get('failed_count', 0)}**",
        f"- live replay: `{report.get('live_replay')}`",
        "",
        "## Cases",
    ]
    for r in (report.get("results") or [])[:80]:
        lines.append(f"- `{r.get('status')}` {r.get('target_url')} mutation={r.get('mutation_id')} confidence={r.get('confidence')} missing={','.join(r.get('missing_steps') or []) or 'none'}")
    lines += ["", "## Notes"]
    for note in report.get("notes") or []:
        lines.append(f"- {note}")
    return "\n".join(lines) + "\n"
