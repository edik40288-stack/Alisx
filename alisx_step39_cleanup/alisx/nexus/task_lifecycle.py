from __future__ import annotations

"""Canonical executable finding lifecycle.

This is the nervous system that was missing from the old golden pipeline.  It is
not another scanner.  It takes whatever the existing discovery/business/graphql/
mutation modules produced and forces every candidate through one explicit state
machine:

    DISCOVERED -> MATERIALIZED -> EXECUTED -> PROOF_ROUTED -> DECIDED

A task may stop, but it must stop with a precise blocker.  No module is allowed
anymore to leave a candidate as a vague idea after the golden execution point.
"""

from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse, parse_qs, urlencode
from alisx.core.env_policy import env_target_url, lab_max_power_enabled
import hashlib
import json
import os
import time

from alisx.evidence.private_material import is_redacted_value, materialize_private_envelope
from alisx.executor.unified_executor import UnifiedExecutor, ExecutionMode
from alisx.proof.proof_router import ProofRouter
from alisx.core.decision_contract import FindingCandidate, VerificationAttempt, EvidenceRef, FinalStatus
from alisx.decisions.decision_engine import DecisionEngine
from alisx.core.failure_suppression import failure_preflight, record_failure_result
from alisx.core.impact_readback import complete_impact_readback
from alisx.core.policy_authority import runtime_decision_authority
from alisx.core.verification_stage import classify_mapping

_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_NON_EXECUTABLE_SCHEMES = {"report", "state", "proof", "memory", "semantic", "direction"}
_CANDIDATE_KEYS = {
    "request", "request_envelope", "envelope", "url", "endpoint", "path", "graphql", "query", "operationName",
    "mutation", "attack_recipe", "replay_plan", "expected_behavior",
}
_REPORT_NAMES_HINTS = (
    "HYPOTHESIS", "CANDIDATE", "REPLAY", "MUTATION", "GRAPHQL", "EXPLOIT", "CHAIN", "TASK", "PRIORITY",
)


class TaskState(str, Enum):
    DISCOVERED = "DISCOVERED"
    MATERIALIZATION_BLOCKED = "MATERIALIZATION_BLOCKED"
    BLOCKED_SESSION_MISSING = "BLOCKED_SESSION_MISSING"
    MATERIALIZED = "MATERIALIZED"
    EXECUTION_BLOCKED = "EXECUTION_BLOCKED"
    EXECUTED = "EXECUTED"
    PROOF_ROUTED = "PROOF_ROUTED"
    DECIDED = "DECIDED"


@dataclass
class ExecutableFindingTask:
    task_id: str
    source_file: str = ""
    source_index: int = 0
    hypothesis: dict[str, Any] = field(default_factory=dict)
    envelope: dict[str, Any] = field(default_factory=dict)
    state: TaskState = TaskState.DISCOVERED
    blockers: list[str] = field(default_factory=list)
    execution: dict[str, Any] = field(default_factory=dict)
    proof: dict[str, Any] = field(default_factory=dict)
    decision: dict[str, Any] = field(default_factory=dict)
    trace: dict[str, Any] = field(default_factory=dict)
    journal: list[dict[str, Any]] = field(default_factory=list)

    def record(self, event: str, **data: Any) -> None:
        self.journal.append({"ts": time.time(), "event": event, **data})

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["state"] = self.state.value
        return d


_PSEUDO_AND_HOP_HEADERS = {
    "host", "content-length", "connection", "proxy-connection", "keep-alive",
    "transfer-encoding", "upgrade", "te", "trailer", "accept-encoding",
    ":authority", ":method", ":path", ":scheme",
}

def _sanitize_task_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        name = str(k).strip()
        lname = name.lower()
        if not name or lname.startswith(":") or lname in _PSEUDO_AND_HOP_HEADERS:
            continue
        if v is not None:
            out[name] = str(v)
    return out

def stable_task_id(seed: Any, prefix: str = "task") -> str:
    return f"{prefix}_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:20]


def run_task_lifecycle(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int = 250,
    executor: UnifiedExecutor | None = None,
) -> dict[str, Any]:
    """Run the canonical lifecycle over discovered candidates.

    The lifecycle reads both input captures and previous report artifacts.  This
    intentionally makes golden_pipeline the owner of execution instead of hoping
    individual modules remember to call an executor.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    proofs_dir.mkdir(parents=True, exist_ok=True)
    executor = executor or UnifiedExecutor()
    router = ProofRouter()

    effective_top = min(int(top), int(os.getenv("ALISX_LIFECYCLE_MAX_TASKS", "80") or "80"))
    materialization_index = build_materialization_index(input_dir=input_dir, reports_dir=reports_dir)
    raw_candidates = discover_candidate_records(input_dir=input_dir, reports_dir=reports_dir, top=effective_top, materialization_index=materialization_index)
    tasks: list[ExecutableFindingTask] = []
    endpoint_failures: dict[str, int] = {}
    endpoint_executed: dict[str, int] = {}
    for idx, raw in enumerate(raw_candidates[:effective_top]):
        task = build_task(raw, idx=idx)
        task.record("discovered", source_file=task.source_file)
        update_task_trace(task, queue_status="DISCOVERED")
        materialize_task(task, base_dir=reports_dir, materialization_index=materialization_index)
        if task.state == TaskState.MATERIALIZED:
            allowed, suppress_reason = failure_preflight(task.envelope)
            if not allowed:
                task.state = TaskState.EXECUTION_BLOCKED
                task.blockers.append(suppress_reason)
                task.record("execution_blocked", reason=suppress_reason, gate="failure_suppression")
            elif _execution_budget_exhausted(task.envelope, endpoint_executed, endpoint_failures):
                task.state = TaskState.EXECUTION_BLOCKED
                task.blockers.append("endpoint_execution_budget_exhausted")
                task.record("execution_blocked", reason="endpoint_execution_budget_exhausted")
            else:
                execute_task(task, executor=executor)
                _record_endpoint_budget(task, endpoint_executed, endpoint_failures)
        if task.state == TaskState.EXECUTED:
            route_proof_and_decide(task, router=router)
        tasks.append(task)

    rows = [t.to_dict() for t in tasks]
    counters = {
        "tasks": len(tasks),
        "materialized": sum(1 for t in tasks if t.state in {TaskState.MATERIALIZED, TaskState.EXECUTED, TaskState.PROOF_ROUTED, TaskState.DECIDED}),
        "executed": sum(1 for t in tasks if bool(t.execution.get("executed_check") or t.execution.get("executed") or t.execution.get("status") == "EXECUTED")),
        "decided": sum(1 for t in tasks if t.decision),
        # Step 7: do not collapse all success into one strict DecisionEngine
        # counter. confirmed_impact means an offensive impact was found;
        # confirmed_proof means report-ready/legal-grade proof exists.
        "confirmed_impact": sum(1 for t in tasks if _task_confirmed_impact(t)),
        "confirmed_proof": sum(1 for t in tasks if _task_confirmed_proof(t)),
        "confirmed_high_confidence": sum(1 for t in tasks if _task_status(t) == "CONFIRMED_HIGH_CONFIDENCE"),
        "confirmed": sum(1 for t in tasks if _task_confirmed_impact(t)),
        "refuted": sum(1 for t in tasks if _task_status(t) == "REFUTED"),
        "inconclusive": sum(1 for t in tasks if _task_status(t) == "INCONCLUSIVE"),
        "blocked": sum(1 for t in tasks if t.blockers),
    }
    blocker_counts: dict[str, int] = {}
    for t in tasks:
        for b in t.blockers:
            blocker_counts[b] = blocker_counts.get(b, 0) + 1
    result = {
        "generated_at": time.time(),
        "source": "alisx.nexus.task_lifecycle",
        "contract": "DiscoveryTask->Hypothesis->MaterializedRequest->LiveExecution->Evidence->ProofContract->Verdict",
        "counters": counters,
        "blocker_counts": blocker_counts,
        "rows": rows,
    }
    trace_rows = [task_trace_row(t) for t in tasks]
    trace_summary = summarize_trace(trace_rows)
    (reports_dir / "EXECUTABLE_TASK_LIFECYCLE.json").write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "TASK_LIFECYCLE_TRACE.json").write_text(json.dumps({"generated_at": time.time(), "source": "alisx.nexus.task_lifecycle", "summary": trace_summary, "rows": trace_rows}, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "TASK_LIFECYCLE_TRACE.md").write_text(render_trace_markdown(trace_rows, trace_summary), encoding="utf-8")
    (reports_dir / "EXECUTION_JOURNAL.json").write_text(json.dumps([{"task_id": t.task_id, "journal": t.journal, "trace": task_trace_row(t)} for t in tasks], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "LIFECYCLE_EXECUTION_RESULTS.json").write_text(json.dumps({"execution_results": [t.execution for t in tasks if t.execution]}, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "LIFECYCLE_DECISIONS.json").write_text(json.dumps({"decisions": [t.decision for t in tasks if t.decision]}, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return result



def update_task_trace(task: ExecutableFindingTask, **updates: Any) -> None:
    """Attach a human-auditable lifecycle trace to a task.

    This is intentionally redundant with the journal.  The journal is event-time
    detail; the trace is the one-row truth table that answers where the task died:
    policy, boundary, queue, materialization, executor, request, readback, decision.
    """
    task.trace.update({k: v for k, v in updates.items() if v is not None})
    task.trace.update(task_trace_row(task, include_trace=False))


def task_trace_row(task: ExecutableFindingTask, *, include_trace: bool = True) -> dict[str, Any]:
    env = task.envelope or {}
    execution = task.execution or {}
    decision = task.decision or {}
    proof = task.proof or {}
    output = execution.get("output") or {}
    adapter = output.get("adapter_result") or {} if isinstance(output, dict) else {}
    response_meta = adapter.get("response_metadata") or {} if isinstance(adapter, dict) else {}
    status_code = response_meta.get("status_code") or adapter.get("status_code") if isinstance(adapter, dict) else None
    source_module = str(task.hypothesis.get("module") or task.hypothesis.get("source") or task.hypothesis.get("engine") or task.hypothesis.get("hand_id") or task.source_file or "unknown")
    policy = task.trace.get("policy_decision") if include_trace else None
    if not policy:
        try:
            policy = runtime_decision_authority().decide_execution(env, source=source_module).to_dict()
        except Exception as exc:
            policy = {"action": "UNKNOWN", "reason": f"policy_trace_error:{exc}"}
    materialization_status = task.trace.get("materialization_status") or env.get("materialization_status") or ("BLOCKED" if task.state == TaskState.MATERIALIZATION_BLOCKED else "MATERIALIZED" if task.state in {TaskState.MATERIALIZED, TaskState.EXECUTED, TaskState.PROOF_ROUTED, TaskState.DECIDED} else "PENDING")
    executor_status = task.trace.get("executor_status") or ("EXECUTED" if _task_executed_live(task) else "BLOCKED" if task.state == TaskState.EXECUTION_BLOCKED else "NOT_REACHED" if task.state in {TaskState.DISCOVERED, TaskState.MATERIALIZATION_BLOCKED, TaskState.MATERIALIZED} else str(task.state.value))
    readback = execution.get("impact_readback") or {}
    readback_status = task.trace.get("readback_status") or ("READBACK_VERIFIED" if execution.get("readback_verified") else "READBACK_ATTEMPTED_NOT_VERIFIED" if readback else "NOT_REACHED")
    final_decision = str(decision.get("status") or decision.get("verdict") or "NOT_DECIDED")
    verification_stage = str(decision.get("verification_stage") or "")
    if not verification_stage and decision:
        try:
            verification_stage = classify_mapping(decision).value
        except Exception:
            verification_stage = "UNKNOWN"
    dead_at = ""
    if task.state == TaskState.MATERIALIZATION_BLOCKED:
        dead_at = "materialization"
    elif task.state == TaskState.EXECUTION_BLOCKED:
        dead_at = "execution"
    elif decision and final_decision not in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}:
        dead_at = "decision"
    elif not decision and task.state == TaskState.EXECUTED:
        dead_at = "proof_or_decision"
    row = {
        "task_id": task.task_id,
        "source_module": source_module,
        "source_file": task.source_file,
        "source_index": task.source_index,
        "bug_class": task.hypothesis.get("bug_class") or env.get("bug_class") or (task.hypothesis.get("meta") or {}).get("class_playbook"),
        "method": env.get("method"),
        "url": env.get("url"),
        "actor": env.get("role") or env.get("actor") or env.get("capture_role"),
        "victim_pair": env.get("victim_pair") or env.get("paired_role") or env.get("victim_identity") or task.hypothesis.get("victim_identity"),
        "object_id": (env.get("object_ids") or task.hypothesis.get("object_ids") or task.hypothesis.get("object_id") or ""),
        "policy_decision": policy,
        "boundary_decision": (policy.get("action") if isinstance(policy, dict) else str(policy)),
        "queue_status": task.trace.get("queue_status") or ("QUEUED" if task.state != TaskState.DISCOVERED else "DISCOVERED"),
        "materialization_status": materialization_status,
        "executor_status": executor_status,
        "request_status": {"status_code": status_code, "reason": execution.get("reason"), "mode": execution.get("mode")},
        "readback_status": readback_status,
        "final_decision": final_decision,
        "verification_stage": verification_stage or "NOT_DECIDED",
        "blockers": list(task.blockers),
        "dead_at": dead_at,
        "state": task.state.value,
        "live_executed": _task_executed_live(task),
        "live_replay_observed": bool(execution.get("live_replay_observed")),
        "readback_verified": bool(execution.get("readback_verified")),
        "state_changed": bool(execution.get("state_changed")),
        "journal_events": [j.get("event") for j in (task.journal or [])],
    }
    if include_trace and task.trace:
        row["trace_overrides"] = dict(task.trace)
    return row


def summarize_trace(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def count(key: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in rows:
            val = r.get(key)
            if isinstance(val, dict):
                val = val.get("action") or val.get("reason") or "dict"
            sval = str(val or "")
            out[sval] = out.get(sval, 0) + 1
        return out
    return {
        "task_count": len(rows),
        "by_state": count("state"),
        "by_dead_at": count("dead_at"),
        "by_materialization_status": count("materialization_status"),
        "by_executor_status": count("executor_status"),
        "by_readback_status": count("readback_status"),
        "by_final_decision": count("final_decision"),
        "live_executed": sum(1 for r in rows if r.get("live_executed")),
        "readback_verified": sum(1 for r in rows if r.get("readback_verified")),
        "confirmed_without_execution": sum(1 for r in rows if str(r.get("final_decision")).upper().startswith("CONFIRMED") and not r.get("live_executed")),
    }


def render_trace_markdown(rows: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    lines = ["# ALIS X — Task Lifecycle Trace", "", "Canonical trace of every executable candidate from discovery to final decision.", "", "## Summary", ""]
    for k, v in summary.items():
        lines.append(f"- **{k}**: `{v}`")
    lines.extend(["", "## Rows", "", "| task | source | policy | materialization | executor | request | readback | final | dead_at |", "|---|---|---|---|---|---|---|---|---|"])
    for r in rows[:300]:
        policy = r.get("policy_decision") or {}
        policy_action = policy.get("action") if isinstance(policy, dict) else str(policy)
        req = r.get("request_status") or {}
        request_status = req.get("status_code") or req.get("reason") or "-"
        lines.append("| {task} | {src} | {pol} | {mat} | {exe} | {req} | {rb} | {fin} | {dead} |".format(
            task=str(r.get("task_id") or "")[:18],
            src=str(r.get("source_module") or "")[:32].replace("|", "/"),
            pol=str(policy_action or "")[:24],
            mat=str(r.get("materialization_status") or "")[:24],
            exe=str(r.get("executor_status") or "")[:24],
            req=str(request_status)[:24],
            rb=str(r.get("readback_status") or "")[:24],
            fin=str(r.get("final_decision") or "")[:24],
            dead=str(r.get("dead_at") or "-")[:18],
        ))
    return "\n".join(lines) + "\n"



def _task_status(task: ExecutableFindingTask) -> str:
    return str(task.decision.get("status") or task.decision.get("verdict") or "").upper()


def _task_reporting_verdict(task: ExecutableFindingTask) -> str:
    return str(task.decision.get("reporting_verdict") or "").upper()


def _task_offensive_verdict(task: ExecutableFindingTask) -> str:
    return str(task.decision.get("offensive_verdict") or "").upper()


def _proof_confirmed(task: ExecutableFindingTask) -> bool:
    return str(task.proof.get("verdict") or task.proof.get("status") or "").upper() in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}


def _task_executed_live(task: ExecutableFindingTask) -> bool:
    return bool(task.execution.get("executed_check") or task.execution.get("executed") or task.execution.get("status") == "EXECUTED")


def _task_confirmed_impact(task: ExecutableFindingTask) -> bool:
    # Step 12 contract: no live replay / execution means no confirmed impact,
    # even if a reasoning/proof artifact says CONFIRMED.
    return _task_executed_live(task) and (
        _task_status(task) in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}
        or _task_offensive_verdict(task) == "CONFIRMED"
        or _proof_confirmed(task)
    )


def _task_confirmed_proof(task: ExecutableFindingTask) -> bool:
    return _task_executed_live(task) and (
        _task_status(task) == "CONFIRMED"
        or _task_reporting_verdict(task) == "REPORT_READY"
        or (str(task.proof.get("verdict") or task.proof.get("status") or "").upper() == "CONFIRMED" and bool(task.proof.get("evidence_refs")))
    )

def discover_candidate_records(*, input_dir: Path, reports_dir: Path, top: int = 250, materialization_index: dict[str, list[dict[str, Any]]] | None = None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    # Execution-critical queues first.  The old scanner walked report files in
    # arbitrary order, so concrete playbook chains could be pushed out by generic
    # reasoning rows.  These queues are canonical handoff sources and must be
    # preserved before broad report discovery.
    priority_files = (
        "BUG_CLASS_EXECUTION_TASKS.json",
        "BRAIN_APPROVED_HANDS_QUEUE.json",
        "HYPOTHESIS_POOL_ACTIVE_TASKS.json",
        "HYPOTHESIS_POOL.json",
        "PROMOTED_EXECUTION_TASKS.json",
        "ORGANISM_TASK_QUEUE.json",
    )

    def add_from_path(path: Path, *, priority_source: bool = False) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        for i, row in enumerate(_walk_candidate_rows(data)):
            if not _looks_executable(row):
                continue
            item = dict(row)
            item.setdefault("_source_file", str(path))
            item.setdefault("_source_index", i)
            if priority_source:
                item["_priority_execution_source"] = True
            records.append(item)

    for name in priority_files:
        p = reports_dir / name
        if p.exists():
            add_from_path(p, priority_source=True)

    for base in (reports_dir, input_dir):
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.json")):
            if path.name.startswith(("EXECUTABLE_TASK_LIFECYCLE", "EXECUTION_JOURNAL", "LIFECYCLE_")):
                continue
            if path.name in priority_files:
                continue
            add_from_path(path)
            if len(records) >= top * 6:
                break
            if len(records) >= top * 6:
                break

    # Prefer records that already contain concrete wire material, then stateful
    # mutations/chains.  Dedupe by normalized request shape, but never let broad
    # reasoning rows evict explicit bug-class playbook steps.
    scored: list[tuple[int, str, dict[str, Any]]] = []
    seen: set[str] = set()
    for r in records:
        env = normalize_envelope(r)
        if not _is_concrete_http_or_ws_envelope(env):
            continue
        if _mutating_without_body(env) and not _can_recover_body(env, materialization_index or {}):
            continue
        key = stable_task_id({"method": env.get("method"), "url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql"), "bug_class": r.get("bug_class")}, prefix="dedupe")
        if key in seen:
            continue
        seen.add(key)
        priority_bonus = 10000 if r.get("_priority_execution_source") else 0
        playbook_bonus = 20000 if r.get("bug_class") else 0
        scored.append((_candidate_score(r, env) + priority_bonus + playbook_bonus, key, r))
    scored.sort(key=lambda x: x[0], reverse=True)

    # Guarantee at least one complete pass of every explicit bug-class step that
    # survived materialization filtering.  The remaining budget is filled by
    # normal priority order.
    bug_rows = [r for _, _, r in scored if r.get("bug_class")]
    other_rows = [r for _, _, r in scored if not r.get("bug_class")]
    selected: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    for r in bug_rows:
        selected.append(r); seen_ids.add(id(r))
    for r in other_rows:
        if len(selected) >= top:
            break
        if id(r) not in seen_ids:
            selected.append(r)
    return selected[:max(top, len(bug_rows))]


def build_task(raw: dict[str, Any], *, idx: int = 0) -> ExecutableFindingTask:
    env = normalize_envelope(raw)
    tid = str(raw.get("task_id") or raw.get("candidate_id") or raw.get("id") or stable_task_id({"raw": raw, "idx": idx}))
    return ExecutableFindingTask(task_id=tid, source_file=str(raw.get("_source_file") or ""), source_index=int(raw.get("_source_index") or idx), hypothesis=dict(raw), envelope=env)


def materialize_task(task: ExecutableFindingTask, *, base_dir: str | Path | None = None, materialization_index: dict[str, list[dict[str, Any]]] | None = None) -> None:
    env = normalize_envelope(task.hypothesis, fallback=task.envelope)
    index = materialization_index or {}
    env = recover_wire_request(env, index)
    env = bind_session_context(env, index)
    if env.get("session_binding_status") == "missing_required_session":
        task.blockers.append("BLOCKED_SESSION_MISSING")
        task.state = TaskState.BLOCKED_SESSION_MISSING
        task.envelope = env
        task.record("session_binding_blocked", actor=env.get("role"), reason="required_session_missing")
        update_task_trace(task, materialization_status="BLOCKED_SESSION_MISSING", queue_status="BLOCKED_SESSION_MISSING", executor_status="NOT_REACHED")
        return
    env = materialize_private_envelope(env, base_dir=base_dir)
    try:
        policy_decision = runtime_decision_authority().decide_execution(env, source=str(task.hypothesis.get("module") or task.hypothesis.get("source") or task.source_file or "task_lifecycle")).to_dict()
    except Exception as exc:
        policy_decision = {"action": "UNKNOWN", "reason": f"policy_error:{exc}"}
    update_task_trace(task, policy_decision=policy_decision, boundary_decision=policy_decision.get("action"), queue_status="MATERIALIZATION_STARTED")
    blockers = validate_materialized_envelope(env)
    if blockers:
        task.blockers.extend(blockers)
        task.state = TaskState.MATERIALIZATION_BLOCKED
        task.envelope = env
        task.record("materialization_blocked", blockers=blockers)
        update_task_trace(task, materialization_status="BLOCKED", queue_status="MATERIALIZATION_BLOCKED")
        return
    task.envelope = env
    task.state = TaskState.MATERIALIZED
    task.record("materialized", method=env.get("method"), url=env.get("url"), mode=execution_mode_for(env))
    update_task_trace(task, materialization_status=env.get("materialization_status") or "MATERIALIZED", queue_status="MATERIALIZED_READY_FOR_EXECUTION")


def execute_task(task: ExecutableFindingTask, *, executor: UnifiedExecutor) -> None:
    mode = execution_mode_for(task.envelope)
    update_task_trace(task, queue_status="EXECUTOR_DISPATCHED", executor_status="RUNNING")
    result = executor.execute({"candidate_id": task.task_id, "request": task.envelope, "engine": "task_lifecycle"}, engine="task_lifecycle", mode=mode)
    task.execution = result.to_dict()
    # Preserve the actual wire request produced by private/materialization, so
    # proof and audit can see what was truly sent.
    task.execution.setdefault("request_envelope", task.envelope)
    task.execution.setdefault("evidence_refs", [])
    _attach_retry_profile(task.execution, task.envelope)
    if result.executed_check:
        # Step 13: mutation/read execution is not proof until we verify impact.
        # Perform concrete readback probes immediately while the same executor,
        # session and materialized request context are still available.
        readback = complete_impact_readback(task.envelope, task.execution, executor)
        task.execution["impact_readback"] = readback
        task.execution["readback_verified"] = bool(readback.get("readback_verified"))
        task.execution["state_changed"] = bool(readback.get("state_changed"))
        task.execution["live_replay_observed"] = bool(readback.get("live_readback_count", 0) > 0)
        if readback.get("readback_verified"):
            task.execution.setdefault("evidence_refs", []).append(f"impact_readback:{task.task_id}")
        task.state = TaskState.EXECUTED
        task.record("executed", status=result.status.value, reason=result.reason, readback_verified=bool(readback.get("readback_verified")))
        update_task_trace(task, executor_status="EXECUTED", queue_status="EXECUTED_READY_FOR_PROOF", request_status={"status": result.status.value, "reason": result.reason}, readback_status="READBACK_VERIFIED" if readback.get("readback_verified") else "READBACK_ATTEMPTED_NOT_VERIFIED")
    else:
        task.state = TaskState.EXECUTION_BLOCKED
        reason = result.reason or "execution_not_live"
        task.blockers.append(reason)
        task.record("execution_blocked", status=result.status.value, reason=reason)
        update_task_trace(task, executor_status="BLOCKED", queue_status="EXECUTION_BLOCKED", request_status={"status": result.status.value, "reason": reason}, readback_status="NOT_REACHED")


def route_proof_and_decide(task: ExecutableFindingTask, *, router: ProofRouter) -> None:
    routed = router.route(task.to_dict())
    task.proof = routed.get("proof") or {}

    # ProofRouter is a classifier, not the final authority.  Force every live
    # candidate through DecisionEngine so Door -> Keyring -> Mutation Campaign is
    # not only a late report decoration.
    candidate = FindingCandidate(
        candidate_id=task.task_id,
        title=str(task.hypothesis.get("title") or task.hypothesis.get("name") or "lifecycle_candidate"),
        source="task_lifecycle",
        target={"request": task.envelope},
        hypothesis=str(task.hypothesis.get("hypothesis") or task.hypothesis.get("description") or ""),
        impact=str(task.hypothesis.get("impact") or task.proof.get("impact") or "live execution candidate"),
        safety_classification="authorized_lab_boundary",
        metadata={**dict(task.hypothesis or {}), "proof_router": task.proof},
    )
    refs = [EvidenceRef(ref_id=str(ref), kind="lifecycle_execution") for ref in (task.execution.get("evidence_refs") or task.proof.get("evidence_refs") or [])]
    if task.execution.get("impact_readback"):
        refs.append(EvidenceRef(ref_id=f"impact_readback:{task.task_id}", kind="impact_readback"))
    adapter = ((task.execution.get("output") or {}).get("adapter_result") or {}) if isinstance(task.execution.get("output"), dict) else {}
    response_meta = adapter.get("response_metadata") or {}
    attempt = VerificationAttempt(
        attempt_id=str(task.execution.get("candidate_id") or task.task_id),
        engine="task_lifecycle.initial_execution",
        executed_check=bool(task.execution.get("executed_check")),
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=refs,
        reproducibility="live_executed" if task.execution.get("executed_check") else "not_checked",
        safety_classification="authorized_lab_boundary",
        details={
            "executor": str(task.execution.get("mode") or "http").lower().replace("-", "_"),
            "live_executed": bool(task.execution.get("executed_check")),
            "live_replay_observed": bool(task.execution.get("live_replay_observed")),
            "status_code": response_meta.get("status_code") or adapter.get("status_code"),
            "response_body": adapter.get("body_sample"),
            "readback_verified": bool(task.execution.get("readback_verified")),
            "state_changed": bool(task.execution.get("state_changed")),
            "impact_readback": task.execution.get("impact_readback") or {},
            "execution_result": task.execution,
            "observation": {"expected_deny": (task.envelope.get("expected_behavior") or {}).get("deny_expected")},
        },
    )
    decision = DecisionEngine().decide(candidate, [attempt], observation={"expected_deny": (task.envelope.get("expected_behavior") or {}).get("deny_expected")}, expected_policy="deny_or_sanitize", impact=candidate.impact)
    task.decision = decision.to_dict()
    task.decision.setdefault("proof_router_preview", routed.get("decision") or {})
    task.state = TaskState.DECIDED
    task.record("decided", verdict=task.decision.get("status"), reason=task.decision.get("reason"), attempts=len(task.decision.get("attempts") or []))
    update_task_trace(task, queue_status="DECIDED", executor_status="EXECUTED" if _task_executed_live(task) else "NOT_EXECUTED", final_decision=task.decision.get("status") or task.decision.get("verdict"), readback_status="READBACK_VERIFIED" if task.execution.get("readback_verified") else "READBACK_NOT_VERIFIED")


def normalize_envelope(raw: dict[str, Any], fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    fallback = dict(fallback or {})
    row = dict(raw or {})
    for key in ("request_envelope", "envelope", "request", "materialized_request", "wire_request"):
        if isinstance(row.get(key), dict):
            nested = dict(row[key])
            merged = {**row, **nested}
            row = merged
            break
    env = dict(fallback)
    env.update({k: v for k, v in row.items() if k not in {"results", "rows", "items"}})
    raw_url = str(env.get("url") or env.get("endpoint") or env.get("path") or "")
    if not raw_url and _graphql_from(env):
        raw_url = "/graphql"
    env["url"] = _repair_url_from_env_target(raw_url)
    method_explicit = _method_was_explicit(row, fallback)
    method = str(env.get("method") or _infer_method(env)).upper()
    if _graphql_from(env) and (not method_explicit or method == "GET"):
        # GraphQL transport is POST unless a non-GET method was explicitly and
        # intentionally supplied.  Never let a report-only GET downgrade become
        # the replay method for an operation payload.
        method = "POST"
    env["method"] = method
    env["_method_explicit"] = bool(method_explicit)
    env.setdefault("target_host", urlparse(str(env.get("url") or "")).hostname or str(env.get("host") or ""))
    env.setdefault("role", env.get("actor") or env.get("source_role") or "attacker")
    env.setdefault("auth_context_id", env.get("auth_context_id") or env.get("session_id") or f"auth_{env.get('role','unknown')}")
    env["headers"] = _sanitize_task_headers(env.get("headers") or env.get("request_headers") or {})
    env.setdefault("source_capture_id", env.get("capture_id") or env.get("candidate_id") or stable_task_id(env, prefix="capture"))
    env.setdefault("expected_behavior", _expected_behavior(env))
    if "body" not in env and "json" in env:
        env["body"] = env.get("json")
    if "graphql" not in env:
        gql = _graphql_from(env)
        if gql:
            env["graphql"] = gql
    env.setdefault("object_ids", _object_ids_from(env))
    env["dry_run"] = False if os.getenv("ALISX_LAB_MAX_POWER", "false").lower() in {"1", "true", "yes", "on"} else bool(env.get("dry_run", True))
    return env




def _method_was_explicit(row: dict[str, Any], fallback: dict[str, Any] | None = None) -> bool:
    fallback = fallback or {}
    if "method" in row and row.get("method") not in (None, ""):
        return True
    if "method" in fallback and fallback.get("method") not in (None, ""):
        return True
    for key in ("request_envelope", "envelope", "request", "materialized_request", "wire_request"):
        nested = row.get(key) if isinstance(row, dict) else None
        if isinstance(nested, dict) and nested.get("method") not in (None, ""):
            return True
    return False


def _preserved_execution_method(env: dict[str, Any], match: dict[str, Any]) -> str:
    """Keep captured mutating methods; never downgrade them to GET.

    A report/hypothesis can be only an endpoint reference.  normalize_envelope() 
    used to infer GET for those rows, and recovery then replayed a captured POST
    endpoint as GET, producing 405s.  The captured wire method is authoritative
    for state-changing requests unless the task explicitly supplies another
    non-GET method.  GraphQL operations are always POST on replay.
    """
    env_method = str(env.get("method") or "").upper()
    match_method = str(match.get("method") or "").upper()
    explicit = bool(env.get("_method_explicit"))
    is_graphql = bool(env.get("graphql") or match.get("graphql") or "graphql" in str(env.get("url") or match.get("url") or "").lower())
    if is_graphql:
        return "POST"
    if match_method in _MUTATING_METHODS and (not explicit or env_method in {"", "GET", "HEAD", "OPTIONS"}):
        return match_method
    if explicit and env_method:
        return env_method
    return match_method or env_method or "GET"

def validate_materialized_envelope(env: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if not _is_concrete_http_or_ws_envelope(env):
        blockers.append("non_executable_artifact")
    if not env.get("url") and not env.get("graphql"):
        blockers.append("missing_url_or_graphql")
    method = str(env.get("method") or "GET").upper()
    if method in _MUTATING_METHODS and env.get("body") in (None, "", {}, []) and env.get("json") in (None, "", {}, []) and not env.get("graphql"):
        blockers.append("missing_body_for_mutating_request")
    headers = env.get("headers") or {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() in {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"} and is_redacted_value(v):
                blockers.append(f"redacted_private_header:{k}")
    if env.get("metadata_only") and not env.get("wire_request_verified") and not lab_max_power_enabled():
        blockers.append("metadata_only_not_executable")
    return sorted(set(blockers))


def execution_mode_for(env: dict[str, Any]) -> str:
    payload = env.get("graphql") or env.get("body") or env.get("json") or {}
    url = str(env.get("url") or "").lower()
    if url.startswith(("ws://", "wss://")) or env.get("websocket"):
        return ExecutionMode.WEBSOCKET_METADATA.value
    if env.get("race") or env.get("race_batch") or env.get("concurrency") or env.get("batch"):
        return ExecutionMode.RACE_BATCH.value
    if "graphql" in url or env.get("operationName") or env.get("graphql_query") or (isinstance(payload, dict) and ("query" in payload or "operationName" in payload)):
        return ExecutionMode.GRAPHQL_REPLAY.value
    if env.get("browser_context") or env.get("cdp_target"):
        return ExecutionMode.BROWSER_NATIVE.value
    return ExecutionMode.RAW_HTTP.value


def _walk_candidate_rows(data: Any) -> Iterable[dict[str, Any]]:
    if isinstance(data, dict):
        if _looks_executable(data):
            yield data
        for key in ("rows", "items", "results", "candidates", "hypotheses", "tasks", "plans", "replay_plans", "execution_tasks", "attack_recipes"):
            value = data.get(key)
            if isinstance(value, list):
                for item in value:
                    yield from _walk_candidate_rows(item)
        # Do not recursively treat arbitrary nested body/graphql dicts as new
        # candidates. Candidate containers are handled via the explicit list keys
        # above; descending into every dict caused one wire request to split into
        # multiple fake tasks.
    elif isinstance(data, list):
        for item in data:
            yield from _walk_candidate_rows(item)


def _looks_executable(row: Any) -> bool:
    if not isinstance(row, dict):
        return False
    if any(k in row for k in _CANDIDATE_KEYS):
        if row.get("url") or row.get("endpoint") or row.get("path") or row.get("request") or row.get("request_envelope") or row.get("graphql") or row.get("query"):
            return True
    return False


def _candidate_score(raw: dict[str, Any], env: dict[str, Any]) -> int:
    blob = json.dumps(raw, default=str).lower()
    score = 0
    if env.get("url") or env.get("graphql"):
        score += 20
    if str(env.get("method") or "GET").upper() in _MUTATING_METHODS:
        score += 20
    if env.get("body") not in (None, "", {}, []):
        score += 10
    if env.get("private_evidence") or env.get("private_evidence_ref"):
        score += 10
    if any(x in blob for x in ("graphql", "mutation", "race", "chain", "exploit", "idor", "bypass", "wallet", "admin")):
        score += 25
    if env.get("expected_behavior"):
        score += 10
    return score


def _infer_method(env: dict[str, Any]) -> str:
    if env.get("operationName") or env.get("graphql") or env.get("query"):
        return "POST"
    if env.get("body") not in (None, "", {}, []) or env.get("json") not in (None, "", {}, []):
        return "POST"
    return "GET"


def _graphql_from(env: dict[str, Any]) -> dict[str, Any] | None:
    if isinstance(env.get("graphql"), dict):
        return env["graphql"]
    if env.get("query") or env.get("operationName") or env.get("variables"):
        return {"query": env.get("query") or env.get("graphql_query") or "", "operationName": env.get("operationName"), "variables": env.get("variables") or {}}
    body = env.get("body") or env.get("json")
    if isinstance(body, dict) and ("query" in body or "operationName" in body):
        return {"query": body.get("query") or "", "operationName": body.get("operationName"), "variables": body.get("variables") or {}}
    return None


def _object_ids_from(env: dict[str, Any]) -> list[dict[str, Any]]:
    existing = env.get("object_ids")
    if isinstance(existing, list) and existing:
        return existing
    out: list[dict[str, Any]] = []
    def visit(value: Any, path: str = "") -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                visit(v, f"{path}.{k}" if path else str(k))
        elif isinstance(value, list):
            for i, v in enumerate(value):
                visit(v, f"{path}[{i}]")
        elif isinstance(value, str):
            s = value.strip()
            if len(s) >= 6 and any(ch.isdigit() for ch in s) and any(ch.isalpha() for ch in s):
                if any(h in path.lower() for h in ("id", "ref", "key", "token", "wallet", "quote", "case", "intent", "user", "account")):
                    out.append({"path": path, "value": s, "kind": path.rsplit('.', 1)[-1] or "opaque"})
    visit(env.get("url"), "url")
    # Explicitly parse URL path/query numeric ids; numeric-only account ids are
    # common in local polygons and must not be ignored.
    try:
        parsed = urlparse(str(env.get("url") or ""))
        for idx, part in enumerate([p for p in parsed.path.split("/") if p]):
            if part.isdigit() or (len(part) >= 6 and any(c.isdigit() for c in part)):
                out.append({"path": f"url.path[{idx}]", "value": part, "kind": "path_id"})
        for k, vals in __import__("urllib.parse").parse.parse_qs(parsed.query, keep_blank_values=True).items():
            if any(h in k.lower() for h in ("id", "user", "account", "wallet", "object", "owner")):
                for v in vals:
                    if v:
                        out.append({"path": f"url.query.{k}", "value": str(v), "kind": k})
    except Exception:
        pass
    visit(env.get("body") or env.get("json") or env.get("graphql"), "body")
    # Dedupe by value/path.
    seen = set(); dedup=[]
    for item in out:
        key=(item.get("path"), item.get("value"))
        if key not in seen:
            seen.add(key); dedup.append(item)
    return dedup[:40]


def _repair_url_from_env_target(raw_url: str) -> str:
    """Repair common capture/report URL shapes using ALISX_TARGET_URL.

    This removes noisy scheme_missing blockers without widening scope: relative
    paths and schemeless target-host URLs are anchored to the operator-approved
    env target. Unrelated absolute URLs remain unchanged for normal scope checks.
    """
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.scheme in {"http", "https", "ws", "wss"}:
        return raw
    base = env_target_url().rstrip("/")
    if not base:
        return raw
    base_parsed = urlparse(base)
    scheme = base_parsed.scheme or "http"
    target_host = (base_parsed.hostname or "").lower()
    if raw.startswith("/"):
        return base + raw
    # Schemeless authority form: 127.0.0.1:8000/graphql, api.example/a.
    first = raw.split("/", 1)[0].lower().strip("[]")
    first_host = first.split(":", 1)[0]
    if first_host and (first_host == target_host or first_host in {"localhost", "127.0.0.1", "::1"} or first_host.startswith("127.")):
        return f"{scheme}://{raw}"
    # Plain endpoint names from reports (graphql, api/items) are target-relative.
    if ":" not in first and "." not in first:
        return base + "/" + raw.lstrip("/")
    return raw



def build_materialization_index(*, input_dir: Path, reports_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """Index concrete captured/canonical wire requests for later task materialization.

    Report modules often emit proof/planning rows that contain only endpoint +
    method.  Those rows are useful for reasoning, but they are not executable
    until they are joined back to an observed request envelope with headers,
    body, role and auth context.
    """
    index: dict[str, list[dict[str, Any]]] = {}
    for base in (input_dir, reports_dir):
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.json")):
            if path.name.startswith(("EXECUTABLE_TASK_LIFECYCLE", "EXECUTION_JOURNAL", "LIFECYCLE_")):
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            for row in _walk_all_dicts(data):
                env = normalize_envelope(row)
                if not _is_concrete_http_or_ws_envelope(env):
                    continue
                if not env.get("url"):
                    continue
                # Only store rows that carry real wire value.  A bare report row
                # with no headers/body/session should not become its own source
                # of truth for state-changing replay.
                if not (env.get("headers") or env.get("body") not in (None, "", {}, []) or env.get("json") not in (None, "", {}, []) or env.get("graphql") or env.get("auth_context_id")):
                    continue
                env["_materialization_source_file"] = str(path)
                for key in _materialization_keys(env):
                    index.setdefault(key, []).append(env)
    for rows in index.values():
        rows.sort(key=_wire_quality_score, reverse=True)
    return index


def recover_wire_request(env: dict[str, Any], index: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Recover executable wire shape from observed concrete requests.

    State-changing requests must not be invented from endpoint + a tiny synthetic
    body.  For POST/PUT/PATCH/DELETE and GraphQL replay we clone the captured
    request shape (headers, content-type, body/data/json/graphql and session
    references) and then apply only explicit target-field mutations.  The task
    keeps its requested URL/method/actor, but the payload comes from the real
    captured browser/API request.
    """
    env = dict(env or {})
    if not _is_concrete_http_or_ws_envelope(env):
        return env
    match = _best_materialization_match(env, index)
    method_needs_preservation = bool(match and _preserved_execution_method(env, match) != str(env.get("method") or "GET").upper())
    if not _needs_materialization(env) and not _requires_request_clone(env) and not method_needs_preservation:
        return env
    if not match:
        env["materialization_status"] = "no_wire_match"
        return env
    merged = _clone_captured_request(env, match) if _requires_request_clone(env) else dict(env)
    if not _requires_request_clone(env):
        for key in ("headers", "request_headers", "body", "json", "data", "graphql", "auth_context_id", "session_id", "profile_id", "cookie_ref", "cookies_ref", "private_evidence", "private_evidence_ref", "target_host", "source_capture_id", "capture_role", "role"):
            if merged.get(key) in (None, "", {}, []):
                val = match.get(key)
                if val not in (None, "", {}, []):
                    merged[key] = val
    merged["method"] = _preserved_execution_method(env, match)
    merged["url"] = env.get("url") or match.get("url")
    merged["mutation_method_preserved"] = str(merged.get("method") or "").upper() == str(match.get("method") or merged.get("method") or "").upper()
    merged["captured_method"] = str(match.get("method") or "").upper() or None
    merged["target_host"] = urlparse(str(merged.get("url") or "")).hostname or str(merged.get("target_host") or "")
    merged["materialization_status"] = "cloned_from_captured_request" if _requires_request_clone(env) else "recovered_from_wire_index"
    merged["materialization_source_file"] = match.get("_materialization_source_file")
    return merged


def _requires_request_clone(env: dict[str, Any]) -> bool:
    method = str(env.get("method") or "GET").upper()
    url = str(env.get("url") or "").lower()
    return method in _MUTATING_METHODS or "graphql" in url or bool(env.get("graphql") or env.get("operationName"))


def _clone_captured_request(env: dict[str, Any], match: dict[str, Any]) -> dict[str, Any]:
    merged = dict(env or {})
    # Clone headers/content-type exactly as executable shape, but keep them
    # sanitized for httpx/browser executors.  Session binding may overwrite only
    # actor-specific auth headers later.
    match_headers = _sanitize_task_headers(match.get("headers") or match.get("request_headers") or {})
    if match_headers:
        merged["headers"] = dict(match_headers)
        merged.setdefault("request_headers", dict(match_headers))
    for key in ("body", "json", "data", "graphql"):
        if key in merged:
            merged.pop(key, None)
    for key in ("body", "json", "data", "graphql"):
        val = _deepcopy_jsonish(match.get(key))
        if val not in (None, "", {}, []):
            merged[key] = val
    for key in ("auth_context_id", "session_id", "profile_id", "cookie_ref", "cookies_ref", "private_evidence", "private_evidence_ref", "source_capture_id", "capture_role"):
        if match.get(key) not in (None, "", {}, []):
            merged[key] = match.get(key)
    merged = _apply_target_body_mutations(merged, env)
    return merged


def _deepcopy_jsonish(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, default=str))
    except Exception:
        return value


def _apply_target_body_mutations(merged: dict[str, Any], original_env: dict[str, Any]) -> dict[str, Any]:
    mutations = _extract_body_mutations(original_env)
    if not mutations:
        return merged
    content_type = _header_lookup(merged.get("headers") or {}, "content-type").lower()
    if merged.get("json") not in (None, "", {}, []):
        merged["json"] = _mutate_mapping_payload(merged["json"], mutations)
        if merged.get("body") not in (None, "", {}, []) and isinstance(merged.get("body"), (dict, list)):
            merged["body"] = _mutate_mapping_payload(merged["body"], mutations)
        return merged
    if merged.get("graphql") not in (None, "", {}, []):
        merged["graphql"] = _mutate_mapping_payload(merged["graphql"], mutations)
        if isinstance(merged.get("body"), dict):
            merged["body"] = _mutate_mapping_payload(merged["body"], mutations)
        return merged
    if isinstance(merged.get("body"), dict):
        merged["body"] = _mutate_mapping_payload(merged["body"], mutations)
        return merged
    if isinstance(merged.get("data"), dict):
        merged["data"] = _mutate_mapping_payload(merged["data"], mutations)
        return merged
    if "application/x-www-form-urlencoded" in content_type:
        for field, value in mutations.items():
            if not _body_mutation_path_allowed(str(field)):
                continue
            for key in ("body", "data"):
                if isinstance(merged.get(key), str):
                    parsed = parse_qs(merged[key], keep_blank_values=True)
                    # Shape preserving only: do not manufacture new form fields.
                    if str(field) in parsed:
                        parsed[str(field)] = [str(value)]
                        merged[key] = urlencode(parsed, doseq=True)
                    break
    return merged


def _extract_body_mutations(env: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("body_mutations", "mutations", "target_mutations", "payload_mutations"):
        val = env.get(key)
        if isinstance(val, dict):
            out.update(val)
    mutation = env.get("mutation")
    if isinstance(mutation, dict):
        field = mutation.get("field") or mutation.get("path") or mutation.get("target_field")
        if field and "value" in mutation:
            out[str(field)] = mutation.get("value")
    field = env.get("target_field") or env.get("mutate_field") or env.get("mutation_field")
    if field and ("target_value" in env or "mutate_value" in env or "mutation_value" in env):
        out[str(field)] = env.get("target_value", env.get("mutate_value", env.get("mutation_value")))
    return out


def _mutate_mapping_payload(payload: Any, mutations: dict[str, Any]) -> Any:
    payload = _deepcopy_jsonish(payload)
    if not isinstance(payload, dict):
        return payload
    for path, value in mutations.items():
        _set_path_value(payload, str(path), value)
    return payload


_BODY_MUTATION_PROTECTED_PATH_RE = __import__("re").compile(
    r"(^|[._/-])(auth|authorization|cookie|cookies|session|csrf|xsrf|token|jwt|bearer|signature|nonce|challenge|proof|binding|actor|device)([._/-]|$)",
    __import__("re").I,
)

def _body_mutation_path_allowed(path: str) -> bool:
    """Return True only for business fields, never identity/session material.

    Targeted body mutations are supposed to keep the original request alive and
    inject business-state changes.  Mutating auth/session/token-like fields is a
    common source of false 401/422 noise, so those paths are skipped even when a
    planner asks for them explicitly.
    """
    normalized = str(path or "").replace("/", ".")
    return not bool(_BODY_MUTATION_PROTECTED_PATH_RE.search(normalized))

def _set_path_value(payload: dict[str, Any], path: str, value: Any) -> None:
    if not _body_mutation_path_allowed(path):
        return
    parts = [p for p in path.replace("/", ".").split(".") if p]
    if not parts:
        return
    cur: Any = payload
    for part in parts[:-1]:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            # Never create synthetic nested containers while mutating captured
            # requests.  Missing paths mean the mutation does not belong to this
            # real wire shape.
            return
    last = parts[-1]
    if not _body_mutation_path_allowed(last):
        return
    if isinstance(cur, dict) and last in cur:
        cur[last] = value
    elif isinstance(cur, list) and last.isdigit() and int(last) < len(cur):
        cur[int(last)] = value



_SESSION_HEADER_NAMES = {
    "cookie",
    "authorization",
    "x-tenant-ctx",
    "tenant-ctx",
    "tenant_ctx",
    "x-remember-hint",
    "remember-hint",
    "remember_hint",
    "x-csrf-token",
    "x-xsrf-token",
}

def bind_session_context(env: dict[str, Any], index: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Attach the concrete browser/session context for env.role before execution.

    The binder is deliberately strict: a task for attacker/victim/manager/admin
    may only inherit cookies/session headers from a captured request with the
    same actor/role.  If a session-requiring request cannot be bound, the task
    must be blocked before live execution instead of producing meaningless 401s.
    """
    env = dict(env or {})
    if not _is_concrete_http_or_ws_envelope(env):
        return env
    actor = _session_actor(env)
    if not _requires_bound_session(env):
        env.setdefault("session_binding_status", "not_required")
        return env
    if actor and _has_required_session_context(env) and _bound_context_matches_actor(env, actor):
        env["session_binding_status"] = "already_bound"
        env["session_binding_actor"] = actor
        return env
    match = _best_session_context_match(env, index, actor)
    if not match:
        env["session_binding_status"] = "missing_required_session"
        env["session_binding_actor"] = actor or "unknown"
        return env
    merged = _merge_session_context(env, match)
    merged["session_binding_status"] = "bound_from_capture" if _has_required_session_context(merged) else "missing_required_session"
    merged["session_binding_actor"] = actor or _session_actor(match)
    merged["session_binding_source_file"] = match.get("_materialization_source_file")
    if not _has_required_session_context(merged):
        merged["session_binding_status"] = "missing_required_session"
    return merged

def _session_actor(env: dict[str, Any]) -> str:
    return str(env.get("actor") or env.get("role") or env.get("capture_role") or env.get("profile_id") or "attacker").lower()

def _requires_bound_session(env: dict[str, Any]) -> bool:
    method = str(env.get("method") or "GET").upper()
    path = urlparse(str(env.get("url") or "")).path.lower()
    if method in _MUTATING_METHODS:
        return True
    protected_tokens = (
        "/graphql", "/api/payouts", "/payouts", "/api/invoices", "/billing",
        "/settings", "/admin", "/api/directory", "/realtime", "/api/exports",
        "/api/shadow", "/api/tenant", "/tenant-settings", "/account",
        "/profile", "/wallet", "/kyc", "/api/me", "/api/session",
    )
    if any(token in path for token in protected_tokens):
        return True
    headers = env.get("headers") or env.get("request_headers") or {}
    return bool(_header_lookup(headers, "authorization") or _header_lookup(headers, "cookie") or env.get("auth_context_id") or env.get("session_id"))

def _header_lookup(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower().replace("_", "-")
    for k, v in headers.items():
        key = str(k).lower().replace("_", "-")
        if key == wanted and v not in (None, ""):
            return str(v)
    return ""

def _bound_context_matches_actor(env: dict[str, Any], actor: str) -> bool:
    source_actor = str(env.get("capture_role") or env.get("session_actor") or env.get("profile_role") or env.get("bound_role") or env.get("role") or "").lower()
    return not source_actor or source_actor == str(actor or "").lower()

def _has_required_session_context(env: dict[str, Any]) -> bool:
    headers = env.get("headers") or env.get("request_headers") or {}
    cookie = _header_lookup(headers, "cookie") or str(env.get("cookie") or env.get("cookies") or "")
    tenant = _header_lookup(headers, "x-tenant-ctx") or _header_lookup(headers, "tenant-ctx") or str(env.get("tenant_ctx") or env.get("tenant_context") or "")
    remember = _header_lookup(headers, "x-remember-hint") or _header_lookup(headers, "remember-hint") or str(env.get("remember_hint") or "")
    auth = _header_lookup(headers, "authorization")
    has_session = "lab_session=" in cookie or bool(auth.strip())
    return bool(has_session and tenant.strip() and remember.strip())

def _best_session_context_match(env: dict[str, Any], index: dict[str, list[dict[str, Any]]], actor: str) -> dict[str, Any] | None:
    candidates: list[dict[str, Any]] = []
    for key in _materialization_keys(env):
        candidates.extend(index.get(key) or [])
    # Auth/session is actor scoped, not endpoint scoped.  If a protected route
    # such as /admin or /api/shadow was not captured verbatim, reuse the best
    # same-origin browser/API session for that actor instead of firing a naked
    # request and creating a 401 storm.
    target_host = urlparse(str(env.get("url") or "")).netloc.lower()
    target_scheme = urlparse(str(env.get("url") or "")).scheme.lower()
    if target_host:
        for rows in index.values():
            for item in rows or []:
                parsed = urlparse(str(item.get("url") or ""))
                if parsed.netloc.lower() == target_host and (not target_scheme or parsed.scheme.lower() == target_scheme):
                    candidates.append(item)
    seen: set[int] = set()
    filtered: list[dict[str, Any]] = []
    for item in candidates:
        ident = id(item)
        if ident in seen:
            continue
        seen.add(ident)
        if actor and _session_actor(item) != actor:
            continue
        if not _has_required_session_context(item):
            continue
        filtered.append(item)
    def score(item: dict[str, Any]) -> int:
        s = _wire_quality_score(item)
        if str(item.get("method") or "GET").upper() == str(env.get("method") or "GET").upper():
            s += 20
        if _same_url_path(item, env):
            s += 50
        if _same_origin(item, env):
            s += 30
        if _same_path_family(item, env):
            s += 15
        if _is_fresh_session_context(item):
            s += 15
        return s
    filtered.sort(key=score, reverse=True)
    return filtered[0] if filtered else None

def _same_origin(a: dict[str, Any], b: dict[str, Any]) -> bool:
    pa = urlparse(str(a.get("url") or "")); pb = urlparse(str(b.get("url") or ""))
    return bool(pa.netloc and pa.netloc.lower() == pb.netloc.lower())

def _same_path_family(a: dict[str, Any], b: dict[str, Any]) -> bool:
    ap = [x for x in urlparse(str(a.get("url") or "")).path.lower().split("/") if x]
    bp = [x for x in urlparse(str(b.get("url") or "")).path.lower().split("/") if x]
    return bool(ap and bp and ap[0] == bp[0])

def _is_fresh_session_context(env: dict[str, Any]) -> bool:
    state = str(env.get("session_state") or env.get("auth_state") or "").lower()
    return bool(env.get("fresh_session") is True or state in {"fresh", "valid", "logged_in", "active"})

def _merge_session_context(env: dict[str, Any], match: dict[str, Any]) -> dict[str, Any]:
    merged = dict(env or {})
    headers = _sanitize_task_headers(merged.get("headers") or {})
    match_headers = _sanitize_task_headers(match.get("headers") or match.get("request_headers") or {})
    existing_lower = {str(k).lower().replace("_", "-"): k for k in headers}
    for k, v in match_headers.items():
        norm = str(k).lower().replace("_", "-")
        if norm in _SESSION_HEADER_NAMES or norm in {"cookie", "authorization"}:
            old_key = existing_lower.get(norm)
            if old_key:
                headers[old_key] = str(v)
            else:
                headers[k] = str(v)
    # Preserve common top-level context fields for executors/reporting that do
    # not only inspect raw headers.
    for key in ("tenant_ctx", "tenant_context", "remember_hint", "session_id", "auth_context_id", "profile_id", "cookie_ref", "cookies_ref", "capture_role", "role"):
        if match.get(key) not in (None, "", {}, []):
            if key in {"role", "capture_role"}:
                # Keep the task actor stable; only fill missing capture metadata.
                merged.setdefault(key, match.get(key))
            else:
                merged[key] = match.get(key)
    merged["headers"] = headers
    return merged

def _walk_all_dicts(data: Any) -> Iterable[dict[str, Any]]:
    if isinstance(data, dict):
        yield data
        for value in data.values():
            yield from _walk_all_dicts(value)
    elif isinstance(data, list):
        for item in data:
            yield from _walk_all_dicts(item)


def _is_concrete_http_or_ws_envelope(env: dict[str, Any]) -> bool:
    raw = str((env or {}).get("url") or "").strip()
    if not raw:
        return False
    scheme = urlparse(raw).scheme.lower()
    if scheme in _NON_EXECUTABLE_SCHEMES:
        return False
    return scheme in {"http", "https", "ws", "wss"}


def _needs_materialization(env: dict[str, Any]) -> bool:
    method = str(env.get("method") or "GET").upper()
    if method in _MUTATING_METHODS and _mutating_without_body(env):
        return True
    if not env.get("headers") and method in _MUTATING_METHODS:
        return True
    if not env.get("auth_context_id") or str(env.get("auth_context_id")).startswith("auth_unknown"):
        return True
    return False


def _can_recover_body(env: dict[str, Any], index: dict[str, list[dict[str, Any]]]) -> bool:
    match = _best_materialization_match(env, index)
    return bool(match and not _mutating_without_body(match))


def _best_materialization_match(env: dict[str, Any], index: dict[str, list[dict[str, Any]]]) -> dict[str, Any] | None:
    role = str(env.get("role") or env.get("capture_role") or "").lower()
    candidates: list[dict[str, Any]] = []
    for key in _materialization_keys(env):
        candidates.extend(index.get(key) or [])
    if not candidates:
        return None
    seen: set[int] = set()
    uniq: list[dict[str, Any]] = []
    for item in candidates:
        ident = id(item)
        if ident not in seen:
            seen.add(ident); uniq.append(item)
    def score(item: dict[str, Any]) -> int:
        s = _wire_quality_score(item)
        item_role = str(item.get("role") or item.get("capture_role") or "").lower()
        if role and item_role == role:
            s += 25
        if str(item.get("method") or "GET").upper() == str(env.get("method") or "GET").upper():
            s += 20
        if _same_url_path(item, env):
            s += 20
        return s
    uniq.sort(key=score, reverse=True)
    return uniq[0] if uniq else None


def _materialization_keys(env: dict[str, Any]) -> list[str]:
    url = str(env.get("url") or "")
    parsed = urlparse(url)
    method = str(env.get("method") or "GET").upper()
    path = parsed.path or "/"
    host = parsed.netloc.lower()
    keys = [f"method_path:{method}:{path}", f"path:{path}"]
    if host:
        keys.append(f"method_host_path:{method}:{host}:{path}")
    if "graphql" in path.lower() or env.get("graphql") or env.get("operationName"):
        op = ""
        gql = env.get("graphql") if isinstance(env.get("graphql"), dict) else {}
        op = str(env.get("operationName") or gql.get("operationName") or "")
        keys.append(f"graphql:{op}" if op else "graphql")
    return keys


def _same_url_path(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return urlparse(str(a.get("url") or "")).path == urlparse(str(b.get("url") or "")).path


def _wire_quality_score(env: dict[str, Any]) -> int:
    score = 0
    if env.get("headers"):
        score += 20
    if env.get("body") not in (None, "", {}, []) or env.get("json") not in (None, "", {}, []) or env.get("graphql"):
        score += 45
    if env.get("auth_context_id") or env.get("session_id") or env.get("cookie_ref") or env.get("cookies_ref"):
        score += 20
    if env.get("role") in {"attacker", "victim"}:
        score += 10
    if env.get("source_capture_id") or env.get("capture_id"):
        score += 5
    return score


def _execution_budget_exhausted(env: dict[str, Any], endpoint_executed: dict[str, int], endpoint_failures: dict[str, int]) -> bool:
    key = _endpoint_budget_key(env)
    max_per_endpoint = int(os.getenv("ALISX_LIFECYCLE_MAX_PER_ENDPOINT", "3") or "3")
    max_failures = int(os.getenv("ALISX_LIFECYCLE_MAX_FAILURES_PER_ENDPOINT", "2") or "2")
    return endpoint_executed.get(key, 0) >= max_per_endpoint or endpoint_failures.get(key, 0) >= max_failures


def _record_endpoint_budget(task: ExecutableFindingTask, endpoint_executed: dict[str, int], endpoint_failures: dict[str, int]) -> None:
    key = _endpoint_budget_key(task.envelope)
    endpoint_executed[key] = endpoint_executed.get(key, 0) + 1
    reason = str(task.execution.get("reason") or "")
    output = task.execution.get("output") or {}
    adapter = output.get("adapter_result") or {} if isinstance(output, dict) else {}
    status = ((adapter.get("response_metadata") or {}).get("status_code") if isinstance(adapter, dict) else None)
    if reason not in {"executed_via_unified_executor", "dry_run_not_executed"} or status in {401, 403, 404, 405, 409, 412, 422, 429}:
        endpoint_failures[key] = endpoint_failures.get(key, 0) + 1
        record_failure_result(task.envelope, status_code=status if isinstance(status, int) else None, reason=reason or "lifecycle_failure", success=False)


def _endpoint_budget_key(env: dict[str, Any]) -> str:
    parsed = urlparse(str(env.get("url") or ""))
    return f"{str(env.get('method') or 'GET').upper()} {parsed.netloc}{parsed.path}"

def _mutating_without_body(env: dict[str, Any]) -> bool:
    method = str(env.get("method") or "GET").upper()
    if method not in _MUTATING_METHODS:
        return False
    if env.get("body") not in (None, "", {}, []):
        return False
    if env.get("json") not in (None, "", {}, []):
        return False
    if env.get("graphql"):
        return False
    if env.get("batch") or env.get("race_batch"):
        return False
    return True


def _attach_retry_profile(execution: dict[str, Any], envelope: dict[str, Any]) -> None:
    reason = str(execution.get("reason") or "")
    adapter = ((execution.get("output") or {}).get("adapter_result") or {}) if isinstance(execution.get("output"), dict) else {}
    adapter_reason = str(adapter.get("reason") or "")
    errors = [str(e) for e in (execution.get("errors") or [])]
    effective_reason = adapter_reason or reason
    if effective_reason not in {"request_error", "timeout", "unexpected_error"} and not errors:
        return
    retryable = effective_reason in {"request_error", "timeout"}
    execution["retry_profile"] = {
        "reason": effective_reason or "executor_error",
        "errors": errors,
        "retryable": retryable,
        "max_retries": 2 if retryable else 0,
        "backoff_seconds": [1, 3] if retryable else [],
        "request_fingerprint": stable_task_id({
            "method": envelope.get("method"),
            "url": envelope.get("url"),
            "body_hash": hashlib.sha256(json.dumps(envelope.get("body") or envelope.get("json") or envelope.get("graphql") or {}, sort_keys=True, default=str).encode()).hexdigest()[:16],
        }, prefix="retry"),
    }


def _expected_behavior(env: dict[str, Any]) -> dict[str, Any]:
    expected = env.get("expected_behavior")
    if isinstance(expected, dict):
        return expected
    text = json.dumps(env, default=str).lower()
    deny = any(x in text for x in ("foreign", "victim", "idor", "bypass", "unauthorized", "expected_deny"))
    return {"expected": "deny" if deny else "observe", "deny_expected": deny, "expected_status": [401, 403, 404] if deny else [200, 201, 204, 304]}
