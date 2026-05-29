from __future__ import annotations

"""Brain-to-Hands Router.

This is the authority bridge between ALIS X's central brain/semantic cortex and
the practical Active Hands layer. Active Hands may generate many bounded
verification candidates, but only this router decides which hands are allowed to
reach TaskRunner in the canonical Golden Pipeline.

Contract:
    semantic cortex + control brain + memory + priority plan
    -> approved hands queue
    -> TaskRunner
"""

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.execution_artifacts import classify_executable
from alisx.core.execution_contract import normalize_execution_contract, stamp_contract, ContractDecision

from alisx.core.env_policy import lab_max_power_enabled
from alisx.nexus.boundary_action_model import classify_boundary_action


TRUTHY = {"1", "true", "yes", "on"}
HIGH_VALUE_TERMS = (
    "wallet", "balance", "account", "tenant", "org", "organization", "kyc",
    "session", "oauth", "2fa", "reset", "invite", "invoice", "order", "checkout",
    "subscription", "coupon", "file", "export", "report", "graphql", "mutation",
)
HARD_BOUNDARY_TERMS = (
    # The only execution stop in pressure mode: actions that would cross the
    # authorized proof boundary instead of proving it.
    "withdraw", "payout", "transfer", "execute withdrawal", "confirm withdrawal",
    "money movement", "external wallet", "foreign wallet",
    "delete", "remove", "revoke", "disable",
    "private_key", "seed phrase", "seed", "token/export",
    "bulk enumeration", "foreign data", "other user data", "victim data",
)

PRESSURE_MODE_TERMS = (
    "idor", "ownership", "tenant", "org", "organization", "graphql", "mutation",
    "workflow", "state", "role", "status", "amount", "price", "coupon",
    "checkout", "file", "signed url", "session", "oauth", "2fa", "reset",
)


@dataclass
class RoutedHand:
    task: dict[str, Any]
    brain_score: int
    approval_reason: str
    cortex_match: bool = False
    priority_match: bool = False
    memory_status: str = "unchecked"


@dataclass
class BrainToHandsResult:
    generated_at: float
    module: str
    enforced: bool
    active_hands_seen: int
    approved_count: int
    blocked_count: int
    brain_readiness: str
    top_reason: str
    approved_tasks: list[dict[str, Any]] = field(default_factory=list)
    blocked_tasks: list[dict[str, Any]] = field(default_factory=list)


def _env_on(name: str, default: str = "true") -> bool:
    candidates = [name]
    if name.startswith("ALISX_"):
        candidates.append(name[6:])
    else:
        candidates.append("ALISX_" + name)
    for key in candidates:
        if key in os.environ:
            return os.getenv(key, default).strip().lower() in TRUTHY
    return str(default).strip().lower() in TRUTHY


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _blob(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str).lower()
    except Exception:
        return str(value).lower()


def _endpoint(task: dict[str, Any]) -> str:
    return str(task.get("target_url") or task.get("url") or task.get("endpoint") or "")


def _method(task: dict[str, Any]) -> str:
    return str(task.get("method") or "GET").upper()


def _hand(task: dict[str, Any]) -> str:
    return str(task.get("hand_id") or (task.get("meta") or {}).get("hand_id") or task.get("module") or "unknown")


def _pressure_mode() -> bool:
    return _env_on("ALISX_PRESSURE_HUNT", "false") or _env_on("ALISX_HARD_BOUNDARY_ONLY", "false")


def _is_blocked_boundary(task: dict[str, Any]) -> bool:
    if lab_max_power_enabled():
        return False
    """Hard stop only, using the shared action model.

    The router must not block a task just because it mentions wallet/KYC/withdraw
    or another high-value surface.  Those are exactly the places Universal
    Exploit Core should test.  The only router-level block is a final-door action
    detected by boundary_action_model.
    """
    return classify_boundary_action(
        url=_endpoint(task),
        method=_method(task),
        payload=task.get("payload"),
        reason=str(task.get("reason") or task.get("objective") or ""),
        expected=str(task.get("expected") or ""),
        mode=str(task.get("mode") or ""),
    ).hard_stop


def _semantic_targets(cortex: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for key in ("directives", "next_actions", "actions", "priorities"):
        items = cortex.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    for field in ("target_endpoint", "endpoint", "url", "route", "family", "title", "rationale"):
                        if item.get(field):
                            values.append(str(item.get(field)).lower())
    for key in ("semantic_map", "business_assets", "high_value_surfaces"):
        obj = cortex.get(key)
        if obj:
            values.append(_blob(obj))
    return values


def _priority_targets(priority_plan: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for key in ("tasks", "promoted_tasks", "execution_plan", "priorities", "items"):
        items = priority_plan.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    for field in ("target_url", "target_endpoint", "endpoint", "url", "hand_id", "family", "reason"):
                        if item.get(field):
                            values.append(str(item.get(field)).lower())
    values.append(_blob(priority_plan.get("top") or priority_plan.get("summary") or ""))
    return values


def _memory_status(task: dict[str, Any], memory: dict[str, Any]) -> str:
    sig = (_method(task) + " " + _endpoint(task)).lower()
    checked_blob = _blob(memory.get("checked") or memory.get("confirmed") or [])
    dead_blob = _blob(memory.get("dead") or memory.get("false_positive") or memory.get("duplicates") or [])
    follow_blob = _blob(memory.get("follow_up") or memory.get("follow_up_needed") or memory.get("unchecked") or [])
    if sig and sig in checked_blob:
        return "already_checked"
    if sig and sig in dead_blob:
        return "dead_or_duplicate"
    if sig and sig in follow_blob:
        return "follow_up"
    return "unchecked"


def _score_task(task: dict[str, Any], cortex_terms: list[str], priority_terms: list[str], memory: dict[str, Any]) -> RoutedHand:
    text = _blob(task)
    url = _endpoint(task).lower()
    hand = _hand(task).lower()
    score = 30
    reasons = []

    if _method(task) in {"GET", "HEAD", "OPTIONS"}:
        score += 8
        reasons.append("safe_read")
    else:
        score += 18 if _pressure_mode() else 3
        reasons.append("pressure_guarded_mutation" if _pressure_mode() else "guarded_mutation")

    if any(t in text for t in HIGH_VALUE_TERMS):
        score += 18
        reasons.append("high_value_surface")

    cortex_match = any((term and (term in text or url in term or hand in term)) for term in cortex_terms)
    if cortex_match:
        score += 25
        reasons.append("semantic_cortex_match")

    priority_match = any((term and (term in text or url in term or hand in term)) for term in priority_terms)
    if priority_match:
        score += 25
        reasons.append("execution_priority_match")

    status = _memory_status(task, memory)
    if status == "follow_up":
        score += 18
        reasons.append("memory_follow_up")
    elif status == "already_checked":
        score -= 35
        reasons.append("memory_already_checked")
    elif status == "dead_or_duplicate":
        score -= 50
        reasons.append("memory_dead_or_duplicate")
    else:
        score += 6
        reasons.append("memory_unchecked")

    mode = str(task.get("mode") or "")
    if mode in {"guided", "guided_oob"}:
        if _pressure_mode():
            score += 10
            reasons.append("pressure_mode_guided_promoted")
        else:
            score -= 8
            reasons.append("guided_only_penalty")
    elif mode == "auto_safe":
        score += 6
        reasons.append("auto_safe_bonus")
    if _pressure_mode() and any(t in text for t in PRESSURE_MODE_TERMS):
        score += 12
        reasons.append("pressure_surface")

    score = max(0, min(100, score))
    return RoutedHand(task=task, brain_score=score, approval_reason=", ".join(reasons), cortex_match=cortex_match, priority_match=priority_match, memory_status=status)


def _dedupe(routed: list[RoutedHand]) -> list[RoutedHand]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[RoutedHand] = []
    for item in sorted(routed, key=lambda r: r.brain_score, reverse=True):
        t = item.task
        sig = (
            _hand(t),
            _method(t),
            _endpoint(t),
            _blob(t.get("payload"))[:500],
        )
        if sig in seen:
            continue
        seen.add(sig)
        out.append(item)
    return out


def run_brain_to_hands_router(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 80,
) -> dict[str, Any]:
    reports = Path(reports_dir)
    reports.mkdir(parents=True, exist_ok=True)

    enforced = _env_on("ALISX_REQUIRE_BRAIN_APPROVED_HANDS", "true")
    # Canonical input: one unified hypothesis/action pool.
    # Raw ActiveHands is only a fallback so older runs remain readable; in the
    # Golden Pipeline the pool is built after all analyzers/planners and before
    # this router.
    pool_tasks = _read_json(reports / "HYPOTHESIS_POOL_ACTIVE_TASKS.json", [])
    active_payload = _read_json(reports / "ACTIVE_HANDS.json", {})
    active_tasks = _read_json(reports / "TASK_RUNNER_ACTIVE_HANDS.json", [])
    if isinstance(active_payload, dict) and active_payload.get("tasks"):
        active_tasks = active_payload.get("tasks") or active_tasks
    raw_tasks = []
    if isinstance(pool_tasks, list):
        raw_tasks.extend(pool_tasks)
    if not raw_tasks and isinstance(active_tasks, list):
        raw_tasks.extend(active_tasks)
    if not isinstance(raw_tasks, list):
        raw_tasks = []

    control = _read_json(reports / "CONTROL_BRAIN.json", {})
    cortex = _read_json(reports / "SEMANTIC_CORTEX_DIRECTIVES.json", {})
    if not cortex:
        cortex = _read_json(reports / "SEMANTIC_CORTEX.json", {})
    priority_plan = _read_json(reports / "EXECUTION_PRIORITY_PLAN.json", {})
    memory = _read_json(reports / "UNIFIED_MEMORY.json", {})

    readiness = str(control.get("readiness") or control.get("status") or "UNKNOWN")
    cortex_terms = _semantic_targets(cortex if isinstance(cortex, dict) else {})
    priority_terms = _priority_targets(priority_plan if isinstance(priority_plan, dict) else {})

    routed: list[RoutedHand] = []
    blocked: list[dict[str, Any]] = []
    for task in raw_tasks:
        if not isinstance(task, dict):
            continue
        contract = normalize_execution_contract(task, source_module=str(task.get("source") or task.get("module") or "brain_to_hands_router"))
        executable = classify_executable(task)
        if contract.decision != ContractDecision.PASS_TO_HANDS:
            blocked.append({"task": task, "blocked_by": "execution_contract", "reason": contract.reason, "execution_contract": contract.to_dict(), "classification": executable.to_dict()})
            continue
        if _is_blocked_boundary(task):
            blocked.append({"task": task, "blocked_by": "safe_boundary_precheck", "reason": "dangerous state-changing confirmation term"})
            continue
        item = _score_task(task, cortex_terms, priority_terms, memory if isinstance(memory, dict) else {})
        if item.memory_status == "dead_or_duplicate" and not _pressure_mode():
            blocked.append({"task": task, "blocked_by": "unified_memory", "reason": item.approval_reason})
            continue
        routed.append(item)

    approved: list[dict[str, Any]] = []
    min_score = int(os.getenv("ALISX_BRAIN_HAND_MIN_SCORE", "0" if _pressure_mode() else "35"))
    for item in _dedupe(routed):
        if len(approved) >= top:
            break
        if item.brain_score < min_score:
            blocked.append({"task": item.task, "blocked_by": "brain_score", "score": item.brain_score, "reason": item.approval_reason})
            continue
        task = stamp_contract(dict(item.task), source_module=str((item.task or {}).get("source") or (item.task or {}).get("module") or "brain_to_hands_router"))
        meta = dict(task.get("meta") or {})
        meta.update({
            "brain_approved": True,
            "brain_score": item.brain_score,
            "brain_reason": item.approval_reason,
            "cortex_match": item.cortex_match,
            "priority_match": item.priority_match,
            "memory_status": item.memory_status,
            "router": "brain_to_hands_router",
            "pressure_mode": _pressure_mode(),
            "hard_boundary_only": _env_on("ALISX_HARD_BOUNDARY_ONLY", "false"),
            "artifact_kind": "executable_request",
            "executable_classification": classify_executable(task).to_dict(),
        })
        task["meta"] = meta
        headers = dict(task.get("headers") or {})
        headers["X-ALIS-Brain-Approved"] = "true"
        headers["X-ALIS-Brain-Score"] = str(item.brain_score)
        task["headers"] = headers
        approved.append(task)

    result = BrainToHandsResult(
        generated_at=time.time(),
        module="brain_to_hands_router",
        enforced=enforced,
        active_hands_seen=len(raw_tasks),
        approved_count=len(approved),
        blocked_count=len(blocked),
        brain_readiness=readiness,
        top_reason="Pressure mode: approve all brain-visible hypotheses except hard boundary stops; TaskRunner consumes only this brain-approved queue.",
        approved_tasks=approved,
        blocked_tasks=blocked[:200],
    )

    data = asdict(result)
    _write_json(reports / "BRAIN_APPROVED_HANDS_QUEUE.json", approved)
    _write_json(reports / "BRAIN_TO_HANDS_ROUTER.json", data)

    lines = [
        "# Brain → Hands Router",
        "",
        "This is the canonical authority bridge. Specialists generate hypotheses, the unified pool normalizes them, and TaskRunner executes only the queue approved by Control Brain / Semantic Cortex / Unified Memory.",
        "",
        f"- Enforced: `{enforced}`",
        f"- Unified candidates seen: **{len(raw_tasks)}**",
        f"- Approved for TaskRunner: **{len(approved)}**",
        f"- Blocked/deprioritized: **{len(blocked)}**",
        f"- Brain readiness: `{readiness}`",
        "",
        "## Top approved tasks",
    ]
    for task in approved[:30]:
        meta = task.get("meta") or {}
        lines.append(f"- `{task.get('hand_id')}` score={meta.get('brain_score')} {_method(task)} {_endpoint(task)} — {meta.get('brain_reason')}")
    (reports / "BRAIN_TO_HANDS_ROUTER.md").write_text("\n".join(lines), encoding="utf-8")

    return data
