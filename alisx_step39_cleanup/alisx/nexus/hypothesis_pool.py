from __future__ import annotations

"""Unified Hypothesis Pool.

This module is the single collection point for ALIS X reasoning outputs. It does
not execute anything. It normalizes hypotheses/directives/tasks from semantic,
planning, proof and hands modules into one brain-readable pool.

Canonical flow:
    analyzers/planners -> hypothesis_pool -> control_brain -> brain_to_hands_router
    -> BRAIN_APPROVED_HANDS_QUEUE.json -> task_runner
"""

import json
import time
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.execution_artifacts import classify_executable, get_url, get_method, get_body
from alisx.core.execution_contract import normalize_execution_contract, stamp_contract, ContractDecision


@dataclass
class PooledHypothesis:
    source: str
    kind: str
    title: str
    target_url: str = ""
    method: str = "GET"
    role: str = "attacker"
    family: str = "unknown"
    priority: int = 50
    confidence: int = 50
    rationale: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class HypothesisPoolResult:
    generated_at: float
    module: str
    total_items: int
    executable_candidates: int
    sources: dict[str, int]
    top_hypotheses: list[dict[str, Any]]
    executable_tasks: list[dict[str, Any]]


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


def _url(item: dict[str, Any]) -> str:
    url = get_url(item)
    c = classify_executable({**item, "target_url": url}, require_body_for_state_change=False)
    return url if c.concrete_url and not c.reasoning_artifact else ""


def _method(item: dict[str, Any]) -> str:
    return get_method(item)


def _title(item: dict[str, Any]) -> str:
    for key in ("title", "objective", "reason", "rationale", "name", "action", "template", "contract", "family"):
        val = item.get(key)
        if val:
            return str(val)[:220]
    return "untitled hypothesis"


def _priority(item: dict[str, Any], default: int = 50) -> int:
    for key in ("priority", "score", "risk_score", "confidence", "rank_score", "brain_score"):
        try:
            if item.get(key) is not None:
                return max(0, min(100, int(float(item.get(key)))))
        except Exception:
            continue
    text = _blob(item)
    bonus = 0
    for term in ("wallet", "balance", "account", "tenant", "org", "kyc", "oauth", "2fa", "reset", "invite", "file", "graphql", "mutation", "ownership", "idor"):
        if term in text:
            bonus += 6
    return max(0, min(100, default + bonus))


def _as_task(item: dict[str, Any], source: str) -> dict[str, Any] | None:
    url = get_url(item)
    method = _method(item)
    payload = item.get("payload")
    if payload is None and method not in {"GET", "HEAD", "OPTIONS"}:
        payload = item.get("body") or item.get("json") or item.get("data") or item.get("mutation_plan")
    task_probe = {**item, "target_url": url, "method": method, "payload": payload, "body": payload}
    contract = normalize_execution_contract(task_probe, source_module=source)
    classification = classify_executable(task_probe)
    if contract.decision != ContractDecision.PASS_TO_HANDS:
        return None
    mode = str(item.get("mode") or item.get("safe_mode") or ("auto_safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded"))
    if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"}:
        mode = "guarded" if method not in {"GET", "HEAD", "OPTIONS"} else "auto_safe"
    elif mode not in {"auto_safe", "guarded", "guided", "guided_oob"}:
        mode = "auto_safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded"
    family = str(item.get("family") or item.get("hand_id") or item.get("module") or source)
    headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
    executable_request = item.get("executable_request") if isinstance(item.get("executable_request"), dict) else {}
    if executable_request:
        headers = executable_request.get("headers") if isinstance(executable_request.get("headers"), dict) else headers
    meta = dict(item.get("meta") or {})
    bug_class = str(item.get("bug_class") or meta.get("class_playbook") or meta.get("bug_class") or "")
    if bug_class:
        meta.setdefault("class_playbook", bug_class)
        meta.setdefault("bug_class", bug_class)
    meta.update({
        "hypothesis_pool_source": source,
        "raw_family": family,
        "brain_pool": True,
        "artifact_kind": "executable_request",
        "executable_classification": classification.to_dict(),
    })
    task_out = {
        "module": str(item.get("module") or source),
        "source": source,
        "hand_id": str(item.get("hand_id") or family),
        "bug_class": bug_class or None,
        "target_url": url,
        "method": method,
        "role": str(item.get("role") or executable_request.get("role") or "attacker"),
        "mode": mode,
        "payload": None if method in {"GET", "HEAD", "OPTIONS"} else payload,
        "reason": _title(item),
        "risk": str(item.get("risk") or ("safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded")),
        "headers": headers or {"X-ALIS-Source": source},
        "expected": str(item.get("expected") or item.get("protected_if") or item.get("bug_if") or "deny_or_sanitize"),
        "meta": meta,
        "executable_request": executable_request or {
            "method": method,
            "url": url,
            "headers": headers or {"X-ALIS-Source": source},
            "body": None if method in {"GET", "HEAD", "OPTIONS"} else payload,
            "role": str(item.get("role") or "attacker"),
            "source": source,
            "bug_class": bug_class or None,
        },
    }
    return stamp_contract(task_out, source_module=source)


def _items_from_container(container: Any, keys: tuple[str, ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(container, list):
        return [x for x in container if isinstance(x, dict)]
    if not isinstance(container, dict):
        return []
    for key in keys:
        val = container.get(key)
        if isinstance(val, list):
            out.extend([x for x in val if isinstance(x, dict)])
    return out


SOURCE_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "SEMANTIC_CORTEX_DIRECTIVES.json": ("semantic_cortex", ("directives", "next_actions", "actions", "priorities")),
    "TOP3_DIRECTION_ENGINE.json": ("top3_direction_engine", ("directions", "selected", "top", "tasks")),
    "HYPOTHESIS_INTUITION_ENGINE.json": ("hypothesis_intuition_engine", ("top_hypotheses", "hypotheses", "items", "tasks")),
    "ADAPTIVE_STRATEGY_ENGINE.json": ("adaptive_strategy_engine", ("strategies", "tasks", "next_actions")),
    "OFFENSIVE_CURIOSITY_SCORER.json": ("offensive_curiosity_scorer", ("targets", "questions", "items", "tasks")),
    "ADAPTIVE_ATTACK_PLANNER.json": ("adaptive_planner", ("tasks", "plans", "items")),
    "BUSINESS_LOGIC_DIRECTOR.json": ("business_logic_director", ("directives", "tasks", "items")),
    "ORGANISM_ARCHITECT.json": ("organism_architect", ("tasks", "items", "plans")),
    "ORGANISM_TASK_QUEUE.json": ("organism_architect_queue", ("tasks", "items")),
    "PROOF_PROMOTION_ENGINE.json": ("proof_promotion_engine", ("promoted_threads", "tasks", "items")),
    "PROOF_THREAD_STRENGTHENER.json": ("proof_thread_strengthener", ("threads", "tasks", "items")),
    "EXECUTION_PRIORITY_PLAN.json": ("execution_priority_planner", ("tasks", "promoted_tasks", "execution_plan", "execution_steps", "priorities", "items")),
    "PROMOTED_EXECUTION_TASKS.json": ("promoted_execution_tasks", ("tasks", "items")),
    "ACTIVE_HANDS.json": ("active_hands", ("tasks", "items")),
    "TASK_RUNNER_ACTIVE_HANDS.json": ("active_hands_queue", ("tasks", "items")),
    "PROOF_COMPLETION_TASKS.json": ("proof_completion_engine", ("tasks", "items")),
    "UNIVERSAL_EXPLOIT_CORE_TASKS.json": ("universal_exploit_core", ("tasks", "items")),
    "BUG_CLASS_EXECUTION_TASKS.json": ("bug_class_playbooks", ("tasks", "items")),
    "BUG_CLASS_PLAYBOOKS.json": ("bug_class_playbooks", ("tasks", "items", "playbooks")),
}


def _expand_nested(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in items:
        out.append(item)
        # Many planner files store tasks under a directive/plan.
        for nested_key in ("tasks", "safe_steps", "proof_contracts"):
            nested = item.get(nested_key)
            if isinstance(nested, list):
                for child in nested:
                    if isinstance(child, dict):
                        merged = dict(child)
                        for k in ("family", "playbook", "objective", "reason", "role"):
                            merged.setdefault(k, item.get(k))
                        out.append(merged)
    return out


def run_hypothesis_pool(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 160,
) -> dict[str, Any]:
    reports = Path(reports_dir)
    reports.mkdir(parents=True, exist_ok=True)
    sources: dict[str, int] = {}
    pooled: list[PooledHypothesis] = []
    executable: list[dict[str, Any]] = []

    for filename, (source, keys) in SOURCE_SPECS.items():
        data = _read_json(reports / filename, {})
        raw_items = _expand_nested(_items_from_container(data, keys))
        sources[source] = len(raw_items)
        for item in raw_items:
            url = _url(item)
            hyp = PooledHypothesis(
                source=source,
                kind="executable" if url else "reasoning",
                title=_title(item),
                target_url=url,
                method=_method(item),
                role=str(item.get("role") or "attacker"),
                family=str(item.get("family") or item.get("hand_id") or item.get("module") or source),
                priority=_priority(item),
                confidence=_priority(item, default=45),
                rationale=str(item.get("rationale") or item.get("reason") or item.get("objective") or "")[:600],
                raw=item,
            )
            pooled.append(hyp)
            task = _as_task(item, source)
            if task:
                executable.append(task)

    # De-duplicate executable tasks by target/method/payload/source family.
    seen: set[tuple[str, str, str, str]] = set()
    deduped_exec: list[dict[str, Any]] = []
    max_power = os.getenv("ALISX_LAB_MAX_POWER", "false").strip().lower() in {"1", "true", "yes", "on", "y", "max", "max_power"}
    human_pace = os.getenv("ALISX_HUMAN_PACE", "true").strip().lower() in {"1", "true", "yes", "on"}
    human_batch = max(1, int(os.getenv("ALISX_HUMAN_EXECUTION_BATCH", "3"))) if human_pace else top

    # Step 48 / human-like governor:
    # MAX_POWER expands depth and bug-class coverage, but it must NOT turn the
    # hypothesis pool into an execution machine gun.  Therefore the full
    # executable task list is kept in HYPOTHESIS_POOL.json for coverage, while
    # HYPOTHESIS_POOL_ACTIVE_TASKS.json is capped to the human batch consumed by
    # brain_to_hands_router/task_runner.
    coverage_limit = top if max_power else (top if not human_pace else max(top, human_batch))
    active_task_limit = min(top, human_batch if human_pace else top)

    active_exec: list[dict[str, Any]] = []
    for task in sorted(executable, key=lambda t: _priority(t), reverse=True):
        sig = (str(task.get("hand_id")), str(task.get("method")), str(task.get("target_url")), _blob(task.get("payload"))[:500])
        if sig in seen:
            continue
        seen.add(sig)
        meta = task.setdefault("meta", {})
        meta["human_paced_batch"] = human_pace
        meta["execution_batch_limit"] = active_task_limit
        meta["max_power_depth_enabled"] = max_power
        meta["execution_governor"] = "human_like_active_batch"
        deduped_exec.append(task)
        if len(active_exec) < active_task_limit:
            active_task = dict(task)
            active_meta = dict(active_task.get("meta") or {})
            active_meta["active_execution_task"] = True
            active_task["meta"] = active_meta
            active_exec.append(active_task)
        if len(deduped_exec) >= coverage_limit:
            break

    result_exec = list(active_exec)
    if max_power:
        # Preserve full bug-class coverage in the visible pool while keeping the
        # actual active queue human-sized.  This prevents losing any of the ten
        # bug classes without approving hundreds of tasks for execution at once.
        active_sigs = {(str(t.get("hand_id")), str(t.get("method")), str(t.get("target_url")), _blob(t.get("payload"))[:500]) for t in result_exec}
        for task in deduped_exec:
            cls = task.get("bug_class") or (task.get("meta") or {}).get("class_playbook")
            sig = (str(task.get("hand_id")), str(task.get("method")), str(task.get("target_url")), _blob(task.get("payload"))[:500])
            if cls and sig not in active_sigs:
                visible_task = dict(task)
                visible_meta = dict(visible_task.get("meta") or {})
                visible_meta["visible_for_bug_class_coverage"] = True
                visible_meta["active_execution_task"] = False
                visible_task["meta"] = visible_meta
                result_exec.append(visible_task)
                active_sigs.add(sig)

    top_h = [asdict(x) for x in sorted(pooled, key=lambda h: (h.priority, h.confidence), reverse=True)[:top]]
    result = HypothesisPoolResult(
        generated_at=time.time(),
        module="hypothesis_pool",
        total_items=len(pooled),
        executable_candidates=len(result_exec),
        sources=sources,
        top_hypotheses=top_h,
        executable_tasks=result_exec,
    )
    payload = asdict(result)
    payload["execution_contract"] = {"hypothesis_expansion_preserved": True, "coverage_task_count": len(deduped_exec), "active_execution_task_count": len(active_exec), "active_execution_batch_limit": active_task_limit, "human_paced": human_pace, "max_power_depth_enabled": max_power, "governor": "human_like_active_batch"}
    _write_json(reports / "HYPOTHESIS_POOL.json", payload)
    _write_json(reports / "HYPOTHESIS_POOL_ACTIVE_TASKS.json", active_exec)
    lines = ["# ALIS X — Unified Hypothesis Pool", "", "Single collection point before Control Brain approves execution.", "", f"- total_items: **{result.total_items}**", f"- executable_candidates: **{result.executable_candidates}**", "", "## Sources"]
    for src, count in sorted(sources.items()):
        lines.append(f"- `{src}`: **{count}**")
    lines += ["", "## Top hypotheses"]
    for h in top_h[:25]:
        lines.append(f"- priority={h.get('priority')} source=`{h.get('source')}` method=`{h.get('method')}` target=`{h.get('target_url')}` — {h.get('title')}")
    (reports / "HYPOTHESIS_POOL.md").write_text("\n".join(lines), encoding="utf-8")
    return payload
