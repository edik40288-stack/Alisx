from __future__ import annotations

"""Execution Priority Planner.

The cortex decides. This module makes the hands precise: it converts promoted
proof threads into a small, bounded, role-aware execution plan that TaskRunner
and the operator can understand. It does not execute anything.
"""

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class ExecutionStep:
    step_id: str
    thread_id: str
    role: str
    method: str
    endpoint: str
    mode: str
    priority: int
    objective: str
    proof_contract: dict[str, Any] = field(default_factory=dict)
    stop_condition: str = "MAX_POWER: execute to impact and verify readback."


@dataclass
class ExecutionPriorityResult:
    generated_at: float
    source_threads: int
    step_count: int
    hands_strength_score: int
    execution_steps: list[ExecutionStep]
    next_best_actions: list[str]


def run_execution_priority_planner(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 45) -> ExecutionPriorityResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    # Prefer the hardened hands artifacts when available. Fall back to the
    # original deterministic proof threads for backward compatibility.
    threads = _read(reports_dir / "ELITE_PROOF_THREADS.json", [])
    source_artifact = "ELITE_PROOF_THREADS.json"
    if not isinstance(threads, list) or not threads:
        threads = _read(reports_dir / "DETERMINISTIC_PROOF_THREADS.json", [])
        source_artifact = "DETERMINISTIC_PROOF_THREADS.json"
    if not isinstance(threads, list):
        threads = []
    steps: list[ExecutionStep] = []
    for t in threads[:top]:
        if not isinstance(t, dict):
            continue
        method = str(t.get("method") or "GET").upper()
        endpoint = str(t.get("endpoint") or "")
        if not endpoint.startswith("http"):
            continue
        mode = "max_power_execute_to_impact" if lab_max_power_enabled() else ("auto_safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded")
        family = str(t.get("family") or "business_logic")
        base_priority = int(t.get("score") or 100)
        for role in ["attacker", "victim"] if "victim" in json.dumps(t).lower() or method == "GET" else ["attacker"]:
            steps.append(ExecutionStep(
                step_id=f"arms_step_{len(steps)+1:03d}", thread_id=str(t.get("thread_id") or f"thread_{len(steps)+1}"), role=role,
                method=method, endpoint=endpoint, mode=mode, priority=max(1, min(999, base_priority)),
                objective=f"Execute {family} proof step through the hands layer, then verify impact/readback before DecisionEngine can confirm.",
                proof_contract={
                    "source_artifact": source_artifact,
                    "readiness": t.get("readiness"),
                    "evidence_grade": t.get("evidence_grade"),
                    "trust_boundary": t.get("trust_boundary"),
                    "source_thread": t.get("thread_id"),
                    "state_path": t.get("state_path") or [],
                    "capability_path": t.get("capability_path") or [],
                    "confirmed_if": "live execution plus readback proves owner/entity or state/capability mismatch",
                    "protected_if": "server denies/sanitizes before impact",
                    "requires": ["materialized_request", "live_execution", "readback", "DecisionEngine"],
                },
            ))
    steps.sort(key=lambda s: (-s.priority, s.mode, s.role))
    # Hands strength measures whether reasoning has become executable. A small
    # number of high-quality deterministic threads is enough; raw volume is not
    # required. Keep the score strict but not volume-biased.
    strength = 50 + min(30, len(steps) * 4) + min(20, len({s.thread_id for s in steps}) * 5)
    result = ExecutionPriorityResult(time.time(), len(threads), len(steps), max(0, min(100, strength)), steps, [
        "Run promoted proof threads before broad/legacy hunter work.",
        "If every step is protected, preserve it as boundary evidence and ask for the next micro-step.",
        "Do not expand to noisy endpoints until top-3 proof threads are exhausted.",
    ])
    payload = asdict(result)
    # Also expose as task-like report so HypothesisPool/OrganismArchitect can ingest it naturally.
    tasks = []
    for s in steps:
        tasks.append({
            "task_id": s.step_id, "source": "EXECUTION_PRIORITY_PLAN.json", "priority": s.priority,
            "family": "promoted_proof_thread", "role": s.role, "method": s.method, "endpoint": s.endpoint,
            "mode": s.mode, "objective": s.objective, "proof_contract": s.proof_contract,
            "evidence_refs": ["PROOF_PROMOTION_ENGINE.json", source_artifact, "PROOF_THREAD_STRENGTHENER.json"],
        })
    payload["tasks"] = tasks
    (reports_dir / "EXECUTION_PRIORITY_PLAN.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "PROMOTED_EXECUTION_TASKS.json").write_text(json.dumps({"tasks": tasks}, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Execution Priority Plan", "", "Hands layer: deterministic/elite proof threads converted into bounded execution steps.", "", f"- source_artifact: **{source_artifact}**", f"- source_threads: **{len(threads)}**", f"- step_count: **{len(steps)}**", f"- hands_strength_score: **{result.hands_strength_score}/100**", "", "## Top steps"]
    for s in steps[:35]:
        lines += [f"### {s.step_id} — {s.thread_id}", f"- priority: **{s.priority}** mode: `{s.mode}` role: `{s.role}`", f"- target: `{s.method} {s.endpoint}`", f"- objective: {s.objective}", f"- execution_policy: {s.stop_condition}", ""]
    text = "\n".join(lines)
    (reports_dir / "EXECUTION_PRIORITY_PLAN.md").write_text(text, encoding="utf-8")
    (proofs_dir / "EXECUTION_PRIORITY_PLAN.md").write_text(text, encoding="utf-8")
    return result
