from __future__ import annotations

"""Proof Completion Engine.

This is the missing "finish the job" organ.  It does not replace the Control
Brain or TaskRunner.  It reads half-finished evidence (UNKNOWN, SKIPPED,
PROTECTED, boundary candidates, weak replay, ownership candidates) and creates
brain-readable completion tasks that try to collect the missing proof pieces:

    baseline -> paired role comparison -> controlled replay/mutation -> readback
    -> deterministic proof or hard-boundary stop.

It only emits bounded tasks.  Final-door actions remain blocked by TaskRunner and
Safe Confirmation Boundary.
"""

import json
import os
from alisx.nexus.env_policy import lab_max_power_enabled
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

HIGH_VALUE = (
    "wallet", "withdraw", "deposit", "transaction", "kyc", "account", "profile",
    "session", "oauth", "token", "api", "graphql", "settings", "affiliate",
)
HARD_STOP = (
    "confirm withdrawal", "submit withdrawal", "withdraw/confirm", "payout",
    "transfer", "money movement", "private_key", "seed phrase", "bulk enumeration",
    "delete account", "revoke", "disable account",
)


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _rows(data: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if not isinstance(data, dict):
        return []
    keys = keys or (
        "results", "findings", "items", "threads", "tasks", "approved_tasks",
        "execution_steps", "top_suspects", "elite_proof_threads", "promoted_threads",
        "ladders", "completion_tasks", "converged_threads",
    )
    out: list[dict[str, Any]] = []
    for key in keys:
        val = data.get(key)
        if isinstance(val, list):
            out.extend([x for x in val if isinstance(x, dict)])
    return out


def _blob(x: Any) -> str:
    try:
        return json.dumps(x, ensure_ascii=False, default=str).lower()
    except Exception:
        return str(x).lower()


def _endpoint(x: dict[str, Any]) -> str:
    for key in ("target_url", "endpoint", "target", "url", "root_surface"):
        val = x.get(key)
        if isinstance(val, str) and val.startswith("http"):
            if val.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
                return val.split(" ", 1)[1]
            return val
    text = _blob(x)
    m = re.search(r"https?://[^\s'\"]+", text)
    return m.group(0) if m else ""


def _method(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or "")
    if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
        return ep.split(" ", 1)[0]
    return str(x.get("method") or x.get("http_method") or "GET").upper()


def _family(x: dict[str, Any], endpoint: str) -> str:
    low = (endpoint + " " + _blob(x)).lower()
    for fam in HIGH_VALUE:
        if fam in low:
            return "wallet" if fam in {"withdraw", "deposit", "transaction"} else fam
    return str(x.get("family") or "business_logic")


def _hard_stop(x: dict[str, Any], endpoint: str) -> bool:
    low = (endpoint + " " + _blob(x)).lower()
    return any(t in low for t in HARD_STOP)


def _priority(x: dict[str, Any], endpoint: str, source: str) -> int:
    low = (endpoint + " " + _blob(x)).lower()
    score = 40
    for term in HIGH_VALUE:
        if term in low:
            score += 8
    if "boundary" in low:
        score += 18
    if "ownership" in low or "idor" in low:
        score += 18
    if "graphql" in low:
        score += 12
    if source in {"task_runner", "proof_convergence", "ownership_proof"}:
        score += 10
    return max(0, min(100, score))


@dataclass
class CompletionTask:
    task_id: str
    module: str
    source: str
    hand_id: str
    target_url: str
    method: str
    role: str
    mode: str
    family: str
    priority: int
    reason: str
    expected: str = "deny_or_sanitize_or_state_diff"
    risk: str = "guarded"
    payload: Any | None = None
    headers: dict[str, str] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)
    verdict: str = "PROOF_COMPLETION_READY"


@dataclass
class ProofCompletionResult:
    generated_at: float
    source_rows: int
    completion_count: int
    deterministic_focus_count: int
    marked_hard_boundary_count: int
    tasks: list[CompletionTask]
    next_best_actions: list[str]

    @property
    def blocked_hard_boundary_count(self) -> int:
        # Backwards-compatible name for tests/report consumers. In LAB_MAX_POWER
        # these are marked as high-risk boundary routes, not execution stops.
        return self.marked_hard_boundary_count


def _mk_task(i: int, row: dict[str, Any], source: str) -> CompletionTask | None:
    endpoint = _endpoint(row)
    if not endpoint or (_hard_stop(row, endpoint) and not _lab_max_power()):
        return None
    method = _method(row)
    fam = _family(row, endpoint)
    low = (endpoint + " " + _blob(row)).lower()
    is_graphql = "graphql" in low or endpoint.lower().endswith("/graphql")
    is_write = method not in {"GET", "HEAD", "OPTIONS"}
    mode = "max_power_execute_to_impact" if _lab_max_power() else ("guarded" if is_write or is_graphql else "auto_safe")
    hand = "proof_completion_graphql" if is_graphql else "proof_completion_state" if is_write else "proof_completion_readback"
    payload = row.get("payload")
    if payload is None and is_graphql:
        # Use a harmless shape probe if the source row does not carry a payload.
        # Real variable substitution is handled by ActiveHands/TaskRunner when a
        # captured payload is available; this task closes missing baseline/readback.
        payload = {"query": "query ALISProofCompletion { __typename }"}
    elif payload is None and is_write:
        payload = {"alis_completion_task": True, "source": source, "contract": row.get("evidence_contract") or row.get("proof_contract") or {}}
    return CompletionTask(
        task_id=f"completion_{i:03d}",
        module="ProofCompletionEngine",
        source="proof_completion_engine",
        hand_id=hand,
        target_url=endpoint,
        method=method,
        role=str(row.get("role") or "attacker"),
        mode=mode,
        family=fam,
        priority=_priority(row, endpoint, source),
        reason=(f"MAX_POWER complete proof from {source}: execute through candidate to impact and collect baseline/paired/readback evidence." if _lab_max_power() else f"Complete half-finished proof from {source}: collect baseline/paired/readback evidence instead of stopping at candidate/UNKNOWN."),
        payload=None if method in {"GET", "HEAD", "OPTIONS"} else payload,
        headers={"X-ALIS-Source": "proof_completion_engine", "X-ALIS-Completion": "true"},
        meta={
            "source": source,
            "source_verdict": row.get("verdict") or row.get("status") or row.get("confidence"),
            "requires": ["baseline", "paired_role", "controlled_replay_or_mutation", "readback_or_impact"],
            "pressure_completion": True,
            "hard_boundary_only": False if _lab_max_power() else True,
            "max_power_execute_to_impact": bool(_lab_max_power()),
        },
    )


def _lab_max_power() -> bool:
    return lab_max_power_enabled()


def run_proof_completion_engine(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 60,
) -> ProofCompletionResult:
    reports = Path(reports_dir); proofs = Path(proofs_dir)
    reports.mkdir(parents=True, exist_ok=True); proofs.mkdir(parents=True, exist_ok=True)
    sources: list[tuple[str, list[dict[str, Any]]]] = [
        ("proof_convergence", _rows(_read(reports / "PROOF_CONVERGENCE_ENGINE.json", {}), "threads")),
        ("boundary_ladder", _rows(_read(reports / "BOUNDARY_LADDER.json", []))),
        ("ownership_proof", _rows(_read(reports / "OWNERSHIP_PROOF_ENGINE.json", []))),
        ("task_runner", _rows(_read(reports / "TASK_RUNNER.json", []))),
        ("root_cause", _rows(_read(reports / "ROOT_CAUSE_ENGINE.json", {}), "threads")),
        ("super_operator", _rows(_read(reports / "SUPER_OPERATOR_BRIEF.json", {}), "top_suspects", "bounded_proof_threads")),
    ]
    candidates: list[tuple[int, str, dict[str, Any]]] = []
    blocked = 0
    for source, rows in sources:
        for row in rows:
            ep = _endpoint(row)
            if not ep:
                continue
            if _hard_stop(row, ep):
                blocked += 1
                if not _lab_max_power():
                    continue
            text = _blob(row)
            if any(x in text for x in ("unknown", "skipped", "protected", "boundary", "candidate", "replay_weak", "safe_boundary_ready", "ownership_access_strong", "suspect")):
                candidates.append((_priority(row, ep, source), source, row))
    tasks: list[CompletionTask] = []
    seen: set[tuple[str, str, str]] = set()
    for _, source, row in sorted(candidates, key=lambda x: x[0], reverse=True):
        task = _mk_task(len(tasks) + 1, row, source)
        if not task:
            continue
        sig = (task.hand_id, task.method, task.target_url)
        if sig in seen:
            continue
        seen.add(sig)
        tasks.append(task)
        if len(tasks) >= top:
            break
    result = ProofCompletionResult(
        generated_at=time.time(),
        source_rows=sum(len(r) for _, r in sources),
        completion_count=len(tasks),
        deterministic_focus_count=sum(1 for t in tasks if t.priority >= 80),
        marked_hard_boundary_count=blocked,
        tasks=tasks,
        next_best_actions=[
            "Route PROOF_COMPLETION_TASKS through hypothesis_pool and brain_to_hands_router before any execution.",
            "Execute completion tasks before broad new hunting; close UNKNOWN/SKIPPED/PROTECTED candidates into proof/no-bug.",
            "Keep hard boundary as the only stop: money movement, foreign/private data extraction, destructive confirmation, bulk enumeration.",
        ],
    )
    data = asdict(result)
    _write(reports / "PROOF_COMPLETION_ENGINE.json", data)
    _write(reports / "PROOF_COMPLETION_TASKS.json", [asdict(t) for t in tasks])
    _write(proofs / "PROOF_COMPLETION_TASKS.json", [asdict(t) for t in tasks])
    lines = [
        "# ALIS X — Proof Completion Engine", "",
        "Converts half-finished signals into brain-approved completion tasks.", "",
        f"- source_rows: **{result.source_rows}**",
        f"- completion_count: **{result.completion_count}**",
        f"- deterministic_focus_count: **{result.deterministic_focus_count}**",
        f"- marked_hard_boundary_count: **{result.marked_hard_boundary_count}**", "",
        "## Top completion tasks",
    ]
    for t in tasks[:40]:
        lines.append(f"- priority={t.priority} `{t.method} {t.target_url}` family=`{t.family}` hand=`{t.hand_id}` — {t.reason}")
    text = "\n".join(lines)
    (reports / "PROOF_COMPLETION_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs / "PROOF_COMPLETION_ENGINE.md").write_text(text, encoding="utf-8")
    return result
