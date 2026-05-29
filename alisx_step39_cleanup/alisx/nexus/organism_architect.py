from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.execution_artifacts import classify_executable, get_url, get_method

HIGH_VALUE = (
    "graphql", "kyc", "wallet", "account", "balance", "transaction", "session", "security",
    "affiliate", "referral", "profile", "privacy", "customer", "activity", "pnl", "deposit",
    "withdraw", "billing", "subscription", "developer", "api", "key", "org", "team", "role",
)
NOISE = ("/_next/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "rum", "analytics", "favicon")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _iter_report_items(reports_dir: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in sorted(reports_dir.glob("*.json")):
        if path.name in {"ORGANISM_ARCHITECT.json", "ORGANISM_TASK_QUEUE.json"}:
            continue
        data = _load_json(path, None)
        rows: list[Any]
        if isinstance(data, list):
            rows = data
        elif isinstance(data, dict):
            rows = data.get("results") or data.get("tasks") or data.get("findings") or data.get("directives") or data.get("chains") or data.get("items") or []
            if not rows and any(k in data for k in ("stages", "model", "memory", "plan")):
                rows = [data]
        else:
            rows = []
        for row in rows[:500]:
            if isinstance(row, dict):
                row = dict(row)
                row["_source_report"] = path.name
                items.append(row)
    return items


def _endpoint_from_item(item: dict[str, Any]) -> tuple[str, str]:
    raw = get_url(item)
    method = get_method(item)
    c = classify_executable({**item, "target_url": raw, "method": method}, require_body_for_state_change=False)
    if not c.concrete_url or c.reasoning_artifact:
        return method, ""
    return method, raw


def _score(item: dict[str, Any]) -> int:
    method, endpoint = _endpoint_from_item(item)
    blob = json.dumps(item, default=str).lower()[:12000]
    score = 0
    for term in HIGH_VALUE:
        if term in blob:
            score += 12
    verdict = str(item.get("verdict") or item.get("status") or item.get("source_verdict") or "").upper()
    if "CONFIRMED" in verdict:
        score += 90
    elif "SUSPECT" in verdict:
        score += 45
    elif "PROTECTED" in verdict:
        score += 8
    if "REPLAY_FAILED" in verdict or "TIMEOUT" in verdict:
        score -= 20
    if method in {"POST", "PATCH", "PUT"} and any(x in endpoint.lower() for x in ("graphql", "/api/")):
        score += 20
    if any(n in blob for n in NOISE):
        score -= 60
    if any(x in blob for x in ("owner", "user_id", "account_id", "customer", "victim", "attacker")):
        score += 35
    src = str(item.get("_source_report") or "").upper()
    if src in {"PROOF_PROMOTION_ENGINE.JSON", "DETERMINISTIC_PROOF_THREADS.JSON", "PROMOTED_EXECUTION_TASKS.JSON", "EXECUTION_PRIORITY_PLAN.JSON"}:
        score += 95
    if "state_path" in blob or "capability_path" in blob or "proof_contract" in blob:
        score += 45
    return max(-100, min(360, score))


@dataclass
class OrganismTask:
    task_id: str
    source: str
    priority: int
    family: str
    role: str
    method: str
    endpoint: str
    mode: str
    objective: str
    proof_contract: dict[str, Any] = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class OrganismArchitectResult:
    generated_at: float
    input_reports: int
    task_count: int
    top_bottlenecks: list[str] = field(default_factory=list)
    organism_score: int = 0
    architecture_notes: list[str] = field(default_factory=list)
    tasks: list[OrganismTask] = field(default_factory=list)


def run_organism_architect(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int | None = None,
) -> OrganismArchitectResult:
    """Unify all ALISX subsystems into one execution brain.

    This stage is deliberately not an exploit generator. It reads the outputs of AI,
    chain, state, replay, verifier and proof modules, then emits a single bounded
    task queue that downstream TaskRunner can execute and final reports can explain.
    """
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    top = top or int(os.getenv("ALISX_ORGANISM_ARCHITECT_TOP", "90"))
    items = _iter_report_items(reports_dir)
    bottlenecks: list[str] = []
    health = _load_json(reports_dir / "FULL_AUTO_SUMMARY.json", {})
    if isinstance(health, dict):
        for st in health.get("stages", []) or []:
            summ = st.get("summary") or {}
            if isinstance(summ, dict):
                for k, v in summ.items():
                    if k in {"REPLAY_FAILED", "TIMEOUT", "HIGH_NOISE_RATIO"} or str(k).upper().endswith("FAILED"):
                        try:
                            if int(v) > 0:
                                bottlenecks.append(f"{st.get('name')}:{k}={v}")
                        except Exception:
                            bottlenecks.append(f"{st.get('name')}:{k}")
    ranked: list[tuple[int, dict[str, Any]]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in items:
        method, endpoint = _endpoint_from_item(item)
        if not endpoint.startswith("http"):
            continue
        low = endpoint.lower()
        if any(n in low for n in NOISE):
            continue
        score = _score(item)
        if score < int(os.getenv("ALISX_ORGANISM_MIN_SCORE", "30")):
            continue
        role = str(item.get("role") or "attacker")
        key = (method, endpoint, role)
        if key in seen:
            continue
        seen.add(key)
        ranked.append((score, item))
    ranked.sort(key=lambda x: x[0], reverse=True)
    tasks: list[OrganismTask] = []
    for idx, (score, item) in enumerate(ranked[:top], 1):
        method, endpoint = _endpoint_from_item(item)
        if not endpoint:
            continue
        role = str(item.get("role") or "attacker")
        verdict = str(item.get("verdict") or item.get("source_verdict") or "").upper()
        family = "ownership_impact" if any(x in json.dumps(item, default=str).lower() for x in ("owner", "user_id", "account", "victim", "attacker")) else "high_value_replay"
        if "graphql" in endpoint.lower():
            family = "graphql_boundary_" + family
        mode = "auto_safe" if method in SAFE_METHODS else "guarded"
        objective = "Verify deterministic owner/entity/state/capability boundary and business impact; downgrade noisy lookalike responses."
        if "REPLAY" in verdict:
            objective = "Re-validate with state restoration and route/action replay before any proof promotion."
        tasks.append(OrganismTask(
            task_id=f"organism_{idx:04d}", source=str(item.get("_source_report") or "unknown"), priority=score,
            family=family, role=role if role in {"attacker", "victim"} else "attacker", method=method,
            endpoint=endpoint, mode=mode, objective=objective,
            proof_contract={
                "confirmed_if": "expected_owner != actual_owner OR cross-role entity marker appears with deterministic private field",
                "protected_if": "401/403/404 or sanitized empty owned data",
                "noise_if": "public/static/config-only or same shared platform metadata",
                "requires": ["baseline", "cross_role_control", "deterministic_diff", "state_or_capability_path", "impact_term"],
            },
            evidence_refs=[str(item.get("_source_report") or "unknown")],
        ))
    score = 50
    if tasks:
        score += min(25, len(tasks) // 4)
    if any("REPLAY_FAILED" in b for b in bottlenecks):
        score -= 15
    if any("HIGH_NOISE_RATIO" in b for b in bottlenecks):
        score -= 10
    score = max(0, min(100, score))
    notes = [
        "AI/chain/replay/proof outputs are consolidated into ORGANISM_TASK_QUEUE.json.",
        "TaskRunner can consume this queue, so AI/state/capability/proof-promotion decisions become executable bounded validations.",
        "Confirmed bugs still require deterministic owner/entity impact, not private-looking body similarity.",
    ]
    result = OrganismArchitectResult(time.time(), len(items), len(tasks), bottlenecks[:20], score, notes, tasks)
    _write_json(reports_dir / "ORGANISM_ARCHITECT.json", asdict(result))
    _write_json(reports_dir / "ORGANISM_TASK_QUEUE.json", {"tasks": [asdict(t) for t in tasks]})
    lines = ["# ALIS X — Organism Architect", "", "Unified architecture brain: merges AI, state, replay, chain and proof reports into one executable safe task queue.", "", f"- organism_score: **{score}/100**", f"- input_report_items: **{len(items)}**", f"- task_count: **{len(tasks)}**", "", "## Bottlenecks"]
    if bottlenecks:
        lines += [f"- `{b}`" for b in bottlenecks[:20]]
    else:
        lines.append("- No major bottlenecks detected in available reports.")
    lines += ["", "## Top tasks"]
    for t in tasks[:40]:
        lines += [f"### {t.task_id} — {t.family}", f"- priority: **{t.priority}**", f"- role/method: `{t.role}` / `{t.method}`", f"- endpoint: `{t.endpoint}`", f"- mode: `{t.mode}`", f"- objective: {t.objective}", f"- source: `{t.source}`", ""]
    (reports_dir / "ORGANISM_ARCHITECT.md").write_text("\n".join(lines), encoding="utf-8")
    return result
