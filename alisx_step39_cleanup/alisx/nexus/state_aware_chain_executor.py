from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SAFE_MODES = {"auto_safe", "guarded", "guided"}


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class StateAwareTask:
    task_id: str
    scenario: str
    priority: int
    mode: str
    current_state: str
    target_state: str
    endpoint_hint: str
    chain_steps: list[dict[str, Any]] = field(default_factory=list)
    proof_contract: dict[str, str] = field(default_factory=dict)
    blockers: list[str] = field(default_factory=list)


class StateAwareChainExecutor:
    """State-aware queue builder.

    It does not perform destructive state changes. It turns product/scenario/state
    reports into before/after snapshot tasks for the existing evidence executor.
    """

    def __init__(self, reports_dir: str | Path = "data/reports") -> None:
        self.reports_dir = Path(reports_dir); self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> list[StateAwareTask]:
        scenarios = _load(self.reports_dir / "DEEP_SCENARIO_LIBRARY.json", {}).get("scenarios", [])
        product = _load(self.reports_dir / "AI_PRODUCT_MODEL.json", {})
        matrix = _load(self.reports_dir / "ACCOUNT_STATE_MATRIX.json", {})
        ti = _load(self.reports_dir / "TARGET_INTELLIGENCE.json", {})
        surfaces = ti.get("surfaces", [])
        paired = set(matrix.get("paired_families") or [])
        tasks: list[StateAwareTask] = []
        for idx, sc in enumerate(scenarios[: int(os.getenv("ALISX_STATE_AWARE_SCENARIO_LIMIT", "80"))]):
            family = sc.get("family", "business")
            endpoint = self.pick_endpoint(family, surfaces)
            missing = []
            for rs in sc.get("required_states") or []:
                if rs.endswith(" paired") and rs.split()[0] not in paired:
                    missing.append(f"missing {rs}")
            mode = "auto_safe" if endpoint and not missing else "guided"
            steps = [
                {"name": "before_snapshot", "contract": "capture current-user baseline and semantic markers", "endpoint_hint": endpoint},
                {"name": "paired_control", "contract": "compare attacker/victim baseline if paired flow exists", "endpoint_hint": endpoint},
                {"name": "state_or_owner_boundary", "contract": "safe read/preview only; no destructive transition", "endpoint_hint": endpoint},
                {"name": "after_snapshot", "contract": "verify no unauthorized marker or stale access", "endpoint_hint": endpoint},
            ]
            tasks.append(StateAwareTask(
                task_id=f"state_chain_{idx:03d}_{family}", scenario=sc.get("title", family), priority=int(sc.get("priority", 50)) + (20 if mode == "auto_safe" else 0),
                mode=mode, current_state="observed_capture_state", target_state="unauthorized_or_stale_read_boundary", endpoint_hint=endpoint,
                chain_steps=steps, proof_contract=sc.get("proof_contract", {}), blockers=missing,
            ))
        # Product hypotheses become guided tasks even when no endpoint is ready.
        for idx, h in enumerate((product.get("strategic_hypotheses") or [])[:30]):
            title = h.get("title") or f"product_hypothesis_{idx}"
            tasks.append(StateAwareTask(
                task_id=f"state_product_{idx:03d}", scenario=title, priority=int(h.get("priority", 40)), mode="guided", current_state="product_model", target_state="capture_required", endpoint_hint="",
                chain_steps=[{"name": "capture_gap", "contract": "operator must collect paired state before validation"}], proof_contract=h.get("proof_contract", {}), blockers=h.get("needs", []),
            ))
        tasks = self.dedupe(sorted(tasks, key=lambda t: t.priority, reverse=True))[: int(os.getenv("ALISX_STATE_AWARE_LIMIT", "120"))]
        self.write(tasks)
        return tasks

    def pick_endpoint(self, family: str, surfaces: list[dict[str, Any]]) -> str:
        terms = family.lower().replace("_", " ").split()
        best = ""
        best_score = -1
        for s in surfaces:
            ep = s.get("endpoint", "")
            blob = (ep + " " + " ".join(s.get("reasons", []))).lower()
            score = int(s.get("score", 0)) + sum(20 for t in terms if t in blob)
            if score > best_score:
                best, best_score = ep, score
        return best

    def dedupe(self, tasks: list[StateAwareTask]) -> list[StateAwareTask]:
        seen = set(); out = []
        for t in tasks:
            key = (t.scenario, t.endpoint_hint, tuple(t.blockers))
            if key in seen:
                continue
            seen.add(key); out.append(t)
        return out

    def write(self, tasks: list[StateAwareTask]) -> None:
        (self.reports_dir / "STATE_AWARE_CHAIN_EXECUTOR.json").write_text(json.dumps({"tasks": [asdict(t) for t in tasks]}, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — State-Aware Chain Executor", "", "Before/after, state, role and product-aware evidence queue.", ""]
        for t in tasks[:60]:
            lines += [f"## {t.task_id}: {t.scenario}", f"- priority: **{t.priority}**", f"- mode: `{t.mode}`", f"- endpoint_hint: `{t.endpoint_hint}`", f"- blockers: {', '.join(t.blockers) if t.blockers else 'none'}", f"- confirmed_if: {t.proof_contract.get('confirmed_if','see scenario contract')}", ""]
        (self.reports_dir / "STATE_AWARE_CHAIN_EXECUTOR.md").write_text("\n".join(lines), encoding="utf-8")


def run_state_aware_chain_executor(reports_dir: str | Path = "data/reports") -> list[StateAwareTask]:
    return StateAwareChainExecutor(reports_dir).run()
