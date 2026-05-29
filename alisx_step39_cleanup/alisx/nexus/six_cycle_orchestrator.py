from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class CycleStage:
    name: str
    enabled: bool
    status: str
    count: int = 0
    summary: str = ""
    error: str = ""
    reports: list[str] = field(default_factory=list)
    score: float = 0.0


class SixCycleOrchestrator:
    """Runs the six requested high-level cycles at production-style depth.

    1. State / Global Entity Warehouse
    2. Weaponry / Active Payload Generators
    3. Action / Autonomous TaskRunner
    4. Verdict / Deep Semantic Oracle
    5. Infra / Browser Orchestration + OOB registry
    6. Loop / Self-Learning Feedback Loop

    Every cycle has a dedicated .env gate. The orchestrator does not delete any
    previous report; it composes them into SIX_CYCLE_ORCHESTRATOR.* and
    SIX_CYCLE_READINESS.* so management can see exactly what is active.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.attacker_cdp = attacker_cdp
        self.victim_cdp = victim_cdp
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def env_on(self, name: str, default: str = "true") -> bool:
        return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}

    def run(self) -> list[CycleStage]:
        stages: list[CycleStage] = []
        started = time.time()
        plan = [
            ("00_scenario_engine", "ALISX_SCENARIO_ENGINE", self._scenarios, ["SCENARIO_ENGINE.md", "SCENARIO_ENGINE.json"]),
            ("00b_business_logic_director", "ALISX_BUSINESS_DIRECTOR", self._director, ["BUSINESS_LOGIC_DIRECTOR.md", "BUSINESS_LOGIC_DIRECTOR.json"]),
            ("01_state_entity_warehouse", "ALISX_CYCLE_STATE", self._state, ["ENTITY_WAREHOUSE.md", "ENTITY_WAREHOUSE.json"]),
            ("02_weaponry_payload_generators", "ALISX_CYCLE_PAYLOADS", self._payloads, ["PAYLOAD_GENERATORS.md", "PAYLOAD_GENERATORS.json"]),
            ("03_action_task_runner", "ALISX_CYCLE_ACTION", self._task_runner, ["TASK_RUNNER.md", "TASK_RUNNER.json"]),
            ("04_verdict_semantic_oracle", "ALISX_CYCLE_VERDICT", self._oracle, ["DEEP_SEMANTIC_ORACLE.md", "DEEP_SEMANTIC_ORACLE.json"]),
            ("05_infra_browser_oob", "ALISX_CYCLE_INFRA", self._infra, ["BROWSER_INFRA_ORCHESTRATION.md", "BROWSER_INFRA_ORCHESTRATION.json"]),
            ("06_loop_feedback", "ALISX_CYCLE_LOOP", self._loop, ["FEEDBACK_LOOP.md", "FEEDBACK_LOOP.json"]),
        ]
        for name, flag, fn, reports in plan:
            stages.append(self._stage(name, flag, fn, reports))
        self.write(stages, started)
        return stages

    def _stage(self, name: str, flag: str, fn: Callable[[], Any], reports: list[str]) -> CycleStage:
        enabled = self.env_on(flag, "true")
        if not enabled:
            return CycleStage(name, False, "DISABLED", reports=reports, score=0.0)
        try:
            res = fn()
            count = self._count(res)
            score = self._score(name, res, count)
            return CycleStage(name, True, "OK", count=count, summary=self._summary(res), reports=reports, score=score)
        except Exception as exc:
            return CycleStage(name, True, "ERROR", error=f"{type(exc).__name__}: {exc}", reports=reports, score=0.0)

    def _count(self, res: Any) -> int:
        if isinstance(res, list): return len(res)
        if isinstance(res, dict): return int(res.get("total") or res.get("targets") or len(res))
        return 0

    def _score(self, name: str, res: Any, count: int) -> float:
        if count <= 0: return 0.25
        base = 0.55
        if "state" in name: base += min(0.35, count / 500)
        elif "payload" in name: base += min(0.35, count / 400)
        elif "task" in name: base += min(0.35, count / 250)
        elif "verdict" in name: base += min(0.35, count / 150)
        elif "infra" in name: base += 0.25
        elif "loop" in name: base += min(0.35, count / 250)
        return round(min(base, 0.98), 3)

    def _summary(self, res: Any) -> str:
        if isinstance(res, dict):
            parts = []
            for k in ("total", "db_path", "signals", "entities", "substitution_pairs"):
                if k in res:
                    v = res[k]
                    if isinstance(v, list): v = len(v)
                    parts.append(f"{k}={v}")
            return " ".join(parts)[:600]
        return f"items={len(res) if hasattr(res, '__len__') else 'n/a'}"

    def _scenarios(self) -> Any:
        from alisx.nexus.scenario_engine import run_scenario_engine
        return run_scenario_engine(self.input_dir, self.reports_dir, self.attacker_cdp, self.victim_cdp)

    def _director(self) -> Any:
        from alisx.nexus.business_logic_director import build_business_logic_director
        return build_business_logic_director(self.reports_dir)

    def _state(self) -> Any:
        from alisx.nexus.entity_warehouse import build_entity_warehouse
        return build_entity_warehouse(self.input_dir, self.reports_dir)

    def _payloads(self) -> Any:
        from alisx.nexus.payload_generators import build_payload_catalog
        return build_payload_catalog(self.input_dir, self.reports_dir)

    def _task_runner(self) -> Any:
        from alisx.nexus.task_runner import run_task_runner
        return run_task_runner(self.input_dir, self.reports_dir, self.attacker_cdp, self.victim_cdp)

    def _oracle(self) -> Any:
        from alisx.nexus.semantic_oracle import run_semantic_oracle
        return run_semantic_oracle(self.input_dir, self.reports_dir)

    def _infra(self) -> Any:
        from alisx.nexus.browser_orchestration import run_browser_infra
        return run_browser_infra(self.reports_dir, self.attacker_cdp, self.victim_cdp)

    def _loop(self) -> Any:
        from alisx.nexus.feedback_loop import run_feedback_loop
        return run_feedback_loop(self.input_dir, self.reports_dir)

    def write(self, stages: list[CycleStage], started: float) -> None:
        readiness = round(sum(s.score for s in stages if s.enabled) / max(1, len([s for s in stages if s.enabled])), 3)
        data = {"started_at": started, "finished_at": time.time(), "operator": os.getenv("ALISX_OPERATOR_ID", "kraeved"), "readiness_score": readiness, "stages": [asdict(x) for x in stages]}
        (self.reports_dir / "SIX_CYCLE_ORCHESTRATOR.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = ["# Six-Cycle Orchestrator 9.2", "", "Operator: `" + os.getenv("ALISX_OPERATOR_ID", "kraeved") + "`", f"Readiness score: **{readiness}**", ""]
        for s in stages:
            lines.append(f"## {s.name}: {s.status}")
            lines.append(f"- enabled: `{s.enabled}`")
            lines.append(f"- count: `{s.count}`")
            lines.append(f"- score: `{s.score}`")
            if s.summary: lines.append(f"- summary: {s.summary}")
            if s.error: lines.append(f"- error: `{s.error}`")
            if s.reports: lines.append(f"- reports: {', '.join('`'+r+'`' for r in s.reports)}")
            lines.append("")
        (self.reports_dir / "SIX_CYCLE_ORCHESTRATOR.md").write_text("\n".join(lines), encoding="utf-8")
        (self.reports_dir / "SIX_CYCLE_READINESS.json").write_text(json.dumps({"readiness_score": readiness, "stages": [asdict(s) for s in stages]}, indent=2, ensure_ascii=False), encoding="utf-8")
        brief = ["# Six-Cycle Readiness", "", f"Overall score: **{readiness}**", "", "## What this means"]
        if readiness >= 0.85:
            brief.append("The six-cycle layer is strongly populated and connected. Remaining limitations are policy gates and target coverage.")
        elif readiness >= 0.65:
            brief.append("The six-cycle layer is functional but needs richer captured flows/entities to become high impact.")
        else:
            brief.append("The six-cycle layer is enabled but underfed or partially failing. Check stage errors/counts.")
        (self.reports_dir / "SIX_CYCLE_READINESS.md").write_text("\n".join(brief), encoding="utf-8")


def run_six_cycles(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[CycleStage]:
    return SixCycleOrchestrator(input_dir, reports_dir, attacker_cdp, victim_cdp).run()
