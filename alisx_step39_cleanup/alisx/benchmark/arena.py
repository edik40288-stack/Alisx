from __future__ import annotations

"""ALISX Benchmark Arena.

Runs the canonical unified pipeline against labeled local fixtures and produces
scoring artifacts.  The benchmark never treats a version-only/scaffold signal as
success; it scores final DecisionEngine outputs, replay KPI, and false-confirm
regressions.
"""

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from alisx.core.decision_contract import FinalStatus
from alisx.pipeline.unified_pipeline import run_unified_pipeline


@dataclass(frozen=True)
class BenchmarkFixture:
    fixture_id: str
    name: str
    seed_data: str
    expected: dict[str, str] = field(default_factory=dict)
    expected_quality: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class BenchmarkResult:
    run_id: str
    reports_dir: str
    fixture_count: int
    decision_accuracy: float
    false_confirm_count: int
    false_negative_count: int
    replay_stability_avg: float
    execution_success_avg: float
    refuted_accuracy_avg: float
    per_fixture: list[dict[str, Any]] = field(default_factory=list)
    history_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "reports_dir": self.reports_dir,
            "fixture_count": self.fixture_count,
            "decision_accuracy": round(self.decision_accuracy, 6),
            "false_confirm_count": self.false_confirm_count,
            "false_negative_count": self.false_negative_count,
            "replay_stability_avg": round(self.replay_stability_avg, 6),
            "execution_success_avg": round(self.execution_success_avg, 6),
            "refuted_accuracy_avg": round(self.refuted_accuracy_avg, 6),
            "per_fixture": list(self.per_fixture),
            "history_path": self.history_path,
        }


class BenchmarkArena:
    def __init__(self, fixture_path: str | Path = "data/benchmarks/fixtures.json", reports_dir: str | Path = "data/reports/benchmark_arena", evidence_dir: str | Path = "data/evidence/benchmark_arena") -> None:
        self.fixture_path = Path(fixture_path)
        self.reports_dir = Path(reports_dir)
        self.evidence_dir = Path(evidence_dir)

    def load_fixtures(self) -> list[BenchmarkFixture]:
        if not self.fixture_path.exists():
            return []
        data = json.loads(self.fixture_path.read_text(encoding="utf-8"))
        rows = data.get("fixtures", data) if isinstance(data, dict) else data
        return [BenchmarkFixture(**row) for row in rows if isinstance(row, dict)]

    def run(self) -> BenchmarkResult:
        fixtures = self.load_fixtures()
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        run_id = f"benchmark_{int(time.time() * 1000)}"
        per_fixture: list[dict[str, Any]] = []
        correct = 0
        expected_total = 0
        false_confirm = 0
        false_negative = 0
        replay_values: list[float] = []
        exec_values: list[float] = []
        refuted_values: list[float] = []

        for fixture in fixtures:
            fixture_reports = self.reports_dir / fixture.fixture_id
            fixture_evidence = self.evidence_dir / fixture.fixture_id
            result = run_unified_pipeline(
                mode="dry-run",
                input_dir="__empty_benchmark_input__",
                seed_data_dir=fixture.seed_data,
                reports_dir=fixture_reports,
                evidence_dir=fixture_evidence,
            )
            decisions = _load_decisions(fixture_reports / "FINAL_DECISIONS.json")
            metrics = _load_metrics(fixture_reports / "metrics.json")
            rows = _score_fixture(fixture, decisions)
            correct += rows["correct"]
            expected_total += rows["expected_total"]
            false_confirm += rows["false_confirm_count"]
            false_negative += rows["false_negative_count"]
            pipeline_metrics = metrics.get("pipeline_metrics", {}) if isinstance(metrics, dict) else {}
            replay_values.append(_float(pipeline_metrics.get("replay_stability")))
            exec_values.append(_float(pipeline_metrics.get("execution_success")))
            refuted_values.append(_float(pipeline_metrics.get("refuted_accuracy")))
            per_fixture.append({
                "fixture_id": fixture.fixture_id,
                "name": fixture.name,
                "pipeline_status": result.status,
                "reports_dir": str(fixture_reports),
                "score": rows,
                "kpi": {
                    "replay_stability": replay_values[-1],
                    "execution_success": exec_values[-1],
                    "refuted_accuracy": refuted_values[-1],
                },
            })

        result = BenchmarkResult(
            run_id=run_id,
            reports_dir=str(self.reports_dir),
            fixture_count=len(fixtures),
            decision_accuracy=(correct / expected_total) if expected_total else 0.0,
            false_confirm_count=false_confirm,
            false_negative_count=false_negative,
            replay_stability_avg=_avg(replay_values),
            execution_success_avg=_avg(exec_values),
            refuted_accuracy_avg=_avg(refuted_values),
            per_fixture=per_fixture,
            history_path=str(self.reports_dir / "benchmark_history.jsonl"),
        )
        self._write_outputs(result)
        return result

    def _write_outputs(self, result: BenchmarkResult) -> None:
        data = result.to_dict()
        (self.reports_dir / "benchmark_score.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = [
            "# ALISX Benchmark Arena",
            "",
            f"Fixtures: **{result.fixture_count}**",
            f"Decision accuracy: **{result.decision_accuracy:.2%}**",
            f"False confirms: **{result.false_confirm_count}**",
            f"False negatives: **{result.false_negative_count}**",
            f"Replay stability avg: **{result.replay_stability_avg:.2%}**",
            f"Execution success avg: **{result.execution_success_avg:.2%}**",
            f"Refuted accuracy avg: **{result.refuted_accuracy_avg:.2%}**",
            "",
            "## Per fixture",
        ]
        for row in result.per_fixture:
            lines.append(f"- `{row['fixture_id']}`: status `{row['pipeline_status']}`, accuracy `{row['score']['accuracy']:.2%}`, false_confirm `{row['score']['false_confirm_count']}`")
        (self.reports_dir / "benchmark_score.md").write_text("\n".join(lines), encoding="utf-8")
        history = self.reports_dir / "benchmark_history.jsonl"
        with history.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n")


def run_benchmark_arena(fixture_path: str | Path = "data/benchmarks/fixtures.json", reports_dir: str | Path = "data/reports/benchmark_arena", evidence_dir: str | Path = "data/evidence/benchmark_arena") -> BenchmarkResult:
    return BenchmarkArena(fixture_path, reports_dir, evidence_dir).run()


def _score_fixture(fixture: BenchmarkFixture, decisions: list[dict[str, Any]]) -> dict[str, Any]:
    by_id = {str(d.get("candidate_id")): str(d.get("status")) for d in decisions}
    expected_total = len(fixture.expected)
    correct = 0
    mismatches: list[dict[str, str]] = []
    for candidate_id, expected_status in fixture.expected.items():
        actual = by_id.get(candidate_id)
        if actual == expected_status:
            correct += 1
        else:
            mismatches.append({"candidate_id": candidate_id, "expected": expected_status, "actual": str(actual)})
    false_confirms = [d for d in decisions if d.get("status") == FinalStatus.CONFIRMED.value and fixture.expected.get(str(d.get("candidate_id"))) != FinalStatus.CONFIRMED.value]
    false_negative = [m for m in mismatches if m["expected"] == FinalStatus.CONFIRMED.value]
    return {
        "expected_total": expected_total,
        "correct": correct,
        "accuracy": (correct / expected_total) if expected_total else 0.0,
        "mismatches": mismatches,
        "false_confirm_count": len(false_confirms),
        "false_negative_count": len(false_negative),
    }


def _load_decisions(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else []


def _load_metrics(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _float(value: Any) -> float:
    try:
        return float(value)
    except Exception:
        return 0.0


def _avg(values: Iterable[float]) -> float:
    rows = list(values)
    return sum(rows) / len(rows) if rows else 0.0
