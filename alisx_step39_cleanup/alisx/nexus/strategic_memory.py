from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


@dataclass
class MemorySignal:
    key: str
    source: str
    verdict: str
    endpoint: str
    lesson: str
    next_policy: str


@dataclass
class StrategicMemoryResult:
    generated_at: float
    signal_count: int
    lessons: list[MemorySignal] = field(default_factory=list)


def run_strategic_memory(reports_dir: str | Path = "data/reports") -> StrategicMemoryResult:
    """Build a run-local memory ledger so the organism does not forget why a thread died or survived."""
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    sources = ["RELENTLESS_INVESTIGATOR.json", "FOCUSED_HUNT_MODE.json", "TRUE_CONFIRMED_VERIFIER.json", "OWNERSHIP_PROOF_ENGINE.json", "TASK_RUNNER.json", "NEXUS_AUTO_ATTACK.json"]
    lessons: list[MemorySignal] = []
    for name in sources:
        data = _read_json(reports_dir / name, None)
        rows: list[Any]
        if isinstance(data, dict):
            rows = data.get("tasks") or data.get("results") or data.get("threads") or data.get("findings") or []
        elif isinstance(data, list):
            rows = data
        else:
            rows = []
        for i, row in enumerate(rows[:400]):
            if not isinstance(row, dict):
                continue
            endpoint = str(row.get("endpoint") or row.get("target") or row.get("root") or "")
            verdict = str(row.get("verdict") or row.get("source_verdict") or row.get("status") or "UNKNOWN")
            blob = json.dumps(row, ensure_ascii=False, default=str).lower()[:8000]
            if "owner_actual" in blob and "unknown" in blob:
                lesson = "owner marker missing"
                policy = "prioritize owner/entity marker hunt before more replay"
            elif "replay_failed" in blob or "replay_degraded" in blob:
                lesson = "replay unstable"
                policy = "use route/action replay and state restoration before verdict"
            elif "protected" in verdict.upper():
                lesson = "protected or sanitized"
                policy = "downgrade unless adjacent chain produces new evidence"
            elif "suspect" in verdict.lower() or "SUSPECT" in verdict:
                lesson = "unclosed suspect"
                policy = "send to relentless investigator or pursuit closure"
            else:
                continue
            lessons.append(MemorySignal(f"{name}:{i}", name, verdict, endpoint, lesson, policy))
    result = StrategicMemoryResult(time.time(), len(lessons), lessons[:250])
    _write_json(reports_dir / "STRATEGIC_MEMORY.json", asdict(result))
    lines = ["# ALIS X — Strategic Memory", "", "Run-local learning ledger for the organism. It does not exploit; it prevents repeated weak reasoning.", "", f"- signals: **{len(lessons)}**", "", "## Top lessons"]
    for s in lessons[:80]:
        lines += [f"- `{s.source}` `{s.verdict}` `{s.endpoint}` → **{s.lesson}** → {s.next_policy}"]
    (reports_dir / "STRATEGIC_MEMORY.md").write_text("\n".join(lines), encoding="utf-8")
    return result


if __name__ == "__main__":
    print(json.dumps(asdict(run_strategic_memory()), indent=2, ensure_ascii=False, default=str))
