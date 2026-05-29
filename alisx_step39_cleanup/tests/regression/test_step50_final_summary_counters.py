from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from alisx.operator_ux import build_operator_summary, render_final_summary


@dataclass
class DummyResult:
    status: str
    reports_dir: str
    evidence_dir: str
    decisions_path: str
    metrics: dict


def test_final_summary_reads_execution_results_even_when_metrics_are_stale_zero(tmp_path: Path):
    reports = tmp_path / "reports"
    evidence = tmp_path / "evidence"
    reports.mkdir()
    evidence.mkdir()

    (reports / "EXECUTION_RESULTS.json").write_text(
        json.dumps({"attempted_count": 100, "executed_count": 94, "blocked_count": 6, "results": []}),
        encoding="utf-8",
    )
    (reports / "REPLAY_HARNESS.json").write_text(
        json.dumps({"case_count": 94, "stable_count": 46, "failed_count": 48, "pending_count": 0}),
        encoding="utf-8",
    )
    (reports / "EVIDENCE_CONTRACTS.json").write_text(
        json.dumps({
            "contracts": [
                {
                    "candidate_id": "c1",
                    "execution_id": "e1",
                    "replay_id": "r1",
                    "proof_id": "p1",
                    "ready_for_decision": True,
                    "attempts": [{"executed_check": True}],
                }
            ]
        }),
        encoding="utf-8",
    )
    decisions = reports / "FINAL_DECISIONS.json"
    decisions.write_text(
        json.dumps({"items": [{"status": "CONFIRMED", "offensive_verdict": "CONFIRMED", "reporting_verdict": "REPORT_READY"}]}),
        encoding="utf-8",
    )

    result = DummyResult(
        status="OK",
        reports_dir=str(reports),
        evidence_dir=str(evidence),
        decisions_path=str(decisions),
        metrics={"candidate_count": 1, "requests_executed": 0, "confirmed_count": 0, "execution_success": 0.0, "replay_stability": 0.0},
    )

    summary = build_operator_summary(result)
    text = render_final_summary(summary)

    assert summary.counters.executed == 94
    assert summary.counters.blocked == 6
    assert summary.counters.confirmed == 1
    assert summary.counters.confirmed_impact == 1
    assert summary.counters.confirmed_proof == 1
    assert summary.counters.execution_success == 0.94
    assert summary.counters.replay_stability == round(46 / 94, 4)
    assert "executed=94" in text
    assert not any(w.code == "EXECUTOR_EXECUTED_ZERO" for w in summary.warnings)
