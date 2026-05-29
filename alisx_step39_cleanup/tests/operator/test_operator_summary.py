from __future__ import annotations

from types import SimpleNamespace

from alisx.operator_ux import build_operator_summary, render_final_summary


def test_operator_summary_shows_required_counters_and_not_success_for_zero_confirmed() -> None:
    result = SimpleNamespace(
        status="COMPLETED",
        reports_dir="data/reports",
        evidence_dir="data/evidence",
        decisions_path="data/reports/FINAL_DECISIONS.json",
        metrics={
            "candidate_count": 25,
            "requests_executed": 10,
            "confirmed_count": 0,
            "refuted_count": 7,
            "inconclusive_count": 2,
            "blocked_count": 1,
            "replay_stability": 0.86,
            "false_positive_guard": True,
            "production_ready": False,
        },
    )

    summary = build_operator_summary(result)
    rendered = render_final_summary(summary)

    for token in (
        "candidates=25",
        "executed=10",
        "confirmed=0",
        "refuted=7",
        "inconclusive=2",
        "blocked=1",
        "replay_stability=0.86",
        "false_positive_guard=True",
        "production_ready=False",
    ):
        assert token in rendered
    assert "No confirmed vulnerability report was produced" in rendered
    assert "successful hunt" in " ".join(w.message for w in summary.warnings)
