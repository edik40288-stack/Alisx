from __future__ import annotations

from alisx.operator_ux import build_operator_summary, status_counts_to_counter_metrics


def test_high_confidence_offensive_confirmed_counts_as_confirmed_impact_not_proof():
    decisions = [
        {
            "status": "CONFIRMED_HIGH_CONFIDENCE",
            "offensive_verdict": "CONFIRMED",
            "reporting_verdict": "NEEDS_MORE_EVIDENCE",
            "candidate_id": "polygon_impact",
            "impact": "victim private data exposed",
            "executed_check": True,
            "evidence_refs": [{"ref_id": "exec1"}],
        }
    ]
    counts = status_counts_to_counter_metrics(decisions)
    assert counts["confirmed_count"] == 1
    assert counts["confirmed_impact"] == 1
    assert counts["confirmed_proof"] == 0


def test_operator_summary_no_zero_confirmed_warning_for_confirmed_impact():
    class Result:
        status = "OK"
        stages = []
        reports_dir = "reports"
        evidence_dir = "evidence"
        decisions_path = "reports/FINAL_DECISIONS.json"
        metrics = {"confirmed_impact": 1, "confirmed_proof": 0, "requests_executed": 1}

    summary = build_operator_summary(Result())
    assert summary.counters.confirmed == 1
    assert not any(w.code == "ZERO_CONFIRMED" for w in summary.warnings)
