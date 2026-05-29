from __future__ import annotations

from alisx.nexus.final_aggregator import aggregate_final_truth


def test_final_aggregator_splits_impact_and_proof_counters() -> None:
    result = aggregate_final_truth(
        execution_results={"execution_results": [{"candidate_id": "c1", "status": "EXECUTED", "evidence_refs": ["exec1"]}]},
        decision_results={
            "decisions": [
                {
                    "candidate_id": "c1",
                    "status": "CONFIRMED_HIGH_CONFIDENCE",
                    "offensive_verdict": "CONFIRMED",
                    "reporting_verdict": "NEEDS_MORE_EVIDENCE",
                    "evidence_refs": ["dec1"],
                }
            ]
        },
    )
    assert result["counters"]["confirmed_impact"] == 1
    assert result["counters"]["confirmed_proof"] == 0
    assert result["counters"]["confirmed"] == 1
    assert result["counters"]["inconclusive"] == 0
    row = result["rows"][0]
    assert row["offensive_verdict"] == "CONFIRMED"
    assert row["reporting_verdict"] == "NEEDS_MORE_EVIDENCE"


def test_final_aggregator_counts_report_ready_proof_separately() -> None:
    result = aggregate_final_truth(
        execution_results={"execution_results": [{"candidate_id": "c2", "status": "EXECUTED", "evidence_refs": ["exec2"]}]},
        decision_results={
            "decisions": [
                {
                    "candidate_id": "c2",
                    "status": "CONFIRMED",
                    "offensive_verdict": "CONFIRMED",
                    "reporting_verdict": "REPORT_READY",
                    "evidence_refs": ["dec2"],
                }
            ]
        },
    )
    assert result["counters"]["confirmed_impact"] == 1
    assert result["counters"]["confirmed_proof"] == 1
