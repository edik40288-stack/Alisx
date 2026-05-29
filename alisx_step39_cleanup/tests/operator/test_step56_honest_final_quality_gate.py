from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from alisx.operator_ux import build_operator_summary


@dataclass
class DummyResult:
    status: str
    reports_dir: str
    evidence_dir: str
    decisions_path: str
    metrics: dict


def test_confirmed_with_broken_counters_is_found_but_reporting_broken(tmp_path: Path):
    result = DummyResult(
        status="OK",
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={
            "candidate_count": 10,
            "requests_executed": 0,
            "confirmed_impact": 1,
            "confirmed_proof": 1,
            "production_ready": False,
        },
    )
    summary = build_operator_summary(result)
    assert summary.status == "FOUND_BUT_REPORTING_BROKEN"


def test_confirmed_with_replay_blocker_is_found_but_reporting_broken(tmp_path: Path):
    (tmp_path / "POST_CAPTURE_QUALITY_GATE.json").write_text(
        '{"blockers":["browser_async_stability: replay_error_pressure: errors=6 ready=0"]}',
        encoding="utf-8",
    )
    result = DummyResult(
        status="OK",
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={
            "candidate_count": 10,
            "requests_executed": 5,
            "confirmed_impact": 1,
            "confirmed_proof": 1,
            "production_ready": False,
        },
    )
    summary = build_operator_summary(result)
    assert summary.status == "FOUND_BUT_REPORTING_BROKEN"


def test_confirmed_without_broken_reporting_is_hunt_success_with_warnings(tmp_path: Path):
    result = DummyResult(
        status="OK",
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={
            "candidate_count": 10,
            "requests_executed": 5,
            "confirmed_impact": 1,
            "confirmed_proof": 1,
            "production_ready": False,
        },
    )
    summary = build_operator_summary(result)
    assert summary.status == "HUNT_SUCCESS_WITH_WARNINGS"


def test_no_confirmed_is_not_ready(tmp_path: Path):
    result = DummyResult(
        status="OK",
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={"candidate_count": 10, "requests_executed": 5, "confirmed_impact": 0, "confirmed_proof": 0},
    )
    summary = build_operator_summary(result)
    assert summary.status == "NOT_READY"
