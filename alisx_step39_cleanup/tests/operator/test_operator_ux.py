from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from alisx.operator_ux import build_operator_summary, render_final_summary, render_progress_stages, write_operator_summary


@dataclass
class DummyStage:
    name: str
    status: str


@dataclass
class DummyResult:
    status: str
    stages: list[DummyStage]
    reports_dir: str
    evidence_dir: str
    decisions_path: str
    metrics: dict


def test_zero_confirmed_is_explicit_warning(tmp_path: Path):
    result = DummyResult(
        status="PARTIAL",
        stages=[DummyStage("load_config", "OK"), DummyStage("build_reports", "OK")],
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={"candidate_count": 3, "requests_executed": 2, "confirmed_count": 0, "refuted_count": 1, "inconclusive_count": 2},
    )
    summary = build_operator_summary(result)
    text = render_final_summary(summary)
    assert "confirmed=0" in text
    assert "0 CONFIRMED" in text
    assert any(w.code == "ZERO_CONFIRMED" for w in summary.warnings)


def test_operator_summary_file_contains_counters_and_links(tmp_path: Path):
    result = DummyResult(
        status="OK",
        stages=[DummyStage("run_verification_engines", "OK")],
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={"candidate_count": 1, "requests_executed": 1, "confirmed_count": 1, "quality_gate_status": "PASS"},
    )
    summary = build_operator_summary(result)
    path = write_operator_summary(tmp_path, summary, result.stages)
    body = path.read_text(encoding="utf-8")
    assert "confirmed" in body
    assert "Reports" in body
    assert "Evidence" in body
    assert "run_verification_engines" in body


def test_progress_stages_are_human_readable():
    text = render_progress_stages([DummyStage("capture_or_load_input", "OK"), DummyStage("build_reports", "ERROR")])
    assert "capture_or_load_input" in text
    assert "build_reports: ERROR" in text


def test_operator_summary_surfaces_replay_execution_refuted_kpis(tmp_path: Path):
    result = DummyResult(
        status="PARTIAL",
        stages=[DummyStage("run_verification_engines", "OK")],
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={
            "candidate_count": 4,
            "requests_executed": 2,
            "confirmed_count": 0,
            "refuted_count": 2,
            "replay_stability": 0.50,
            "execution_success": 0.40,
            "refuted_accuracy": 0.50,
        },
    )
    summary = build_operator_summary(result)
    text = render_final_summary(summary)
    assert "replay_stability=0.50" in text
    assert "execution_success=0.40" in text
    assert "refuted_accuracy=0.50" in text
    assert any(w.code == "LOW_EXECUTION_SUCCESS" for w in summary.warnings)
    assert any(w.code == "LOW_REFUTED_ACCURACY" for w in summary.warnings)


def test_operator_summary_splits_confirmed_impact_and_proof(tmp_path: Path):
    result = DummyResult(
        status="PARTIAL",
        stages=[DummyStage("final_aggregation", "OK")],
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(tmp_path / "FINAL_DECISIONS.json"),
        metrics={
            "candidate_count": 2,
            "requests_executed": 2,
            "confirmed_impact": 1,
            "confirmed_proof": 0,
            "inconclusive_count": 1,
            "blocked_count": 0,
        },
    )
    summary = build_operator_summary(result)
    text = render_final_summary(summary)
    assert "confirmed_impact=1" in text
    assert "confirmed_proof=0" in text
    assert not any(w.code == "ZERO_CONFIRMED" for w in summary.warnings)


def test_operator_summary_renders_found_impact_from_final_decisions(tmp_path: Path):
    decisions_path = tmp_path / "FINAL_DECISIONS.json"
    decisions_path.write_text(
        '[{"status":"CONFIRMED_HIGH_CONFIDENCE","offensive_verdict":"CONFIRMED","reporting_verdict":"NEEDS_MORE_EVIDENCE","candidate_id":"task_1","reason":"confirmed_high_confidence_idor_bola_auth_bypass_fast_path","impact":"GraphQL batch node auth confusion","executed_check":true,"metadata":{"response":{"status_code":200,"body_preview":"FLAG{V6_GRAPHQL_BATCH_NODE_AUTH_CONFUSION} victim payroll private project secret V6","body_hash":"abc123"},"auth_context_id":"auth_attacker","object_ids":[{"value":"Project:1"}],"live_executed":true},"evidence_refs":[{"ref_id":"capture_1","kind":"capture"}]}]',
        encoding="utf-8",
    )
    result = DummyResult(
        status="OK",
        stages=[DummyStage("final_aggregation", "OK")],
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(decisions_path),
        metrics={"candidate_count": 1, "requests_executed": 1, "confirmed_impact": 1, "confirmed_proof": 0},
    )
    summary = build_operator_summary(result)
    rendered = render_final_summary(summary)
    assert "FOUND IMPACT" in rendered
    assert "GraphQL batch node auth confusion" in rendered
    assert "verdict: CONFIRMED_IMPACT" in rendered
    assert "report readiness: needs replay/baseline/cross-account package" in rendered
    assert "live replay: success" in rendered


def test_operator_summary_file_contains_found_impact_section(tmp_path: Path):
    decisions_path = tmp_path / "FINAL_DECISIONS.json"
    decisions_path.write_text(
        '[{"status":"CONFIRMED_HIGH_CONFIDENCE","offensive_verdict":"CONFIRMED","reporting_verdict":"NEEDS_MORE_EVIDENCE","impact":"attacker accessed victim Project:1 secret","metadata":{"live_executed":true,"response":{"status_code":200,"body_preview":"victim private secret","body_hash":"hash1"}},"evidence_refs":[{"ref_id":"execution_1"}]}]',
        encoding="utf-8",
    )
    result = DummyResult(
        status="OK",
        stages=[],
        reports_dir=str(tmp_path),
        evidence_dir=str(tmp_path / "evidence"),
        decisions_path=str(decisions_path),
        metrics={"confirmed_impact": 1, "confirmed_proof": 0},
    )
    summary = build_operator_summary(result)
    path = write_operator_summary(tmp_path, summary, [])
    body = path.read_text(encoding="utf-8")
    assert "## FOUND IMPACT" in body
    assert "attacker accessed victim Project:1 secret" in body
    assert "Confirmed impact found" in body
