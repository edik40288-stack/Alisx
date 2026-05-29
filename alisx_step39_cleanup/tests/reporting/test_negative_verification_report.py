from __future__ import annotations

from pathlib import Path
from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationDecision
from alisx.reporting.report_builder import ReportBuilder


def _refuted() -> tuple[VerificationDecision, FindingCandidate]:
    ref = EvidenceRef(ref_id="ev_refuted_deny", kind="http_response", path="evidence/public/deny.json")
    decision = VerificationDecision(
        status=FinalStatus.REFUTED,
        candidate_id="cand_public_cors",
        reason="public-only CORS response did not expose private data or credentials",
        evidence_refs=[ref],
        metadata={"class": "CORS", "target": {"path": "/api/public/profile"}},
    )
    candidate = FindingCandidate(
        candidate_id="cand_public_cors",
        title="CORS public-only candidate",
        source="misconfig",
        target={"path": "/api/public/profile"},
        metadata={"class": "CORS"},
    )
    return decision, candidate


def test_refuted_findings_report_has_reason_and_evidence(tmp_path: Path) -> None:
    decision, candidate = _refuted()

    result = ReportBuilder(tmp_path).build(decisions=[decision], candidates=[candidate], run_id="neg")

    assert "refuted_findings.md" in result.files
    report = (tmp_path / "refuted_findings.md").read_text(encoding="utf-8")
    assert "public-only CORS" in report
    assert "ev_refuted_deny" in report
    assert "none" not in report.lower()


def test_refuted_without_evidence_gets_decision_record_marker(tmp_path: Path) -> None:
    bad = VerificationDecision(status=FinalStatus.REFUTED, candidate_id="bad_refuted", reason="missing required proof", evidence_refs=[])

    result = ReportBuilder(tmp_path).build(decisions=[bad], candidates=[])

    report = (tmp_path / "refuted_findings.md").read_text(encoding="utf-8")
    assert "decision_record:bad_refuted" in report
    assert result.errors


def test_coverage_matrix_records_negative_verification_reason(tmp_path: Path) -> None:
    decision, candidate = _refuted()

    ReportBuilder(tmp_path).build(decisions=[decision], candidates=[candidate], run_id="coverage")

    matrix = (tmp_path / "coverage_matrix.md").read_text(encoding="utf-8")
    assert "cand_public_cors" in matrix
    assert "REFUTED" in matrix
    assert "public-only CORS response" in matrix
    assert "ev_refuted_deny" not in matrix  # matrix summarizes counts; detailed refs stay in refuted_findings/evidence_index
    assert "| Reason |" in matrix
