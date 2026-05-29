from __future__ import annotations

import json
from pathlib import Path

import pytest

from alisx.core.decision_contract import (
    DECISION_ENGINE_AUTHORITY,
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
)
from alisx.reporting.report_builder import ReportBuilder


def _confirmed(candidate_id: str = "cand_confirmed") -> VerificationDecision:
    ref = EvidenceRef(ref_id="ev_public", kind="http", path="evidence/public/ev_public.json")
    attempt = VerificationAttempt(
        attempt_id="a1",
        engine="authorization",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[ref],
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        details={"Authorization": "Bearer SECRET", "cookie": "sid=SECRET"},
    )
    return VerificationDecision(
        status=FinalStatus.CONFIRMED,
        candidate_id=candidate_id,
        reason="unauthorized_boundary_or_state_bypass_observed",
        evidence_refs=[ref],
        attempts=[attempt],
        impact="Victim wallet data exposed",
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        executed_check=True,
        final_authority=DECISION_ENGINE_AUTHORITY,
    )


def test_report_builder_writes_honest_report_set(tmp_path: Path) -> None:
    candidate = FindingCandidate(
        candidate_id="cand_confirmed",
        title="BOLA wallet exposure",
        source="authorization",
        target={"url": "https://example.com/api/wallet/123"},
        impact="Victim wallet data exposed",
        metadata={"class": "authorization", "subclass": "BOLA"},
    )
    decisions = [
        _confirmed(),
        VerificationDecision(status=FinalStatus.REFUTED, candidate_id="cand_refuted", reason="403", evidence_refs=[EvidenceRef(ref_id="ev_refuted")]),
        VerificationDecision(status=FinalStatus.INCONCLUSIVE, candidate_id="cand_inc", reason="missing_owner_marker"),
    ]

    result = ReportBuilder(tmp_path).build(decisions=decisions, candidates=[candidate], run_id="run_test")

    expected = {
        "operator_summary.md",
        "confirmed_findings.md",
        "refuted_findings.md",
        "inconclusive_queue.md",
        "evidence_index.json",
        "metrics.json",
        "coverage_matrix.md",
        "FINAL_DECISIONS.json",
    }
    assert expected.issubset(set(result.files))
    assert all((tmp_path / name).exists() for name in expected)
    confirmed_md = (tmp_path / "confirmed_findings.md").read_text(encoding="utf-8")
    assert "BOLA wallet exposure" in confirmed_md
    assert "cand_inc" not in confirmed_md
    assert "Bearer SECRET" not in (tmp_path / "FINAL_DECISIONS.json").read_text(encoding="utf-8")
    metrics = json.loads((tmp_path / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["confirmed_count"] == 1
    assert metrics["confirmed_without_evidence_refs"] == 0
    assert metrics["zero_confirmed_is_success"] is False


def test_zero_confirmed_is_not_presented_as_success(tmp_path: Path) -> None:
    ReportBuilder(tmp_path).build(
        decisions=[VerificationDecision(status=FinalStatus.INCONCLUSIVE, candidate_id="cand", reason="not_enough_evidence")],
        run_id="run_zero",
    )
    summary = (tmp_path / "operator_summary.md").read_text(encoding="utf-8")
    assert "0 confirmed findings is not a success signal" in summary
    confirmed = (tmp_path / "confirmed_findings.md").read_text(encoding="utf-8")
    assert "No confirmed vulnerabilities" in confirmed
    assert "success" not in confirmed.lower()


def test_private_evidence_path_is_not_printed(tmp_path: Path) -> None:
    decision = _confirmed("cand_private")
    private_ref = EvidenceRef(ref_id="ev_private", path="/tmp/evidence/private/ev_private.body.json", private=True)
    decision.evidence_refs.append(private_ref)
    ReportBuilder(tmp_path).build(decisions=[decision], run_id="run_private")
    evidence_index = json.loads((tmp_path / "evidence_index.json").read_text(encoding="utf-8"))
    private_rows = [row for row in evidence_index if row["ref_id"] == "ev_private"]
    assert private_rows
    assert private_rows[0]["path"] is None
    assert "private evidence retained locally only" in private_rows[0]["metadata"]["public_note"]


def test_report_builder_refuses_mutated_confirmed_without_evidence(tmp_path: Path) -> None:
    decision = _confirmed()
    decision.evidence_refs.clear()
    with pytest.raises(ValueError):
        ReportBuilder(tmp_path).build(decisions=[decision])
