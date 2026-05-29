from __future__ import annotations

from pathlib import Path

from alisx.core.decision_contract import (
    DECISION_ENGINE_AUTHORITY,
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
)
from alisx.reporting.report_builder import ReportBuilder


def _pro_confirmed() -> tuple[VerificationDecision, FindingCandidate]:
    ref = EvidenceRef(ref_id="ev_wallet_owner_marker", kind="http_response", path="evidence/public/wallet.json")
    attempt = VerificationAttempt(
        attempt_id="attempt_forced_owner",
        engine="authorization",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[ref],
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        details={
            "request_summary": {"method": "GET", "path": "/api/wallet/wallet_victim", "actor": "attacker"},
            "response_marker": {"owner_marker": "victim_account_id", "visible_to": "attacker"},
        },
    )
    decision = VerificationDecision(
        status=FinalStatus.CONFIRMED,
        candidate_id="cand_wallet_bola",
        reason="attacker observed victim owner marker in forced-owner replay",
        evidence_refs=[ref],
        attempts=[attempt],
        impact="Victim wallet private fields exposed to another authenticated user",
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        executed_check=True,
        final_authority=DECISION_ENGINE_AUTHORITY,
        metadata={
            "title": "BOLA wallet exposure",
            "class": "BOLA",
            "endpoint": "/api/wallet/{wallet_id}",
            "steps_to_reproduce": [
                "Login as attacker using the controlled account.",
                "Replay the captured wallet read request with victim wallet_id.",
                "Compare the response marker against the victim baseline.",
            ],
            "expected": "The attacker request is denied or returns only attacker-owned wallet data.",
            "actual": "The attacker response contains victim-owned wallet marker.",
            "request_summary": {"method": "GET", "path": "/api/wallet/{wallet_id}", "mutation": "wallet_id=victim"},
            "response_marker": {"owner_marker": "victim_account_id", "private_field": "balance"},
            "why_not_false_positive": "The object was not public/shared and the victim marker differed from anonymous and attacker baselines.",
            "remediation": "Enforce server-side ownership checks on wallet reads.",
        },
    )
    candidate = FindingCandidate(
        candidate_id="cand_wallet_bola",
        title="BOLA wallet exposure",
        source="authorization",
        target={"url": "https://example.test/api/wallet/{wallet_id}"},
        impact=decision.impact,
        metadata={"class": "BOLA"},
    )
    return decision, candidate


def test_confirmed_finding_contains_reproducible_pro_sections(tmp_path: Path) -> None:
    decision, candidate = _pro_confirmed()

    ReportBuilder(tmp_path).build(decisions=[decision], candidates=[candidate], run_id="run_report_pro")

    report = (tmp_path / "confirmed_findings.md").read_text(encoding="utf-8")
    required_sections = [
        "### Finding summary",
        "- Title:",
        "- Class:",
        "- Endpoint:",
        "- Impact:",
        "### Steps to reproduce",
        "### Expected",
        "### Actual",
        "### Evidence refs",
        "### Request summary",
        "### Response marker",
        "### Why not false positive",
        "### Remediation",
    ]
    for section in required_sections:
        assert section in report
    assert "ev_wallet_owner_marker" in report
    assert "wallet_id=victim" in report
    assert "not public/shared" in report


def test_report_pro_redacts_sensitive_request_and_response_fields(tmp_path: Path) -> None:
    decision, candidate = _pro_confirmed()
    decision.metadata["request_summary"] = {
        "method": "GET",
        "path": "/api/wallet/{wallet_id}",
        "Authorization": "Bearer raw-secret-token",
        "cookie": "sid=raw-secret-cookie",
    }
    decision.metadata["response_marker"] = {"token": "raw-secret-token", "owner_marker": "victim_account_id"}

    ReportBuilder(tmp_path).build(decisions=[decision], candidates=[candidate], run_id="run_redaction")

    report = (tmp_path / "confirmed_findings.md").read_text(encoding="utf-8")
    assert "raw-secret-token" not in report
    assert "raw-secret-cookie" not in report
    assert "victim_account_id" in report
