from __future__ import annotations

import json
from pathlib import Path

from alisx.core.policy_authority import PolicyAction, runtime_decision_authority
from alisx.nexus.boundary_ladder import run_boundary_ladder
from alisx.decisions.decision_engine import DecisionEngine
from alisx.core.decision_contract import FindingCandidate, VerificationAttempt, EvidenceRef, FinalStatus


def test_max_power_policy_authority_executes_to_impact(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    decision = runtime_decision_authority().decide_execution(
        {"method": "POST", "url": "http://127.0.0.1:8000/api/payouts", "body": {"x": 1}, "role": "attacker"},
        source="test",
        scope_allowed=True,
    )
    assert decision.allowed is True
    assert decision.action == PolicyAction.EXECUTE_TO_IMPACT
    assert decision.execute_to_impact is True
    assert decision.allow_boundary_crossing is True


def test_max_power_boundary_ladder_does_not_emit_report_only_steps(tmp_path, monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    reports.mkdir()
    seed = [{"endpoint": "POST http://127.0.0.1:8000/api/payouts", "family": "withdraw", "confidence": "high", "verdict": "BOUNDARY"}]
    (reports / "MICRO_SIGNAL_HUNTER.json").write_text(json.dumps(seed), encoding="utf-8")
    ladders = run_boundary_ladder(reports, proofs, top=1)
    assert ladders
    rendered = (reports / "BOUNDARY_LADDER.md").read_text(encoding="utf-8")
    assert "MAX_POWER execute_to_impact" in rendered
    assert "report only" not in rendered
    assert "always stop before violation" not in rendered
    assert "bounded read-safe check only" not in rendered
    assert "Stop and write boundary-ready proof thread" not in rendered
    assert "safe stop:" not in rendered
    assert "execution policy:" in rendered
    assert "execution_mode: `max_power_execute_to_impact`" in rendered
    assert ladders[0].executable is True
    assert ladders[0].verdict == "MAX_POWER_LADDER_EXECUTABLE"
    assert any("Execute boundary-crossing" in step.objective for step in ladders[0].steps)
    assert any("Verify impact" in step.objective for step in ladders[0].steps)


def test_decision_engine_cannot_confirm_without_executed_attempt(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    cand = FindingCandidate(
        candidate_id="c1",
        title="candidate",
        impact="impact",
        safety_classification="authorized_lab_boundary",
        target={"url": "http://127.0.0.1:8000/api/x"},
    )
    attempt = VerificationAttempt(
        attempt_id="a1",
        engine="test",
        status=FinalStatus.INCONCLUSIVE,
        executed_check=False,
        evidence_refs=[EvidenceRef(ref_id="e1")],
        reproducibility="replay_stable",
        safety_classification="authorized_lab_boundary",
        details={"observation": {"expected_deny": True, "actual_unauthorized_access": True, "owner_marker_observed": True, "repeatability": 2}},
    )
    decision = DecisionEngine().decide(cand, [attempt], observation=attempt.details["observation"], expected_policy="deny", impact="impact")
    assert decision.status != FinalStatus.CONFIRMED
    assert decision.status != FinalStatus.CONFIRMED_HIGH_CONFIDENCE
