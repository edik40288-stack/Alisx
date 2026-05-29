import json
from pathlib import Path

from alisx.nexus.proof_convergence_engine import run_proof_convergence_engine
from alisx.nexus.safe_confirmation_boundary import _safe_method, _make_thread


def test_max_power_convergence_executes_through_boundary(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    reports.mkdir()
    (reports / "ELITE_PROOF_THREADS.json").write_text(json.dumps([
        {"endpoint": "POST http://127.0.0.1:8000/api/payouts", "method": "POST", "family": "kyc", "score": 900, "state_path": ["draft", "payout"], "capability_path": ["kyc", "payout"]}
    ]), encoding="utf-8")
    key = "http://127.0.0.1:8000/api/payouts"
    (reports / "OWNERSHIP_PRECISION_FILTER.json").write_text(json.dumps({"rows": [{"endpoint": key, "precision_score": 96, "status": "LINEAGE_STRONG"}]}), encoding="utf-8")
    (reports / "DETERMINISTIC_REPLAY_CORE.json").write_text(json.dumps({"signals": [{"endpoint": key, "confidence": 96, "status": "REPLAY_STABLE"}]}), encoding="utf-8")

    result = run_proof_convergence_engine(reports, proofs)

    assert result.threads
    assert result.threads[0].verdict == "MAX_POWER_EXECUTION_READY"
    assert "do not stop" in result.threads[0].stop_condition.lower()
    proof_index = json.loads((proofs / "PROOF_INDEX.json").read_text(encoding="utf-8"))
    assert proof_index[0]["max_power_execute_to_impact"] is True


def test_safe_boundary_keeps_post_method_in_max_power(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    assert _safe_method("POST", "http://127.0.0.1:8000/api/payouts") == "POST"
    thread = _make_thread(
        1,
        "payout",
        [{"method": "POST", "endpoint": "http://127.0.0.1:8000/api/payouts", "role": "attacker"}],
        100,
        ["payout"],
        [],
        tmp_path,
        3,
    )
    assert thread.boundary_status == "MAX_POWER_EXECUTION_READY"
    assert thread.stop_contract["stop_before"] == []
    assert all(t.mode == "max_power_execute" for t in thread.tasks[:2])
    assert thread.root_method == "POST"
