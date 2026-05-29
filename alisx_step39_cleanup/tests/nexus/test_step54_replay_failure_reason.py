from __future__ import annotations

from alisx.nexus.replay import engine
from alisx.nexus.replay.replay_case import ReplayCase, ReplayObservation, ReplayRequestSpec


def _spec() -> ReplayRequestSpec:
    return ReplayRequestSpec(kind="mutation", url="http://127.0.0.1:8000/api/payouts/1", method="POST")


def test_failed_replay_without_failure_reason_is_forbidden(monkeypatch):
    calls = {"mutation": 0}

    def fake_baseline(spec, *, live=False, timeout=10.0, step="baseline"):
        return ReplayObservation(step=step, status="EXECUTED", status_code=200, body_hash="base", source="test")

    def fake_mutation(spec, *, live=False, timeout=10.0, step="mutation"):
        calls["mutation"] += 1
        # First mutation succeeds, repeat conflicts after state changed.
        status = 200 if calls["mutation"] == 1 else 409
        return ReplayObservation(step=step, status="EXECUTED", status_code=status, body_hash=f"mut-{status}", source="test")

    def fake_cross(spec, *, live=False, timeout=10.0):
        return ReplayObservation(step="cross_account_check", status="EXECUTED", status_code=200, body_hash="cross", source="test")

    monkeypatch.setattr(engine, "replay_baseline", fake_baseline)
    monkeypatch.setattr(engine, "replay_mutation", fake_mutation)
    monkeypatch.setattr(engine, "replay_cross_account", fake_cross)

    case = ReplayCase(
        replay_id="r1",
        execution_id="e1",
        mutation_id="m1",
        target_url="http://127.0.0.1:8000/api/payouts/1",
        method="POST",
        baseline=_spec(),
        mutation=_spec(),
        cross_account=_spec(),
        safe_replay_count=2,
        proof_requirements={"cross_account_required": True},
    )

    result = engine._run_case(case, live=True, timeout=1.0)

    assert result.status == "UNSTABLE"
    assert result.failure_reason == "REPLAY_409"
    data = result.to_dict()
    assert data["failure_reason"] == "REPLAY_409"
    assert data["reason"].endswith("REPLAY_409")
