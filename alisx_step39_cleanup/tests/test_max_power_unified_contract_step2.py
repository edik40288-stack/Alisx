from __future__ import annotations


def test_max_power_boundary_ladder_emits_execution_steps(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    from alisx.nexus.boundary_ladder import _steps

    steps = _steps("withdraw")
    text = "\n".join(f"{s.objective} {s.allowed_action} {s.stop_condition}" for s in steps).lower()
    assert "execute boundary-crossing" in text
    assert "verify impact" in text or "readback" in text
    assert "report only" not in text
    assert "always stop" not in text
    assert "bounded read-safe check only" not in text


def test_max_power_hypothesis_intuition_uses_policy_execution_plan(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    from alisx.nexus.hypothesis_intuition_engine import _safe_steps

    steps = _safe_steps("graphql", "http://127.0.0.1:8000/graphql")
    text = "\n".join(str(s) for s in steps).lower()
    assert "execute to impact" in text
    assert "materialize executable request" in text
    assert "report only" not in text
    assert "always stop" not in text


def test_max_power_unified_memory_does_not_mark_execution_ready_checked(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "PROOF_CONVERGENCE_ENGINE.json").write_text(
        '[{"endpoint":"http://127.0.0.1:8000/api/payouts","method":"POST","verdict":"MAX_POWER_EXECUTION_READY"}]',
        encoding="utf-8",
    )
    from alisx.nexus.unified_memory import UnifiedMemory

    result = UnifiedMemory(input_dir=tmp_path / "missing_input", reports_dir=reports).run()
    assert result.coverage
    assert result.coverage[0].status == "needs_execution"
    assert result.coverage[0].next_policy == "execute_to_impact_then_readback"


def test_max_power_policy_authority_blocks_only_materialization_not_boundary(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    from alisx.core.policy_authority import PolicyAction, runtime_decision_authority

    d = runtime_decision_authority().decide_boundary_plan(family="state", source="test")
    assert d.action == PolicyAction.EXECUTE_TO_IMPACT
    assert d.execute_to_impact is True
    assert d.report_only is False
