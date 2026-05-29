from alisx.core.scope import ScopeGate, ScopePolicy
from alisx.nexus.env_policy import lab_max_power_enabled
from alisx.pipeline.unified_pipeline import UnifiedPipeline
from alisx.organism.run_context import RunContext


def test_lab_max_power_allows_docker_lab_hosts(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    assert lab_max_power_enabled()
    gate = ScopeGate(ScopePolicy(allowed_domains=["localhost"], require_explicit_domain_scope=True))
    decision = gate.check_url("http://hyper-crypto-lab:8000/api/v2/profile")
    assert decision.allowed is True
    assert decision.reason == "in_scope_lab_max_power"
    assert decision.checks["lab_scope_override"] is True


def test_lab_max_power_hypothesis_generation_keeps_state_changing_methods(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    ctx = RunContext(target_url="http://hyper-crypto-lab:8000", reports_dir=tmp_path)
    ctx.artifacts["captured_requests"] = [
        {"url": "http://hyper-crypto-lab:8000/api/transfer", "method": "POST", "role": "attacker", "body": {"amount": 10}},
        {"url": "http://hyper-crypto-lab:8000/graphql", "method": "POST", "role": "victim", "body": {"query": "mutation { x }"}},
        {"url": "http://hyper-crypto-lab:8000/api/profile", "method": "GET", "role": "attacker"},
    ]
    pipe = UnifiedPipeline(ctx)
    artifact = pipe.generate_hypotheses()
    items = ctx.artifacts["hypotheses"]
    methods = {c.target.get("method") for c in items}
    assert {"GET", "POST"}.issubset(methods)
    assert len(items) == 3


def test_without_lab_scope_still_blocks_unknown_host(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "false")
    gate = ScopeGate(ScopePolicy(allowed_domains=["localhost"], require_explicit_domain_scope=True))
    decision = gate.check_url("http://hyper-crypto-lab:8000/api/v2/profile")
    assert decision.allowed is False
    assert decision.reason == "domain_not_allowed"
