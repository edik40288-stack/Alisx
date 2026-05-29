from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.decisions.decision_engine import DecisionEngine
from alisx.engines.cve_kev.engine import CVEKEVEngine, CVEKEVProbeType
from alisx.executor.unified_executor import UnifiedExecutor
from alisx.data_sources.kev_loader import KEVRecord


def _engine(records=None):
    scope = ScopePolicy(allowed_domains=["target.test"], allowed_schemes=["https"])
    gate = SafetyGate(scope, SafetyEnv())
    return CVEKEVEngine(executor=UnifiedExecutor(gate), decision_engine=DecisionEngine(), kev_records=records or [
        KEVRecord(
            cve_id="CVE-2099-0001",
            component="demo-lib",
            affected_versions=["1.2.3"],
            required_behavior=["debug endpoint reachable"],
            safe_verification=["GET debug metadata"],
        )
    ])


def test_version_only_match_never_confirms():
    engine = _engine()
    result = engine.run(
        components=[{"component": "demo-lib", "version": "1.2.3", "confidence": 0.95}],
        requests=[{"id": "home", "method": "GET", "url": "https://target.test/", "response_body": "public"}],
    )
    version_attempts = [a for a in result.attempts if a.details["probe"]["probe_type"] == CVEKEVProbeType.VERSION_ONLY_MATCH.value]
    assert version_attempts
    assert all(not a.executed_check for a in version_attempts)
    assert all(not a.evidence_refs for a in version_attempts)
    assert all(d.status.value != "CONFIRMED" for d in result.decisions)
    assert result.metrics["version_only_can_confirm"] is False


def test_reachable_component_proof_has_required_confirmability_signals_but_engine_cannot_confirm():
    engine = _engine()
    result = engine.run(
        components=[{"component": "demo-lib", "version": "1.2.3", "confidence": 0.95}],
        requests=[{
            "id": "debug",
            "method": "GET",
            "url": "https://target.test/debug",
            "response_body": "debug endpoint secret token internal version demo-lib/1.2.3",
        }],
    )
    proof_attempts = [a for a in result.attempts if a.details["probe"]["probe_type"] == CVEKEVProbeType.SAFE_BEHAVIOR_PROOF.value]
    assert proof_attempts
    obs = proof_attempts[0].details["observation"]
    assert obs["reliable_fingerprint"] is True
    assert obs["reachable_behavior_proof"] is True
    assert obs["safe_verification_path"] is True
    assert proof_attempts[0].details["engine_can_confirm"] is False
    assert proof_attempts[0].details["version_only_can_confirm"] is False


def test_weak_fingerprint_or_unknown_reachability_is_inconclusive():
    engine = _engine()
    result = engine.run(
        components=[{"component": "demo-lib", "version": "1.2.3", "confidence": 0.3}],
        requests=[{"id": "home", "method": "GET", "url": "https://target.test/", "response_body": "demo-lib/1.2.3"}],
    )
    assert result.probes
    assert all(d.status.value != "CONFIRMED" for d in result.decisions)
    assert any(a.details["observation"].get("weak_fingerprint") for a in result.attempts)


def test_out_of_scope_cve_probe_blocked_by_scope():
    engine = _engine()
    result = engine.run(
        components=[{"component": "demo-lib", "version": "1.2.3", "confidence": 0.95}],
        requests=[{"id": "debug", "method": "GET", "url": "https://evil.test/debug", "response_body": "secret token demo-lib/1.2.3"}],
    )
    assert any(a.status.value == "BLOCKED_BY_SCOPE" for a in result.attempts)
