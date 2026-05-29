from alisx.core.scope import ScopePolicy
from alisx.executor.safety_gate import SafetyGate
from alisx.executor.unified_executor import IdentityProfile, UnifiedExecutor, ExecutorStatus


def _executor():
    return UnifiedExecutor(SafetyGate(ScopePolicy(allowed_domains=["app.test"])))


def test_attacker_victim_sessions_separated():
    executor = _executor()
    plan = {
        "probe_type": "forced_owner",
        "actor": "attacker",
        "control_actor": "victim",
        "baseline_request": {
            "method": "GET",
            "url": "https://app.test/api/wallet/wallet_123",
            "dry_run": True,
            "metadata_only": True,
        },
        "mutation": {"replace": {"path.wallet_id": "victim.wallet_id"}},
    }
    result = executor.compare_responses(
        plan,
        {
            "attacker": IdentityProfile("attacker", "attacker_a", "cookie_attacker", "state_attacker"),
            "victim": IdentityProfile("victim", "victim_v", "cookie_victim", "state_victim"),
        },
    )
    assert result.cookie_isolation_ok is True
    assert result.results["attacker"]["status"] in {ExecutorStatus.DRY_RUN.value, ExecutorStatus.EXECUTED.value}
    assert result.results["victim"]["status"] in {ExecutorStatus.DRY_RUN.value, ExecutorStatus.EXECUTED.value}
    assert result.results["attacker"]["output"]["adapter_result"]["request_metadata"]["url"] == "https://app.test/api/wallet/wallet_123"


def test_victim_cookies_never_used_for_attacker():
    executor = _executor()
    plan = {
        "probe_type": "forced_owner",
        "actor": "attacker",
        "control_actor": "victim",
        "baseline_request": {"method": "GET", "url": "https://app.test/api/wallet/wallet_123", "dry_run": True},
    }
    result = executor.compare_responses(
        plan,
        {
            "attacker": {"role": "attacker", "identity_profile": "attacker_a", "cookie_ref": "shared_cookie"},
            "victim": {"role": "victim", "identity_profile": "victim_v", "cookie_ref": "shared_cookie"},
        },
    )
    assert result.cookie_isolation_ok is False
    assert "cookie_refs_not_role_separated" in result.errors


def test_anonymous_baseline_works():
    executor = _executor()
    result = executor.compare_responses(
        {"baseline_request": {"method": "GET", "url": "https://app.test/public/profile", "dry_run": True}, "actor": "attacker"},
        {"attacker": {"role": "attacker", "cookie_ref": "cookie_a"}, "anonymous": {"role": "anonymous"}},
    )
    assert "anonymous" in result.results
    assert result.results["anonymous"]["status"] in {ExecutorStatus.DRY_RUN.value, ExecutorStatus.EXECUTED.value}
    assert result.results["anonymous"]["output"]["adapter_result"]["request_metadata"]["body_present"] is False


def test_execute_as_stamps_role_identity_cookie_and_browser_state_refs():
    executor = _executor()
    identity = IdentityProfile("admin", "admin_high", "cookie_admin", "state_admin")
    result = executor.execute_as(
        {"method": "GET", "url": "https://app.test/admin/users", "dry_run": True},
        identity,
    )
    assert result.status in {ExecutorStatus.DRY_RUN, ExecutorStatus.EXECUTED}
    assert result.output["adapter_result"]["request_metadata"]["method"] == "GET"
    assert result.output["execution_policy"]
