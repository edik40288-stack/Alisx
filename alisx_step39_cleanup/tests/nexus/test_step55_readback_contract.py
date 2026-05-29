from alisx.nexus.mutation.mutation_plan import MutationCandidate, MutationTarget, enrich_candidate_contract
from alisx.nexus.executor.execution_plan import plan_from_candidate


def _target():
    return MutationTarget(
        request_id="req-1",
        source="test",
        endpoint="http://127.0.0.1:8000/api/payouts/1/approve",
        method="POST",
        role="attacker",
        actor_id="attacker",
        status=200,
        baseline_request={
            "method": "POST",
            "url": "http://127.0.0.1:8000/api/payouts/1/approve",
            "headers": {"Cookie": "sid=a"},
            "body": {"approve": True},
            "role": "attacker",
        },
        auth_context={"role": "attacker", "has_cookie": True},
    )


def test_p0_p1_mutation_without_readback_is_not_executable_for_proof():
    c = MutationCandidate(
        mutation_id="m1",
        family="parameter",
        operator="foreign_id",
        mutation_reason="ownership boundary",
        target=_target(),
        mutated_request={"method": "POST", "url": "http://127.0.0.1:8000/api/payouts/1/approve", "headers": {"Cookie": "sid=a"}, "body": {"approve": True}},
        priority=95,
        evidence={"readback_contract": {}},
    )
    c = enrich_candidate_contract(c)
    assert c.evidence["readback_contract"]["status"] == "NOT_EXECUTABLE_FOR_PROOF"
    assert "NOT_EXECUTABLE_FOR_PROOF" in c.evidence["stage_gate"]["kill_reasons"]


def test_high_priority_mutation_gets_readback_contract_when_derivable():
    c = MutationCandidate(
        mutation_id="m2",
        family="parameter",
        operator="foreign_id",
        mutation_reason="ownership boundary",
        target=_target(),
        mutated_request={"method": "POST", "url": "http://127.0.0.1:8000/api/payouts/1/approve", "headers": {"Cookie": "sid=a"}, "body": {"approve": True}},
        priority=95,
    )
    c = enrich_candidate_contract(c)
    contract = c.evidence["readback_contract"]
    assert contract["status"] == "PROOF_EXECUTABLE"
    assert contract["readback_request"]["method"] == "GET"
    assert contract["expected_marker"]
    assert contract["diff_strategy"]
    assert contract["impact_type"]
    plan = plan_from_candidate(c.to_dict())
    assert plan is not None
    assert plan.evidence["readback_request"]["method"] == "GET"
