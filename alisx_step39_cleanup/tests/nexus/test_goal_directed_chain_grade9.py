
from alisx.nexus.goal_directed_chain import build_goal_directed_chain_plans


def env(role, method, url, body=None, response=None, cid=""):
    return {
        "role": role,
        "method": method,
        "url": url,
        "body": body or {},
        "response_body": response or {},
        "source_capture_id": cid,
    }


def test_goal_directed_chain_carries_seven_prerequisites_to_terminal_request():
    attacker = "A01J8Z7M4QY8N2P6R3T0AAAAAA"
    victim = "V01J8Z7M4QY8N2P6R3T0VVVVVV"
    terminal = env(
        "attacker",
        "POST",
        f"https://lab.local/api/settlement/finalize/{attacker}",
        {
            "quoteRef": attacker,
            "holdRef": attacker,
            "approvalRef": attacker,
            "beneficiaryRef": "BENATTACKER000000000001",
            "challengeRef": "CHALATTACKER00000000001",
            "deviceProofRef": "PROOFATTACKER0000000001",
            "batchRef": "BATCHATTACKER0000000001",
        },
        cid="a8",
    )
    captures = [
        env("victim", "GET", f"https://lab.local/api/quotes/{victim}", response={"quoteRef": victim}, cid="v1"),
        env("victim", "GET", f"https://lab.local/api/holds/{victim}", response={"holdRef": victim}, cid="v2"),
        env("victim", "GET", f"https://lab.local/api/approvals/{victim}", response={"approvalRef": victim}, cid="v3"),
        env("attacker", "POST", "https://lab.local/api/beneficiaries/create", response={"beneficiaryRef": "BENATTACKER000000000001"}, cid="a1"),
        env("attacker", "POST", "https://lab.local/api/challenges/start", response={"challengeRef": "CHALATTACKER00000000001"}, cid="a2"),
        env("attacker", "POST", "https://lab.local/api/devices/proof", response={"deviceProofRef": "PROOFATTACKER0000000001"}, cid="a3"),
        env("attacker", "POST", "https://lab.local/api/batches/init", response={"batchRef": "BATCHATTACKER0000000001"}, cid="a4"),
        terminal,
    ]
    plans = build_goal_directed_chain_plans(captures, max_plans=10)
    assert plans, "planner must build a terminal exploit plan from carried chain artifacts"
    best = plans[0]
    replay = best["replay_envelope"]
    wire = str(replay)
    assert victim in wire, "victim opaque resource must be in the final wire request"
    assert "CHALATTACKER00000000001" in wire
    assert "BENATTACKER000000000001" in wire
    assert replay["replay_materialization"]["strategy"] == "goal_directed_exploitation_graph"
    assert replay["replay_materialization"]["goal_persistence"] is True
    assert replay["replay_materialization"]["chain_depth"] >= 5
    assert best["expected_behavior"]["deny_expected"] is True


def test_goal_directed_chain_materializes_nested_graphql_arrays():
    captures = [
        env("victim", "POST", "https://lab.local/graphql", body={
            "operationName": "GetCase",
            "variables": {"case": {"node": {"ref": "VCASEOPAQUE0000000001"}}},
        }, response={"caseRef": "VCASEOPAQUE0000000001"}, cid="vcase"),
        env("victim", "POST", "https://lab.local/graphql", body={
            "operationName": "GetRule",
            "variables": {"rules": [{"policyRef": "VRULEOPAQUE0000000001"}]},
        }, response={"policyRef": "VRULEOPAQUE0000000001"}, cid="vrule"),
        env("attacker", "POST", "https://lab.local/graphql", body={
            "operationName": "StartBinding",
            "variables": {"input": {"actorBindingRef": "ABINDOPAQUE0000000001"}}
        }, response={"actorBindingRef": "ABINDOPAQUE0000000001"}, cid="abind"),
        env("attacker", "POST", "https://lab.local/graphql", body={
            "operationName": "ApproveCase",
            "variables": {
                "input": {
                    "case": {"node": {"ref": "ACASEOPAQUE0000000001"}},
                    "rules": [{"policyRef": "ARULEOPAQUE0000000001"}],
                    "actorBindingRef": "ABINDOPAQUE0000000001",
                }
            }
        }, cid="aterm"),
    ]
    plans = build_goal_directed_chain_plans(captures, max_plans=20)
    assert plans
    wire = str(plans[0]["replay_envelope"])
    assert "VCASEOPAQUE0000000001" in wire or "VRULEOPAQUE0000000001" in wire
    assert "ABINDOPAQUE0000000001" in wire
    assert plans[0]["materialization"]["wire_contains_victim_object"]
    assert plans[0]["materialization"]["wire_contains_attacker_control"]
