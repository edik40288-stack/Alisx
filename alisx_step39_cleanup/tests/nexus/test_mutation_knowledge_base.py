from __future__ import annotations

from alisx.nexus.mutation.knowledge_base import ATTACK_CARDS, generate_knowledge_base_mutations
from alisx.nexus.mutation.mutation_plan import MutationTarget, enrich_candidate_contract


def _target(request_id: str, role: str, endpoint: str, *, body=None, refs=None, action="unknown", state_before="unknown", state_after="unknown") -> MutationTarget:
    return MutationTarget(
        request_id=request_id,
        source="test",
        endpoint=endpoint,
        method="POST",
        role=role,
        actor_id=role,
        tenant_id="tenant-a" if role == "attacker" else "tenant-b",
        workspace_id="ws-a" if role == "attacker" else "ws-b",
        status=200,
        action_type=action,
        object_refs=refs or [],
        state_before=state_before,
        state_after=state_after,
        body_shape="json_object" if isinstance(body, dict) else "none",
        baseline_request={
            "source_request_id": request_id,
            "method": "POST",
            "url": endpoint,
            "headers": {"Cookie": f"sid={role}", "Content-Type": "application/json"},
            "body": body or {},
            "status": 200,
        },
        auth_context={"role": role, "actor_id": role, "tenant_id": "tenant-a" if role == "attacker" else "tenant-b", "has_cookie": True},
    )


def test_attack_cards_are_proof_first_and_not_payload_list():
    assert len(ATTACK_CARDS) >= 8
    for card in ATTACK_CARDS:
        data = card.to_dict()
        assert data["bug_class"]
        assert data["readback_strategy"]
        assert "baseline" in data["proof_recipe"][0] or data["proof_recipe"]
        assert data["operators"]


def test_object_role_state_and_tenant_kb_candidates_have_readback_contract(monkeypatch):
    monkeypatch.delenv("ALISX_LAB_MAX_POWER", raising=False)
    attacker = _target("req-a", "attacker", "http://127.0.0.1/api/payouts/10/review-note", body={"payout_id": "10", "note": "ok"}, refs=["payout:10"], action="review_note", state_before="draft", state_after="reviewed")
    victim = _target("req-v", "victim", "http://127.0.0.1/api/payouts/99/manager-approve?tenant=tenant-b", body={"payout_id": "99"}, refs=["payout:99"], action="manager_approve", state_before="submitted", state_after="approved")

    candidates = generate_knowledge_base_mutations([attacker, victim])
    families = {c.family for c in candidates}
    assert "knowledge_object" in families
    assert "knowledge_role" in families
    assert "knowledge_state" in families
    assert "knowledge_tenant" in families
    for c in candidates:
        assert c.evidence.get("source") == "mutation_knowledge_base"
        assert c.evidence.get("readback_plan")
        assert c.evidence.get("proof_recipe")
        assert c.evidence["kb_contract"]["candidate_must_execute_before_replay"] is True
        enriched = enrich_candidate_contract(c)
        assert enriched.mutated_request.get("auth_binding", {}).get("binding_id")


def test_max_power_controls_kb_breadth(monkeypatch):
    targets = [
        _target(f"req-{i}", "attacker" if i % 2 else "victim", f"http://127.0.0.1/api/access-requests/{i}/approve?tenant=tenant-a", body={"request_id": str(i)}, refs=[f"access_request:{i}"], action="approve", state_before="pending", state_after="approved")
        for i in range(1, 10)
    ]
    monkeypatch.delenv("ALISX_LAB_MAX_POWER", raising=False)
    conservative = generate_knowledge_base_mutations(targets)
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    max_power = generate_knowledge_base_mutations(targets)
    assert len(max_power) >= len(conservative)
    assert any(c.family == "knowledge_race" for c in max_power)
    assert not any(c.family == "knowledge_race" for c in conservative)


def test_multipart_kb_preserves_or_skips_instead_of_corrupting_boundary(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    body = "--abc\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nx\r\n--abc--\r\n"
    target = _target("req-mp", "attacker", "http://127.0.0.1/api/uploads", body=body, refs=["upload:1"], action="upload")
    target.baseline_request["headers"] = {"Cookie": "sid=attacker", "Content-Type": "multipart/form-data; boundary=abc"}
    target.baseline_request["body"] = body
    candidates = generate_knowledge_base_mutations([target])
    safety = [c for c in candidates if c.family == "knowledge_body_safety"]
    assert safety
    c = safety[0]
    assert c.operator == "multipart_preserve_or_skip"
    assert c.mutated_request["body"] == body
    assert c.evidence["body_safety_mode"] == "preserve_or_skip"
