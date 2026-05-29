from __future__ import annotations

from alisx.nexus.mutation.knowledge_base import ATTACK_CARDS, generate_knowledge_base_mutations
from alisx.nexus.mutation.mutation_plan import MutationTarget, enrich_candidate_contract


def _t(rid: str, role: str, endpoint: str, *, method="POST", body=None, refs=None, action="unknown", status=200):
    return MutationTarget(
        request_id=rid,
        source="test",
        endpoint=endpoint,
        method=method,
        role=role,
        actor_id=role,
        tenant_id="tenant-a" if role == "attacker" else "tenant-b",
        workspace_id="ws-a" if role == "attacker" else "ws-b",
        status=status,
        action_type=action,
        object_refs=refs or [],
        body_shape="json_object" if isinstance(body, dict) else "none",
        baseline_request={
            "source_request_id": rid,
            "method": method,
            "url": endpoint,
            "headers": {"Cookie": f"sid={role}", "Content-Type": "application/json"},
            "body": body if body is not None else {},
            "status": status,
        },
        auth_context={"role": role, "actor_id": role, "tenant_id": "tenant-a" if role == "attacker" else "tenant-b", "has_cookie": True},
    )


def test_step45_kb_has_program_level_cards_not_only_atomic_cards():
    ids = {c.card_id for c in ATTACK_CARDS}
    assert "kb_cross_surface_parity_break" in ids
    assert "kb_identity_context_desync" in ids
    assert "kb_challenge_lifecycle_abuse" in ids
    assert "kb_export_preview_leak" in ids
    assert "kb_token_secret_exposure" in ids
    assert "kb_audit_event_lineage_tamper" in ids


def test_step45_synthesizes_attack_programs_with_readback_and_auth(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    targets = [
        _t("sw", "attacker", "http://127.0.0.1:8000/api/workspace/switch", body={"workspace_id":"ws-b"}, action="workspace_switch"),
        _t("tok", "attacker", "http://127.0.0.1:8000/api-tokens", method="GET", body=None, refs=["token:attacker"], action="read_tokens"),
        _t("api_draft", "attacker", "http://127.0.0.1:8000/api/payouts/20/draft", body={"payout_id":"20"}, refs=["payout:20"], action="draft"),
        _t("mobile_draft", "attacker", "http://127.0.0.1:8000/m/api/payouts/20/draft", body={"payout_id":"20"}, refs=["payout:20"], action="draft"),
        _t("verify", "attacker", "http://127.0.0.1:8000/api/auth/email-change/verify", body={"code":"123"}, action="verify"),
        _t("preview", "attacker", "http://127.0.0.1:8000/api/exports/1/preview?sparse=1", method="GET", refs=["invoice:1"], action="preview"),
        _t("approve", "attacker", "http://127.0.0.1:8000/api/access-requests/4/approve", body={"id":"4"}, refs=["access_request:4"], action="approve"),
    ]
    candidates = generate_knowledge_base_mutations(targets)
    families = {c.family for c in candidates}
    assert "knowledge_program_identity" in families
    assert "knowledge_program_surface" in families
    assert "knowledge_program_challenge" in families
    assert "knowledge_program_export" in families
    assert "knowledge_program_secret" in families
    assert "knowledge_program_lineage" in families
    for c in candidates:
        if c.family.startswith("knowledge_program"):
            assert c.evidence.get("readback_plan")
            assert c.evidence.get("proof_recipe")
            enriched = enrich_candidate_contract(c)
            assert enriched.mutated_request.get("auth_binding", {}).get("binding_id")
