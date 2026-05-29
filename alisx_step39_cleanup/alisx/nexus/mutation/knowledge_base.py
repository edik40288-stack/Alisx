from __future__ import annotations

"""Next-generation mutation knowledge base.

This file intentionally lives inside the existing canonical mutation layer.
It does not execute traffic and it does not create a parallel pipeline.  It
turns captured identity/object/workflow context into stronger strategic
MutationCandidate records that the existing guarded executor/replay/proof
pipeline can consume.

Old mutators remain the atomic hands.  This module is the attack-pattern brain:
object boundary, role/capability drift, state transition abuse, GraphQL authz,
tenant context split, parser/body safety and proof/readback contracts.
"""

from dataclasses import dataclass, asdict, field
from copy import deepcopy
import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from alisx.nexus.env_policy import lab_max_power_enabled

from .mutation_plan import (
    MutationCandidate,
    MutationTarget,
    preview,
    stable_mutation_id,
)


@dataclass(slots=True)
class MutationAttackCard:
    card_id: str
    bug_class: str
    title: str
    objective: str
    pattern: str
    required_context: list[str]
    operators: list[str]
    readback_strategy: str
    proof_recipe: list[str]
    max_power_only: bool = False
    base_priority: int = 80
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


ATTACK_CARDS: tuple[MutationAttackCard, ...] = (
    MutationAttackCard(
        card_id="kb_object_ownership_swap",
        bug_class="idor_bola",
        title="Object ownership boundary swap",
        objective="Use a same-type foreign object in an otherwise valid actor flow.",
        pattern="replace owned object reference with foreign object reference and require attacker readback/diff",
        required_context=["object_tracker", "actor_pair", "baseline_request"],
        operators=["same_type_foreign_object", "cross_actor_object", "cross_tenant_object"],
        readback_strategy="repeat the closest safe GET/list/detail endpoint as attacker and compare against victim baseline/private markers",
        proof_recipe=["baseline_owner_object", "mutated_foreign_object", "attacker_readback", "victim_comparison", "private_marker_diff"],
        base_priority=96,
        tags=["object", "ownership", "readback_first"],
    ),
    MutationAttackCard(
        card_id="kb_tenant_context_split",
        bug_class="tenant_isolation",
        title="Tenant/workspace context split",
        objective="Desynchronize tenant/workspace identity between cookie/header/query/body.",
        pattern="preserve session but mutate tenant/workspace/alias context in one layer at a time",
        required_context=["tenant_id_or_workspace", "baseline_request"],
        operators=["query_tenant_swap", "body_tenant_swap", "header_tenant_shadow", "alias_context_split"],
        readback_strategy="read tenant-scoped settings/list/export after mutation and compare returned tenant markers",
        proof_recipe=["baseline_tenant", "mutated_context", "readback_tenant_marker", "cross_tenant_private_marker"],
        base_priority=94,
        tags=["tenant", "workspace", "context_split"],
    ),
    MutationAttackCard(
        card_id="kb_role_capability_replay",
        bug_class="bfla_role_escalation",
        title="Role/capability replay",
        objective="Replay a high-value action under a weaker actor capability.",
        pattern="bind action to lower actor context while preserving object/workflow evidence requirements",
        required_context=["identity_lab", "capability_graph", "workflow_action"],
        operators=["member_owner_action", "billing_limited_payout", "invited_approval", "pre_kyc_money_flow"],
        readback_strategy="read the affected object/capability after action and compare role/capability matrix",
        proof_recipe=["role_matrix", "forbidden_action_attempt", "state_or_capability_change", "cross_actor_readback"],
        base_priority=92,
        tags=["role", "capability", "business_logic"],
    ),
    MutationAttackCard(
        card_id="kb_state_transition_abuse",
        bug_class="workflow_state_bypass",
        title="Forbidden state transition",
        objective="Drive an object into a state that should require missing prerequisites.",
        pattern="skip/reorder/reuse captured workflow actions and require before/after state evidence",
        required_context=["workflow_state_machine", "object_tracker", "baseline_request"],
        operators=["skip_prerequisite", "revoked_to_approved", "expired_to_accepted", "submitted_to_edited", "paid_to_mutated"],
        readback_strategy="read the object lifecycle after the action and compare state_before/state_after",
        proof_recipe=["before_state", "mutated_transition", "after_state", "forbidden_transition_rule", "replay_repeatability"],
        base_priority=90,
        tags=["workflow", "state", "lifecycle"],
    ),
    MutationAttackCard(
        card_id="kb_graphql_authz_expansion",
        bug_class="graphql_authz",
        title="GraphQL field/object authorization expansion",
        objective="Expand GraphQL reads from operation variables to nested/private fields and object ownership checks.",
        pattern="node/id swap + alias/fragments/nested field probes with cross-actor readback",
        required_context=["graphql_operation", "variables", "actor_pair"],
        operators=["node_id_swap", "alias_collision", "nested_private_field", "mixed_role_batch", "fragment_expansion"],
        readback_strategy="repeat operation as attacker/victim and diff private fields, errors and object identity",
        proof_recipe=["operation_baseline", "variable_or_field_mutation", "attacker_response", "victim_response", "private_field_diff"],
        base_priority=98,
        tags=["graphql", "authz", "nested_private"],
    ),
    MutationAttackCard(
        card_id="kb_mass_assignment_hidden_state",
        bug_class="mass_assignment",
        title="Hidden server-side field assignment",
        objective="Try semantic hidden fields only when endpoint/action suggests backend state or role change.",
        pattern="inject state/owner/role/tenant/status fields with readback contract",
        required_context=["json_body", "workflow_action"],
        operators=["role_field", "owner_field", "tenant_field", "status_field", "approval_field"],
        readback_strategy="read resource after mutation and prove hidden field was accepted or caused unauthorized state/capability drift",
        proof_recipe=["baseline_body", "hidden_field_mutation", "post_action_readback", "accepted_hidden_state_diff"],
        base_priority=88,
        tags=["mass_assignment", "json", "state"],
    ),
    MutationAttackCard(
        card_id="kb_parser_differential_body_safe",
        bug_class="parser_differential",
        title="Body parser differential without corrupting multipart",
        objective="Exercise parser differences while preserving coupled body/header invariants.",
        pattern="JSON/form type confusion only when body can be serialized safely; multipart becomes read-only unless rebuilt",
        required_context=["body_shape", "content_type"],
        operators=["json_duplicate_semantic", "json_array_wrap", "form_json_bridge", "multipart_skip_or_preserve"],
        readback_strategy="compare validation/status/body deltas and never count malformed multipart as useful evidence",
        proof_recipe=["valid_baseline", "safe_parser_mutation", "backend_acceptance_delta", "no_malformed_boundary"],
        base_priority=74,
        tags=["parser", "body_safe", "multipart"],
    ),
    MutationAttackCard(
        card_id="kb_race_state_window",
        bug_class="race_state_confusion",
        title="Race/state window with bounded concurrency",
        objective="Probe approve/revoke/submit/verify windows with bounded concurrency and mandatory readback.",
        pattern="parallel or delayed action pair with lifecycle readback",
        required_context=["stateful_action", "object_id", "readback"],
        operators=["approve_revoke_race", "submit_cancel_race", "refresh_verify_race", "double_spend_window"],
        readback_strategy="read final object state and audit/event trail after the bounded race",
        proof_recipe=["before_state", "race_attempts", "final_state", "audit_or_capability_diff", "repeatability"],
        max_power_only=True,
        base_priority=91,
        tags=["race", "state", "max_power"],
    ),
)


# Extra next-generation cards: these are not payload recipes.  They describe
# higher-order application-boundary programs that combine old mutator atoms into
# object/role/state/readback-aware attack plans.
ATTACK_CARDS = ATTACK_CARDS + (
    MutationAttackCard(
        card_id="kb_cross_surface_parity_break",
        bug_class="cross_surface_authorization",
        title="Cross-surface API parity break",
        objective="Compare normal web, mobile and shadow API surfaces for the same object/action boundary.",
        pattern="map /api and /m/api or preview/export variants, then replay the safer surface against the stricter one with readback",
        required_context=["paired_surfaces", "same_object_or_action", "actor_pair"],
        operators=["mobile_web_parity", "preview_export_parity", "shadow_surface_parity"],
        readback_strategy="read both surfaces after the action and compare object visibility, state and private markers",
        proof_recipe=["web_surface_baseline", "alternate_surface_mutation", "same_object_readback", "surface_diff", "impact_marker"],
        base_priority=93,
        tags=["surface", "mobile", "preview", "readback_first"],
    ),
    MutationAttackCard(
        card_id="kb_identity_context_desync",
        bug_class="identity_context_desync",
        title="Identity/session/workspace context desynchronization",
        objective="Break assumptions between current session, selected workspace, tenant and follow-up action.",
        pattern="perform context switch then execute/read sensitive route with stale or alternate context evidence",
        required_context=["workspace_switch", "session", "followup_sensitive_route"],
        operators=["workspace_then_sensitive_read", "tenant_switch_then_write", "stale_context_followup"],
        readback_strategy="after context switch, read tenant/workspace-bound route and compare returned identity markers",
        proof_recipe=["context_before", "context_switch", "sensitive_followup", "identity_marker_diff", "replay_repeatability"],
        base_priority=95,
        tags=["identity", "tenant", "workspace", "sequence"],
    ),
    MutationAttackCard(
        card_id="kb_challenge_lifecycle_abuse",
        bug_class="challenge_lifecycle_bypass",
        title="Challenge/token lifecycle abuse",
        objective="Test start/verify/refresh challenge boundaries such as email change, invite, remember-refresh and token flows.",
        pattern="reuse, reorder or cross-bind challenge lifecycle steps with mandatory state/readback proof",
        required_context=["challenge_start", "challenge_verify_or_refresh", "session"],
        operators=["verify_without_fresh_start", "refresh_then_verify", "cross_actor_challenge", "expired_challenge_reuse"],
        readback_strategy="read account/session/security state after challenge attempt and compare expected identity change",
        proof_recipe=["challenge_start_baseline", "mutated_lifecycle_step", "account_security_readback", "state_diff"],
        base_priority=91,
        tags=["challenge", "session", "auth", "state"],
    ),
    MutationAttackCard(
        card_id="kb_export_preview_leak",
        bug_class="export_preview_bola",
        title="Export/preview object leakage",
        objective="Probe preview/export endpoints where read-only output may leak foreign private data.",
        pattern="swap export/preview object context and require response-body private marker diff",
        required_context=["export_or_preview_route", "foreign_object", "readback"],
        operators=["preview_foreign_object", "sparse_debug_export", "export_id_swap"],
        readback_strategy="compare exported/previewed body for owner/tenant/private markers and stable replay status",
        proof_recipe=["export_baseline", "foreign_preview_mutation", "attacker_export_response", "victim_marker_diff"],
        base_priority=97,
        tags=["export", "preview", "read", "private_marker"],
    ),
    MutationAttackCard(
        card_id="kb_token_secret_exposure",
        bug_class="secret_token_exposure",
        title="Token/API-key/private secret exposure",
        objective="Prioritize endpoints that expose tokens, seeds, API keys, recovery material or debug authorization state.",
        pattern="readback-first private marker expansion and cross-role comparison",
        required_context=["private_marker_route", "actor_pair"],
        operators=["api_token_readback", "debug_secret_expand", "recovery_seed_exposure"],
        readback_strategy="repeat route as attacker/victim and diff token/secret/recovery/debug/private fields",
        proof_recipe=["attacker_read", "victim_read", "private_secret_marker", "cross_role_diff", "replay_repeatability"],
        base_priority=98,
        tags=["secret", "token", "debug", "readback_first"],
    ),
    MutationAttackCard(
        card_id="kb_audit_event_lineage_tamper",
        bug_class="audit_lineage_tamper",
        title="Audit/event lineage tamper or ghost action",
        objective="Detect actions that change state without correct ownership/audit/event lineage.",
        pattern="execute bounded state action, then read object and audit/event/log surface for missing or cross-owner lineage",
        required_context=["stateful_action", "object_id", "audit_or_event_surface"],
        operators=["ghost_grant_lineage", "missing_audit_event", "cross_owner_event"],
        readback_strategy="read affected object and audit/event trail after action; compare owner/action actor lineage",
        proof_recipe=["before_object_state", "state_action", "after_object_state", "audit_lineage_readback", "lineage_mismatch"],
        base_priority=89,
        tags=["audit", "lineage", "workflow", "state"],
    ),
)


def generate_knowledge_base_mutations(
    targets: list[MutationTarget],
    workflow: dict[str, Any] | None = None,
    identity: dict[str, Any] | None = None,
    object_tracker: dict[str, Any] | None = None,
    graphql: dict[str, Any] | None = None,
) -> list[MutationCandidate]:
    """Generate strategic attack-card mutations from existing mutation context."""
    workflow = workflow or {}
    identity = identity or {}
    object_tracker = object_tracker or {}
    graphql = graphql or {}
    max_power = lab_max_power_enabled()
    ctx = _Context(targets, workflow, identity, object_tracker, graphql, max_power=max_power)

    out: list[MutationCandidate] = []
    for target in targets:
        out.extend(_object_ownership_candidates(ctx, target))
        out.extend(_tenant_context_candidates(ctx, target))
        out.extend(_role_capability_candidates(ctx, target))
        out.extend(_state_transition_candidates(ctx, target))
        out.extend(_mass_assignment_candidates(ctx, target))
        out.extend(_parser_safe_candidates(ctx, target))
        if max_power:
            out.extend(_race_window_candidates(ctx, target))
    out.extend(_graphql_advanced_candidates(ctx))
    out.extend(_semantic_attack_program_candidates(ctx))

    # Non-max-power keeps the intelligence active but half-powered.  It prefers
    # high-evidence cards and avoids generating a wall of speculative probes.
    if not max_power:
        out = [c for c in out if c.priority >= 86 or c.family == "graphql_knowledge"]
        out = sorted(out, key=lambda c: c.priority, reverse=True)[: max(20, len(targets) // 2)]
    return _dedupe_by_semantics(out)


@dataclass(slots=True)
class _Context:
    targets: list[MutationTarget]
    workflow: dict[str, Any]
    identity: dict[str, Any]
    object_tracker: dict[str, Any]
    graphql: dict[str, Any]
    max_power: bool = False

    @property
    def foreign_objects_by_role(self) -> dict[str, list[str]]:
        by_role: dict[str, list[str]] = {}
        for t in self.targets:
            role = str(t.role or t.actor_id or "unknown")
            for ref in t.object_refs or []:
                by_role.setdefault(role, []).append(str(ref))
        return {k: list(dict.fromkeys(v))[:100] for k, v in by_role.items()}

    def foreign_objects_for(self, target: MutationTarget) -> list[str]:
        own_role = str(target.role or target.actor_id or "")
        out: list[str] = []
        for role, refs in self.foreign_objects_by_role.items():
            if role != own_role:
                out.extend(refs)
        # Fallback to all non-identical refs; object tracker often has object
        # names but not perfect actor mapping.
        own = set(map(str, target.object_refs or []))
        if not out:
            for refs in self.foreign_objects_by_role.values():
                out.extend([r for r in refs if r not in own])
        return list(dict.fromkeys(out))[:30]


def _object_ownership_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_object_ownership_swap")
    foreign = ctx.foreign_objects_for(target)
    if not foreign or not target.baseline_request:
        return []
    out: list[MutationCandidate] = []
    for ref in foreign[: (4 if ctx.max_power else 2)]:
        mutated, changed_path = _inject_object_ref(target, ref)
        if not changed_path:
            continue
        out.append(_kb_candidate(
            target=target,
            card=card,
            family="knowledge_object",
            operator="same_type_foreign_object" if _same_object_type(target.object_refs, ref) else "cross_actor_object",
            reason="test semantic object ownership boundary with readback",
            field_path=changed_path,
            mutated_request=mutated,
            original_preview=preview(target.object_refs[:3]),
            mutated_preview=preview(ref),
            priority=card.base_priority + (4 if _same_object_type(target.object_refs, ref) else 0),
            evidence_extra={"foreign_object_ref": ref},
        ))
    return out


def _tenant_context_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_tenant_context_split")
    text = f"{target.endpoint} {target.tenant_id} {target.workspace_id} {' '.join(target.object_refs or [])}".lower()
    if not any(x in text for x in ("tenant", "workspace", "shadow", "alias", "org")):
        return []
    out: list[MutationCandidate] = []
    markers = ["ALISX_FOREIGN_TENANT_CTX", "vc-prod-shadow", "ALISX_FOREIGN_WORKSPACE_CTX"]
    for marker in markers[: (3 if ctx.max_power else 1)]:
        mutated, path = _inject_tenant_marker(target, marker)
        out.append(_kb_candidate(
            target=target,
            card=card,
            family="knowledge_tenant",
            operator="alias_context_split" if "shadow" in text or "alias" in text else "tenant_context_swap",
            reason="test tenant/workspace context split",
            field_path=path,
            mutated_request=mutated,
            original_preview=preview({"tenant": target.tenant_id, "workspace": target.workspace_id}),
            mutated_preview=marker,
            priority=card.base_priority,
            evidence_extra={"tenant_marker": marker},
        ))
    return out


def _role_capability_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_role_capability_replay")
    low = f"{target.endpoint} {target.action_type}".lower()
    if not any(x in low for x in ("approve", "revoke", "admin", "promote", "manager", "payout", "billing", "role", "permission")):
        return []
    mutated = _baseline_mutated_request(target)
    return [_kb_candidate(
        target=target,
        card=card,
        family="knowledge_role",
        operator=_role_operator(low),
        reason="test role/capability boundary with actor-aware execution",
        field_path="role.capability",
        mutated_request=mutated,
        original_preview=target.role,
        mutated_preview="lower_or_cross_role_actor_required",
        priority=card.base_priority + (4 if any(x in low for x in ("admin", "promote", "manager")) else 0),
        evidence_extra={"capability_hint": low[:180]},
    )]


def _state_transition_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_state_transition_abuse")
    low = f"{target.endpoint} {target.action_type} {target.state_before} {target.state_after}".lower()
    if not any(x in low for x in ("draft", "submit", "approve", "revoke", "verify", "accept", "expire", "paid", "cancel", "review")):
        return []
    sequence = [target.request_id]
    if target.baseline_request:
        sequence.append(target.request_id)
    mutated = {"sequence_request_ids": sequence, "execution_mode": "proof_gate_required", "state_transition_contract": True}
    return [_kb_candidate(
        target=target,
        card=card,
        family="knowledge_state",
        operator=_state_operator(low),
        reason="test forbidden workflow/state transition with before-after readback",
        field_path="workflow.state_transition",
        mutated_request=mutated,
        original_preview=preview({"before": target.state_before, "after": target.state_after}),
        mutated_preview="forbidden_or_reordered_transition",
        priority=card.base_priority,
        evidence_extra={"state_before": target.state_before, "state_after": target.state_after},
    )]


def _mass_assignment_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_mass_assignment_hidden_state")
    body = target.baseline_request.get("body") if isinstance(target.baseline_request, dict) else None
    if not isinstance(body, dict):
        return []
    low = f"{target.endpoint} {target.action_type}".lower()
    fields = _semantic_hidden_fields(low)
    out: list[MutationCandidate] = []
    for field, value in fields[: (6 if ctx.max_power else 3)]:
        if field in body:
            continue
        mutated_body = deepcopy(body)
        mutated_body[field] = value
        mutated = _baseline_mutated_request(target)
        mutated["body"] = mutated_body
        out.append(_kb_candidate(
            target=target,
            card=card,
            family="knowledge_mass_assignment",
            operator=f"hidden_{field}",
            reason="test semantic hidden server-side field assignment",
            field_path=field,
            mutated_request=mutated,
            original_preview="<absent>",
            mutated_preview=preview(value),
            priority=card.base_priority + (5 if field in {"role", "is_admin", "approved", "status"} else 0),
            evidence_extra={"hidden_field": field},
        ))
    return out


def _parser_safe_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_parser_differential_body_safe")
    baseline = target.baseline_request or {}
    headers = baseline.get("headers") if isinstance(baseline.get("headers"), dict) else {}
    ct = _header_lookup(headers, "content-type").lower()
    if "multipart/form-data" in ct:
        mutated = _baseline_mutated_request(target)
        # Not an executable mutation: a strong instruction that multipart body
        # must be preserved or rebuilt by a future multipart-aware builder.
        return [_kb_candidate(
            target=target,
            card=card,
            family="knowledge_body_safety",
            operator="multipart_preserve_or_skip",
            reason="avoid malformed multipart boundary while keeping body-safe evidence contract",
            field_path="body.multipart",
            mutated_request=mutated,
            original_preview=ct,
            mutated_preview="preserve_boundary_pair",
            priority=card.base_priority,
            evidence_extra={"body_safety_mode": "preserve_or_skip", "not_for_raw_body_corruption": True},
        )]
    body = baseline.get("body")
    if not isinstance(body, dict):
        return []
    mutated = _baseline_mutated_request(target)
    mutated["body"] = {"alisx_parser_probe": body}
    return [_kb_candidate(
        target=target,
        card=card,
        family="knowledge_parser",
        operator="json_object_wrap_semantic",
        reason="test parser differential with safe JSON serialization",
        field_path="body",
        mutated_request=mutated,
        original_preview=preview(body),
        mutated_preview="wrapped_json_object",
        priority=card.base_priority,
        evidence_extra={"body_safety_mode": "json_serializable"},
    )]


def _race_window_candidates(ctx: _Context, target: MutationTarget) -> list[MutationCandidate]:
    card = _card("kb_race_state_window")
    low = f"{target.endpoint} {target.action_type}".lower()
    if not any(x in low for x in ("approve", "revoke", "submit", "verify", "refresh", "payout", "invoice", "token")):
        return []
    mutated = {"request_id": target.request_id, "timing_profile": {"parallelism": 2, "delay_ms": 0}, "execution_mode": "proof_gate_required", "readback_required": True}
    return [_kb_candidate(
        target=target,
        card=card,
        family="knowledge_race",
        operator=_race_operator(low),
        reason="test bounded race/state window with mandatory readback",
        field_path="timing.state_window",
        mutated_request=mutated,
        original_preview="single stateful action",
        mutated_preview="bounded_parallel_pair",
        priority=card.base_priority,
        evidence_extra={"max_power_required": True},
    )]



def _semantic_attack_program_candidates(ctx: _Context) -> list[MutationCandidate]:
    """Synthesize higher-order attack programs across targets.

    These candidates are still mutation-layer plans only.  They do not execute.
    They convert existing capture/model reports into chained proof programs:
    context switch -> bounded action -> readback -> diff.  This is the part
    that moves the layer from primitive request mutation toward reasoning-grade
    mutation planning without creating a new pipeline outside mutation/.
    """
    out: list[MutationCandidate] = []
    out.extend(_cross_surface_parity_candidates(ctx))
    out.extend(_identity_desync_candidates(ctx))
    out.extend(_challenge_lifecycle_candidates(ctx))
    out.extend(_export_preview_candidates(ctx))
    out.extend(_secret_exposure_candidates(ctx))
    out.extend(_audit_lineage_candidates(ctx))
    return out


def _cross_surface_parity_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_cross_surface_parity_break")
    groups: dict[str, list[MutationTarget]] = {}
    for t in ctx.targets:
        key = _surface_action_key(t)
        if key:
            groups.setdefault(key, []).append(t)
    out: list[MutationCandidate] = []
    for key, items in groups.items():
        surfaces = {_surface_kind(t.endpoint) for t in items}
        if len(items) < 2 or not ({"mobile", "web"} <= surfaces or {"preview", "web"} <= surfaces or "shadow" in surfaces):
            continue
        base = _best_baseline_target(items)
        if not base:
            continue
        mutated = {
            "attack_program": "cross_surface_parity",
            "sequence_request_ids": [t.request_id for t in items[: (4 if ctx.max_power else 2)]],
            "primary_surface": _surface_kind(base.endpoint),
            "alternate_surfaces": sorted(surfaces),
            "execution_mode": "proof_gate_required",
            "readback_required": True,
        }
        out.append(_kb_candidate(
            target=base,
            card=card,
            family="knowledge_program_surface",
            operator="surface_parity_chain",
            reason="compare equivalent business action across web/mobile/preview/shadow surfaces",
            field_path=f"surface.{key}",
            mutated_request=mutated,
            original_preview=preview([t.endpoint for t in items[:3]]),
            mutated_preview="cross_surface_program",
            priority=card.base_priority + len(surfaces),
            evidence_extra={"program_targets": [t.request_id for t in items], "surfaces": sorted(surfaces)},
        ))
    return out


def _identity_desync_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_identity_context_desync")
    switches = [t for t in ctx.targets if any(x in f"{t.endpoint} {t.action_type}".lower() for x in ("workspace/switch", "tenant/switch", "org/switch"))]
    sensitive = [t for t in ctx.targets if _is_sensitive_followup(t)]
    out: list[MutationCandidate] = []
    for sw in switches[: (5 if ctx.max_power else 2)]:
        for follow in sensitive[: (10 if ctx.max_power else 3)]:
            if sw.request_id == follow.request_id:
                continue
            mutated = {
                "attack_program": "identity_context_desync",
                "sequence_request_ids": [sw.request_id, follow.request_id],
                "context_switch": sw.endpoint,
                "sensitive_followup": follow.endpoint,
                "execution_mode": "proof_gate_required",
                "readback_required": True,
            }
            out.append(_kb_candidate(
                target=follow,
                card=card,
                family="knowledge_program_identity",
                operator="workspace_then_sensitive_read",
                reason="test stale workspace/tenant/session context against sensitive follow-up route",
                field_path="identity.context_sequence",
                mutated_request=mutated,
                original_preview=preview(sw.endpoint),
                mutated_preview=preview(follow.endpoint),
                priority=card.base_priority,
                evidence_extra={"context_switch_request_id": sw.request_id, "followup_request_id": follow.request_id},
            ))
    return out[: (25 if ctx.max_power else 8)]


def _challenge_lifecycle_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_challenge_lifecycle_abuse")
    starts = [t for t in ctx.targets if any(x in f"{t.endpoint} {t.action_type}".lower() for x in ("/start", "remember-refresh", "invite", "reset", "challenge"))]
    verifies = [t for t in ctx.targets if any(x in f"{t.endpoint} {t.action_type}".lower() for x in ("/verify", "accept", "callback", "confirm"))]
    out: list[MutationCandidate] = []
    for verify in verifies[: (12 if ctx.max_power else 4)]:
        paired_start = starts[0] if starts else None
        seq = [x for x in ([paired_start.request_id] if paired_start else []) + [verify.request_id] if x]
        mutated = {
            "attack_program": "challenge_lifecycle_abuse",
            "sequence_request_ids": seq or [verify.request_id],
            "operator_options": card.operators,
            "execution_mode": "proof_gate_required",
            "readback_required": True,
        }
        out.append(_kb_candidate(
            target=verify,
            card=card,
            family="knowledge_program_challenge",
            operator="verify_without_fresh_or_cross_bound_challenge",
            reason="test challenge lifecycle ordering/freshness/cross-actor binding",
            field_path="challenge.lifecycle",
            mutated_request=mutated,
            original_preview=preview(paired_start.endpoint if paired_start else "no_start_seen"),
            mutated_preview=preview(verify.endpoint),
            priority=card.base_priority,
            evidence_extra={"paired_start_request_id": getattr(paired_start, "request_id", "")},
        ))
    return out


def _export_preview_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_export_preview_leak")
    out: list[MutationCandidate] = []
    for t in ctx.targets:
        low = t.endpoint.lower()
        if not any(x in low for x in ("export", "preview", "sparse", "debug", "download")):
            continue
        mutated = _baseline_mutated_request(t)
        mutated["url"] = _add_query(str(mutated.get("url") or t.endpoint), "alisx_object_ref", "ALISX_FOREIGN_OBJECT_REF")
        out.append(_kb_candidate(
            target=t,
            card=card,
            family="knowledge_program_export",
            operator="preview_foreign_object_or_debug_expand",
            reason="test export/preview endpoint for foreign/private read leakage",
            field_path="query.export_preview_object",
            mutated_request=mutated,
            original_preview=preview(t.endpoint),
            mutated_preview="foreign_object_preview_readback",
            priority=card.base_priority,
            evidence_extra={"read_only_preferred": True},
        ))
    return out[: (30 if ctx.max_power else 10)]


def _secret_exposure_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_token_secret_exposure")
    out: list[MutationCandidate] = []
    markers = ("token", "secret", "key", "seed", "debug", "recovery", "flags", "api-tokens")
    for t in ctx.targets:
        low = f"{t.endpoint} {' '.join(t.object_refs or [])} {t.action_type}".lower()
        if not any(m in low for m in markers):
            continue
        mutated = _baseline_mutated_request(t)
        if str(t.method).upper() == "GET":
            mutated["url"] = _add_query(str(mutated.get("url") or t.endpoint), "expand", "debug")
        out.append(_kb_candidate(
            target=t,
            card=card,
            family="knowledge_program_secret",
            operator="private_marker_readback_diff",
            reason="prioritize cross-role private token/secret/debug marker exposure",
            field_path="response.private_marker",
            mutated_request=mutated,
            original_preview=preview(t.endpoint),
            mutated_preview="secret_marker_diff_required",
            priority=card.base_priority,
            evidence_extra={"private_marker_route": True},
        ))
    return out[: (30 if ctx.max_power else 12)]


def _audit_lineage_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_audit_event_lineage_tamper")
    stateful = [t for t in ctx.targets if any(x in f"{t.endpoint} {t.action_type}".lower() for x in ("approve", "revoke", "submit", "verify", "promote", "payout", "invoice"))]
    audit_reads = [t for t in ctx.targets if any(x in t.endpoint.lower() for x in ("audit", "event", "log", "activity", "history"))]
    out: list[MutationCandidate] = []
    for t in stateful[: (20 if ctx.max_power else 8)]:
        mutated = {
            "attack_program": "audit_lineage_tamper",
            "sequence_request_ids": [t.request_id] + ([audit_reads[0].request_id] if audit_reads else []),
            "stateful_action": t.endpoint,
            "audit_readback": audit_reads[0].endpoint if audit_reads else _nearest_safe_readback(t),
            "execution_mode": "proof_gate_required",
            "readback_required": True,
        }
        out.append(_kb_candidate(
            target=t,
            card=card,
            family="knowledge_program_lineage",
            operator="ghost_action_or_missing_audit_lineage",
            reason="test whether state change produces correct owner/action/audit lineage",
            field_path="audit.lineage",
            mutated_request=mutated,
            original_preview=preview(t.endpoint),
            mutated_preview="state_action_plus_audit_readback",
            priority=card.base_priority,
            evidence_extra={"audit_surface_seen": bool(audit_reads)},
        ))
    return out


def _surface_kind(endpoint: str) -> str:
    low = str(endpoint or "").lower()
    if "/m/api/" in low:
        return "mobile"
    if "preview" in low or "export" in low:
        return "preview"
    if "shadow" in low:
        return "shadow"
    if "/api/" in low:
        return "web"
    return "ui"


def _surface_action_key(t: MutationTarget) -> str:
    low = str(t.endpoint or "").lower()
    key = re.sub(r"https?://[^/]+", "", low)
    key = re.sub(r"^/m/api/", "/api/", key)
    key = re.sub(r"/\d+", "/{id}", key)
    key = re.sub(r"[?].*", "", key)
    return key if any(x in key for x in ("payout", "invoice", "invite", "access", "token", "export", "preview", "workspace")) else ""


def _best_baseline_target(items: list[MutationTarget]) -> MutationTarget | None:
    good = [t for t in items if t.baseline_request and int(t.status or 0) in range(200, 400)]
    if not good:
        good = [t for t in items if t.baseline_request]
    return max(good, key=lambda t: (len(t.object_refs or []), str(t.method).upper() == "GET"), default=None)


def _is_sensitive_followup(t: MutationTarget) -> bool:
    low = f"{t.endpoint} {t.action_type}".lower()
    return any(x in low for x in ("api-tokens", "billing", "payout", "admin", "tenant", "shadow", "settings", "graphql", "team", "directory", "flags", "exports"))

def _graphql_advanced_candidates(ctx: _Context) -> list[MutationCandidate]:
    card = _card("kb_graphql_authz_expansion")
    raw_candidates = ctx.graphql.get("mutation_candidates") or ctx.graphql.get("graphql_mutation_candidates") or []
    operations = ctx.graphql.get("operations") or ctx.graphql.get("graphql_operations") or []
    items = raw_candidates or operations
    out: list[MutationCandidate] = []
    for item in items[: (40 if ctx.max_power else 12)]:
        if not isinstance(item, dict):
            continue
        target_info = item.get("target") if isinstance(item.get("target"), dict) else item
        endpoint = str(target_info.get("endpoint") or item.get("endpoint") or "")
        if not endpoint:
            continue
        target = MutationTarget(
            request_id=str(target_info.get("request_id") or item.get("operation_id") or item.get("plan_id") or "graphql_kb"),
            source="graphql_knowledge_base",
            endpoint=endpoint,
            method="POST",
            role=str(target_info.get("role") or item.get("role") or "unknown"),
            actor_id=str(target_info.get("actor_id") or ""),
            status=int(target_info.get("status") or 200),
            action_type=str(item.get("operation_name") or item.get("name") or item.get("operator") or "graphql_operation"),
            object_refs=list(target_info.get("object_refs") or item.get("object_refs") or [])[:20],
            body_shape="graphql",
            baseline_request={
                "source_request_id": str(target_info.get("request_id") or item.get("operation_id") or item.get("plan_id") or "graphql_kb"),
                "method": "POST",
                "url": endpoint,
                "headers": dict(target_info.get("headers") or item.get("headers") or item.get("request_headers") or {}),
                "body": target_info.get("body") or item.get("body") or item.get("request_body") or {"query": item.get("query") or "", "variables": item.get("variables") or {}},
                "status": int(target_info.get("status") or 200),
            },
            auth_context=dict(target_info.get("auth_context") or {}),
        )
        for op in ("node_id_swap", "nested_private_field", "alias_collision", "fragment_expansion")[: (4 if ctx.max_power else 2)]:
            mutated = _graphql_mutated_request(target, op)
            out.append(_kb_candidate(
                target=target,
                card=card,
                family="knowledge_graphql",
                operator=op,
                reason="test advanced GraphQL authorization boundary",
                field_path="graphql.operation",
                mutated_request=mutated,
                original_preview=preview(target.baseline_request.get("body")),
                mutated_preview=op,
                priority=card.base_priority + (3 if op == "nested_private_field" else 0),
                evidence_extra={"graphql_operator": op, "source_graphql_item": item},
            ))
    return out


def _kb_candidate(
    *,
    target: MutationTarget,
    card: MutationAttackCard,
    family: str,
    operator: str,
    reason: str,
    field_path: str,
    mutated_request: dict[str, Any],
    original_preview: str,
    mutated_preview: str,
    priority: int,
    evidence_extra: dict[str, Any] | None = None,
) -> MutationCandidate:
    evidence_extra = evidence_extra or {}
    mutated_request = dict(mutated_request or {})
    mutated_request.setdefault("method", target.method)
    mutated_request.setdefault("url", target.endpoint)
    mutated_request.setdefault("headers", dict((target.baseline_request or {}).get("headers") or {}))
    if "body" not in mutated_request and isinstance(target.baseline_request, dict):
        mutated_request["body"] = target.baseline_request.get("body")
    evidence = {
        "source": "mutation_knowledge_base",
        "attack_card": card.to_dict(),
        "readback_plan": _readback_plan(card, target),
        "proof_recipe": card.proof_recipe,
        "expected_impact": _expected_impact(card),
        "kb_contract": {
            "candidate_must_bind_baseline": True,
            "candidate_must_execute_before_replay": True,
            "candidate_must_have_readback": True,
            "candidate_must_not_confirm_without_diff": True,
        },
        **evidence_extra,
    }
    return MutationCandidate(
        mutation_id=stable_mutation_id(target, family, operator, field_path, reason),
        family=family,
        operator=operator,
        mutation_reason=reason,
        target=target,
        field_path=field_path,
        original_preview=original_preview,
        mutated_preview=mutated_preview,
        mutated_request=mutated_request,
        expected_signal=f"{card.bug_class}: {card.objective}",
        priority=priority,
        evidence=evidence,
    )


def _readback_plan(card: MutationAttackCard, target: MutationTarget) -> dict[str, Any]:
    safe_get = _nearest_safe_readback(target)
    return {
        "strategy": card.readback_strategy,
        "preferred_request": safe_get,
        "compare_roles": ["attacker", "victim"],
        "compare_markers": ["owner", "tenant", "workspace", "role", "email", "token", "status", "private", "secret"],
        "required_before_after": any(t in card.tags for t in ("state", "race", "workflow")),
    }


def _nearest_safe_readback(target: MutationTarget) -> dict[str, Any]:
    url = str(target.endpoint or "")
    # Prefer same route as GET for non-GET endpoints.  The guarded executor can
    # later replace it with an exact captured readback if one exists.
    if target.method.upper() != "GET":
        return {"method": "GET", "url": _strip_query(url), "source": "derived_from_mutation_target"}
    return {"method": target.method.upper(), "url": url, "source": "same_as_baseline"}


def _expected_impact(card: MutationAttackCard) -> str:
    mapping = {
        "idor_bola": "foreign object read/write or private marker exposure",
        "tenant_isolation": "cross-tenant data/settings visibility or action",
        "bfla_role_escalation": "lower role performs higher role capability",
        "workflow_state_bypass": "forbidden state transition or missing prerequisite bypass",
        "graphql_authz": "private field/object returned to unauthorized actor",
        "mass_assignment": "hidden field accepted and changes backend state/capability",
        "parser_differential": "backend accepts semantically different body than frontend/server contract",
        "race_state_confusion": "race causes ghost grant, double action or inconsistent final state",
    }
    return mapping.get(card.bug_class, card.objective)


def _inject_object_ref(target: MutationTarget, foreign_ref: str) -> tuple[dict[str, Any], str]:
    mutated = _baseline_mutated_request(target)
    foreign_id = _object_id(foreign_ref)
    own_refs = [str(x) for x in target.object_refs or []]
    own_ids = [_object_id(x) for x in own_refs if _object_id(x)]
    for own in own_ids:
        if own and own in str(mutated.get("url") or ""):
            mutated["url"] = str(mutated.get("url") or "").replace(own, foreign_id)
            return mutated, "url.object_id"
    body = mutated.get("body")
    changed = _replace_first_scalar(body, set(own_ids), foreign_id)
    if changed:
        mutated["body"] = body
        return mutated, changed
    # Fallback for query-based boundary probes; still carries proof/readback.
    mutated["url"] = _add_query(mutated.get("url") or target.endpoint, "alisx_object_ref", foreign_id)
    return mutated, "query.alisx_object_ref"


def _inject_tenant_marker(target: MutationTarget, marker: str) -> tuple[dict[str, Any], str]:
    mutated = _baseline_mutated_request(target)
    url = str(mutated.get("url") or target.endpoint)
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    changed = False
    new_pairs = []
    for k, v in pairs:
        if any(x in k.lower() for x in ("tenant", "workspace", "alias", "org")):
            new_pairs.append((k, marker))
            changed = True
        else:
            new_pairs.append((k, v))
    if not changed:
        new_pairs.append(("tenant", marker))
    mutated["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs, doseq=True), parts.fragment))
    headers = dict(mutated.get("headers") or {})
    if target.tenant_id or "tenant" in url.lower():
        headers.setdefault("X-Tenant-Ctx", marker)
    if target.workspace_id or "workspace" in url.lower():
        headers.setdefault("X-Workspace-Ctx", marker)
    mutated["headers"] = headers
    return mutated, "tenant_context.query_header"


def _baseline_mutated_request(target: MutationTarget) -> dict[str, Any]:
    baseline = dict(target.baseline_request or {})
    return {
        "method": baseline.get("method") or target.method,
        "url": baseline.get("url") or target.endpoint,
        "headers": dict(baseline.get("headers") or {}),
        "body": deepcopy(baseline.get("body")),
        "source_request_id": target.request_id,
    }


def _graphql_mutated_request(target: MutationTarget, operator: str) -> dict[str, Any]:
    mutated = _baseline_mutated_request(target)
    body = deepcopy(mutated.get("body") or {})
    if not isinstance(body, dict):
        body = {"query": str(body or ""), "variables": {}}
    variables = body.get("variables") if isinstance(body.get("variables"), dict) else {}
    if operator == "node_id_swap":
        variables = deepcopy(variables)
        if not _replace_first_scalar(variables, set(_object_id(x) for x in target.object_refs or []), "ALISX_FOREIGN_OBJECT_REF"):
            variables.setdefault("id", "ALISX_FOREIGN_OBJECT_REF")
        body["variables"] = variables
    elif operator == "nested_private_field":
        query = str(body.get("query") or "")
        body["query"] = query + "\n# ALISX_KB request nested private fields: owner tenant email token status secret when schema permits"
        body.setdefault("variables", variables)
    elif operator == "alias_collision":
        body["alisx_alias_collision_probe"] = True
    elif operator == "fragment_expansion":
        body["alisx_fragment_expansion_probe"] = True
    mutated["body"] = body
    return mutated


def _semantic_hidden_fields(low: str) -> list[tuple[str, Any]]:
    fields: list[tuple[str, Any]] = [("role", "owner"), ("is_admin", True), ("owner_id", "ALISX_FOREIGN_OBJECT_REF"), ("tenant_id", "ALISX_FOREIGN_TENANT_CTX"), ("workspace_id", "ALISX_FOREIGN_WORKSPACE_CTX")]
    if any(x in low for x in ("approve", "review", "submit", "payout", "invoice")):
        fields.extend([("status", "approved"), ("approved", True), ("manager_approved", True), ("amount", "0")])
    if any(x in low for x in ("invite", "email", "verify")):
        fields.extend([("verified", True), ("accepted", True), ("expires_at", None)])
    return list(dict.fromkeys(fields))


def _role_operator(low: str) -> str:
    if "admin" in low or "promote" in low:
        return "member_admin_action"
    if "manager" in low or "approve" in low:
        return "lower_role_approval_action"
    if "payout" in low or "billing" in low:
        return "billing_limited_money_action"
    return "cross_role_capability_replay"


def _state_operator(low: str) -> str:
    if "revoke" in low and "approve" in low:
        return "approve_revoke_state_confusion"
    if "approve" in low:
        return "approval_without_prerequisite"
    if "submit" in low:
        return "submit_without_valid_state"
    if "verify" in low:
        return "verify_without_fresh_challenge"
    if "invite" in low:
        return "invite_reuse_or_expired_accept"
    return "forbidden_transition"


def _race_operator(low: str) -> str:
    if "approve" in low or "revoke" in low:
        return "approve_revoke_race"
    if "submit" in low:
        return "submit_state_race"
    if "verify" in low or "refresh" in low:
        return "refresh_verify_race"
    return "bounded_state_window"


def _same_object_type(refs: Iterable[str], ref: str) -> bool:
    typ = _object_type(ref)
    return bool(typ and any(_object_type(x) == typ for x in refs or []))


def _object_type(ref: str) -> str:
    s = str(ref or "")
    return s.split(":", 1)[0] if ":" in s else ""


def _object_id(ref: str) -> str:
    s = str(ref or "")
    return s.split(":", 1)[1] if ":" in s else s


def _replace_first_scalar(root: Any, candidates: set[str], replacement: str, path: str = "body") -> str:
    if not candidates:
        candidates = {"ALISX_OBJECT_PLACEHOLDER"}
    if isinstance(root, dict):
        for k, v in root.items():
            cur = f"{path}.{k}"
            if isinstance(v, (dict, list)):
                changed = _replace_first_scalar(v, candidates, replacement, cur)
                if changed:
                    return changed
            elif str(v) in candidates or any(c and c in str(v) for c in candidates):
                root[k] = replacement
                return cur
    elif isinstance(root, list):
        for i, v in enumerate(root):
            cur = f"{path}[{i}]"
            if isinstance(v, (dict, list)):
                changed = _replace_first_scalar(v, candidates, replacement, cur)
                if changed:
                    return changed
            elif str(v) in candidates or any(c and c in str(v) for c in candidates):
                root[i] = replacement
                return cur
    return ""


def _add_query(url: str, key: str, value: str) -> str:
    parts = urlsplit(str(url or ""))
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pairs.append((key, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs, doseq=True), parts.fragment))


def _strip_query(url: str) -> str:
    parts = urlsplit(str(url or ""))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", parts.fragment))


def _header_lookup(headers: dict[str, Any], name: str) -> str:
    wanted = str(name or "").lower().replace("_", "-")
    for key, value in (headers or {}).items():
        if str(key).lower().replace("_", "-") == wanted and value not in (None, ""):
            return str(value)
    return ""


def _card(card_id: str) -> MutationAttackCard:
    for card in ATTACK_CARDS:
        if card.card_id == card_id:
            return card
    raise KeyError(card_id)


def _dedupe_by_semantics(candidates: list[MutationCandidate]) -> list[MutationCandidate]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[MutationCandidate] = []
    for c in sorted(candidates, key=lambda x: x.priority, reverse=True):
        key = (c.family, c.operator, c.target.request_id, c.field_path)
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out
