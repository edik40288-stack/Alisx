from __future__ import annotations

"""Bug-class quality scorer for ALISX.

This module does not execute attacks. It upgrades candidate selection and proof
reasoning by giving each supported bug class a concrete evidence contract:
what makes the candidate worth testing, what proof signals are needed, and what
signals must keep the result INCONCLUSIVE to avoid false positives.
"""

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse


@dataclass(frozen=True)
class BugClassProfile:
    name: str
    aliases: tuple[str, ...]
    indicators: tuple[str, ...]
    strong_indicators: tuple[str, ...]
    required_proof_signals: tuple[str, ...]
    supporting_signals: tuple[str, ...] = ()
    anti_fp_signals: tuple[str, ...] = ()
    preferred_methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE")
    min_candidate_score: int = 35
    min_proof_score: int = 70
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


PROFILES: tuple[BugClassProfile, ...] = (
    BugClassProfile(
        name="BOLA",
        aliases=("IDOR", "OBJECT_LEVEL_AUTHORIZATION", "OWNERSHIP_BYPASS"),
        indicators=("id", "uuid", "object", "order", "invoice", "project", "account", "profile", "wallet"),
        strong_indicators=("object_id", "foreign_object_id", "victim", "owner_id", "private_marker"),
        required_proof_signals=("expected_deny", "actual_unauthorized_access", "owner_marker_observed", "repeatability"),
        supporting_signals=("object_belongs_to_victim", "attacker_ne_owner", "readback_verified"),
        anti_fp_signals=("public_object", "shared_object", "same_anonymous_response"),
        preferred_methods=("GET", "HEAD", "POST", "PUT", "PATCH"),
        notes="Cross-actor object access or mutation needs victim ownership plus readback/marker evidence.",
    ),
    BugClassProfile(
        name="TENANT_ISOLATION",
        aliases=("TENANT_ESCAPE", "ORG_ISOLATION", "WORKSPACE_ESCAPE"),
        indicators=("tenant", "tenants", "org", "organization", "workspace", "team", "company"),
        strong_indicators=("tenant_id", "org_id", "workspace_id", "cross_tenant", "non_member"),
        required_proof_signals=("expected_deny", "actual_unauthorized_access", "tenant_marker_observed", "repeatability"),
        supporting_signals=("owner_marker_observed", "private_marker_observed", "readback_verified"),
        anti_fp_signals=("shared_workspace", "public_catalog", "same_anonymous_response"),
        min_candidate_score=20,
    ),
    BugClassProfile(
        name="WORKFLOW_BYPASS",
        aliases=("WORKFLOW_STATE_CONFUSION", "STEP_SKIPPING", "SEQUENCE_ABUSE"),
        indicators=("approve", "approval", "submit", "complete", "confirm", "finalize", "refund", "claim", "redeem", "onboarding"),
        strong_indicators=("precondition", "workflow", "step", "state_transition", "direct_final", "skip_step"),
        required_proof_signals=("expected_deny", "state_bypass", "readback_verified", "repeatability"),
        supporting_signals=("forbidden_transition_executed", "state_changed", "material_diff_keys"),
        anti_fp_signals=("preview_endpoint", "validation_only", "client_side_state"),
        preferred_methods=("POST", "PUT", "PATCH"),
        min_candidate_score=20,
    ),
    BugClassProfile(
        name="STATE_TRANSITION",
        aliases=("STATE_DESYNC", "FORBIDDEN_TRANSITION", "STATUS_OVERRIDE"),
        indicators=("status", "state", "phase", "stage", "enabled", "disabled", "verified", "approved"),
        strong_indicators=("before", "after", "after_readback", "state_changed", "status_changed"),
        required_proof_signals=("expected_deny", "state_changed", "readback_verified", "repeatability"),
        supporting_signals=("state_bypass", "forbidden_transition_executed", "attacker_ne_owner"),
        anti_fp_signals=("async_pending", "optimistic_ui_only", "no_persistent_change"),
        preferred_methods=("POST", "PUT", "PATCH"),
    ),
    BugClassProfile(
        name="ROLE_PERMISSION",
        aliases=("BFLA", "ROLE_BYPASS", "ADMIN_CAPABILITY_LEAK"),
        indicators=("admin", "role", "permission", "privilege", "operator", "manage", "export", "internal"),
        strong_indicators=("capability_marker_observed", "role_matrix", "required_role", "attacker_lacks_capability"),
        required_proof_signals=("expected_deny", "capability_bypass", "capability_marker_observed", "repeatability"),
        supporting_signals=("privileged_data_visible", "forbidden_transition_executed"),
        anti_fp_signals=("public_admin_docs", "static_text_only", "same_anonymous_response"),
    ),
    BugClassProfile(
        name="GRAPHQL_AUTHZ",
        aliases=("GRAPHQL_BOLA", "GRAPHQL_IDOR", "GRAPHQL_FIELD_AUTHZ"),
        indicators=("graphql", "operationName", "variables", "query", "mutation", "node", "edges"),
        strong_indicators=("graphql_variables", "operation_name", "resolver", "field_access_matrix", "victim_variable_swap"),
        required_proof_signals=("expected_deny", "actual_unauthorized_access", "private_marker_observed", "repeatability"),
        supporting_signals=("owner_marker_observed", "field_leak", "readback_verified"),
        anti_fp_signals=("introspection_only", "public_schema", "metadata_only"),
        preferred_methods=("POST", "GET"),
    ),
    BugClassProfile(
        name="EXCESSIVE_EXPOSURE",
        aliases=("BOPLA", "EXCESSIVE_PROPERTY_EXPOSURE", "SENSITIVE_FIELD_LEAK"),
        indicators=("email", "phone", "address", "role", "permissions", "kyc", "token", "secret", "api_key", "owner"),
        strong_indicators=("private_marker_observed", "sensitive_field", "field_leak", "victim_marker"),
        required_proof_signals=("expected_deny", "private_marker_observed", "actual_unauthorized_access", "repeatability"),
        supporting_signals=("owner_marker_observed", "foreign_owner_marker_visible"),
        anti_fp_signals=("redacted_value", "public_profile", "same_anonymous_response"),
        preferred_methods=("GET", "POST"),
    ),
    BugClassProfile(
        name="SESSION_AUTH",
        aliases=("SESSION_CONFUSION", "CSRF", "TOKEN_REUSE", "AUTH_STATE_DESYNC"),
        indicators=("session", "cookie", "csrf", "xsrf", "token", "logout", "refresh", "oauth", "callback"),
        strong_indicators=("old_token_reuse", "cross_session", "csrf_missing", "session_marker", "auth_context"),
        required_proof_signals=("expected_deny", "actual_unauthorized_access", "session_marker_observed", "repeatability"),
        supporting_signals=("attacker_ne_owner", "readback_verified", "private_marker_observed"),
        anti_fp_signals=("fresh_session_required", "token_rotated", "same_user_session"),
    ),
    BugClassProfile(
        name="RACE_TIMING",
        aliases=("RACE", "TOCTOU", "CONCURRENCY"),
        indicators=("race", "concurrent", "parallel", "limit", "redeem", "claim", "balance", "quantity", "coupon"),
        strong_indicators=("concurrency", "double_spend", "duplicate_success", "timing_window", "parallel_attempts"),
        required_proof_signals=("expected_deny", "duplicate_effect_observed", "readback_verified", "repeatability"),
        supporting_signals=("state_changed", "material_diff_keys"),
        anti_fp_signals=("idempotent", "single_success_only", "eventual_consistency_noise"),
        preferred_methods=("POST", "PUT", "PATCH"),
        min_proof_score=80,
    ),
    BugClassProfile(
        name="WEBSOCKET_REALTIME",
        aliases=("WEBSOCKET_AUTHZ", "WS_BOLA", "REALTIME_AUTHZ"),
        indicators=("websocket", "ws://", "wss://", "socket", "subscribe", "channel", "room", "topic"),
        strong_indicators=("ws_message", "subscription", "foreign_channel", "channel_owner", "realtime_private_marker"),
        required_proof_signals=("expected_deny", "actual_unauthorized_access", "private_marker_observed", "repeatability"),
        supporting_signals=("owner_marker_observed", "tenant_marker_observed"),
        anti_fp_signals=("public_channel", "broadcast_topic", "metadata_only"),
        preferred_methods=("GET", "POST"),
    ),
)

_PROFILE_BY_ALIAS: dict[str, BugClassProfile] = {}
for _profile in PROFILES:
    _PROFILE_BY_ALIAS[_profile.name] = _profile
    for _alias in _profile.aliases:
        _PROFILE_BY_ALIAS[_alias.upper()] = _profile


def profiles() -> tuple[BugClassProfile, ...]:
    return PROFILES


def normalize_class(value: str | None) -> str:
    return str(value or "").strip().upper().replace("-", "_").replace(" ", "_")


def get_profile(value: str | None) -> BugClassProfile | None:
    if not value:
        return None
    return _PROFILE_BY_ALIAS.get(normalize_class(value))


def score_bug_classes(request_or_candidate: dict[str, Any] | None = None, observation: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    raw = _flatten_text(request_or_candidate or {}) + " " + _flatten_text(observation or {})
    method = _method(request_or_candidate or {}, observation or {})
    ranked: list[dict[str, Any]] = []
    for profile in PROFILES:
        score = 0
        reasons: list[str] = []
        for token in profile.indicators:
            if _token_seen(raw, token):
                score += 8
                reasons.append(f"indicator:{token}")
        for token in profile.strong_indicators:
            if _token_seen(raw, token):
                score += 16
                reasons.append(f"strong:{token}")
        if method in profile.preferred_methods:
            score += 5
            reasons.append(f"method:{method}")
        if request_or_candidate and _has_object_id(request_or_candidate):
            if profile.name in {"BOLA", "TENANT_ISOLATION", "GRAPHQL_AUTHZ", "EXCESSIVE_EXPOSURE", "WEBSOCKET_REALTIME"}:
                score += 10
                reasons.append("object_material")
        if observation and any(_truthy(observation.get(sig)) for sig in profile.supporting_signals):
            score += 10
            reasons.append("supporting_signal")
        if observation and any(_truthy(observation.get(sig)) for sig in profile.anti_fp_signals):
            score -= 25
            reasons.append("anti_fp_signal")
        score = max(0, min(100, score))
        if score >= profile.min_candidate_score:
            ranked.append({"bug_class": profile.name, "score": score, "reasons": reasons, "profile": profile.to_dict()})
    return sorted(ranked, key=lambda item: item["score"], reverse=True)


def enrich_candidate_metadata(metadata: dict[str, Any], request_or_candidate: dict[str, Any] | None = None) -> dict[str, Any]:
    out = dict(metadata or {})
    ranked = score_bug_classes(request_or_candidate or out, out)
    if ranked:
        out.setdefault("bug_class_candidates", [{k: v for k, v in item.items() if k != "profile"} for item in ranked])
        out.setdefault("bug_type", ranked[0]["bug_class"])
        out.setdefault("bug_class_quality", quality_for_observation(ranked[0]["bug_class"], out))
    return out


def quality_for_observation(bug_type: str | None, observation: dict[str, Any]) -> dict[str, Any]:
    profile = get_profile(bug_type) or _infer_profile(observation)
    if profile is None:
        ranked = score_bug_classes(observation, observation)
        profile = get_profile(ranked[0]["bug_class"]) if ranked else None
    if profile is None:
        return {"bug_class": "UNKNOWN", "score": 0, "confirmed_ready": False, "missing_required": ["bug_class"]}
    present = [sig for sig in profile.required_proof_signals if _signal_present(observation, sig)]
    missing = [sig for sig in profile.required_proof_signals if sig not in present]
    supporting = [sig for sig in profile.supporting_signals if _signal_present(observation, sig)]
    anti_fp = [sig for sig in profile.anti_fp_signals if _signal_present(observation, sig)]
    score = int((len(present) / max(1, len(profile.required_proof_signals))) * 75)
    score += min(20, len(supporting) * 5)
    score -= min(40, len(anti_fp) * 20)
    score = max(0, min(100, score))
    return {
        "bug_class": profile.name,
        "score": score,
        "confirmed_ready": bool(score >= profile.min_proof_score and not missing and not anti_fp),
        "present_required": present,
        "missing_required": missing,
        "supporting": supporting,
        "anti_fp": anti_fp,
        "min_proof_score": profile.min_proof_score,
    }


def enrich_observation_quality(observation: dict[str, Any], bug_type: str | None = None) -> dict[str, Any]:
    out = dict(observation or {})
    profile_name = bug_type or out.get("bug_type") or out.get("knowledge_bug_type") or out.get("category") or out.get("probe_type")
    ranked = score_bug_classes(out, out)
    out.setdefault("bug_class_candidates", [{k: v for k, v in item.items() if k != "profile"} for item in ranked[:5]])
    if not profile_name and ranked:
        profile_name = ranked[0]["bug_class"]
    out["bug_class_quality"] = quality_for_observation(profile_name, out)
    return out


def _infer_profile(observation: dict[str, Any]) -> BugClassProfile | None:
    for key in ("bug_type", "knowledge_bug_type", "category", "probe_type"):
        profile = get_profile(str(observation.get(key) or ""))
        if profile:
            return profile
    ranked = score_bug_classes(observation, observation)
    return get_profile(ranked[0]["bug_class"]) if ranked else None


def _flatten_text(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str).lower()
    except Exception:
        return str(value).lower()


def _token_seen(blob: str, token: str) -> bool:
    token_l = token.lower()
    if len(token_l) <= 3:
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(token_l)}(?![a-z0-9])", blob))
    return token_l in blob


def _method(*sources: dict[str, Any]) -> str:
    for src in sources:
        for key in ("method", "http_method"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                return val.upper()
        req = src.get("request") if isinstance(src.get("request"), dict) else None
        if req and isinstance(req.get("method"), str):
            return req["method"].upper()
    return "GET"


def _has_object_id(value: dict[str, Any]) -> bool:
    blob = _flatten_text(value)
    if re.search(r'"(object_id|foreign_object_id|tenant_id|org_id|workspace_id|user_id|account_id|project_id|invoice_id|order_id)"', blob):
        return True
    url = str(value.get("url") or value.get("endpoint") or "")
    return bool(re.search(r"/[a-z0-9_-]{4,}(?:/|$)", urlparse(url).path, re.I))


def _signal_present(observation: dict[str, Any], signal: str) -> bool:
    if _truthy(observation.get(signal)):
        return True
    if signal == "repeatability":
        try:
            return int(observation.get("repeatability") or observation.get("repeatability_count") or 0) >= 2
        except Exception:
            return str(observation.get("repeatability") or "").lower() in {"stable", "repeatable", "replay_stable"}
    if signal == "readback_verified":
        return bool(observation.get("readback") or observation.get("after_readback") or observation.get("after")) and bool(observation.get("before"))
    if signal == "state_changed":
        keys = observation.get("material_diff_keys") or observation.get("changed_fields") or []
        return bool(keys) or _truthy(observation.get("state_bypass"))
    if signal == "tenant_marker_observed":
        return _truthy(observation.get("tenant_owner_marker_visible")) or _truthy(observation.get("foreign_owner_marker_visible"))
    if signal == "session_marker_observed":
        return _truthy(observation.get("private_marker_observed")) or bool(observation.get("session_id") or observation.get("auth_context_id"))
    if signal == "duplicate_effect_observed":
        return _truthy(observation.get("duplicate_success")) or _truthy(observation.get("double_spend"))
    return False


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "allowed", "observed", "present", "stable", "repeatable"}
    return bool(value)
