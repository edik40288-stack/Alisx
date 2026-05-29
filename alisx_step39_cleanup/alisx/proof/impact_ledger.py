from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .identity_resolver import collect_aliases, normalize_identity
from .impact_classifier import classify_impact

STATE_KEYS = {
    "status", "state", "stage", "phase", "step", "workflow_state", "approval_status",
    "approved", "verified", "enabled", "disabled", "active", "archived", "deleted",
    "role", "permission", "permissions", "plan", "tier", "balance", "amount", "total",
    "owner_id", "owner", "user_id", "account_id", "tenant_id", "org_id", "workspace_id",
}
OWNER_KEYS = {"owner", "owner_id", "user_id", "account_id", "created_by", "tenant_id", "org_id", "workspace_id"}
OBJECT_KEYS = {"id", "object_id", "entity_id", "resource_id", "target_id", "invoice_id", "order_id", "project_id", "wallet_id"}
READBACK_KEYS = {"readback", "after_readback", "verification_readback", "post_readback", "observed", "after", "response_after"}
BASELINE_KEYS = {"baseline", "before", "pre_state", "before_readback", "original", "victim_original", "control_before"}
ATTACK_KEYS = {"attack", "mutation", "attempt", "execution", "replay", "mutated_request", "result"}
VOLATILE_KEYS = {"updated_at", "created_at", "timestamp", "time", "date", "etag", "nonce", "csrf", "token", "trace_id", "request_id"}


def stable_ledger_id(seed: Any) -> str:
    raw = json.dumps(seed, sort_keys=True, default=str, ensure_ascii=False)
    return "ledger_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


@dataclass
class StateSnapshot:
    label: str
    object_id: str = ""
    owner: str = ""
    actor: str = ""
    tenant: str = ""
    state: dict[str, Any] = field(default_factory=dict)
    markers: list[str] = field(default_factory=list)
    body_hash: str = ""
    source_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ImpactLedger:
    ledger_id: str
    object_id: str = ""
    attacker_identity: str = ""
    victim_identity: str = ""
    object_owner: str = ""
    before: StateSnapshot | None = None
    after: StateSnapshot | None = None
    attack: dict[str, Any] = field(default_factory=dict)
    semantic_diff: dict[str, dict[str, Any]] = field(default_factory=dict)
    material_diff_keys: list[str] = field(default_factory=list)
    evidence_refs: list[Any] = field(default_factory=list)
    impact: str = ""
    confidence: float = 0.0
    signals: dict[str, Any] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.before:
            data["before"] = self.before.to_dict()
        if self.after:
            data["after"] = self.after.to_dict()
        return data


def build_impact_ledger(payload: dict[str, Any] | Any) -> ImpactLedger:
    """Build a normalized before/after/ownership/readback ledger.

    The project already captures IDs, tokens, responses and reports, but they can
    arrive in many shapes.  This ledger is the one place that turns that raw
    evidence into proof-grade signals for DecisionEngine/ProofCoreV3.
    """
    raw = payload if isinstance(payload, dict) else getattr(payload, "__dict__", {}) or {}
    merged = _merge_nested(raw)
    before_src = _first_dict(merged, BASELINE_KEYS)
    after_src = _first_dict(merged, READBACK_KEYS)
    attack_src = _first_dict(merged, ATTACK_KEYS)

    # Some executions put the useful readback under response/body/data rather than after.
    if not after_src:
        after_src = _first_dict(merged, {"response", "body", "data", "json", "output"})
    if not before_src:
        before_src = _first_dict(merged, {"control", "expected", "victim_response", "before_state"})

    object_id = str(_first_value(merged, *OBJECT_KEYS, "foreign_object_id") or "")
    attacker = str(_first_value(merged, "attacker_identity", "attacker", "actor", "source_identity", "from_user") or "")
    victim = str(_first_value(merged, "victim_identity", "victim", "target_identity", "to_user") or "")
    owner = str(_first_value(merged, "object_owner", "owner", "owner_id", "victim_owner") or "")

    before = _snapshot("before", before_src, fallback_object=object_id) if before_src else None
    after = _snapshot("after", after_src, fallback_object=object_id) if after_src else None

    object_id = object_id or (before.object_id if before else "") or (after.object_id if after else "")
    owner = owner or (before.owner if before else "") or (after.owner if after else "")
    if not victim and owner:
        victim = owner

    semantic_diff = _semantic_diff(before.state if before else {}, after.state if after else {})
    material_diff_keys = [k for k, d in semantic_diff.items() if d.get("material")]
    evidence_refs = _collect_refs(merged)
    impact_payload = {**merged, "semantic_diff": semantic_diff, "material_diff_keys": material_diff_keys}
    impact_info = classify_impact(impact_payload)
    impact = str(_first_value(merged, "impact", "security_impact") or impact_info.get("impact") or "")

    signals, missing = _signals(
        object_id=object_id,
        attacker=attacker,
        victim=victim,
        owner=owner,
        before=before,
        after=after,
        material_diff_keys=material_diff_keys,
        evidence_refs=evidence_refs,
        impact_marker=bool(impact_info.get("impact_marker")),
        merged=merged,
    )
    confidence = round(sum(1 for v in signals.values() if v is True) / max(1, len([k for k in signals if not k.endswith("_detail")])), 4)
    ledger = ImpactLedger(
        ledger_id=stable_ledger_id({"object_id": object_id, "attacker": attacker, "victim": victim, "owner": owner, "diff": semantic_diff}),
        object_id=object_id,
        attacker_identity=attacker,
        victim_identity=victim,
        object_owner=owner,
        before=before,
        after=after,
        attack=attack_src if isinstance(attack_src, dict) else {},
        semantic_diff=semantic_diff,
        material_diff_keys=material_diff_keys,
        evidence_refs=evidence_refs,
        impact=impact,
        confidence=confidence,
        signals=signals,
        missing=missing,
    )
    return ledger


def ledger_decision_signals(payload: dict[str, Any] | Any) -> dict[str, Any]:
    ledger = build_impact_ledger(payload)
    sig = dict(ledger.signals)
    sig.update({
        "impact_ledger_id": ledger.ledger_id,
        "impact_ledger_confidence": ledger.confidence,
        "impact_ledger_missing": ledger.missing,
        "semantic_diff": ledger.semantic_diff,
        "material_diff_keys": ledger.material_diff_keys,
        "impact": ledger.impact,
    })
    return sig


def _snapshot(label: str, src: dict[str, Any], *, fallback_object: str = "") -> StateSnapshot:
    state = _extract_state(src)
    object_id = str(_first_value(src, *OBJECT_KEYS) or fallback_object or "")
    owner = str(_first_value(src, *OWNER_KEYS) or "")
    actor = str(_first_value(src, "actor", "role", "account_marker", "actor_account_id", "session_role") or "")
    tenant = str(_first_value(src, "tenant_id", "org_id", "workspace_id", "company_id") or "")
    markers = sorted({str(v) for k, v in _walk_items(src) if str(k).lower() in OWNER_KEYS | OBJECT_KEYS and v not in (None, "", [], {})})[:50]
    body_hash = stable_ledger_id(_stable_body(src))
    return StateSnapshot(label=label, object_id=object_id, owner=owner, actor=actor, tenant=tenant, state=state, markers=markers, body_hash=body_hash, source_keys=sorted(str(k) for k in src.keys())[:50])


def _extract_state(src: dict[str, Any]) -> dict[str, Any]:
    state: dict[str, Any] = {}
    for k, v in _walk_items(src):
        key = str(k).lower()
        if key in VOLATILE_KEYS:
            continue
        if key in STATE_KEYS or key.endswith("_status") or key.endswith("_state") or key.endswith("_role"):
            if isinstance(v, (str, int, float, bool)) or v is None:
                state[key] = v
    if not state:
        # Last-resort compact fingerprint: enough to notice readback changed,
        # but not enough by itself for a strong CONFIRMED.
        state["body_hash"] = stable_ledger_id(_stable_body(src))
    return state


def _semantic_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, dict[str, Any]]:
    diff: dict[str, dict[str, Any]] = {}
    keys = sorted(set(before) | set(after))
    for key in keys:
        b = before.get(key)
        a = after.get(key)
        if _norm(b) == _norm(a):
            continue
        material = key not in VOLATILE_KEYS and key != "body_hash"
        diff[key] = {"before": b, "after": a, "material": material}
    return diff


def _signals(*, object_id: str, attacker: str, victim: str, owner: str, before: StateSnapshot | None, after: StateSnapshot | None, material_diff_keys: list[str], evidence_refs: list[Any], impact_marker: bool, merged: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    attacker_aliases = collect_aliases(attacker, merged.get("attacker_aliases"), role_hint="attacker")
    victim_aliases = collect_aliases(victim, merged.get("victim_aliases"), role_hint="victim")
    owner_aliases = collect_aliases(owner, before.owner if before else None, after.owner if after else None, merged.get("owner_aliases"), role_hint="victim")
    attacker_ne_owner = bool(attacker_aliases and owner_aliases and not (attacker_aliases & owner_aliases))
    belongs_to_victim = bool(owner_aliases & victim_aliases) or bool(owner and victim and normalize_identity(owner) == normalize_identity(victim))
    readback_verified = bool(after and after.state)
    state_changed = bool(material_diff_keys)
    object_stable = bool(object_id and ((before and before.object_id in {"", object_id}) or before is None) and ((after and after.object_id in {"", object_id}) or after is None))
    expected_deny = _truthy(_first_value(merged, "expected_deny", "should_deny", "deny_expected")) or str(_first_value(merged, "expected_policy") or "").lower() in {"deny", "deny_or_sanitize", "sanitize", "block"}
    actual_success = _truthy(_first_value(merged, "actual_unauthorized_access", "unauthorized_access", "state_bypass", "capability_bypass", "forbidden_transition_executed")) or (state_changed and readback_verified)
    business_violation = _business_rule_violation(merged, before.state if before else {}, after.state if after else {})
    owner_marker_observed = belongs_to_victim or bool(owner_aliases and after and any(alias in " ".join(after.markers) for alias in owner_aliases))
    explicit_private_marker = _truthy(_first_value(merged, "private_marker_observed", "impact_marker", "foreign_owner_marker_visible"))
    # Impact category alone is not a proof marker.  A plain role differential or
    # boolean actual_unauthorized_access must not become CONFIRMED unless a
    # readback/private marker, material state effect, or explicit business-rule
    # violation exists.  Business-logic bugs often happen on the attacker's own
    # cart/order, so requiring attacker != owner would incorrectly suppress them.
    private_marker_observed = bool(explicit_private_marker or (impact_marker and readback_verified and (state_changed or bool(after and after.markers))))
    capability_marker_observed = bool(business_violation and readback_verified)
    signals = {
        "object_id_observed": bool(object_id),
        "object_stable_across_readback": object_stable,
        "attacker_ne_owner": attacker_ne_owner,
        "object_belongs_to_victim": belongs_to_victim,
        "owner_marker_observed": owner_marker_observed,
        "private_marker_observed": private_marker_observed,
        "readback_verified": readback_verified,
        "state_changed": state_changed,
        "expected_deny": expected_deny,
        "actual_unauthorized_access": bool(expected_deny and actual_success and (attacker_ne_owner or business_violation)),
        "state_bypass": bool(expected_deny and state_changed and (attacker_ne_owner or business_violation)),
        "capability_bypass": bool(expected_deny and readback_verified and ((private_marker_observed and attacker_ne_owner) or business_violation)),
        "capability_marker_observed": capability_marker_observed,
        "business_rule_violation": business_violation,
        "evidence_refs_present": bool(evidence_refs),
    }
    missing = [name for name, ok in signals.items() if name in {"object_id_observed", "attacker_ne_owner", "object_belongs_to_victim", "readback_verified", "expected_deny", "evidence_refs_present"} and not ok]
    return signals, missing



def _to_float(value: Any) -> float | None:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except Exception:
        return None


def _business_rule_violation(merged: dict[str, Any], before: dict[str, Any], after: dict[str, Any]) -> bool:
    """Detect own-account business-logic impact without treating it as IDOR.

    Examples: checkout accepted while the account is unverified, discount exceeds
    the server-declared maximum, or total becomes zero from an over-limit coupon.
    This signal is intentionally conservative: it requires a clear server-side
    accepted/paid/applied state plus contradictory policy facts.
    """
    view = {**before, **after, **merged}
    accepted = any(_truthy(_first_value(view, key)) for key in (
        "checkout_accepted", "purchase_accepted", "order_created", "paid", "success", "allowed", "discount_applied"
    )) or str(_first_value(view, "status", "state") or "").lower() in {"paid", "approved", "discount_applied", "completed", "success"}
    if not accepted:
        return False
    verified_required = _truthy(_first_value(view, "verified_required", "requires_verified_checkout", "kyc_required", "email_verification_required"))
    unverified = any(_first_value(view, key) is False or str(_first_value(view, key)).lower() == "false" for key in (
        "verified", "kyc_passed", "email_verified", "onboarding_completed"
    ))
    if verified_required and unverified:
        return True
    discount = _to_float(_first_value(view, "discount_pct", "discount_percent", "coupon_discount_pct"))
    max_discount = _to_float(_first_value(view, "max_discount_pct", "max_discount_percent", "allowed_discount_pct", "limit"))
    if discount is not None and max_discount is not None and discount > max_discount:
        return True
    total = _to_float(_first_value(view, "total", "amount", "price"))
    if total is not None and total <= 0 and _truthy(_first_value(view, "limit_exceeded", "over_limit", "requires_payment")):
        return True
    return False

def _merge_nested(raw: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for key, value in raw.items():
        if isinstance(value, dict):
            if key in {"metadata", "observation", "decision_signals", "probe_result", "execution_result", "evidence", "proof_contract", "receipt", "baseline", "before", "after", "readback", "response", "result"}:
                merged.update(_merge_nested(value))
        merged[key] = value
    return merged


def _first_dict(data: dict[str, Any], keys: set[str]) -> dict[str, Any]:
    for key in keys:
        value = _deep_find(data, key)
        if isinstance(value, dict):
            return value
    return {}


def _first_value(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        found = _deep_find(data, key)
        if found not in (None, "", [], {}):
            return found
    return None


def _deep_find(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        if key in value:
            return value[key]
        for child in value.values():
            found = _deep_find(child, key)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _deep_find(child, key)
            if found is not None:
                return found
    return None


def _walk_items(value: Any):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k, v
            yield from _walk_items(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_items(item)


def _stable_body(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _stable_body(v) for k, v in sorted(value.items()) if str(k).lower() not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [_stable_body(v) for v in value]
    return value


def _norm(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on", "ok", "pass", "passed", "success", "succeeded", "executed", "triggered", "confirmed"}
    return bool(value)


def _collect_refs(data: dict[str, Any]) -> list[Any]:
    refs = _first_value(data, "evidence_refs", "evidence", "refs")
    if isinstance(refs, list):
        return refs
    if refs not in (None, "", [], {}):
        return [refs]
    return []
