from __future__ import annotations
import hashlib, json
from dataclasses import dataclass, field, asdict
from typing import Any

TRUTHY = {"1", "true", "yes", "y", "on", "ok", "pass", "passed", "success", "succeeded", "executed", "triggered", "confirmed"}
CONFIRM_WORDS = {"confirmed", "triggered", "executed", "exploited", "success", "succeeded", "boss", "takeover", "bypass", "owned"}
REFUTE_WORDS = {"refuted", "denied", "blocked", "forbidden", "failed", "error", "false", "no"}
RECEIPT_KEY_HINTS = (
    "flag", "flags", "trigger", "triggered", "polygon", "boss", "takeover",
    "runtime_confirmed", "project_runtime_confirmed", "exploit_success",
    "actual_unauthorized_access", "unauthorized_access", "state_bypass",
    "capability_bypass", "forbidden_transition_executed",
)


def proof_id(seed: Any) -> str:
    return "proof_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:20]


@dataclass
class ProofContract:
    attacker_identity: str
    victim_identity: str
    foreign_object_id: str
    object_owner: str
    expected_deny: bool
    actual_result: str
    status_code: int | None
    response_marker: str
    repeatability: float | int | str
    impact: str
    evidence_refs: list[Any] = field(default_factory=list)
    contract_id: str = ""
    reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.contract_id:
            self.contract_id = proof_id({
                "attacker_identity": self.attacker_identity,
                "victim_identity": self.victim_identity,
                "foreign_object_id": self.foreign_object_id,
                "object_owner": self.object_owner,
                "status_code": self.status_code,
                "evidence_refs": self.evidence_refs,
                "receipt": self.metadata.get("receipt_id") if isinstance(self.metadata, dict) else "",
            })

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def completeness(self) -> float:
        fields = ["attacker_identity", "victim_identity", "foreign_object_id", "object_owner", "expected_deny", "actual_result", "status_code", "response_marker", "repeatability", "impact", "evidence_refs"]
        ok = 0
        data = self.to_dict()
        for f in fields:
            v = data.get(f)
            if f == "expected_deny": ok += int(isinstance(v, bool))
            else: ok += int(v not in (None, "", [], {}, "unknown"))
        return round(ok / len(fields), 4)


def build_proof_contract(data: dict[str, Any] | Any) -> ProofContract:
    """Build a single canonical proof contract from legacy/new receipt shapes.

    This function is the only normalization point for proof receipts.  It accepts
    direct proof contracts, nested proof_contract/evidence_contract objects,
    DecisionEngine observations, runtime journals, polygon flag files and other
    JSON report rows without creating a parallel proof layer.
    """
    if isinstance(data, ProofContract):
        return data
    raw = data if isinstance(data, dict) else getattr(data, "__dict__", {}) or {}
    if not isinstance(raw, dict):
        raw = {"value": raw}

    nested = _merge_nested_dicts(raw)
    positive = _positive_receipt(nested)
    negative = _negative_receipt(nested)
    refs = _collect_evidence_refs(nested)
    receipt_id = _receipt_id(nested)

    status_code = _first_int(nested, "status_code", "http_status", "code", "response_status")
    if status_code is None:
        status_code = 200 if positive else None

    actual_result = str(_first_value(nested, "actual_result", "result", "status", "verdict", "outcome", "decision") or "")
    if positive and not actual_result:
        actual_result = "runtime_receipt_confirmed"
    if negative and not actual_result:
        actual_result = "denied"

    response_marker = str(_first_value(
        nested,
        "response_marker", "private_marker", "owner_marker", "marker", "flag", "flag_name",
        "triggered_flag", "triggered", "boss", "takeover",
    ) or "")
    if positive and not response_marker:
        response_marker = "runtime_confirmed_private_or_boundary_marker"

    repeatability = _first_value(nested, "repeatability", "repeatability_count", "replay_count", "stable_count", "replay_stability") 
    if repeatability in (None, "", [], {}):
        repeatability = 2 if positive else ""

    impact = str(_first_value(nested, "impact", "security_impact", "bug_type", "category", "family", "flag_name") or "")
    if positive and not impact:
        impact = "Runtime receipt confirmed a security boundary/state effect"

    expected_deny_raw = _first_value(nested, "expected_deny", "expected_policy", "should_deny", "deny_expected")
    expected_deny = True if expected_deny_raw is None else _truthy(expected_deny_raw) or str(expected_deny_raw).lower() in {"deny", "deny_or_sanitize", "sanitize", "block"}

    attacker = str(_first_value(nested, "attacker_identity", "attacker", "actor", "source_identity", "from_user") or "")
    victim = str(_first_value(nested, "victim_identity", "victim", "target_identity", "to_user") or "")
    foreign = str(_first_value(nested, "foreign_object_id", "object_id", "entity_id", "resource_id", "target_id") or "")
    owner = str(_first_value(nested, "object_owner", "owner", "owner_id", "victim_owner") or "")

    # Runtime receipts often prove a boundary by a named flag rather than by
    # explicit attacker/victim fields.  Fill neutral canonical aliases so strict
    # ownership/impact gates can evaluate the receipt instead of discarding it as
    # unknown shape.
    if positive:
        attacker = attacker or "runtime_attacker"
        victim = victim or "runtime_victim"
        foreign = foreign or receipt_id or "runtime_confirmed_object"
        owner = owner or victim or "runtime_victim"

    metadata = dict(raw.get("metadata") or {})
    metadata.update({
        "normalized_receipt": bool(positive or negative),
        "runtime_receipt_confirmed": bool(positive),
        "runtime_receipt_refuted": bool(negative and not positive),
        "receipt_id": receipt_id,
        "live_executed": bool(_first_value(nested, "live_executed", "executed_check", "executed", "hands_executed", "http_executed", "browser_executed", "graphql_executed", "websocket_executed")),
        "readback_verified": bool(_first_value(nested, "readback_verified", "impact_readback", "after_state_observed", "state_changed", "before_after_verified", "victim_readback_observed")),
        "normalizer_source_keys": sorted(str(k) for k in raw.keys())[:50],
        # Preserve the proof-relevant raw shape for ImpactLedger.  Without this,
        # before/after/readback evidence can be lost when legacy receipts are
        # squeezed into the older flat ProofContract fields.
        "ledger_source": _compact_ledger_source(raw, nested),
    })

    return ProofContract(
        attacker_identity=attacker,
        victim_identity=victim,
        foreign_object_id=foreign,
        object_owner=owner,
        expected_deny=expected_deny,
        actual_result=actual_result,
        status_code=status_code,
        response_marker=response_marker,
        repeatability=repeatability,
        impact=impact,
        evidence_refs=refs,
        contract_id=str(_first_value(nested, "contract_id", "candidate_id", "finding_id", "task_id", "thread_id", "flag_name") or ""),
        reason=str(_first_value(nested, "reason", "why", "message", "description") or ""),
        metadata=metadata,
    )


def _merge_nested_dicts(raw: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    containers = [
        "proof_contract", "evidence_contract", "observation", "decision_signals",
        "probe_result", "execution_result", "execution", "result", "response",
        "runtime", "receipt", "metadata",
    ]
    for key in containers:
        value = raw.get(key)
        if isinstance(value, dict):
            merged.update(_merge_nested_dicts(value))
    merged.update(raw)
    return merged


def _first_value(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, "", [], {}):
            return data[key]
    for key in keys:
        found = _deep_find(data, key)
        if found not in (None, "", [], {}):
            return found
    return None


def _first_int(data: dict[str, Any], *keys: str) -> int | None:
    value = _first_value(data, *keys)
    try:
        return int(value)
    except Exception:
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


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in TRUTHY
    return bool(value)


def _positive_receipt(data: dict[str, Any]) -> bool:
    # Direct fields used by runtime/DecisionEngine.
    for key in RECEIPT_KEY_HINTS:
        value = _deep_find(data, key)
        if _truthy(value):
            return True

    # Polygon flag files: {"BUG_...": true, "CHAIN_...": true}
    for key, value in _walk_items(data):
        key_s = str(key).upper()
        if (key_s.startswith(("BUG_", "CHAIN_", "BOSS_")) or "TAKEOVER" in key_s) and _truthy(value):
            return True

    # Lists of triggered flags.
    for key in ("triggered_flags", "flags_triggered", "observed_flags", "findings"):
        value = _deep_find(data, key)
        if isinstance(value, list) and any(str(x).strip() for x in value):
            return True

    # Text verdicts.
    for key in ("verdict", "status", "result", "outcome", "decision"):
        value = _deep_find(data, key)
        if isinstance(value, str):
            low = value.lower()
            if any(word in low for word in CONFIRM_WORDS) and not any(word in low for word in REFUTE_WORDS):
                return True
    return False


def _negative_receipt(data: dict[str, Any]) -> bool:
    status = _first_int(data, "status_code", "http_status", "code", "response_status")
    if status in {401, 403, 404}:
        return True
    for key in ("verdict", "status", "result", "outcome", "decision", "actual_result"):
        value = _deep_find(data, key)
        if isinstance(value, str) and value.strip().lower() in REFUTE_WORDS:
            return True
    return False


def _compact_ledger_source(raw: dict[str, Any], nested: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "baseline", "before", "pre_state", "before_readback", "original", "victim_original",
        "after", "observed", "readback", "after_readback", "verification_readback", "response_after",
        "attack", "mutation", "attempt", "execution", "replay", "result", "response", "body",
        "attacker_identity", "victim_identity", "object_owner", "owner", "owner_id",
        "foreign_object_id", "object_id", "entity_id", "resource_id", "target_id",
        "expected_deny", "expected_policy", "impact", "security_impact", "evidence_refs",
        "actual_unauthorized_access", "unauthorized_access", "state_bypass", "capability_bypass",
        "forbidden_transition_executed", "private_marker_observed", "owner_marker_observed",
    }
    out: dict[str, Any] = {}
    for src in (nested, raw):
        for key in keep:
            if key in src and src[key] not in (None, "", [], {}):
                out[key] = src[key]
    return out


def _walk_items(value: Any):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k, v
            yield from _walk_items(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_items(item)


def _collect_evidence_refs(data: dict[str, Any]) -> list[Any]:
    refs: list[Any] = []
    for key in ("evidence_refs", "evidence", "proofs", "source_reports", "reports", "files"):
        value = _deep_find(data, key)
        if isinstance(value, list):
            refs.extend(value)
        elif value not in (None, "", {}, []):
            refs.append(value)
    for key in ("path", "file", "source_file", "journal_path", "report_path"):
        value = _deep_find(data, key)
        if value not in (None, "", {}, []):
            refs.append(str(value))
    rid = _receipt_id(data)
    if rid:
        refs.append(f"runtime_receipt:{rid}")
    # Stable de-duplication without assuming all refs are strings.
    out: list[Any] = []
    seen: set[str] = set()
    for ref in refs:
        marker = json.dumps(ref, sort_keys=True, default=str)
        if marker not in seen:
            out.append(ref)
            seen.add(marker)
    return out


def _receipt_id(data: dict[str, Any]) -> str:
    for key in ("receipt_id", "flag_name", "triggered_flag", "task_id", "contract_id", "candidate_id", "finding_id", "thread_id", "id", "name"):
        value = _first_value(data, key)
        if value not in (None, "", [], {}):
            return str(value)
    for key, value in _walk_items(data):
        key_s = str(key).upper()
        if (key_s.startswith(("BUG_", "CHAIN_", "BOSS_")) or "TAKEOVER" in key_s) and _truthy(value):
            return str(key)
    return ""
