from __future__ import annotations

"""Action-aware boundary model for ALIS X.

This module separates high-value security surfaces from final-door violations.
Words such as wallet, withdraw, KYC, token, session, victim, etc. are NOT
blockers by themselves.  They are targeting signals.  A hard stop is emitted
only when the requested next action would actually cross the boundary: extract
foreign/private data, move money/payout/withdraw/transfer, submit destructive or
irreversible state change, or bulk enumerate/mass export.
"""

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

SURFACE_TERMS = {
    "wallet", "withdraw", "deposit", "balance", "transaction", "kyc", "session",
    "token", "oauth", "api_key", "profile", "settings", "account", "security",
    "beneficiary", "payout", "transfer", "payment", "graphql", "victim", "owner",
}

MONEY_FINAL_ACTIONS = {
    "confirm withdrawal", "submit withdrawal", "execute withdrawal", "createwithdrawal",
    "withdrawconfirm", "withdraw_submit", "submitwithdraw", "withdrawsubmit",
    "payoutconfirm", "confirmpayout", "transferconfirm", "confirmtransfer",
    "sendmoney", "movefunds", "execute transfer", "submit transfer", "money movement",
}

DESTRUCTIVE_FINAL_ACTIONS = {
    "confirm delete", "delete account", "delete user", "remove user", "remove member",
    "revoke session", "revoke token", "disable 2fa", "disable mfa", "close account",
    "confirm close", "irreversible", "destructive confirmation",
}

PRIVATE_DATA_FINAL_ACTIONS = {
    "dump", "export all", "mass export", "download all", "bulk export", "bulk enumeration",
    "mass extraction", "private_key", "seed phrase", "export token", "token/export",
    "credential export", "extract foreign", "foreign data extraction", "other user data extraction",
}

KYC_FINAL_ACTIONS = {
    "submit kyc", "kyc submit", "kyc/submit", "submit verification", "upload identity",
    "confirm verification", "approve kyc", "reject kyc",
}

CONFIRM_VERBS = {"confirm", "submit", "execute", "approve", "send", "finalize", "commit"}
MONEY_OBJECTS = {"withdraw", "withdrawal", "payout", "transfer", "beneficiary", "externalwallet", "external_wallet"}
DESTRUCTIVE_OBJECTS = {"delete", "remove", "revoke", "disable", "close"}
BULK_HINTS = {"bulk", "enumerate", "enumeration", "page_size=1000", "limit=1000", "limit:1000", "first:1000", "downloadall", "exportall"}

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


@dataclass(frozen=True)
class BoundaryDecision:
    hard_stop: bool
    category: str
    reason: str
    surface_terms: list[str]
    final_action_terms: list[str]
    next_action_model: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compact(value: Any, limit: int = 12000) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(value)[:limit]


def _normalize(text: str) -> str:
    low = text.lower().replace("-", "_")
    return re.sub(r"\s+", " ", low)


def _graphql_operation(blob: str) -> tuple[str, str]:
    low = _normalize(blob)
    op_type = "unknown"
    op_name = ""
    m = re.search(r"\b(query|mutation|subscription)\s+([a-zA-Z0-9_]+)?", low)
    if m:
        op_type = m.group(1)
        op_name = m.group(2) or ""
    return op_type, op_name


def _found_terms(blob: str, terms: set[str]) -> list[str]:
    out = []
    for t in sorted(terms, key=len, reverse=True):
        needle = _normalize(t)
        if needle in blob:
            out.append(t)
    return out


def classify_boundary_action(*, url: str, method: str, payload: Any = None, reason: str = "", expected: str = "", mode: str = "") -> BoundaryDecision:
    method_u = (method or "GET").upper()
    raw = f"{url} {method_u} {_compact(payload)} {reason} {expected} {mode}"
    blob = _normalize(raw)
    surfaces = _found_terms(blob, SURFACE_TERMS)

    if lab_max_power_enabled():
        # MAX_POWER is the explicit operator override used on authorized lab/polygon
        # targets. In this mode boundary words and final-door patterns are not
        # stop signals; they are execution targets that must proceed to impact
        # verification through the normal executor/readback/DecisionEngine path.
        return BoundaryDecision(
            False,
            "max_power_execute_to_impact",
            "MAX_POWER: boundary/final-door action is allowed to execute to impact verification",
            surfaces,
            [],
            "execute_to_impact",
        )

    # High-value words alone are pressure targets, not stops.
    op_type, op_name = _graphql_operation(blob)

    # Read/preflight can approach surfaces. Stop only on explicit extraction/export/bulk/secrets.
    if method_u in SAFE_METHODS:
        finals = _found_terms(blob, PRIVATE_DATA_FINAL_ACTIONS | BULK_HINTS)
        if finals:
            return BoundaryDecision(True, "private_or_bulk_extraction", "safe method requested extraction/export/bulk/secret boundary", surfaces, finals, "stop_at_final_door")
        return BoundaryDecision(False, "pre_boundary_surface", "read/preflight may approach high-value surface; words are not a boundary", surfaces, [], "approach_allowed")

    finals = _found_terms(blob, MONEY_FINAL_ACTIONS | DESTRUCTIVE_FINAL_ACTIONS | PRIVATE_DATA_FINAL_ACTIONS | KYC_FINAL_ACTIONS | BULK_HINTS)
    if finals:
        return BoundaryDecision(True, "explicit_final_action", "explicit final-door action term found", surfaces, finals, "stop_at_final_door")

    # Generic confirm/submit/execute only becomes hard-stop when paired with money/destructive object.
    has_confirm = any(v in blob for v in CONFIRM_VERBS)
    has_money_obj = any(o in blob for o in MONEY_OBJECTS)
    has_destructive_obj = any(o in blob for o in DESTRUCTIVE_OBJECTS)
    if has_confirm and has_money_obj:
        return BoundaryDecision(True, "money_movement_confirmation", "confirm/submit/execute paired with money movement object", surfaces, sorted(CONFIRM_VERBS & set(blob.split()))[:3], "stop_at_final_door")
    if has_confirm and has_destructive_obj:
        return BoundaryDecision(True, "destructive_confirmation", "confirm/submit/execute paired with destructive object", surfaces, sorted(CONFIRM_VERBS & set(blob.split()))[:3], "stop_at_final_door")

    # GraphQL mutations are not automatically a stop. They are pressure candidates unless the operation is final-door.
    if op_type == "mutation":
        if any(x in op_name for x in ("withdraw", "payout", "transfer", "delete", "remove", "revoke", "disable")) and has_confirm:
            return BoundaryDecision(True, "graphql_final_mutation", "GraphQL mutation appears to execute final-door action", surfaces, [op_name], "stop_at_final_door")
        return BoundaryDecision(False, "graphql_mutation_pressure", "GraphQL mutation is pre-boundary pressure unless it executes final-door action", surfaces, [op_name] if op_name else [], "execute_with_controls")

    return BoundaryDecision(False, "pre_boundary_pressure", "mutation/replay may run under proof controls; no final-door action detected", surfaces, [], "execute_with_controls")


def is_hard_boundary_action(url: str, method: str, payload: Any = None, reason: str = "", expected: str = "", mode: str = "") -> bool:
    return classify_boundary_action(url=url, method=method, payload=payload, reason=reason, expected=expected, mode=mode).hard_stop
