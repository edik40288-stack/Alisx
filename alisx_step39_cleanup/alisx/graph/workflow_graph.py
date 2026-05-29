from __future__ import annotations

"""Workflow transition view over the canonical State/Capability graph.

This module is the workflow graph façade, not a second graph implementation.  It
normalizes the canonical StateCapabilityGraph transitions into explicit
state/transition/precondition/endpoint/expected_block records used by workflow
engines and tests.
"""

from typing import Any, Iterable

from alisx.model.state_capability_graph import build_state_capability_graph

IMPORTANT_WORKFLOW_CAPABILITIES = {
    "start_withdraw",
    "approve_kyc",
    "access_admin_like_path",
    "export_users",
    "refund_payment",
    "start_refund",
    "mutate_wallet",
}


def build_workflow_graph(
    *,
    surface_map: Iterable[dict[str, Any]],
    identity_profiles: Iterable[dict[str, Any]] | None = None,
    requests: Iterable[dict[str, Any]] | None = None,
    state_capability_graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    graph = dict(state_capability_graph or build_state_capability_graph(
        surface_map=surface_map,
        identity_profiles=identity_profiles or [],
        requests=requests or [],
    ))
    transitions = [_normalize_transition(t) for t in graph.get("workflow_transitions", []) if isinstance(t, dict)]
    missing = [
        {"transition_id": t.get("transition_id"), "capability": t.get("capability"), "endpoint": t.get("endpoint")}
        for t in transitions
        if _is_important_transition(t) and not t.get("preconditions")
    ]
    return {
        "workflow_transitions": transitions,
        "transition_hypotheses": [_normalize_hypothesis(h) for h in graph.get("transition_hypotheses", []) if isinstance(h, dict)],
        "states": _states(transitions),
        "endpoint_preconditions": _endpoint_preconditions(transitions),
        "important_workflow_missing_preconditions": missing,
        "metrics": {
            **dict(graph.get("metrics", {}) or {}),
            "workflow_transition_count": len(transitions),
            "important_workflow_missing_preconditions": len(missing),
        },
    }


def transition_allowed_before_preconditions(transition: dict[str, Any], satisfied: Iterable[str] | None = None) -> bool:
    """Return False when required workflow prerequisites are not satisfied.

    This is a pure model helper.  It does not execute probes and does not make a
    final security decision.
    """
    required = set(transition.get("preconditions") or [])
    have = set(satisfied or [])
    return bool(required <= have)


def _normalize_transition(t: dict[str, Any]) -> dict[str, Any]:
    capability = str(t.get("capability") or t.get("transition") or "")
    preconditions = list(dict.fromkeys(str(x) for x in (t.get("preconditions") or _fallback_preconditions(capability, str(t.get("role") or ""), str(t.get("endpoint") or ""))) if x))
    return {
        **t,
        "state": t.get("source_state") or t.get("state") or "unknown",
        "transition": t.get("transition") or capability,
        "preconditions": preconditions,
        "endpoint": str(t.get("endpoint") or ""),
        "expected_block": t.get("expected_block") or _fallback_expected_block(capability, str(t.get("role") or ""), preconditions),
        "condition": t.get("condition") or _fallback_condition(str(t.get("role") or ""), preconditions),
    }


def _normalize_hypothesis(h: dict[str, Any]) -> dict[str, Any]:
    capability = str(h.get("capability") or h.get("transition") or "")
    preconditions = list(dict.fromkeys(str(x) for x in (h.get("preconditions") or _fallback_preconditions(capability, str(h.get("role") or ""), str(h.get("endpoint") or ""))) if x))
    return {
        **h,
        "transition": h.get("transition") or capability,
        "preconditions": preconditions,
        "expected_block": h.get("expected_block") or _fallback_expected_block(capability, str(h.get("role") or ""), preconditions),
    }


def _states(transitions: list[dict[str, Any]]) -> list[str]:
    states = set()
    for t in transitions:
        if t.get("source_state"):
            states.add(str(t["source_state"]))
        if t.get("target_state"):
            states.add(str(t["target_state"]))
    return sorted(states)


def _endpoint_preconditions(transitions: list[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for t in transitions:
        endpoint = str(t.get("endpoint") or "")
        if not endpoint:
            continue
        current = out.setdefault(endpoint, [])
        for req in t.get("preconditions") or []:
            if req not in current:
                current.append(str(req))
    return out


def _is_important_transition(t: dict[str, Any]) -> bool:
    hay = f"{t.get('capability','')} {t.get('transition','')} {t.get('endpoint','')}".lower()
    return str(t.get("capability") or t.get("transition")) in IMPORTANT_WORKFLOW_CAPABILITIES or any(
        x in hay for x in ("withdraw", "refund", "admin", "kyc", "wallet", "payment", "transfer")
    )


def _fallback_preconditions(capability: str, role: str, endpoint: str) -> list[str]:
    hay = f"{capability} {role} {endpoint}".lower()
    reqs: list[str] = []
    if any(x in hay for x in ("withdraw", "payout", "transfer")):
        reqs.extend(["authenticated", "kyc_passed", "wallet_enabled"])
    if any(x in hay for x in ("refund", "chargeback")):
        reqs.extend(["authenticated", "paid_state"])
    if any(x in hay for x in ("admin", "approve_kyc", "export_users", "internal")):
        reqs.extend(["authenticated", "admin_role"])
    if any(x in hay for x in ("wallet", "profile", "session")):
        reqs.append("authenticated")
    return list(dict.fromkeys(reqs or ["observed_workflow_state"]))


def _fallback_expected_block(capability: str, role: str, preconditions: list[str]) -> str:
    if "admin_role" in preconditions and role not in {"admin", "administrator", "super_admin"}:
        return "block_non_admin"
    if "kyc_passed" in preconditions:
        return "block_until_kyc_passed"
    if "paid_state" in preconditions:
        return "block_until_paid_state"
    if "authenticated" in preconditions and role in {"anonymous", "guest"}:
        return "block_until_authenticated"
    return "deny_or_challenge"


def _fallback_condition(role: str, preconditions: list[str]) -> str:
    if "admin_role" in preconditions:
        return "admin_authorized" if role in {"admin", "administrator", "super_admin"} else "non_admin_forbidden"
    if "kyc_passed" in preconditions:
        return "authenticated_kyc_passed"
    if "paid_state" in preconditions:
        return "paid_state"
    if "authenticated" in preconditions:
        return "authenticated"
    return "observed"
