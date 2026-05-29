from __future__ import annotations

"""State / Capability / Workflow Graph for ALISX.

This model is the canonical state/capability-centric substrate used by the
unified pipeline.  It consumes modeled artifacts (surface map, entity warehouse,
GraphQL operations, identity profiles and captured requests) and emits observed
roles, states, capabilities, ownership links and transition hypotheses.  It does
not execute requests and it is not a decision source.
"""

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
HIGH_VALUE_HINTS = (
    "wallet", "withdraw", "transaction", "kyc", "admin", "debug", "graphql",
    "password", "session", "affiliate", "users", "export", "settings",
)
STATE_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("anonymous", ("login", "signup", "oauth", "idpresponse")),
    ("authenticated", ("authorization", "bearer", "cookie", "dashboard", "logout")),
    ("session_active", ("session", "validate", "csrf", "device", "refresh")),
    ("profile_active", ("profile", "settings", "account", "userinfo")),
    ("kyc_pending_or_visible", ("kyc", "verification", "identity", "document", "pending")),
    ("wallet_visible", ("wallet", "balance", "asset", "white-list", "whitelist")),
    ("withdraw_visible", ("withdraw", "beneficiary", "payout", "withdrawal")),
    ("transaction_history_visible", ("transaction", "history", "order", "ledger")),
    ("affiliate_visible", ("affiliate", "referral", "commission")),
    ("admin_like_surface", ("admin", "debug", "internal", "actuator", "export")),
)


@dataclass(frozen=True)
class IdentityNode:
    role: str
    profile: str | None = None
    account_state: str = "observed"
    kyc_state: str = "unknown"
    wallet_state: str = "unknown"
    session_state: str = "unknown"
    observed_capabilities: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _clean(self)


@dataclass(frozen=True)
class CapabilityNode:
    capability_id: str
    label: str
    roles: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    high_value: bool = False
    state_changing: bool = False
    source: str = "surface_map"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _clean(self)


@dataclass(frozen=True)
class WorkflowTransition:
    transition_id: str
    source_state: str
    target_state: str
    role: str
    capability: str
    endpoint: str
    hypothesis: str
    preconditions: list[str] = field(default_factory=list)
    expected_block: str = "deny_or_challenge"
    condition: str = "observed"
    priority: int = 50

    def to_dict(self) -> dict[str, Any]:
        row = _clean(self)
        # Alias consumed by workflow-specific callers.  Keep capability-level
        # naming in the canonical state graph while exposing the requested
        # transition key without creating a second workflow model.
        row.setdefault("transition", self.capability)
        return row


@dataclass(frozen=True)
class OwnershipEdge:
    edge_id: str
    role: str
    entity_value: str
    entity_type: str
    relation: str
    safe_to_force: bool
    sensitive_class: str = "generic_object"

    def to_dict(self) -> dict[str, Any]:
        return _clean(self)


@dataclass(frozen=True)
class StateCapabilityGraph:
    graph_id: str
    generated_at: float
    identities: list[IdentityNode]
    account_states: dict[str, str]
    kyc_states: dict[str, str]
    wallet_states: dict[str, str]
    session_states: dict[str, str]
    capabilities: list[CapabilityNode]
    workflow_transitions: list[WorkflowTransition]
    endpoint_to_capability: dict[str, list[str]]
    ownership_edges: list[OwnershipEdge]
    transition_hypotheses: list[dict[str, Any]]
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _clean(self)


def build_state_capability_graph(
    *,
    surface_map: Iterable[dict[str, Any]] | None = None,
    entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
    graphql_operations: Iterable[dict[str, Any]] | None = None,
    identity_profiles: Iterable[dict[str, Any]] | None = None,
    requests: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    builder = StateCapabilityGraphBuilder()
    return builder.build(
        surface_map=surface_map or [],
        entity_warehouse=entity_warehouse or [],
        graphql_operations=graphql_operations or [],
        identity_profiles=identity_profiles or [],
        requests=requests or [],
    ).to_dict()


class StateCapabilityGraphBuilder:
    def build(
        self,
        *,
        surface_map: Iterable[dict[str, Any]],
        entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any],
        graphql_operations: Iterable[dict[str, Any]],
        identity_profiles: Iterable[dict[str, Any]],
        requests: Iterable[dict[str, Any]],
    ) -> StateCapabilityGraph:
        surface = [dict(x) for x in surface_map if isinstance(x, dict)]
        gql_ops = [dict(x) for x in graphql_operations if isinstance(x, dict)]
        reqs = [dict(x) for x in requests if isinstance(x, dict)]
        entities = _entities_list(entity_warehouse)
        roles = _roles(identity_profiles, reqs, entities)
        endpoint_role = _endpoint_roles(reqs)

        capabilities = self._capabilities(surface, gql_ops, endpoint_role)
        endpoint_to_capability: dict[str, list[str]] = {}
        for cap in capabilities:
            for endpoint in cap.endpoints:
                endpoint_to_capability.setdefault(endpoint, [])
                if cap.label not in endpoint_to_capability[endpoint]:
                    endpoint_to_capability[endpoint].append(cap.label)

        observed_by_role = {role: sorted({cap.label for cap in capabilities if role in cap.roles}) for role in roles}
        role_blobs = {role: _role_blob(role, reqs) for role in roles}
        account_states = {role: _account_state(role_blobs.get(role, ""), observed_by_role.get(role, [])) for role in roles}
        kyc_states = {role: _state_from_blob(role_blobs.get(role, ""), "kyc") for role in roles}
        wallet_states = {role: _state_from_blob(role_blobs.get(role, ""), "wallet") for role in roles}
        session_states = {role: _state_from_blob(role_blobs.get(role, ""), "session") for role in roles}
        identities = [IdentityNode(
            role=role,
            profile=_profile_for(role, identity_profiles),
            account_state=account_states[role],
            kyc_state=kyc_states[role],
            wallet_state=wallet_states[role],
            session_state=session_states[role],
            observed_capabilities=observed_by_role.get(role, []),
        ) for role in sorted(roles)]

        ownership_edges = self._ownership_edges(entities)
        transitions = self._workflow_transitions(capabilities, roles, account_states, kyc_states, wallet_states, session_states)
        hypotheses = [_transition_hypothesis(t) for t in transitions]
        high_value_count = sum(1 for c in capabilities if c.high_value)
        metrics = {
            "identity_count": len(identities),
            "capability_count": len(capabilities),
            "high_value_capability_count": high_value_count,
            "workflow_transition_count": len(transitions),
            "ownership_edge_count": len(ownership_edges),
            "roles_with_capabilities": sum(1 for i in identities if i.observed_capabilities),
            "endpoint_capability_mapped_count": len(endpoint_to_capability),
        }
        graph_id = _stable_id({"roles": sorted(roles), "capabilities": [c.label for c in capabilities], "transitions": [t.transition_id for t in transitions]}, "scg")
        return StateCapabilityGraph(
            graph_id=graph_id,
            generated_at=time.time(),
            identities=identities,
            account_states=account_states,
            kyc_states=kyc_states,
            wallet_states=wallet_states,
            session_states=session_states,
            capabilities=capabilities,
            workflow_transitions=transitions,
            endpoint_to_capability=endpoint_to_capability,
            ownership_edges=ownership_edges,
            transition_hypotheses=hypotheses,
            metrics=metrics,
        )

    def _capabilities(self, surface: list[dict[str, Any]], gql_ops: list[dict[str, Any]], endpoint_role: dict[str, set[str]]) -> list[CapabilityNode]:
        by_label: dict[str, dict[str, Any]] = {}
        for endpoint in surface:
            method = str(endpoint.get("method") or "GET").upper()
            url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
            path = str(endpoint.get("path") or urlparse(url).path or "/")
            labels = set(endpoint.get("capability_candidates") or [])
            labels.add(_capability_for_endpoint(method, path, bool(endpoint.get("graphql_endpoint"))))
            if endpoint.get("admin_debug_source_map_candidate"):
                labels.add("access_admin_like_path")
            if endpoint.get("graphql_endpoint"):
                labels.add("access_graphql_wallet" if "wallet" in _blob(endpoint).lower() else "access_graphql_operation")
            if _is_high_value(path, labels):
                labels.update(_high_value_labels(method, path))
            roles = sorted(endpoint_role.get(url) or endpoint_role.get(_endpoint_key(method, url)) or {"unknown"})
            for label in labels:
                row = by_label.setdefault(label, {"roles": set(), "endpoints": set(), "state_changing": False, "high_value": False, "metadata": {}})
                row["roles"].update(roles)
                row["endpoints"].add(_endpoint_key(method, url or path))
                row["state_changing"] = bool(row["state_changing"] or method not in READ_METHODS)
                row["high_value"] = bool(row["high_value"] or _is_high_value(path, {label}) or endpoint.get("risk_class") not in {"read_only", None})
        for op in gql_ops:
            label = _graphql_capability(op)
            endpoint = _endpoint_key("POST", str(op.get("endpoint") or "/graphql"))
            roles = {str(op.get("role") or "unknown")}
            row = by_label.setdefault(label, {"roles": set(), "endpoints": set(), "state_changing": False, "high_value": False, "metadata": {}})
            row["roles"].update(roles)
            row["endpoints"].add(endpoint)
            row["state_changing"] = bool(row["state_changing"] or str(op.get("kind", "query")).lower() == "mutation" or op.get("state_changing"))
            row["high_value"] = bool(row["high_value"] or any(x in label for x in ("wallet", "withdraw", "kyc", "admin", "users")))
            row["metadata"].setdefault("graphql_operations", []).append(op.get("operationName") or op.get("operation_id"))
        return [CapabilityNode(
            capability_id=_stable_id(label, "cap"),
            label=label,
            roles=sorted(r for r in row["roles"] if r),
            endpoints=sorted(row["endpoints"]),
            high_value=bool(row["high_value"]),
            state_changing=bool(row["state_changing"]),
            source="state_capability_graph",
            metadata=dict(row.get("metadata") or {}),
        ) for label, row in sorted(by_label.items())]

    def _ownership_edges(self, entities: list[dict[str, Any]]) -> list[OwnershipEdge]:
        edges: list[OwnershipEdge] = []
        for entity in entities:
            value = str(entity.get("value") or "")
            etype = str(entity.get("type") or "object_id")
            role = str(entity.get("owner") or entity.get("owner_role") or "unknown")
            if not value:
                continue
            relation = "owns_entity" if role in {"attacker", "victim"} else "observed_entity"
            if etype in {"tenant_id", "org_id"}:
                relation = "member_of_tenant"
            edges.append(OwnershipEdge(
                edge_id=_stable_id({"role": role, "value": value, "type": etype}, "own"),
                role=role,
                entity_value=value,
                entity_type=etype,
                relation=relation,
                safe_to_force=bool(entity.get("safe_to_force", False)),
                sensitive_class=str(entity.get("sensitive_class") or "generic_object"),
            ))
        return edges

    def _workflow_transitions(
        self,
        capabilities: list[CapabilityNode],
        roles: set[str],
        account_states: dict[str, str],
        kyc_states: dict[str, str],
        wallet_states: dict[str, str],
        session_states: dict[str, str],
    ) -> list[WorkflowTransition]:
        out: list[WorkflowTransition] = []
        for cap in capabilities:
            target_state = _target_state_for_capability(cap.label)
            if not target_state:
                continue
            for role in cap.roles or sorted(roles):
                source = _source_state(role, cap.label, account_states, kyc_states, wallet_states, session_states)
                endpoint = cap.endpoints[0] if cap.endpoints else ""
                priority = 90 if cap.high_value else 55
                preconditions = _workflow_preconditions(cap.label, role, endpoint, source)
                out.append(WorkflowTransition(
                    transition_id=_stable_id({"role": role, "cap": cap.label, "endpoint": endpoint}, "tr"),
                    source_state=source,
                    target_state=target_state,
                    role=role,
                    capability=cap.label,
                    endpoint=endpoint,
                    hypothesis=f"Role {role} may transition from {source} to {target_state} via capability {cap.label}; requires safety-gated verification before any decision.",
                    preconditions=preconditions,
                    expected_block=_expected_block_for(cap.label, role, preconditions),
                    condition=_condition_for_transition(cap.label, role, preconditions),
                    priority=priority,
                ))
        return sorted(out, key=lambda t: (t.priority, t.capability), reverse=True)


def _entities_list(entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(entity_warehouse, dict):
        return [dict(x) for x in entity_warehouse.get("entities", []) if isinstance(x, dict)]
    return [dict(x) for x in entity_warehouse if isinstance(x, dict)]


def _roles(identity_profiles: Iterable[dict[str, Any]], requests: list[dict[str, Any]], entities: list[dict[str, Any]]) -> set[str]:
    roles = {str(x.get("role") or x.get("profile") or "") for x in identity_profiles if isinstance(x, dict)}
    roles |= {str(x.get("role") or x.get("owner_role") or "") for x in requests}
    roles |= {str(x.get("owner") or x.get("owner_role") or "") for x in entities}
    roles = {r for r in roles if r}
    return roles or {"unknown"}


def _endpoint_roles(requests: list[dict[str, Any]]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for req in requests:
        role = str(req.get("role") or req.get("owner_role") or "unknown")
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or req.get("endpoint") or "")
        if not url:
            continue
        out.setdefault(url, set()).add(role)
        out.setdefault(_endpoint_key(method, url), set()).add(role)
    return out


def _profile_for(role: str, profiles: Iterable[dict[str, Any]]) -> str | None:
    for item in profiles:
        if not isinstance(item, dict):
            continue
        if str(item.get("role") or item.get("profile")) == role:
            return str(item.get("profile") or role)
    return role


def _role_blob(role: str, requests: list[dict[str, Any]]) -> str:
    return " ".join(_blob(req) for req in requests if str(req.get("role") or req.get("owner_role") or "unknown") == role).lower()[:50000]


def _blob(item: Any) -> str:
    try:
        return json.dumps(item, ensure_ascii=False, default=str)
    except Exception:
        return str(item)


def _account_state(blob: str, caps: list[str]) -> str:
    if any(c in caps for c in ("view_settings", "view_wallet", "validate_session")) or "account" in blob:
        return "account_observed"
    if "login" in blob or "oauth" in blob:
        return "auth_observed"
    return "unknown"


def _state_from_blob(blob: str, family: str) -> str:
    if family == "kyc":
        if "approved" in blob or "verified" in blob:
            return "verified_or_visible"
        if "kyc" in blob or "identity" in blob or "verification" in blob:
            return "pending_or_visible"
    if family == "wallet":
        if "withdraw" in blob:
            return "withdraw_visible"
        if "wallet" in blob or "balance" in blob:
            return "wallet_visible"
    if family == "session":
        if "session" in blob or "csrf" in blob or "authorization" in blob or "cookie" in blob:
            return "active"
    return "unknown"


def _capability_for_endpoint(method: str, path: str, graphql: bool) -> str:
    low = path.lower()
    if graphql:
        return "access_graphql_wallet" if "wallet" in low else "access_graphql_operation"
    if "settings" in low or "profile" in low or "account" in low:
        return "view_settings" if method in READ_METHODS else "update_settings"
    if "wallet" in low or "balance" in low:
        return "view_wallet" if method in READ_METHODS else "mutate_wallet"
    if "withdraw" in low or "payout" in low:
        return "start_withdraw"
    if "affiliate" in low or "referral" in low:
        return "view_affiliate"
    if "session" in low or "validate" in low or "csrf" in low:
        return "validate_session"
    if "admin" in low or "debug" in low or "internal" in low:
        return "access_admin_like_path"
    if "kyc" in low or "identity" in low or "verification" in low:
        return "approve_kyc" if method not in READ_METHODS else "view_kyc"
    if "export" in low and "user" in low:
        return "export_users"
    noun = [part for part in path.strip("/").split("/") if part and not part.isdigit()]
    suffix = re.sub(r"[^a-zA-Z0-9_]+", "_", noun[-1] if noun else "root").strip("_").lower() or "root"
    return ("view_" if method in READ_METHODS else "mutate_") + suffix


def _high_value_labels(method: str, path: str) -> set[str]:
    low = path.lower()
    labels: set[str] = set()
    if "wallet" in low:
        labels.add("view_wallet" if method in READ_METHODS else "mutate_wallet")
    if "withdraw" in low:
        labels.add("start_withdraw")
    if "affiliate" in low:
        labels.add("view_affiliate")
    if "session" in low or "validate" in low:
        labels.add("validate_session")
    if "admin" in low or "debug" in low:
        labels.add("access_admin_like_path")
    if "kyc" in low or "identity" in low:
        labels.add("approve_kyc" if method not in READ_METHODS else "view_kyc")
    if "export" in low and "user" in low:
        labels.add("export_users")
    return labels


def _graphql_capability(op: dict[str, Any]) -> str:
    name = str(op.get("operationName") or op.get("operation_name") or op.get("operation_id") or "operation")
    low = name.lower() + " " + str(op.get("query") or "").lower()
    if "wallet" in low:
        return "access_graphql_wallet"
    if "withdraw" in low:
        return "start_withdraw"
    if "kyc" in low or "identity" in low:
        return "approve_kyc" if str(op.get("kind", "query")).lower() == "mutation" else "view_kyc"
    if "admin" in low or "users" in low or "export" in low:
        return "export_users" if "export" in low else "access_admin_like_path"
    return "access_graphql_operation"


def _is_high_value(path: str, labels: Iterable[str]) -> bool:
    low = path.lower() + " " + " ".join(labels).lower()
    return any(x in low for x in HIGH_VALUE_HINTS)


def _endpoint_key(method: str, url: str) -> str:
    # Keep endpoints executable. Older builds collapsed URLs into strings like
    # "GET 127.0.0.1/wallet", which later ScopeGate treated as a malformed URL
    # and blocked even in MAX_POWER mode. The method is already stored separately
    # on requests/probes; the endpoint value must remain a real URL.
    raw = str(url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme and parsed.netloc:
        return raw.rstrip("/") if parsed.path in {"", "/"} else raw
    try:
        from alisx.core.env_policy import env_target_url
        base = env_target_url().rstrip("/")
    except Exception:
        base = ""
    if raw.startswith("/") and base:
        return base + raw
    if raw and "://" not in raw and base:
        return base + "/" + raw.lstrip("/")
    return raw or "/"


def _workflow_preconditions(label: str, role: str, endpoint: str, source_state: str) -> list[str]:
    hay = f"{label} {role} {endpoint} {source_state}".lower()
    reqs: list[str] = []
    if any(x in hay for x in ("withdraw", "payout", "transfer", "trade", "order")):
        reqs.extend(["authenticated", "kyc_passed", "wallet_enabled"])
    if any(x in hay for x in ("refund", "chargeback")):
        reqs.extend(["authenticated", "paid_state"])
    if any(x in hay for x in ("admin", "approve_kyc", "export_users", "internal")):
        reqs.extend(["authenticated", "admin_role"])
    if any(x in hay for x in ("kyc", "identity", "verification")) and "admin_role" not in reqs:
        reqs.append("authenticated")
    if any(x in hay for x in ("wallet", "profile", "settings", "session")):
        reqs.append("authenticated")
    if not reqs and role not in {"anonymous", "unknown", "guest"}:
        reqs.append("authenticated")
    out: list[str] = []
    for req in reqs or ["observed_workflow_state"]:
        if req not in out:
            out.append(req)
    return out


def _expected_block_for(label: str, role: str, preconditions: list[str]) -> str:
    hay = f"{label} {role} {' '.join(preconditions)}".lower()
    if "admin_role" in preconditions and role not in {"admin", "administrator", "super_admin"}:
        return "block_non_admin"
    if "kyc_passed" in preconditions:
        return "block_until_kyc_passed"
    if "paid_state" in preconditions:
        return "block_until_paid_state"
    if "authenticated" in preconditions and role in {"anonymous", "guest"}:
        return "block_until_authenticated"
    if "withdraw" in hay:
        return "block_until_kyc_passed"
    return "deny_or_challenge"


def _condition_for_transition(label: str, role: str, preconditions: list[str]) -> str:
    if role in {"anonymous", "guest"}:
        return "anonymous"
    if "admin_role" in preconditions:
        return "admin_authorized" if role in {"admin", "administrator", "super_admin"} else "non_admin_forbidden"
    if "kyc_passed" in preconditions:
        return "authenticated_kyc_passed"
    if "authenticated" in preconditions:
        return "authenticated"
    return "observed"


def _target_state_for_capability(label: str) -> str | None:
    if label in {"validate_session"}:
        return "session_active"
    if label in {"view_settings", "update_settings"}:
        return "profile_active"
    if label in {"view_wallet", "access_graphql_wallet", "mutate_wallet"}:
        return "wallet_visible"
    if label == "start_withdraw":
        return "withdraw_started"
    if label in {"approve_kyc", "view_kyc"}:
        return "kyc_visible"
    if label == "view_affiliate":
        return "affiliate_visible"
    if label in {"access_admin_like_path", "export_users"}:
        return "admin_like_access"
    if label == "access_graphql_operation":
        return "graphql_access"
    return "capability_observed" if label else None


def _source_state(role: str, label: str, account: dict[str, str], kyc: dict[str, str], wallet: dict[str, str], session: dict[str, str]) -> str:
    if label in {"view_wallet", "start_withdraw", "access_graphql_wallet", "mutate_wallet"}:
        return wallet.get(role) or account.get(role) or "unknown"
    if label in {"approve_kyc", "view_kyc"}:
        return kyc.get(role) or account.get(role) or "unknown"
    if label == "validate_session":
        return session.get(role) or "unknown"
    return account.get(role) or "unknown"


def _transition_hypothesis(t: WorkflowTransition) -> dict[str, Any]:
    return {
        "hypothesis_id": _stable_id(t.transition_id, "hyp"),
        "role": t.role,
        "capability": t.capability,
        "transition": t.capability,
        "source_state": t.source_state,
        "target_state": t.target_state,
        "endpoint": t.endpoint,
        "preconditions": list(t.preconditions),
        "expected_block": t.expected_block,
        "condition": t.condition,
        "priority": t.priority,
        "verification_required": "safety_gate_then_unified_executor_then_replay_validation",
    }


def _stable_id(value: Any, prefix: str) -> str:
    data = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return f"{prefix}_{hashlib.sha256(data.encode()).hexdigest()[:16]}"


def _clean(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _clean(getattr(obj, k)) for k in obj.__dataclass_fields__}
    if isinstance(obj, list):
        return [_clean(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _clean(v) for k, v in obj.items()}
    return obj
