from __future__ import annotations

"""Canonical role/capability graph view for ALISX.

This module is intentionally a thin, enriched view over the canonical
``StateCapabilityGraph`` substrate.  It does not execute probes and it does not
make vulnerability decisions.  Its job is to answer: which role can do what,
through which endpoint, and under which observed/preconditioned state.
"""

from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from alisx.model.state_capability_graph import build_state_capability_graph

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
HIGH_VALUE_TOKENS = (
    "wallet",
    "withdraw",
    "transfer",
    "payment",
    "kyc",
    "admin",
    "debug",
    "internal",
    "actuator",
    "export",
    "users",
    "role",
    "session",
    "password",
    "graphql",
)


@dataclass(frozen=True)
class CapabilityEdge:
    role: str
    capability: str
    endpoint: str
    condition: str = "observed"
    high_value: bool = False
    high_risk: bool = False
    source: str = "capability_graph"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "capability": self.capability,
            "endpoint": self.endpoint,
            "condition": self.condition,
            "high_value": self.high_value,
            "high_risk": self.high_risk,
            "source": self.source,
            "metadata": dict(self.metadata),
        }


def build_capability_graph(
    *,
    surface_map: Iterable[dict[str, Any]],
    graphql_operations: Iterable[dict[str, Any]] | None = None,
    requests: Iterable[dict[str, Any]] | None = None,
    identity_profiles: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the canonical role → capability → endpoint graph.

    The returned graph keeps the historical keys (``capabilities``,
    ``endpoint_to_capability``, ``metrics``) and adds explicit role/capability
    edges plus role differentials.  All labels come from the canonical
    StateCapabilityGraph so this module cannot drift into a second taxonomy.
    """

    surface = [dict(x) for x in surface_map if isinstance(x, dict)]
    reqs = [dict(x) for x in (requests or []) if isinstance(x, dict)]
    profiles = [dict(x) for x in (identity_profiles or []) if isinstance(x, dict)]
    graph = build_state_capability_graph(
        surface_map=surface,
        graphql_operations=graphql_operations or [],
        identity_profiles=profiles,
        requests=reqs,
    )

    endpoint_index = _endpoint_index(surface)
    role_conditions = _role_conditions(graph.get("identities", []), profiles)
    role_capabilities = _role_capabilities(graph.get("identities", []), graph.get("capabilities", []))
    edges = _capability_edges(graph.get("capabilities", []), endpoint_index, role_conditions)
    differentials = _role_differentials(role_capabilities)
    endpoint_to_capability = _endpoint_capability_aliases(graph.get("endpoint_to_capability", {}), surface)
    unlabeled_high_value = _high_value_unlabeled(surface, endpoint_to_capability)

    metrics = dict(graph.get("metrics") or {})
    metrics.update({
        "capability_edge_count": len(edges),
        "role_differential_count": len(differentials),
        "high_value_unlabeled_endpoint_count": len(unlabeled_high_value),
    })

    return {
        "capabilities": graph.get("capabilities", []),
        "capability_edges": [edge.to_dict() for edge in edges],
        "role_capabilities": {role: sorted(caps) for role, caps in sorted(role_capabilities.items())},
        "role_differentials": differentials,
        "endpoint_to_capability": endpoint_to_capability,
        "high_value_unlabeled_endpoints": unlabeled_high_value,
        "metrics": metrics,
    }


def _endpoint_capability_aliases(endpoint_to_capability: dict[str, list[str]], surface: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Expose legacy host/path keys while keeping executable URL endpoints.

    The state graph stores endpoints as real URLs so replay/scope layers do not
    receive malformed strings. Older callers and tests also address endpoints as
    `METHOD host/path`; this alias map keeps both views backed by the same
    capability labels instead of creating a second graph model.
    """
    out: dict[str, list[str]] = {str(k): list(v or []) for k, v in (endpoint_to_capability or {}).items()}
    for endpoint in surface:
        method = str(endpoint.get("method") or "GET").upper()
        url = str(endpoint.get("url") or endpoint.get("endpoint") or endpoint.get("path") or "")
        parsed = urlparse(url)
        host = str(endpoint.get("host") or parsed.hostname or "")
        path = str(endpoint.get("path") or parsed.path or url or "/")
        concrete_path = str(parsed.path or path or "/")
        canonical_candidates = [url, f"{method} {url}", url.rstrip("/"), f"{method} {url.rstrip('/')}"]
        labels: list[str] = []
        for key in canonical_candidates:
            if key in out:
                labels = list(out[key])
                break
        if not labels:
            continue
        aliases = {path, concrete_path, f"{method} {path}", f"{method} {concrete_path}"}
        if host:
            aliases.add(f"{method} {host}{path}")
            aliases.add(f"{method} {host}{concrete_path}")
        for alias in aliases:
            bucket = out.setdefault(alias, [])
            for label in labels:
                if label not in bucket:
                    bucket.append(label)
    return out


def _capability_edges(
    capabilities: Iterable[dict[str, Any]],
    endpoint_index: dict[str, dict[str, Any]],
    role_conditions: dict[str, str],
) -> list[CapabilityEdge]:
    edges: list[CapabilityEdge] = []
    seen: set[tuple[str, str, str]] = set()
    for cap in capabilities:
        label = str(cap.get("label") or "")
        if not label:
            continue
        roles = [str(r) for r in cap.get("roles") or ["unknown"] if r]
        endpoints = [str(e) for e in cap.get("endpoints") or [] if e]
        for role in roles or ["unknown"]:
            for endpoint in endpoints or [""]:
                key = (role, label, endpoint)
                if key in seen:
                    continue
                seen.add(key)
                meta = endpoint_index.get(endpoint) or endpoint_index.get(_path_only(endpoint)) or {}
                condition = _condition_for(role, meta, role_conditions)
                high_risk = _is_high_risk_endpoint(meta, endpoint, label)
                edges.append(CapabilityEdge(
                    role=role,
                    capability=label,
                    endpoint=endpoint,
                    condition=condition,
                    high_value=bool(cap.get("high_value") or high_risk),
                    high_risk=high_risk,
                    metadata={
                        "method": meta.get("method"),
                        "path": meta.get("path") or _path_only(endpoint),
                        "risk_class": meta.get("risk_class"),
                        "auth_required": bool(meta.get("auth_required") or meta.get("auth_required_hint")),
                    },
                ))
    return sorted(edges, key=lambda e: (e.role, e.capability, e.endpoint))


def _role_capabilities(identities: Iterable[dict[str, Any]], capabilities: Iterable[dict[str, Any]]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for identity in identities:
        role = str(identity.get("role") or "unknown")
        out.setdefault(role, set()).update(str(c) for c in identity.get("observed_capabilities") or [] if c)
    for cap in capabilities:
        label = str(cap.get("label") or "")
        if not label:
            continue
        for role in cap.get("roles") or []:
            out.setdefault(str(role), set()).add(label)
    return out or {"unknown": set()}


def _role_differentials(role_capabilities: dict[str, set[str]]) -> list[dict[str, Any]]:
    roles = sorted(role_capabilities)
    out: list[dict[str, Any]] = []
    for baseline in roles:
        for compared in roles:
            if baseline == compared:
                continue
            baseline_caps = role_capabilities.get(baseline, set())
            compared_caps = role_capabilities.get(compared, set())
            extra = sorted(compared_caps - baseline_caps)
            missing = sorted(baseline_caps - compared_caps)
            if not extra and not missing:
                continue
            out.append({
                "baseline_role": baseline,
                "compared_role": compared,
                "extra_capabilities": extra,
                "missing_capabilities": missing,
                "high_value_extra_capabilities": [c for c in extra if _high_value_capability(c)],
                "source": "capability_graph",
            })
    return out


def _endpoint_index(surface: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for endpoint in surface:
        method = str(endpoint.get("method") or "GET").upper()
        url = str(endpoint.get("url") or endpoint.get("endpoint") or endpoint.get("path") or "")
        path = str(endpoint.get("path") or urlparse(url).path or url or "/")
        host = str(endpoint.get("host") or urlparse(url).hostname or "")
        keys = {
            path,
            f"{method} {path}",
            f"{method} {host}{path}" if host else f"{method} {path}",
            f"{method} {url}" if url else f"{method} {path}",
        }
        for key in keys:
            index[key] = endpoint
    return index


def _role_conditions(identities: Iterable[dict[str, Any]], profiles: Iterable[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for profile in profiles:
        role = str(profile.get("role") or profile.get("profile") or "")
        if role:
            out[role] = str(profile.get("condition") or profile.get("account_state") or "observed")
    for identity in identities:
        role = str(identity.get("role") or "")
        if role:
            out.setdefault(role, str(identity.get("account_state") or "observed"))
    return out


def _condition_for(role: str, endpoint: dict[str, Any], role_conditions: dict[str, str]) -> str:
    if role_conditions.get(role) and role_conditions[role] != "unknown":
        return role_conditions[role]
    if endpoint.get("auth_required") or endpoint.get("auth_required_hint"):
        return "authenticated"
    return "anonymous_or_observed"


def _high_value_unlabeled(surface: list[dict[str, Any]], endpoint_to_capability: dict[str, Any]) -> list[dict[str, Any]]:
    missing: list[dict[str, Any]] = []
    mapped = {str(k): v for k, v in endpoint_to_capability.items() if v}
    for endpoint in surface:
        method = str(endpoint.get("method") or "GET").upper()
        path = str(endpoint.get("path") or urlparse(str(endpoint.get("url") or "")).path or "")
        if not _is_high_risk_endpoint(endpoint, path, ""):
            continue
        if endpoint.get("capability_candidates") or _endpoint_has_mapping(method, path, mapped):
            continue
        missing.append({"method": method, "path": path, "reason": "high_value_endpoint_without_capability_label"})
    return missing


def _endpoint_has_mapping(method: str, path: str, endpoint_to_capability: dict[str, Any]) -> bool:
    sig = _path_signature(path)
    for key, labels in endpoint_to_capability.items():
        if not labels:
            continue
        if key.upper().startswith(method.upper()) and sig and sig in _path_signature(key):
            return True
    return False


def _path_signature(value: str) -> str:
    raw = _path_only(value)
    parts = []
    for part in raw.strip("/").split("/"):
        if not part or part.startswith("{") or part.isdigit() or "_" in part and any(ch.isdigit() for ch in part):
            continue
        parts.append(part.lower())
    return "/".join(parts)


def _is_high_risk_endpoint(endpoint: dict[str, Any], endpoint_key: str, label: str) -> bool:
    blob = " ".join(str(x) for x in (
        endpoint_key,
        label,
        endpoint.get("path"),
        endpoint.get("risk_class"),
        endpoint.get("families_candidates"),
    )).lower()
    if str(endpoint.get("risk_class") or "") not in {"", "read_only"}:
        return True
    return any(token in blob for token in HIGH_VALUE_TOKENS)


def _high_value_capability(label: str) -> bool:
    return any(token in label.lower() for token in HIGH_VALUE_TOKENS)


def _path_only(endpoint: str) -> str:
    raw = endpoint.split(" ", 1)[-1] if " " in endpoint else endpoint
    parsed = urlparse(raw)
    return parsed.path or raw or "/"
