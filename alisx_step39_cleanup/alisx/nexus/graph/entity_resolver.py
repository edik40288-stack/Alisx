from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from alisx.core.models import RequestEnvelope
from .graph_schema import GraphEdge, GraphNode, asset_label, endpoint_template, make_edge, make_node, service_label

_OBJECT_RE = re.compile(r"\b(?:workspace|organization|org|tenant|account|user|member|invite|role|project|file|upload|billing|payment|webhook|token|session|admin)\b", re.I)
_ID_RE = re.compile(r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Z0-9]{12,}|[0-9]{5,})\b", re.I)


def resolve_capture_entities(envs: list[RequestEnvelope]) -> tuple[dict[str, GraphNode], dict[str, GraphEdge]]:
    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    for env in envs:
        asset = make_node("Asset", asset_label(env.url), {"source": "capture"}, 0.8)
        service = make_node("Service", service_label(env.url), {"asset": asset.label, "scheme": urlparse(env.url).scheme or "unknown"}, 0.85)
        endpoint = make_node("Endpoint", f"{env.method.upper()} {endpoint_template(env.url)}", {"method": env.method.upper(), "template": endpoint_template(env.url), "sample_url": env.url, "status": env.status}, 0.85)
        identity = make_node("Identity", str(getattr(env.role, "value", env.role)), {"role": str(getattr(env.role, "value", env.role))}, 0.75)
        session = make_node("Session", f"{identity.label}:{_session_hint(env.headers)}", {"role": identity.label, "has_auth": _has_auth(env.headers)}, 0.55)
        for n in [asset, service, endpoint, identity, session]:
            nodes[n.node_id] = n
        for e in [
            make_edge(asset.node_id, "owns_service", service.node_id, {"source": "capture"}, 0.85),
            make_edge(service.node_id, "exposes_endpoint", endpoint.node_id, {"source": env.source}, 0.85),
            make_edge(identity.node_id, "uses_session", session.node_id, {"source": env.source}, 0.65),
            make_edge(session.node_id, "calls_endpoint", endpoint.node_id, {"request_id": env.stable_id, "status": env.status}, 0.8),
        ]:
            edges[e.edge_id] = e
        for param in _parameters(env):
            pnode = make_node("Parameter", param, {"endpoint": endpoint.label}, 0.7)
            nodes[pnode.node_id] = pnode
            edge = make_edge(endpoint.node_id, "accepts_parameter", pnode.node_id, {"request_id": env.stable_id}, 0.7)
            edges[edge.edge_id] = edge
        for obj in _objects(env):
            onode = make_node("Object", obj, {"endpoint": endpoint.label}, 0.6)
            nodes[onode.node_id] = onode
            edge = make_edge(endpoint.node_id, "touches_object", onode.node_id, {"request_id": env.stable_id}, 0.65)
            edges[edge.edge_id] = edge
    return nodes, edges


def _has_auth(headers: dict[str, str]) -> bool:
    keys = {str(k).lower() for k in (headers or {})}
    return any(k in keys for k in ["authorization", "cookie", "x-api-key", "x-auth-token"])


def _session_hint(headers: dict[str, str]) -> str:
    if _has_auth(headers):
        return "authenticated"
    return "anonymous_or_unknown"


def _parameters(env: RequestEnvelope) -> list[str]:
    out: list[str] = []
    parsed = urlparse(env.url)
    out.extend(k for k, _ in parse_qsl(parsed.query, keep_blank_values=True))
    if isinstance(env.body, dict):
        out.extend(str(k) for k in env.body.keys())
    return sorted(set(x[:80] for x in out if x))[:80]


def _objects(env: RequestEnvelope) -> list[str]:
    text = " ".join([str(env.url), str(env.body or ""), str(env.response_body or "")])[:20000]
    names = [m.group(0).lower() for m in _OBJECT_RE.finditer(text)]
    ids = [m.group(0) for m in _ID_RE.finditer(text)]
    out = names[:30] + [f"id:{x}" for x in ids[:20]]
    return sorted(set(out))[:60]


def resolve_report_entities(reports: dict[str, Any]) -> tuple[dict[str, GraphNode], dict[str, GraphEdge]]:
    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    for action in (reports.get("workflow") or {}).get("actions") or []:
        if not isinstance(action, dict):
            continue
        endpoint = make_node("Endpoint", f"{str(action.get('method','GET')).upper()} {endpoint_template(action.get('endpoint') or '')}", {"source": "workflow"}, 0.8)
        workflow = make_node("Workflow", str(action.get("action_type") or "unknown_action"), {"state_before": action.get("state_before"), "state_after": action.get("state_after")}, 0.75)
        role = make_node("Role", str(action.get("role") or "unknown"), {"source": "workflow"}, 0.8)
        nodes.update({endpoint.node_id: endpoint, workflow.node_id: workflow, role.node_id: role})
        for e in [
            make_edge(workflow.node_id, "uses_endpoint", endpoint.node_id, {"request_id": action.get("request_id")}, 0.75),
            make_edge(role.node_id, "can_attempt_workflow", workflow.node_id, {"status": action.get("status")}, 0.7),
        ]:
            edges[e.edge_id] = e
        for ref in action.get("object_refs") or []:
            obj = make_node("Object", str(ref), {"source": "workflow"}, 0.65)
            nodes[obj.node_id] = obj
            edge = make_edge(workflow.node_id, "acts_on_object", obj.node_id, {"request_id": action.get("request_id")}, 0.65)
            edges[edge.edge_id] = edge

    for obj in (reports.get("object_tracker") or {}).get("objects") or []:
        if not isinstance(obj, dict):
            continue
        object_key = f"{obj.get('object_type') or 'object'}:{obj.get('object_id') or ''}"
        if object_key.endswith(":"):
            continue
        onode = make_node("Object", object_key, {"source": "object_tracker", "owner_actor_id": obj.get("owner_actor_id"), "owner_role": obj.get("owner_role"), "tenant_id": obj.get("tenant_id"), "workspace_id": obj.get("workspace_id"), "visibility": obj.get("visibility"), "lifecycle_state": obj.get("lifecycle_state")}, float(obj.get("confidence") or 0.65))
        nodes[onode.node_id] = onode
        if obj.get("owner_actor_id") or obj.get("owner_role"):
            owner = make_node("Identity", str(obj.get("owner_actor_id") or obj.get("owner_role") or "unknown"), {"source": "object_tracker", "role": obj.get("owner_role")}, 0.72)
            nodes[owner.node_id] = owner
            edges[make_edge(owner.node_id, "owns_object", onode.node_id, {"source": "object_tracker", "tenant_id": obj.get("tenant_id"), "workspace_id": obj.get("workspace_id")}, 0.75).edge_id] = make_edge(owner.node_id, "owns_object", onode.node_id, {"source": "object_tracker", "tenant_id": obj.get("tenant_id"), "workspace_id": obj.get("workspace_id")}, 0.75)
        for endpoint_label in obj.get("endpoints") or []:
            endpoint = make_node("Endpoint", str(endpoint_label), {"source": "object_tracker"}, 0.68)
            nodes[endpoint.node_id] = endpoint
            edges[make_edge(endpoint.node_id, "touches_object", onode.node_id, {"source": "object_tracker"}, 0.7).edge_id] = make_edge(endpoint.node_id, "touches_object", onode.node_id, {"source": "object_tracker"}, 0.7)
    for row in (reports.get("object_tracker") or {}).get("visibility_matrix") or []:
        if not isinstance(row, dict) or not row.get("risk_hint"):
            continue
        obj = make_node("Object", str(row.get("object_key")), {"source": "object_tracker_visibility", "visibility": row.get("visibility"), "roles_seen": row.get("roles_seen")}, float(row.get("confidence") or 0.65))
        boundary = make_node("TrustBoundary", f"object_visibility:{row.get('risk_hint')}", {"source": "object_tracker", "roles_seen": row.get("roles_seen")}, 0.7)
        nodes.update({obj.node_id: obj, boundary.node_id: boundary})
        edges[make_edge(obj.node_id, "has_visibility_risk", boundary.node_id, {"risk_hint": row.get("risk_hint")}, 0.72).edge_id] = make_edge(obj.node_id, "has_visibility_risk", boundary.node_id, {"risk_hint": row.get("risk_hint")}, 0.72)

    for m in (reports.get("mutation") or {}).get("candidates") or []:
        if not isinstance(m, dict):
            continue
        target = m.get("target") if isinstance(m.get("target"), dict) else {}
        mutation = make_node("Mutation", str(m.get("mutation_id") or m.get("family") or "mutation"), {"family": m.get("family"), "reason": m.get("mutation_reason"), "safety_profile": m.get("safety_profile")}, 0.75)
        endpoint = make_node("Endpoint", f"{str(target.get('method','GET')).upper()} {endpoint_template(target.get('endpoint') or '')}", {"source": "mutation"}, 0.75)
        nodes.update({mutation.node_id: mutation, endpoint.node_id: endpoint})
        edge = make_edge(mutation.node_id, "tests_endpoint", endpoint.node_id, {"reason": m.get("mutation_reason")}, 0.75)
        edges[edge.edge_id] = edge
    for c in (reports.get("proof") or {}).get("contracts") or []:
        if not isinstance(c, dict):
            continue
        finding = make_node("Finding", str(c.get("contract_id") or c.get("observed_behavior") or "finding"), {"verdict": c.get("verdict"), "confidence": c.get("confidence"), "severity": c.get("severity_hint")}, 0.8)
        evidence = make_node("Evidence", str(c.get("contract_id") or "evidence"), {"has_baseline": bool(c.get("baseline")), "has_mutation": bool(c.get("mutation")), "has_replay": bool(c.get("replay_proof"))}, 0.8)
        nodes.update({finding.node_id: finding, evidence.node_id: evidence})
        edges[make_edge(finding.node_id, "supported_by", evidence.node_id, {"source": "proof_v3"}, 0.85).edge_id] = make_edge(finding.node_id, "supported_by", evidence.node_id, {"source": "proof_v3"}, 0.85)
    for sig in _browser_runtime_signals(reports.get("browser_runtime") or {}):
        if not isinstance(sig, dict):
            continue
        runtime = make_node("Evidence", str(sig.get("signal_id") or sig.get("description") or "browser_runtime_signal"), {"source": "browser_runtime", "family": sig.get("family"), "severity": sig.get("severity_hint"), "confidence": sig.get("confidence")}, 0.65)
        nodes[runtime.node_id] = runtime
        endpoint_value = sig.get("related_endpoint") or (sig.get("evidence") or {}).get("url") or (sig.get("evidence") or {}).get("href") or (sig.get("evidence") or {}).get("scope")
        if endpoint_value:
            endpoint = make_node("Endpoint", f"BROWSER {endpoint_template(endpoint_value)}", {"source": "browser_runtime", "sample_url": endpoint_value, "family": sig.get("family")}, 0.62)
            nodes[endpoint.node_id] = endpoint
            edges[make_edge(runtime.node_id, "observes_frontend_endpoint", endpoint.node_id, {"family": sig.get("family")}, 0.65).edge_id] = make_edge(runtime.node_id, "observes_frontend_endpoint", endpoint.node_id, {"family": sig.get("family")}, 0.65)
        if sig.get("family") in {"postmessage_trust_edge", "service_worker_scope", "frontend_auth_check", "client_role_storage"}:
            boundary = make_node("TrustBoundary", f"browser_runtime:{sig.get('family')}", {"source": "browser_runtime"}, 0.55)
            nodes[boundary.node_id] = boundary
            edges[make_edge(runtime.node_id, "suggests_boundary", boundary.node_id, {"family": sig.get("family")}, 0.6).edge_id] = make_edge(runtime.node_id, "suggests_boundary", boundary.node_id, {"family": sig.get("family")}, 0.6)

    graphql = reports.get("graphql_engine") or {}
    for op in graphql.get("operations", []) or []:
        if not isinstance(op, dict):
            continue
        endpoint_node = make_node("Endpoint", f"POST {endpoint_template(op.get('endpoint') or '/graphql')}", {"source": "graphql_engine", "operation": op.get("name"), "kind": op.get("kind")}, 0.78)
        operation_node = make_node("GraphQLOperation", str(op.get("operation_id") or op.get("name") or "anonymous"), {"source": "graphql_engine", "name": op.get("name"), "kind": op.get("kind"), "risk": op.get("risk")}, 0.78)
        role_node = make_node("Role", str(op.get("role") or "unknown"), {"source": "graphql_engine"}, 0.72)
        nodes.update({endpoint_node.node_id: endpoint_node, operation_node.node_id: operation_node, role_node.node_id: role_node})
        for e in [
            make_edge(endpoint_node.node_id, "exposes_graphql_operation", operation_node.node_id, {"source": "graphql_engine"}, 0.78),
            make_edge(role_node.node_id, "can_call_graphql_operation", operation_node.node_id, {"status": op.get("status")}, 0.72),
        ]:
            edges[e.edge_id] = e
        for field in op.get("fields") or []:
            fnode = make_node("GraphQLField", str(field), {"source": "graphql_engine", "operation_id": op.get("operation_id")}, 0.68)
            nodes[fnode.node_id] = fnode
            edges[make_edge(operation_node.node_id, "selects_field", fnode.node_id, {"source": "graphql_engine"}, 0.68).edge_id] = make_edge(operation_node.node_id, "selects_field", fnode.node_id, {"source": "graphql_engine"}, 0.68)
        for obj_ref in op.get("object_refs") or []:
            onode = make_node("Object", f"graphql:{obj_ref}", {"source": "graphql_engine", "operation_id": op.get("operation_id")}, 0.65)
            nodes[onode.node_id] = onode
            edges[make_edge(operation_node.node_id, "references_object", onode.node_id, {"source": "graphql_engine"}, 0.65).edge_id] = make_edge(operation_node.node_id, "references_object", onode.node_id, {"source": "graphql_engine"}, 0.65)
    for finding in graphql.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        finding_node = make_node("Finding", str(finding.get("finding_type") or "graphql_finding"), {"source": "graphql_engine", "signal_type": finding.get("signal_type"), "confidence": finding.get("confidence")}, 0.7)
        boundary_node = make_node("TrustBoundary", f"graphql:{finding.get('finding_type') or 'authorization_review'}", {"source": "graphql_engine"}, 0.66)
        nodes.update({finding_node.node_id: finding_node, boundary_node.node_id: boundary_node})
        edges[make_edge(finding_node.node_id, "suggests_boundary", boundary_node.node_id, {"source": "graphql_engine"}, 0.68).edge_id] = make_edge(finding_node.node_id, "suggests_boundary", boundary_node.node_id, {"source": "graphql_engine"}, 0.68)


    websocket_engine = reports.get("websocket_engine") or {}
    for schema in websocket_engine.get("message_schemas", []) or []:
        if not isinstance(schema, dict):
            continue
        endpoint_node = make_node("Endpoint", f"WEBSOCKET {endpoint_template(schema.get('endpoint') or '')}", {"source": "websocket_engine", "message_type": schema.get("message_type"), "direction": schema.get("direction")}, 0.76)
        message_node = make_node("WebSocketMessage", str(schema.get("schema_id") or schema.get("message_type") or "ws_message"), {"source": "websocket_engine", "message_type": schema.get("message_type"), "state_hint": schema.get("state_hint"), "server_push": schema.get("server_push")}, 0.74)
        role_node = make_node("Role", str(schema.get("role") or "unknown"), {"source": "websocket_engine"}, 0.68)
        nodes.update({endpoint_node.node_id: endpoint_node, message_node.node_id: message_node, role_node.node_id: role_node})
        for e in [
            make_edge(endpoint_node.node_id, "exposes_websocket_message", message_node.node_id, {"source": "websocket_engine"}, 0.76),
            make_edge(role_node.node_id, "observes_websocket_message", message_node.node_id, {"source": "websocket_engine"}, 0.68),
        ]:
            edges[e.edge_id] = e
        for ref in schema.get("object_refs") or []:
            onode = make_node("Object", f"websocket:{ref}", {"source": "websocket_engine", "schema_id": schema.get("schema_id")}, 0.64)
            nodes[onode.node_id] = onode
            edges[make_edge(message_node.node_id, "references_object", onode.node_id, {"source": "websocket_engine"}, 0.66).edge_id] = make_edge(message_node.node_id, "references_object", onode.node_id, {"source": "websocket_engine"}, 0.66)
    for finding in websocket_engine.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        finding_node = make_node("Finding", str(finding.get("finding_type") or "websocket_finding"), {"source": "websocket_engine", "signal_type": finding.get("signal_type"), "confidence": finding.get("confidence")}, 0.7)
        boundary_node = make_node("TrustBoundary", f"websocket:{finding.get('finding_type') or 'authorization_review'}", {"source": "websocket_engine"}, 0.66)
        nodes.update({finding_node.node_id: finding_node, boundary_node.node_id: boundary_node})
        edges[make_edge(finding_node.node_id, "suggests_boundary", boundary_node.node_id, {"source": "websocket_engine"}, 0.68).edge_id] = make_edge(finding_node.node_id, "suggests_boundary", boundary_node.node_id, {"source": "websocket_engine"}, 0.68)


    for asset in (reports.get("recon") or {}).get("assets") or []:
        if not isinstance(asset, dict):
            continue
        host = str(asset.get("host") or "").strip()
        endpoint_value = str(asset.get("endpoint") or "/")
        if not host:
            continue
        asset_node = make_node("Asset", host, {"source": "recon", "kind": asset.get("kind"), "cloud": asset.get("cloud"), "cdn": asset.get("cdn"), "asn": asset.get("asn")}, float(asset.get("confidence") or 0.6))
        service_node = make_node("Service", f"{host}:{asset.get('service') or 'web'}", {"source": "recon", "technology": asset.get("technology"), "auth_required": asset.get("auth_required")}, float(asset.get("confidence") or 0.6))
        endpoint_node = make_node("Endpoint", f"{str(asset.get('method') or 'GET').upper()} {endpoint_template(endpoint_value)}", {"source": "recon", "host": host, "service": asset.get("service"), "technology": asset.get("technology"), "tags": asset.get("tags") or [], "sample_endpoint": endpoint_value}, float(asset.get("confidence") or 0.6))
        nodes.update({asset_node.node_id: asset_node, service_node.node_id: service_node, endpoint_node.node_id: endpoint_node})
        for e in [
            make_edge(asset_node.node_id, "owns_service", service_node.node_id, {"source": "recon"}, float(asset.get("confidence") or 0.6)),
            make_edge(service_node.node_id, "exposes_endpoint", endpoint_node.node_id, {"source": "recon", "auth_required": asset.get("auth_required")}, float(asset.get("confidence") or 0.6)),
        ]:
            edges[e.edge_id] = e
        tags = set(asset.get("tags") or [])
        if tags.intersection({"admin", "billing", "invite", "oauth", "graphql", "upload", "export", "members", "roles", "internal", "webhook", "api_version", "mobile_api"}):
            boundary = make_node("TrustBoundary", f"surface:{','.join(sorted(tags))[:80]}", {"source": "recon", "host": host}, 0.55)
            nodes[boundary.node_id] = boundary
            edges[make_edge(endpoint_node.node_id, "touches_boundary", boundary.node_id, {"source": "recon", "tags": sorted(tags)}, 0.55).edge_id] = make_edge(endpoint_node.node_id, "touches_boundary", boundary.node_id, {"source": "recon", "tags": sorted(tags)}, 0.55)
    return nodes, edges


def _browser_runtime_signals(report: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key in ["hidden_endpoints", "websocket_workflows", "postmessage_trust_edges", "storage_diffs", "dom_xss_signals", "csp_findings", "frontend_routes", "frontend_auth_checks", "service_worker_signals", "source_map_signals"]:
        out.extend([x for x in (report.get(key) or []) if isinstance(x, dict)])
    return out
