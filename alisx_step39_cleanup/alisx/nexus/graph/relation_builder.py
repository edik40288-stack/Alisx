from __future__ import annotations

from .graph_schema import GraphEdge, GraphNode, make_edge


def build_inferred_relations(nodes: dict[str, GraphNode], edges: dict[str, GraphEdge]) -> dict[str, GraphEdge]:
    out: dict[str, GraphEdge] = {}
    endpoints = [n for n in nodes.values() if n.kind == "Endpoint"]
    objects = [n for n in nodes.values() if n.kind == "Object"]
    roles = [n for n in nodes.values() if n.kind in {"Role", "Identity"}]
    findings = [n for n in nodes.values() if n.kind == "Finding"]
    mutations = [n for n in nodes.values() if n.kind == "Mutation"]

    for ep in endpoints:
        ep_text = f"{ep.label} {ep.properties}".lower()
        for obj in objects:
            base = obj.label.lower().replace("id:", "")
            if base and base in ep_text:
                e = make_edge(ep.node_id, "likely_handles_object", obj.node_id, {"reason": "label overlap"}, 0.5)
                out[e.edge_id] = e
        for role in roles:
            if role.label.lower() in ep_text or role.label.lower() in str(ep.properties).lower():
                e = make_edge(role.node_id, "has_context_on_endpoint", ep.node_id, {"reason": "role observed in endpoint context"}, 0.55)
                out[e.edge_id] = e
    for mut in mutations:
        reason = str(mut.properties.get("reason") or "").lower()
        for role in roles:
            if "role" in reason or role.label.lower() in reason:
                e = make_edge(mut.node_id, "tests_role_boundary", role.node_id, {"reason": mut.properties.get("reason")}, 0.6)
                out[e.edge_id] = e
    for finding in findings:
        text = f"{finding.label} {finding.properties}".lower()
        for ep in endpoints:
            if ep.properties.get("template") and str(ep.properties.get("template")).lower() in text:
                e = make_edge(finding.node_id, "affects_endpoint", ep.node_id, {"reason": "template overlap"}, 0.55)
                out[e.edge_id] = e
    return out
