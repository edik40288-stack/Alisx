from __future__ import annotations

from .graph_schema import GraphEdge, GraphNode, make_edge, make_node

_BOUNDARY_TERMS = {
    "tenant": "tenant isolation",
    "workspace": "workspace isolation",
    "organization": "organization boundary",
    "org": "organization boundary",
    "member": "membership boundary",
    "invite": "invite boundary",
    "role": "role boundary",
    "admin": "admin boundary",
    "billing": "billing boundary",
    "upload": "upload processing boundary",
    "webhook": "integration trust boundary",
    "oauth": "oauth/account linking boundary",
}


def detect_boundaries(nodes: dict[str, GraphNode], edges: dict[str, GraphEdge]) -> tuple[dict[str, GraphNode], dict[str, GraphEdge]]:
    new_nodes: dict[str, GraphNode] = {}
    new_edges: dict[str, GraphEdge] = {}
    for node in list(nodes.values()):
        text = f"{node.kind} {node.label} {node.properties}".lower()
        for term, label in _BOUNDARY_TERMS.items():
            if term in text:
                boundary = make_node("TrustBoundary", label, {"matched_term": term}, 0.7)
                new_nodes[boundary.node_id] = boundary
                new_edges[make_edge(node.node_id, "crosses_or_touches_boundary", boundary.node_id, {"matched_term": term}, 0.65).edge_id] = make_edge(node.node_id, "crosses_or_touches_boundary", boundary.node_id, {"matched_term": term}, 0.65)
    return new_nodes, new_edges
