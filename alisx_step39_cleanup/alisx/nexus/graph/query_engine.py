from __future__ import annotations

from collections import defaultdict
from .graph_schema import GraphEdge, GraphNode


def summarize_risk_paths(nodes: list[GraphNode], edges: list[GraphEdge], limit: int = 40) -> list[dict[str, object]]:
    by_id = {n.node_id: n for n in nodes}
    outgoing: dict[str, list[GraphEdge]] = defaultdict(list)
    incoming: dict[str, list[GraphEdge]] = defaultdict(list)
    for e in edges:
        outgoing[e.source_id].append(e)
        incoming[e.target_id].append(e)
    paths: list[dict[str, object]] = []
    for boundary in [n for n in nodes if n.kind == "TrustBoundary"]:
        touched = incoming.get(boundary.node_id, [])
        for e in touched[:20]:
            src = by_id.get(e.source_id)
            if not src:
                continue
            risk = _risk_for(boundary.label, src)
            paths.append({
                "boundary": boundary.label,
                "source_kind": src.kind,
                "source": src.label,
                "risk": risk,
                "confidence": round((boundary.confidence + src.confidence + e.confidence) / 3, 3),
                "edge": e.relation,
            })
    findings = [n for n in nodes if n.kind == "Finding"]
    for f in findings:
        paths.append({"boundary": "finding/evidence", "source_kind": "Finding", "source": f.label, "risk": f.properties.get("severity") or f.properties.get("verdict") or "proof review", "confidence": f.confidence})
    paths.sort(key=lambda x: (str(x.get("risk")).lower() in {"critical", "high"}, float(x.get("confidence") or 0)), reverse=True)
    return paths[:limit]


def query_examples() -> list[str]:
    return [
        "Asset -> Service -> Endpoint -> Object -> TrustBoundary",
        "Role/Identity -> Session -> Endpoint -> Workflow -> Object",
        "Mutation -> Endpoint -> TrustBoundary -> Finding -> Evidence",
        "Show endpoints touching tenant/workspace/role boundaries with proof_v3 evidence",
    ]


def _risk_for(boundary: str, node: GraphNode) -> str:
    text = f"{boundary} {node.kind} {node.label} {node.properties}".lower()
    if "admin" in text or "role" in text:
        return "role bypass / privilege boundary"
    if "tenant" in text or "workspace" in text or "organization" in text:
        return "cross-tenant or object ownership boundary"
    if "invite" in text:
        return "invite replay or membership transition"
    if "billing" in text:
        return "billing state transition"
    if "upload" in text:
        return "upload processing state confusion"
    if "webhook" in text or "oauth" in text:
        return "external trust binding"
    return "boundary-sensitive surface"
