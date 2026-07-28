from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import Edge, Endpoint


@dataclass
class Workflow:
    id: str
    source_node_id: str
    endpoint_ids: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def build_workflows(edges: list[Edge], endpoints: list[Endpoint]) -> dict[str, Workflow]:
    by_id = {e.id: e for e in endpoints}
    workflows: dict[str, Workflow] = {}
    for edge in edges:
        if edge.target not in by_id:
            continue
        wf = workflows.setdefault(edge.source, Workflow(id="wf_" + edge.source[:12], source_node_id=edge.source))
        wf.endpoint_ids.append(edge.target)
        wf.reasons.append(edge.reason)
        by_id[edge.target].source_node.setdefault("workflow_id", wf.id)
    return workflows


def annotate_endpoint_dependencies(endpoints: list[Endpoint], edges: list[Edge]) -> None:
    incoming: dict[str, list[Edge]] = {}
    for e in edges:
        incoming.setdefault(e.target, []).append(e)
    for ep in endpoints:
        ep.potential_dependencies = [e.source for e in incoming.get(ep.id, [])]
