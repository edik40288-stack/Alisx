from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from .boundary_detector import detect_boundaries
from .entity_resolver import resolve_capture_entities, resolve_report_entities
from .graph_schema import ThreatGraphResult
from .graph_store import GraphStore
from .query_engine import query_examples, summarize_risk_paths
from .relation_builder import build_inferred_relations


def run_threat_graph(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 500) -> ThreatGraphResult:
    """Build the canonical ALISX threat graph.

    The graph layer links assets, services, endpoints, parameters, objects,
    identities, roles, sessions, trust boundaries, workflows, mutations,
    findings and evidence. It does not execute tests; it is the shared model that
    later layers should query instead of re-creating ad-hoc graph logic.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    reports = _load_reports(reports_dir)

    nodes, edges = resolve_capture_entities(envs)
    rnodes, redges = resolve_report_entities(reports)
    nodes.update(rnodes); edges.update(redges)
    bnodes, bedges = detect_boundaries(nodes, edges)
    nodes.update(bnodes); edges.update(bedges)
    edges.update(build_inferred_relations(nodes, edges))

    node_list = sorted(nodes.values(), key=lambda n: (n.kind, n.label))[: max(top, 1) * 4]
    edge_list = sorted(edges.values(), key=lambda e: (e.relation, e.source_id, e.target_id))[: max(top, 1) * 8]
    storage = GraphStore(reports_dir / "THREAT_GRAPH.sqlite").write(node_list, edge_list)
    result = ThreatGraphResult(
        generated_at=time.time(),
        layer="threat_graph",
        node_count=len(node_list),
        edge_count=len(edge_list),
        nodes=node_list,
        edges=edge_list,
        boundary_count=len([n for n in node_list if n.kind == "TrustBoundary"]),
        risk_paths=summarize_risk_paths(node_list, edge_list, limit=min(top, 80)),
        query_examples=query_examples(),
        storage=storage,
        next_best_actions=_next_best_actions(node_list, edge_list),
    )
    _write(result, reports_dir)
    return result


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    mapping = {
        "workflow": "WORKFLOW_STATE_MACHINE.json",
        "object_tracker": "OBJECT_TRACKER.json",
        "mutation": "MUTATION_ENGINE.json",
        "differential": "DIFFERENTIAL_ENGINE.json",
        "proof": "PROOF_CORE_V3.json",
        "browser_runtime": "BROWSER_RUNTIME.json",
        "graphql_engine": "GRAPHQL_ENGINE.json",
        "websocket_engine": "WEBSOCKET_ENGINE.json",
        "recon": "RECON_SURFACE.json",
        "state_graph": "STATE_GRAPH_ENGINE.json",
        "capability": "CAPABILITY_GRAPH.json",
    }
    out: dict[str, Any] = {}
    for key, name in mapping.items():
        path = reports_dir / name
        if path.exists():
            try:
                out[key] = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                out[key] = {}
        else:
            out[key] = {}
    return out


def _next_best_actions(nodes, edges) -> list[str]:
    actions = [
        "Use THREAT_GRAPH.json/SQLite as the only cross-layer graph model; do not recreate asset-service-endpoint-object relations in new modules.",
        "Feed Browser Runtime hidden endpoints, frontend routes and service-worker scopes into prioritization and proof planning.",
    ]
    if not any(n.kind == "TrustBoundary" for n in nodes):
        actions.append("Capture workflows touching tenant/workspace/role/invite/billing/upload terms to populate trust boundaries.")
    if not any(n.kind == "Finding" for n in nodes):
        actions.append("Run Differential, Mutation and Proof Core before relying on graph risk paths for final proof decisions.")
    if not any(n.kind == "Mutation" for n in nodes):
        actions.append("Run Mutation Engine so graph paths include Mutation -> Endpoint -> TrustBoundary edges.")
    return actions[:8]


def _write(result: ThreatGraphResult, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "THREAT_GRAPH.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "THREAT_GRAPH.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Threat Graph",
        "",
        "Canonical graph layer linking asset → service → endpoint → object → role/session → trust boundary → mutation/finding/evidence.",
        "",
        f"- nodes: **{data.get('node_count', 0)}**",
        f"- edges: **{data.get('edge_count', 0)}**",
        f"- trust boundaries: **{data.get('boundary_count', 0)}**",
        f"- sqlite: `{(data.get('storage') or {}).get('path', '-')}`",
        "",
        "## Top risk paths",
    ]
    for p in (data.get("risk_paths") or [])[:40]:
        lines.append(f"- `{p.get('boundary')}` ← {p.get('source_kind')} `{p.get('source')}` :: {p.get('risk')} confidence={p.get('confidence')}")
    lines += ["", "## Query examples"]
    for q in data.get("query_examples") or []:
        lines.append(f"- {q}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
