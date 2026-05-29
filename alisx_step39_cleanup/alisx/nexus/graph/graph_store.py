from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .graph_schema import GraphEdge, GraphNode


class GraphStore:
    """Small SQLite store for the canonical threat graph.

    This is intentionally simple. It gives ALISX a durable graph-shaped source of
    truth now, while keeping a future Neo4j/ArangoDB migration clean.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, nodes: list[GraphNode], edges: list[GraphEdge]) -> dict[str, object]:
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS nodes (node_id TEXT PRIMARY KEY, kind TEXT, label TEXT, properties TEXT, confidence REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS edges (edge_id TEXT PRIMARY KEY, source_id TEXT, target_id TEXT, relation TEXT, properties TEXT, confidence REAL)")
            db.execute("DELETE FROM nodes")
            db.execute("DELETE FROM edges")
            db.executemany(
                "INSERT OR REPLACE INTO nodes VALUES (?, ?, ?, ?, ?)",
                [(n.node_id, n.kind, n.label, json.dumps(n.properties, ensure_ascii=False, default=str), n.confidence) for n in nodes],
            )
            db.executemany(
                "INSERT OR REPLACE INTO edges VALUES (?, ?, ?, ?, ?, ?)",
                [(e.edge_id, e.source_id, e.target_id, e.relation, json.dumps(e.properties, ensure_ascii=False, default=str), e.confidence) for e in edges],
            )
        return {"type": "sqlite", "path": str(self.path), "nodes": len(nodes), "edges": len(edges)}
