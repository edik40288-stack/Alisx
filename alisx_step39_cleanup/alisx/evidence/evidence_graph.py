from __future__ import annotations
import json, hashlib
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

STAGES = ["capture", "envelope", "replay", "execution", "proof", "decision"]

def _id(seed: Any, prefix: str) -> str:
    return prefix + "_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:16]

@dataclass
class EvidenceGraph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[dict[str, str]] = field(default_factory=list)

    def add_node(self, stage: str, ref: str, payload: dict[str, Any] | None = None) -> str:
        node_id = ref or _id({"stage": stage, "payload": payload or {}}, stage)
        self.nodes[node_id] = {"id": node_id, "stage": stage, "payload": payload or {}}
        return node_id

    def link(self, src: str, dst: str, kind: str = "derived_from") -> None:
        if src and dst:
            edge = {"from": src, "to": dst, "kind": kind}
            if edge not in self.edges: self.edges.append(edge)

    def add_proof_path(self, *, capture: str, envelope: str, replay: str, execution: str, proof: str, decision: str) -> None:
        ids = [self.add_node(s, r) for s, r in zip(STAGES, [capture, envelope, replay, execution, proof, decision])]
        for a, b in zip(ids, ids[1:]): self.link(a, b)

    def proof_path_complete(self) -> float:
        stage_refs = {s: {nid for nid, n in self.nodes.items() if n.get("stage") == s} for s in STAGES}
        if not all(stage_refs.values()): return 0.0
        adjacency: dict[str, set[str]] = {}
        for e in self.edges: adjacency.setdefault(e["from"], set()).add(e["to"])
        complete = 0; total = len(stage_refs["capture"])
        for start in stage_refs["capture"]:
            frontier = {start}
            ok = True
            for stage in STAGES[1:]:
                nxt = {x for f in frontier for x in adjacency.get(f, set()) if x in stage_refs[stage]}
                if not nxt: ok = False; break
                frontier = nxt
            complete += int(ok)
        return round(complete / max(1, total), 4)

    def to_dict(self) -> dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": self.edges, "metrics": {"proof_path_complete": self.proof_path_complete()}}

    def write(self, path: str | Path = "EVIDENCE_GRAPH.json") -> Path:
        p = Path(path); p.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"); return p
