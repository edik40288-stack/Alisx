from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlparse

from .durable import SQLiteGraphCheckpoint
from .models import Edge, EdgeReason, Node, PayloadSchema, ParamSpec, SessionState, TargetContextSchema, stable_hash, utc_now_iso
from .normalizer import normalize_url
from .frontier_policy import identity_for, semantic_node_key
from .schema_infer import path_schema


class DirectedTargetGraph:
    def __init__(self, session_state: SessionState, checkpoint_path: str | Path | None = None) -> None:
        self.session_state = session_state
        self.nodes: dict[str, Node] = {}
        self.edges: dict[str, Edge] = {}
        self.checkpoint = SQLiteGraphCheckpoint(checkpoint_path) if checkpoint_path else None
        if self.checkpoint:
            self._load_checkpoint()

    def _payload_schema_from_dict(self, raw_schema: dict) -> PayloadSchema:
        params = []
        for item in raw_schema.get("params", []) or []:
            if isinstance(item, dict):
                params.append(ParamSpec(**item))
        return PayloadSchema(
            content_type=raw_schema.get("content_type"),
            params=params,
            raw_examples=raw_schema.get("raw_examples", []) or [],
            requires_body_discovery=bool(raw_schema.get("requires_body_discovery", False)),
        )

    def _load_checkpoint(self) -> None:
        assert self.checkpoint is not None
        nodes, edges = self.checkpoint.load()
        for raw in nodes:
            try:
                raw["payload_schema"] = self._payload_schema_from_dict(raw.get("payload_schema", {}) or {})
                node = Node(**raw)
                self.nodes[node.id] = node
            except Exception:
                continue
        for raw in edges:
            try:
                raw["payload_schema"] = self._payload_schema_from_dict(raw.get("payload_schema", {}) or {})
                edge = Edge(**raw)
                self.edges[edge.id] = edge
            except Exception:
                continue

    def _auth_requirements(self, payload_schema: PayloadSchema | None) -> dict:
        summary = self.session_state.auth_layer_summary()
        observed_headers = []
        if payload_schema:
            observed_headers = sorted({p.name for p in payload_schema.params if p.location == "header"})
        required_headers = sorted(set(summary.get("header_names", []) + observed_headers))
        return {
            "required_cookies": summary.get("cookie_names", []),
            "required_headers": required_headers,
            "observed_request_headers": observed_headers,
            "storage_token_sources": summary.get("storage_token_keys", []),
            "indexed_db_sources": summary.get("indexed_db_sources", []),
            "service_worker_cache_names": summary.get("service_worker_cache_names", []),
            "websocket_auth_signal_count": summary.get("websocket_auth_signal_count", 0),
            "csrf_mapping_keys": summary.get("csrf_mapping_keys", []),
            "csrf_mapping_available_in_session": bool(self.session_state.csrf_mapping),
            "secret_values_exported": True,
            "confidence": "observed_and_session",
        }

    def add_node(
        self,
        raw_url: str,
        method: str = "GET",
        kind: str = "unknown",
        content_type: str | None = None,
        payload_schema: PayloadSchema | None = None,
        status_code: int | None = None,
        evidence: str | None = None,
        graphql_operation: str | None = None,
        validation_status: str | None = None,
        metadata: dict | None = None,
    ) -> str:
        ident = identity_for(raw_url, method=method, kind=kind, content_type=content_type, graphql_operation=graphql_operation)
        key = semantic_node_key(method, raw_url, kind, content_type=content_type, graphql_operation=graphql_operation)
        normalized_url = normalize_url(ident.canonical_url)
        parsed = urlparse(normalized_url)
        schema = payload_schema or PayloadSchema(content_type=content_type)
        schema = schema.merge(path_schema(normalized_url))
        status_codes = [status_code] if status_code is not None else []
        if validation_status is None:
            validation_status = "confirmed" if status_code is not None else ("unconfirmed" if evidence and "js" in evidence.lower() else "skipped")
        node = Node(
            id=stable_hash(key),
            method=method.upper(),
            raw_url=ident.canonical_url,
            path_template=parsed.path + (f"?{parsed.query}" if parsed.query else ""),
            kind=kind,  # type: ignore[arg-type]
            content_type=content_type,
            payload_schema=schema,
            auth_layer={**self.session_state.auth_layer_summary(), "csrf_mapping": self.session_state.csrf_mapping},
            auth_requirements=self._auth_requirements(schema),
            status_codes=status_codes,
            validation_status=validation_status,  # type: ignore[arg-type]
            evidence=[evidence] if evidence else [],
            graphql_operation=graphql_operation,
            metadata={**(metadata or {}), "canonical_url": ident.canonical_url, "canonical_template": ident.canonical_template, "node_role": (metadata or {}).get("node_role", ident.role), "cluster_id": ident.cluster_id, "raw_observations": [raw_url], "raw_observation_count": 1},
        )
        if node.id in self.nodes:
            self.nodes[node.id].merge(node)
        else:
            self.nodes[node.id] = node
        if self.checkpoint:
            self.checkpoint.upsert_node(self.nodes[node.id])
        return node.id

    def _store_edge(self, edge: Edge) -> str:
        if edge.id in self.edges:
            self.edges[edge.id].merge(edge)
        else:
            self.edges[edge.id] = edge
        if self.checkpoint:
            self.checkpoint.upsert_edge(self.edges[edge.id])
        return edge.id

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        method: str,
        reason: EdgeReason,
        action: str | None = None,
        payload_schema: PayloadSchema | None = None,
        metadata: dict | None = None,
    ) -> str:
        """Add a primary edge plus safe contextual workflow edges.

        The primary edge preserves the observed fact. The companion workflow
        edges make the graph denser and more useful for Stage 2/3 planning:
        setup relation, source-context relation, and reverse provenance. These
        are still bounded deterministic edges, not network actions.
        """
        metadata = metadata or {}
        payload_schema = payload_schema or PayloadSchema(content_type=None)
        method_u = method.upper()
        raw = f"{source_id}->{target_id}:{method_u}:{reason}:{action or ''}"
        primary = Edge(
            id=stable_hash(raw),
            source=source_id,
            target=target_id,
            method=method_u,
            reason=reason,
            action=action,
            payload_schema=payload_schema,
            metadata=metadata,
        )
        primary_id = self._store_edge(primary)

        # Companion context edges intentionally use reason='workflow' so Stage 3
        # can distinguish them from directly observed network/DOM evidence.
        companions = [
            (source_id, target_id, method_u, "workflow", "setup_dependency"),
            (source_id, target_id, method_u, "workflow", "source_context"),
            (target_id, source_id, "GET", "workflow", "reverse_source_page"),
        ]
        for c_source, c_target, c_method, c_reason, c_action in companions:
            c_raw = f"{c_source}->{c_target}:{c_method}:{c_reason}:{c_action}"
            edge = Edge(
                id=stable_hash(c_raw),
                source=c_source,
                target=c_target,
                method=c_method,
                reason=c_reason,  # type: ignore[arg-type]
                action=c_action,
                payload_schema=payload_schema,
                metadata={**metadata, "derived_from_edge": primary_id, "derived": True},
            )
            self._store_edge(edge)
        return primary_id

    def _known_gaps(self) -> list[dict]:
        gaps = []
        if not self.session_state.indexed_db:
            gaps.append({"type": "session", "detail": "indexedDB snapshot empty or unavailable"})
        if not self.session_state.ws_tokens:
            gaps.append({"type": "session", "detail": "no websocket auth signals observed"})
        for node in self.nodes.values():
            if node.validation_status != "confirmed":
                gaps.append({"type": "node_validation", "node_id": node.id, "path": node.path_template, "status": node.validation_status})
            if node.payload_schema.requires_body_discovery:
                gaps.append({"type": "body_schema", "node_id": node.id, "path": node.path_template, "detail": "requires body discovery"})
        return gaps[:500]

    def schema(self) -> TargetContextSchema:
        return TargetContextSchema(
            target_origin=self.session_state.target_origin,
            generated_at=utc_now_iso(),
            auth_layer={**self.session_state.auth_layer_summary(), "csrf_mapping": self.session_state.csrf_mapping},
            nodes=sorted(self.nodes.values(), key=lambda n: (n.kind, n.path_template, n.method)),
            edges=sorted(self.edges.values(), key=lambda e: (e.source, e.target, e.method)),
            stats={
                "nodes": len(self.nodes),
                "edges": len(self.edges),
                "captured_seed_endpoints": len(self.session_state.captured_endpoints),
                "auth_markers": len(self.session_state.auth_markers),
                "confirmed_nodes": sum(1 for n in self.nodes.values() if n.validation_status == "confirmed"),
                "unconfirmed_nodes": sum(1 for n in self.nodes.values() if n.validation_status == "unconfirmed"),
            },
            known_gaps=self._known_gaps(),
        )

    def export_json(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.schema().to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    def export_nodes_csv(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=["id", "method", "path_template", "kind", "node_role", "cluster_id", "canonical_url", "content_type", "validation_status", "seen_count", "raw_observation_count", "status_codes", "required_headers", "required_cookies"])
            writer.writeheader()
            for node in self.schema().nodes:
                req = node.auth_requirements or {}
                meta = node.metadata or {}
                writer.writerow({
                    "id": node.id,
                    "method": node.method,
                    "path_template": node.path_template,
                    "kind": node.kind,
                    "node_role": meta.get("node_role", ""),
                    "cluster_id": meta.get("cluster_id", ""),
                    "canonical_url": meta.get("canonical_url", node.raw_url),
                    "content_type": node.content_type or "",
                    "validation_status": node.validation_status,
                    "seen_count": node.seen_count,
                    "raw_observation_count": meta.get("raw_observation_count", 1),
                    "status_codes": ",".join(map(str, sorted(node.status_codes))),
                    "required_headers": ";".join(req.get("required_headers", [])),
                    "required_cookies": ";".join(req.get("required_cookies", [])),
                })

    def export_edges_csv(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=["id", "source", "target", "method", "reason", "action"])
            writer.writeheader()
            for edge in self.schema().edges:
                writer.writerow({"id": edge.id, "source": edge.source, "target": edge.target, "method": edge.method, "reason": edge.reason, "action": edge.action or ""})
