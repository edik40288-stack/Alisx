from __future__ import annotations

from pathlib import Path
from typing import Any
import json

from .models import RequestSpec


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            rows.append({"raw_line": line, "parse_error": True})
    return rows


def load_findings(stage2_output_dir: str | Path, finding_id: str | None = None) -> list[dict[str, Any]]:
    root = Path(stage2_output_dir)
    jsonl = root / "findings.jsonl"
    js = root / "findings.json"
    if jsonl.exists():
        rows = _read_jsonl(jsonl)
    else:
        data = _read_json(js, [])
        if isinstance(data, dict):
            rows = list(data.get("findings") or data.get("items") or [])
        else:
            rows = data if isinstance(data, list) else []
    if finding_id:
        fid = str(finding_id)
        rows = [r for r in rows if str(r.get("id") or r.get("finding_id") or r.get("mutation_id") or "") == fid]
    return rows


def load_stage1_context(stage1_output_dir: str | Path) -> dict[str, Any]:
    return _read_json(Path(stage1_output_dir) / "target_context_schema.json", {})


def load_session_secrets(stage1_output_dir: str | Path) -> dict[str, Any]:
    root = Path(stage1_output_dir)
    for name in ("session_state.secrets.json", "session_state.json", "session_state.redacted.json"):
        p = root / name
        if p.exists():
            return _read_json(p, {})
    return {}


def load_results(stage2_output_dir: str | Path) -> dict[str, dict[str, Any]]:
    rows = _read_jsonl(Path(stage2_output_dir) / "results.jsonl")
    index: dict[str, dict[str, Any]] = {}
    for row in rows:
        keys = [row.get("id"), row.get("mutation_id"), row.get("finding_id"), row.get("request_id")]
        for key in keys:
            if key:
                index[str(key)] = row
    return index


def _request_from_any(obj: Any, label: str) -> RequestSpec | None:
    if not isinstance(obj, dict):
        return None
    candidates = [obj, obj.get("request"), obj.get("original_request"), obj.get("mutated_request")]
    for candidate in candidates:
        if isinstance(candidate, dict) and (candidate.get("url") or candidate.get("raw_url") or candidate.get("target_url")):
            req = RequestSpec.from_dict(candidate)
            req.label = candidate.get("label") or label
            return req
    return None


def extract_workflow_dependencies(finding: dict[str, Any], edges: list[dict[str, Any]]) -> list[str]:
    endpoint = str(finding.get("endpoint") or finding.get("target") or finding.get("url") or "")
    method = str(finding.get("method") or "").upper()
    deps: list[str] = []
    for edge in edges:
        target = str(edge.get("target") or edge.get("target_url") or edge.get("to") or "")
        if endpoint and endpoint in target:
            source = edge.get("source") or edge.get("source_url") or edge.get("from")
            if source:
                deps.append(str(source))
        elif method and edge.get("method") == method and endpoint and endpoint.endswith(str(edge.get("path_template", ""))):
            source = edge.get("source") or edge.get("source_url") or edge.get("from")
            if source:
                deps.append(str(source))
    return list(dict.fromkeys(deps))


def build_chain(finding: dict[str, Any], results: dict[str, dict[str, Any]], edges: list[dict[str, Any]] | None = None) -> list[RequestSpec]:
    edges = edges or []
    chain: list[RequestSpec] = []

    # Explicit chain from Stage 2 wins.
    for item in finding.get("chain") or finding.get("request_chain") or []:
        if isinstance(item, dict):
            chain.append(RequestSpec.from_dict(item))

    # Optional setup dependencies from edges.
    stage1_origin = finding.get("target_origin") or finding.get("origin") or ""
    for dep in extract_workflow_dependencies(finding, edges):
        if dep.startswith("http"):
            url = dep
        elif stage1_origin:
            url = stage1_origin.rstrip("/") + "/" + dep.lstrip("/")
        else:
            continue
        chain.insert(0, RequestSpec(method="GET", url=url, label="workflow_setup", source="stage1_edge"))

    if chain:
        return chain

    # Rebuild from result row.
    result_keys = [finding.get("mutation_id"), finding.get("result_id"), finding.get("id"), finding.get("finding_id")]
    result = None
    for key in result_keys:
        if key and str(key) in results:
            result = results[str(key)]
            break
    result = result or {}

    baseline = finding.get("baseline_request") or result.get("baseline_request") or result.get("original_request")
    mutation = finding.get("mutated_request") or result.get("mutated_request") or result.get("request")

    baseline_req = _request_from_any(baseline, "baseline")
    mutation_req = _request_from_any(mutation, "mutation")

    if baseline_req:
        chain.append(baseline_req)
    if mutation_req:
        chain.append(mutation_req)

    # Final fallback: direct finding endpoint.
    if not chain and (finding.get("url") or finding.get("endpoint")):
        url = str(finding.get("url") or finding.get("endpoint"))
        method = str(finding.get("method") or "GET").upper()
        chain.append(RequestSpec(method=method, url=url, label="finding_request", source="finding"))

    return chain
