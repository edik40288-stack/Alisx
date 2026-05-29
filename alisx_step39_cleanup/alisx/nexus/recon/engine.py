from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir

from .api_version_detector import detect_api_versions
from .asn_mapper import map_asn_cloud
from .cdn_detector import detect_cdn
from .cloud_bucket_mapper import map_cloud_buckets
from .dns_resolver import resolve_dns_from_capture
from .graphql_discoverer import discover_graphql
from .js_endpoint_extractor import extract_js_endpoints
from .mobile_api_mapper import map_mobile_apis
from .openapi_robots_mapper import map_openapi_robots_sitemap
from .api_version_probe import plan_api_version_probes
from .openapi_probe import plan_openapi_probes
from .origin_hint_detector import OriginHint, detect_origin_hints
from .robots_sitemap_parser import parse_robots_sitemap
from .staging_classifier import StagingClassification, classify_staging_surfaces
from .surface_validator import SurfaceValidation, validate_surfaces
from .subdomain_collector import collect_subdomains
from .surface_asset import SurfaceAsset, make_asset, normalize_endpoint, normalize_host
from .surface_deduplicator import deduplicate_surfaces
from .websocket_discoverer import discover_websockets


@dataclass
class ReconSurfaceResult:
    generated_at: float
    layer: str
    surface_count: int
    host_count: int
    endpoint_count: int
    high_value_count: int
    controlled_probe_count: int
    validated_count: int
    assets: list[SurfaceAsset]
    validations: list[SurfaceValidation]
    staging_classifications: list[StagingClassification]
    origin_hints: list[OriginHint]
    summary: dict[str, Any]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["assets"] = [a.to_dict() for a in self.assets]
        data["validations"] = [v.to_dict() for v in self.validations]
        data["staging_classifications"] = [c.to_dict() for c in self.staging_classifications]
        data["origin_hints"] = [h.to_dict() for h in self.origin_hints]
        return data


HIGH_VALUE_TERMS = ("admin", "billing", "invite", "oauth", "graphql", "upload", "export", "members", "roles", "internal", "webhook")


def run_recon_surface_mapping(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 800) -> ReconSurfaceResult:
    """Build the canonical passive recon/surface mapping layer.

    This layer owns SurfaceAsset normalization. It consumes captures and prior
    reports, but does not do live DNS brute forcing, port scanning or request
    execution. Network-active work belongs behind explicit operator scopes in
    other guarded layers.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    envs = load_dir(input_dir) if input_dir.exists() else []
    reports = _load_reports(reports_dir)
    seeds = _seed_hosts(envs, reports)

    assets: list[SurfaceAsset] = []
    assets.extend(_capture_endpoints(envs))
    assets.extend(collect_subdomains(envs, reports, seeds=seeds))
    assets.extend(resolve_dns_from_capture(assets, envs, reports))
    assets.extend(map_asn_cloud(assets))
    assets.extend(detect_cdn(assets, envs))
    assets.extend(extract_js_endpoints(reports, seeds))
    assets.extend(detect_api_versions(assets))
    assets.extend(discover_graphql(assets, reports, envs))
    assets.extend(discover_websockets(assets, reports))
    assets.extend(map_openapi_robots_sitemap(reports, seeds))
    assets.extend(parse_robots_sitemap(reports, seeds))
    assets.extend(map_cloud_buckets(reports))
    assets.extend(map_mobile_apis(assets, reports))

    staging_assets, staging_classes = classify_staging_surfaces(assets)
    assets.extend(staging_assets)
    origin_assets, origin_hints = detect_origin_hints(assets, reports)
    assets.extend(origin_assets)
    assets.extend(plan_openapi_probes(assets))
    assets.extend(plan_api_version_probes(assets))

    final_assets = deduplicate_surfaces(assets)[: max(1, top)]
    validations = validate_surfaces(final_assets, scope_hosts=set(seeds), budget=_controlled_probe_budget(reports, default=30))
    result = ReconSurfaceResult(
        generated_at=time.time(),
        layer="recon_surface_mapping",
        surface_count=len(final_assets),
        host_count=len({a.host for a in final_assets if a.host}),
        endpoint_count=len([a for a in final_assets if a.kind == "endpoint"]),
        high_value_count=len([a for a in final_assets if _is_high_value(a)]),
        controlled_probe_count=len([a for a in final_assets if a.kind == "probe_plan" or "controlled_probe" in a.tags]),
        validated_count=len([v for v in validations if v.status in {"evidence_confirmed", "probe_planned"}]),
        assets=final_assets,
        validations=validations,
        staging_classifications=staging_classes,
        origin_hints=origin_hints,
        summary=_summary(final_assets),
        next_best_actions=_next_best_actions(final_assets),
    )
    _write(result, reports_dir)
    return result


def _capture_endpoints(envs: list[Any]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    for env in envs:
        url = str(getattr(env, "url", "") or "")
        host = normalize_host(url)
        endpoint = normalize_endpoint(url)
        if not host:
            continue
        method = str(getattr(env, "method", "GET") or "GET").upper()
        headers = getattr(env, "headers", {}) or {}
        auth_required = "likely" if any(str(k).lower() in {"authorization", "cookie"} for k in headers) else "unknown"
        out.append(make_asset(host=host, endpoint=endpoint, service=_service(endpoint), technology=_technology(headers, endpoint), auth_required=auth_required, confidence=0.92, source="capture", kind="endpoint", method=method, tags=_tags(host, endpoint), evidence={"url": url, "method": method, "header_keys": sorted([str(k) for k in headers.keys()])[:40]}))
    return out


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    mapping = {
        "threat_graph": "THREAT_GRAPH.json",
        "browser_runtime": "BROWSER_RUNTIME.json",
        "prioritization": "PRIORITIZATION_ENGINE.json",
        "memory_v3": "MEMORY_V3.json",
        "graphql_inventory": "GRAPHQL_OPERATION_INVENTORY.json",
        "graphql_engine": "GRAPHQL_ENGINE.json",
        "websocket_engine": "WEBSOCKET_ENGINE.json",
        "target_intelligence": "TARGET_INTELLIGENCE.json",
        "workflow": "WORKFLOW_STATE_MACHINE.json",
        "mutation": "MUTATION_ENGINE.json",
        "differential": "DIFFERENTIAL_ENGINE.json",
        "operator": "OPERATOR_CONTROL.json",
    }
    out: dict[str, Any] = {}
    for key, name in mapping.items():
        p = reports_dir / name
        if p.exists():
            try:
                out[key] = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                out[key] = {}
        else:
            out[key] = {}
    return out


def _seed_hosts(envs: list[Any], reports: dict[str, Any]) -> list[str]:
    hosts = []
    for env in envs:
        h = normalize_host(getattr(env, "url", ""))
        if h:
            hosts.append(h)
    for item in (reports.get("recon") or {}).get("assets", []) or []:
        if isinstance(item, dict) and item.get("host"):
            hosts.append(normalize_host(item["host"]))
    seen = []
    for h in hosts:
        if h and h not in seen:
            seen.append(h)
    return seen


def _service(endpoint: str) -> str:
    e = (endpoint or "").lower()
    if "graphql" in e:
        return "graphql"
    if "/ws" in e or "socket" in e:
        return "websocket"
    if "/api" in e or any(f"/v{i}" in e for i in range(1, 10)):
        return "api"
    return "web"


def _technology(headers: dict[str, Any], endpoint: str) -> str:
    server = headers.get("server") or headers.get("Server")
    if server:
        return str(server)[:80]
    if "graphql" in endpoint.lower():
        return "GraphQL"
    return "unknown"


def _tags(host: str, endpoint: str) -> list[str]:
    low = f"{host} {endpoint}".lower()
    tags = [t for t in HIGH_VALUE_TERMS if t in low]
    for env_tag in ("dev", "staging", "stage", "test", "qa", "old", "legacy", "beta"):
        if env_tag in low:
            tags.append(env_tag)
    return sorted(set(tags))


def _is_high_value(asset: SurfaceAsset) -> bool:
    low = f"{asset.host} {asset.endpoint} {' '.join(asset.tags)}".lower()
    return any(term in low for term in HIGH_VALUE_TERMS)


def _summary(assets: list[SurfaceAsset]) -> dict[str, Any]:
    by_service: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_tag: dict[str, int] = {}
    for a in assets:
        by_service[a.service] = by_service.get(a.service, 0) + 1
        for src in str(a.source).split(","):
            by_source[src] = by_source.get(src, 0) + 1
        for tag in a.tags:
            by_tag[tag] = by_tag.get(tag, 0) + 1
    return {
        "by_service": dict(sorted(by_service.items(), key=lambda kv: kv[1], reverse=True)),
        "by_source": dict(sorted(by_source.items(), key=lambda kv: kv[1], reverse=True)[:20]),
        "by_tag": dict(sorted(by_tag.items(), key=lambda kv: kv[1], reverse=True)[:40]),
        "top_high_value": [a.to_dict() for a in assets if _is_high_value(a)][:25],
    }


def _next_best_actions(assets: list[SurfaceAsset]) -> list[str]:
    actions = [
        "Use RECON_SURFACE.json as the only normalized surface inventory; do not recreate host/endpoint discovery schemas in new modules.",
        "Feed high-value SurfaceAsset records into Threat Graph and Prioritization before planning mutations.",
        "Use controlled validation probes only through Guarded Executor/Operator policy; recon itself must not brute-force or port-scan.",
    ]
    if not any("graphql" in a.tags or a.service == "graphql" for a in assets):
        actions.append("Capture GraphQL traffic or operation inventory to populate GraphQL surface assets.")
    if not any(a.service == "websocket" for a in assets):
        actions.append("Capture browser runtime WebSocket events to populate WebSocket workflows.")
    if not any("api_version" in a.tags for a in assets):
        actions.append("Capture versioned API routes to distinguish legacy/beta endpoints from current APIs.")
    return actions[:8]



def _controlled_probe_budget(reports: dict[str, Any], default: int = 30) -> int:
    operator = reports.get("operator") or {}
    if isinstance(operator, dict):
        for key in ("recon_probe_budget", "surface_probe_budget", "max_recon_probes"):
            try:
                if key in operator:
                    return max(0, min(200, int(operator.get(key) or 0)))
            except Exception:
                pass
    return default

def _write(result: ReconSurfaceResult, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "RECON_SURFACE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "RECON_SURFACE.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Recon / Surface Mapping",
        "",
        "Canonical passive SurfaceAsset inventory for ALISX.",
        "",
        f"- surfaces: **{data.get('surface_count', 0)}**",
        f"- hosts: **{data.get('host_count', 0)}**",
        f"- endpoints: **{data.get('endpoint_count', 0)}**",
        f"- high-value: **{data.get('high_value_count', 0)}**",
        f"- controlled probe plans: **{data.get('controlled_probe_count', 0)}**",
        f"- validated/planned surfaces: **{data.get('validated_count', 0)}**",
        "",
        "## High-value surface",
    ]
    for a in (data.get("summary") or {}).get("top_high_value", [])[:40]:
        lines.append(f"- `{a.get('method')} {a.get('host')}{a.get('endpoint')}` service={a.get('service')} auth={a.get('auth_required')} confidence={a.get('confidence')} tags={','.join(a.get('tags') or [])}")
    lines += ["", "## Controlled validation"]
    for v in data.get("validations") or []:
        if v.get("status") in {"probe_planned", "out_of_scope", "deferred"}:
            lines.append(f"- `{v.get('asset_id')}` status={v.get('status')} reason={v.get('reason')}")
    lines += ["", "## By service"]
    for k, v in ((data.get("summary") or {}).get("by_service") or {}).items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines)
