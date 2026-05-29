from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from .csp_analyzer import analyze_csp
from .dom_mutation_watcher import analyze_dom
from .fetch_tracer import analyze_fetch_xhr
from .client_guard_detector import detect_client_guards
from .frontend_route_mapper import analyze_frontend_auth, analyze_routes, analyze_source_maps
from .js_hook_injector import build_hook_bundle
from .live_instrumentor import build_live_instrumentation_plan
from .postmessage_graph import analyze_postmessages
from .runtime_schema import BrowserRuntimeResult, RuntimeSignal, empty_result, make_signal
from .runtime_event_stream import build_event_stream
from .storage_diff import analyze_storage
from .token_leak_detector import detect_token_leaks, redact_sensitive_text
from .websocket_tracer import analyze_websockets


def run_browser_runtime_instrumentation(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 300) -> BrowserRuntimeResult:
    """Build the canonical frontend runtime instrumentation report.

    This layer owns browser runtime instrumentation schema and analysis. It does
    not launch browsers, click UI, submit forms, replay requests, or duplicate
    Playwright orchestration. Existing browser/capture layers may install the
    hook bundle and export window.__ALISX_RUNTIME__; this engine analyzes those
    observations and maps them into one canonical runtime signal set.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    envs = load_dir(input_dir) if input_dir.exists() else []
    captured_urls = {str(e.url) for e in envs if getattr(e, "url", None)}
    headers = [getattr(e, "headers", {}) or {} for e in envs]
    scripts, script_urls = _collect_script_material(input_dir, reports_dir, envs)
    runtime_events, storage_snapshots, html_meta = _collect_runtime_material(input_dir, reports_dir, envs)
    live_plan = build_live_instrumentation_plan()

    if not envs and not runtime_events and not scripts:
        result = empty_result()
        hook_bundle = build_hook_bundle()
        hook_bundle["live_preload"] = {k: v for k, v in live_plan.to_dict().items() if k != "preload_script"}
        result.hook_bundle = hook_bundle
        result.live_instrumentation = {k: v for k, v in live_plan.to_dict().items() if k != "preload_script"}
        _write(result, reports_dir)
        return result

    hidden_endpoints = analyze_fetch_xhr(runtime_events, captured_urls)[:top]
    websocket_workflows = analyze_websockets(runtime_events)[:top]
    postmessage_trust_edges = analyze_postmessages(runtime_events)[:top]
    storage_diffs = analyze_storage(runtime_events, storage_snapshots)[:top]
    dom_xss_signals = analyze_dom(runtime_events, scripts)[:top]
    csp_findings = analyze_csp(headers, html_meta)[:top]
    frontend_routes = analyze_routes(runtime_events, captured_urls)[:top]
    frontend_auth_checks = analyze_frontend_auth(scripts)[:top]
    source_map_signals = analyze_source_maps(scripts, script_urls)[:top]
    service_worker_signals = _analyze_service_workers(runtime_events)[:top]
    client_guard_signals = detect_client_guards(scripts, runtime_events, top=top)[:top]
    token_leak_signals = detect_token_leaks(runtime_events, storage_snapshots, top=top)[:top]

    all_signals: list[RuntimeSignal] = []
    for group in (hidden_endpoints, websocket_workflows, postmessage_trust_edges, storage_diffs, dom_xss_signals, csp_findings, frontend_routes, frontend_auth_checks, service_worker_signals, source_map_signals, client_guard_signals, token_leak_signals):
        all_signals.extend(group)

    hook_bundle = build_hook_bundle()
    hook_bundle["live_preload"] = {k: v for k, v in live_plan.to_dict().items() if k != "preload_script"}

    result = BrowserRuntimeResult(
        generated_at=time.time(),
        layer="browser_runtime",
        capture_count=len(envs),
        hook_bundle=hook_bundle,
        hidden_endpoints=hidden_endpoints,
        websocket_workflows=websocket_workflows,
        postmessage_trust_edges=postmessage_trust_edges,
        storage_diffs=storage_diffs,
        dom_xss_signals=dom_xss_signals,
        csp_findings=csp_findings,
        frontend_routes=frontend_routes,
        frontend_auth_checks=frontend_auth_checks,
        service_worker_signals=service_worker_signals,
        source_map_signals=source_map_signals,
        live_instrumentation={k: v for k, v in live_plan.to_dict().items() if k != "preload_script"},
        live_runtime_events=_redact_runtime_events(runtime_events[:top]),
        client_guard_signals=client_guard_signals,
        token_leak_signals=token_leak_signals,
        summary=_summary(all_signals),
        next_best_actions=_next_best_actions(all_signals),
    )
    _write(result, reports_dir)
    return result


def _collect_runtime_material(input_dir: Path, reports_dir: Path, envs: list[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    events: list[dict[str, Any]] = []
    storage: list[dict[str, Any]] = []
    meta: list[str] = []
    candidate_files = list(input_dir.glob("**/*runtime*.json")) + list(input_dir.glob("**/*browser*.json")) + list(reports_dir.glob("*RUNTIME*.json")) + list(reports_dir.glob("*BROWSER*.json"))
    for path in candidate_files[:200]:
        data = _read_json(path)
        for item in _walk(data):
            if isinstance(item, dict):
                if item.get("type") and ("data" in item or item.get("type") in {"fetch", "xhr_open", "route"}):
                    events.append(item)
                if "__ALISX_RUNTIME__" in item:
                    rt = item.get("__ALISX_RUNTIME__") or {}
                    events.extend([x for x in (rt.get("events") or []) if isinstance(x, dict)])
                    storage.extend([x for x in (rt.get("storage") or []) if isinstance(x, dict)])
                if item.get("events") and (item.get("version") or item.get("liveMode") or item.get("installed")):
                    stream = build_event_stream([item])
                    events.extend(stream.events)
                    storage.extend(stream.storage_snapshots)
                if item.get("storage"):
                    storage.extend([x for x in (item.get("storage") or []) if isinstance(x, dict)])
                if item.get("meta") and "content-security-policy" in str(item.get("meta")).lower():
                    meta.append(str(item.get("meta")))
    # Some captures store runtime events inside response_body.
    for env in envs:
        for item in _walk(getattr(env, "response_body", None)):
            if isinstance(item, dict) and item.get("type"):
                events.append(item)
            elif isinstance(item, str) and "content-security-policy" in item.lower():
                meta.append(item)
    return _dedupe_events(events), storage, meta[:200]


def _collect_script_material(input_dir: Path, reports_dir: Path, envs: list[Any]) -> tuple[list[str], list[str]]:
    scripts: list[str] = []
    script_urls: list[str] = []
    for path in list(input_dir.glob("**/*.js"))[:200]:
        try:
            scripts.append(path.read_text(encoding="utf-8", errors="ignore")[:800_000])
            script_urls.append(str(path))
        except Exception:
            pass
    for env in envs:
        url = str(getattr(env, "url", ""))
        if url.endswith(".js") or ".js?" in url:
            script_urls.append(url)
        body = getattr(env, "response_body", None)
        if isinstance(body, str):
            if "function" in body or "=>" in body or "sourceMappingURL" in body:
                scripts.append(body[:800_000])
            script_urls.extend(_extract_script_urls(body))
        elif isinstance(body, dict):
            for item in _walk(body):
                if isinstance(item, str) and ("sourceMappingURL" in item or "isAdmin" in item or "permissions" in item):
                    scripts.append(item[:200_000])
    for report in [reports_dir / "THREAT_GRAPH.json", reports_dir / "WORKFLOW_STATE_MACHINE.json", reports_dir / "DIFFERENTIAL_ENGINE.json"]:
        data = _read_json(report)
        for item in _walk(data):
            if isinstance(item, str):
                if item.endswith(".js") or ".js?" in item:
                    script_urls.append(item)
                elif "sourceMappingURL" in item or "isAdmin" in item or "permissions" in item:
                    scripts.append(item[:200_000])
    return _dedupe_str(scripts)[:300], _dedupe_str(script_urls)[:500]


def _extract_script_urls(html: str) -> list[str]:
    return [m.group(1) or m.group(2) for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']|sourceMappingURL=([^\s*]+)', html, re.I) if (m.group(1) or m.group(2))]


def _analyze_service_workers(events: list[dict[str, Any]]) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for e in events:
        if e.get("type") != "service_workers":
            continue
        regs = (e.get("data") or []) if isinstance(e.get("data"), list) else (e.get("data") or {}).get("registrations", [])
        for reg in regs or []:
            if not isinstance(reg, dict):
                continue
            scope = str(reg.get("scope") or "")
            if not scope or scope in seen:
                continue
            seen.add(scope)
            out.append(make_signal(
                "service_worker_scope",
                "browser_runtime_engine",
                f"Service worker scope observed: {scope[:180]}",
                confidence=0.58,
                severity_hint="info",
                evidence={"scope": scope, "active": reg.get("active"), "installing": reg.get("installing"), "waiting": reg.get("waiting")},
                related_endpoint=scope,
                next_action="Treat service worker as cache/auth boundary; correlate with cache differential and frontend route map.",
            ))
    return out


def _read_json(path: Path) -> Any:
    if not path.exists() or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None


def _walk(value: Any):
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)
    else:
        yield value


def _dedupe_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for e in events:
        key = json.dumps({"type": e.get("type"), "url": e.get("url"), "data": e.get("data")}, sort_keys=True, default=str, ensure_ascii=False)[:2000]
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out[:5000]


def _dedupe_str(values: list[str]) -> list[str]:
    seen: set[str] = set(); out: list[str] = []
    for v in values:
        if not v or v in seen:
            continue
        seen.add(v); out.append(v)
    return out



def _redact_runtime_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    redacted: list[dict[str, Any]] = []
    for event in events:
        try:
            cloned = json.loads(json.dumps(event, default=str, ensure_ascii=False))
        except Exception:
            cloned = {"type": event.get("type"), "url": event.get("url"), "data": str(event.get("data"))}
        text = json.dumps(cloned.get("data"), default=str, ensure_ascii=False)
        if any(h in text.lower() for h in ("token", "authorization", "bearer", "api_key", "secret", "jwt", "session")) or "eyj" in text.lower():
            cloned["data"] = {"redacted": True, "preview": redact_sensitive_text(text[:800])}
        redacted.append(cloned)
    return redacted

def _summary(signals: list[RuntimeSignal]) -> dict[str, Any]:
    families: dict[str, int] = {}
    severity: dict[str, int] = {}
    for s in signals:
        families[s.family] = families.get(s.family, 0) + 1
        severity[s.severity_hint] = severity.get(s.severity_hint, 0) + 1
    return {"signals": len(signals), "families": families, "severity": severity}


def _next_best_actions(signals: list[RuntimeSignal]) -> list[str]:
    actions = [
        "Use Browser Runtime as the only frontend-runtime signal source; do not recreate fetch/XHR/WebSocket/postMessage/storage tracing elsewhere.",
        "Feed hidden endpoints, frontend routes and service-worker scopes into Threat Graph before prioritization.",
        "Treat DOM/CSP/source-map/token/client-guard signals as hints until Proof Core has baseline, mutation, observed difference, state impact and replay proof.",
    ]
    families = {s.family for s in signals}
    if "client_side_guard" in families or "frontend_auth_check" in families:
        actions.append("Compare frontend auth checks against backend Workflow role matrix for frontend-only authorization gaps.")
    if "postmessage_trust_edge" in families:
        actions.append("Build sender/receiver trust edges and validate origin/schema assumptions manually before proof.")
    if "websocket_workflow" in families:
        actions.append("Capture WebSocket message schemas as workflow transitions before mutation planning.")
    if "token_exposure_signal" in families:
        actions.append("Redacted token exposure hints must flow to Object Tracker/Proof without storing raw secrets.")
    return actions[:8]


def _write(result: BrowserRuntimeResult, reports_dir: Path) -> None:
    data = result.to_dict()
    # Keep JSON report compact enough for normal pipeline output; hook script is also written as a separate artifact.
    hook_script = data.get("hook_bundle", {}).pop("script", "")
    live_preload = data.get("live_instrumentation", {}).get("preload_script") or ""
    if not live_preload:
        live_preload = build_live_instrumentation_plan().preload_script
    (reports_dir / "BROWSER_RUNTIME_HOOK.js").write_text(hook_script, encoding="utf-8")
    (reports_dir / "BROWSER_RUNTIME_PRELOAD.js").write_text(live_preload, encoding="utf-8")
    (reports_dir / "BROWSER_RUNTIME.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "BROWSER_RUNTIME.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    summary = data.get("summary") or {}
    lines = [
        "# Browser Runtime Instrumentation",
        "",
        "Canonical frontend runtime layer for fetch/XHR, WebSocket, postMessage, storage, cookies, service workers, DOM, routes, CSP, source maps and frontend auth-check hints.",
        "",
        f"- captures: **{data.get('capture_count', 0)}**",
        f"- signals: **{summary.get('signals', 0)}**",
        f"- hook script: `BROWSER_RUNTIME_HOOK.js`",
        f"- live preload script: `BROWSER_RUNTIME_PRELOAD.js`",
        "",
        "## Signal families",
    ]
    for family, count in sorted((summary.get("families") or {}).items()):
        lines.append(f"- `{family}`: {count}")
    lines += ["", "## Top signals"]
    for key in ["hidden_endpoints", "websocket_workflows", "postmessage_trust_edges", "storage_diffs", "dom_xss_signals", "csp_findings", "frontend_routes", "frontend_auth_checks", "service_worker_signals", "source_map_signals", "client_guard_signals", "token_leak_signals"]:
        for sig in (data.get(key) or [])[:10]:
            lines.append(f"- **{sig.get('family')}** `{sig.get('severity_hint')}` confidence={sig.get('confidence')}: {sig.get('description')}")
    lines += ["", "## Next best actions"]
    for action in data.get("next_best_actions") or []:
        lines.append(f"- {action}")
    return "\n".join(lines) + "\n"
