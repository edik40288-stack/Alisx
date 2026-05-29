from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class RoutedModuleTask:
    task_id: str
    source_task_id: str
    module: str
    stage: str
    role: str
    method: str
    endpoint: str
    mode: str
    payload: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    credentials: str = "include"
    reason: str = ""
    expected: str = "deny/scope/sanitize"


def _env_on(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _contract_blob(task: dict[str, Any]) -> str:
    return json.dumps(task, ensure_ascii=False, default=str).lower()


def _base_payload(task: dict[str, Any], module: str, suffix: str, *, credentials: str = "include", payload: Any = None, headers: dict[str, str] | None = None, mode: str | None = None) -> RoutedModuleTask | None:
    endpoint = task.get("endpoint") or task.get("target") or task.get("target_endpoint") or ""
    if not endpoint or endpoint == "CAPTURE_REQUIRED":
        return None
    method = (task.get("method") or "GET").upper()
    if payload is None and method not in {"GET", "HEAD", "OPTIONS"}:
        payload = {"alis_routed_task": task.get("task_id"), "contract": task.get("contract"), "module": module}
    return RoutedModuleTask(
        task_id=f"route_{task.get('task_id', 'task')}_{suffix}".replace(" ", "_"),
        source_task_id=str(task.get("task_id") or ""),
        module=module,
        stage=str(task.get("contract") or task.get("stage") or suffix),
        role=task.get("role") or "attacker",
        method=method,
        endpoint=endpoint,
        mode=mode or (task.get("mode") if task.get("mode") in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"),
        payload=payload,
        headers=headers or {},
        credentials=credentials,
        reason=f"module router selected {module} for {task.get('contract') or task.get('stage') or 'chain'}",
        expected=task.get("expected") or "deny/scope/sanitize",
    )


class ChainModuleRouter:
    """Route proof-chain stages and AI directives to concrete validation modules."""

    def __init__(self, reports_dir: str | Path = "data/reports"):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.max_tasks = int(os.getenv("ALISX_CHAIN_MODULE_ROUTER_LIMIT", "180"))

    def run(self) -> list[RoutedModuleTask]:
        evidence = _load(self.reports_dir / "EVIDENCE_CHAIN_EXECUTOR.json", {"tasks": []}).get("tasks", [])
        crumb = _load(self.reports_dir / "CRUMB_DISCOVERY_TASKS.json", {"tasks": []}).get("tasks", [])
        tasks: list[RoutedModuleTask] = []
        for t in evidence:
            tasks.extend(self._route_evidence_task(t))
        for t in crumb:
            tasks.extend(self._route_crumb_task(t))
        tasks = self._dedupe([x for x in tasks if x is not None])[: self.max_tasks]
        self.write(tasks)
        return tasks

    def _route_crumb_task(self, t: dict[str, Any]) -> list[RoutedModuleTask]:
        out: list[RoutedModuleTask] = []
        base = {
            "task_id": t.get("task_id"), "role": t.get("role"), "method": t.get("method", "GET"),
            "endpoint": t.get("target"), "contract": "crumb_marker_discovery", "mode": "auto_safe",
            "expected": "natural API traffic with user-specific marker or clean no-signal result",
        }
        r = _base_payload(base, "Crumb Current-Tab Marker Discovery", "ui_discovery", credentials="include", payload=None)
        if r:
            r.reason = "small-account crumb discovery: current-tab navigation/clicks only, no refresh loop"
            out.append(r)
        return out

    def _route_evidence_task(self, t: dict[str, Any]) -> list[RoutedModuleTask]:
        blob = _contract_blob(t)
        out: list[RoutedModuleTask] = []
        # Every chain gets a replay baseline.
        base = _base_payload(t, "Baseline Replay", "baseline", credentials="include")
        if base:
            out.append(base)
        if any(x in blob for x in ("auth_boundary", "no_auth", "bad_auth", "boundary")):
            no = _base_payload(t, "No-Auth Boundary", "no_auth", credentials="omit", headers={"X-ALIS-Auth-Mode": "omit"})
            bad = _base_payload(t, "Bad-Auth Boundary", "bad_auth", credentials="omit", headers={"Authorization": "Bearer invalid.invalid.invalid", "X-ALIS-Auth-Mode": "bad"})
            if no: out.append(no)
            if bad: out.append(bad)
        if any(x in blob for x in ("ownership", "entity_substitution", "cross_role", "xrole", "idor", "owner")):
            r = _base_payload(t, "Entity/ID Substitution", "entity_substitution", credentials="include")
            if r: out.append(r)
            r = _base_payload(t, "Cross-Role Same Request", "cross_role_same_request", credentials="include")
            if r: out.append(r)
        if "graphql" in blob or "graphql" in str(t.get("endpoint", "")).lower():
            inv = _base_payload(t, "GraphQL Operation Inventory", "graphql_inventory", credentials="include", payload={"query": "query ALISInventoryProbe { __typename }"}, headers={"Content-Type": "application/json"}, mode="auto_safe")
            if inv: out.append(inv)
            if any(x in blob for x in ("variable", "entity", "owner", "swap", "field_boundary", "graphql_smart")):
                gp = _base_payload(t, "GraphQL Variable/Field Boundary", "graphql_boundary", credentials="include", payload={"alis_graphql_smart": True, "source_task": t.get("task_id")}, headers={"Content-Type": "application/json"}, mode="guarded")
                if gp: out.append(gp)
        if any(x in blob for x in ("hpp", "parameter_pollution", "query_drift")):
            r = _base_payload(t, "HPP / Query Drift", "hpp", credentials="include")
            if r: out.append(r)
        if any(x in blob for x in ("type_confusion", "format_shift", "parser", "json")):
            r = _base_payload(t, "Type Confusion / Format Shift", "type_confusion", credentials="include", mode="guarded")
            if r: out.append(r)
        if any(x in blob for x in ("impact_readback", "readback", "private_marker", "semantic")) or _env_on("ALISX_VALIDATE_AS_IS_ON_LOW_DATA", "true"):
            r = _base_payload(t, "Impact Readback Oracle", "impact_readback", credentials="include")
            if r: out.append(r)
        return out

    def _dedupe(self, tasks: list[RoutedModuleTask]) -> list[RoutedModuleTask]:
        seen: set[tuple[str, str, str, str, str]] = set()
        out: list[RoutedModuleTask] = []
        for t in tasks:
            key = (t.module, t.role, t.method, t.endpoint, t.credentials)
            if key in seen:
                continue
            seen.add(key); out.append(t)
        return out

    def write(self, tasks: list[RoutedModuleTask]) -> None:
        data = {"tasks": [asdict(t) for t in tasks]}
        (self.reports_dir / "CHAIN_MODULE_ROUTER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = ["# ALIS X — Chain Module Router", "", "Routes each proof-chain stage to concrete validation modules.", "", f"- routed_tasks: **{len(tasks)}**", ""]
        for t in tasks[:120]:
            lines.append(f"- **{t.module}** `{t.role} {t.method} {t.endpoint}` credentials=`{t.credentials}` mode=`{t.mode}` — {t.reason}")
        (self.reports_dir / "CHAIN_MODULE_ROUTER.md").write_text("\n".join(lines), encoding="utf-8")


def run_chain_module_router(reports_dir: str | Path = "data/reports") -> list[RoutedModuleTask]:
    return ChainModuleRouter(reports_dir).run()
