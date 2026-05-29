from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.analyzers.capabilities import sensitive_paths
from alisx.nexus.graphql_smart import collect_entity_values

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
PRIVATE_HINTS = (
    "email", "user_id", "userid", "user", "account", "session", "mfa", "kyc", "status",
    "balance", "wallet", "transaction", "affiliate", "referral", "fee_group", "notification",
)
DISCOVERY_ROUTES = (
    "/settings", "/en/settings", "/profile", "/en/profile", "/security", "/en/security",
    "/dashboard", "/en/dashboard", "/wallet-overview", "/en/wallet-overview",
    "/transactions", "/en/transactions", "/user-affiliate", "/en/user-affiliate",
    "/deposit-crypto", "/en/deposit-crypto", "/withdraw-crypto", "/en/withdraw-crypto",
    "/convert", "/en/convert",
)


@dataclass
class CrumbMarker:
    role: str
    kind: str
    value: str
    source: str
    confidence: int = 50


@dataclass
class CrumbDiscoveryTask:
    task_id: str
    role: str
    target: str
    method: str = "GET"
    mode: str = "ui_current_tab"
    objective: str = "open/click current page flow and capture natural read-only API markers"
    expected_markers: list[str] = field(default_factory=list)
    no_refresh: bool = True


@dataclass
class CrumbExpansionReport:
    mode: str
    low_data: bool
    empty_account_likely: bool
    markers: list[CrumbMarker]
    discovery_tasks: list[CrumbDiscoveryTask]
    next_action: str


def _env_on(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _domain_root(envs: list[RequestEnvelope]) -> str:
    for e in envs:
        p = urlparse(e.url)
        if p.scheme and p.netloc and "/api/" not in p.path.lower() and "graphql" not in e.url.lower():
            return f"{p.scheme}://{p.netloc}"
    for e in envs:
        p = urlparse(e.url)
        if p.scheme and p.netloc:
            host = p.netloc
            parts = host.split(".")
            if len(parts) > 2 and parts[0] in {"api", "exchange-api", "middleware-api"}:
                host = ".".join(parts[-2:])
            return f"{p.scheme}://{host}"
    return ""


def _clean_ui_url(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path, "", "", ""))


def _walk_values(obj: Any, path: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_values(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:80]):
            yield from _walk_values(v, f"{path}[{i}]")
    else:
        yield path, obj


def _extract_markers(envs: list[RequestEnvelope]) -> list[CrumbMarker]:
    markers: list[CrumbMarker] = []
    seen: set[tuple[str, str, str]] = set()
    for e in envs:
        blob = json.dumps(e.response_body, ensure_ascii=False, default=str)[:120_000]
        for uid in sorted(set(UUID_RE.findall(e.url + " " + json.dumps(e.body, default=str) + " " + blob)))[:40]:
            key = (e.role.value, "uuid", uid)
            if key not in seen:
                seen.add(key); markers.append(CrumbMarker(e.role.value, "uuid", uid, e.source, 65))
        for path, value in _walk_values(e.response_body):
            low_path = path.lower()
            sval = str(value) if value is not None else ""
            if not sval or len(sval) > 220:
                continue
            if any(h in low_path for h in PRIVATE_HINTS) or "@" in sval:
                kind = "email" if "@" in sval else next((h for h in PRIVATE_HINTS if h in low_path), "private_marker")
                key = (e.role.value, kind, sval)
                if key not in seen:
                    seen.add(key); markers.append(CrumbMarker(e.role.value, kind, sval, e.source, 70 if kind == "email" else 55))
        for sp in sensitive_paths(e.response_body)[:20]:
            key = (e.role.value, "sensitive_path", sp)
            if key not in seen:
                seen.add(key); markers.append(CrumbMarker(e.role.value, "sensitive_path", sp, e.source, 60))
    return markers[: int(os.getenv("ALISX_CRUMB_MAX_MARKERS", "120"))]


def _low_data(envs: list[RequestEnvelope], markers: list[CrumbMarker]) -> tuple[bool, bool]:
    roles = {e.role for e in envs if e.role in {Role.ATTACKER, Role.VICTIM}}
    private = [m for m in markers if m.kind in {"email", "user_id", "userid", "account", "session", "kyc", "balance", "uuid", "sensitive_path"}]
    tx_like = [m for m in markers if m.kind in {"transaction", "balance", "wallet", "affiliate"}]
    low = len(envs) < int(os.getenv("ALISX_LOW_DATA_MAX_REQUESTS", "35")) or len(private) < int(os.getenv("ALISX_LOW_DATA_MIN_MARKERS", "6")) or len(roles) < 2
    empty = len(tx_like) == 0 or not any(m.kind in {"balance", "transaction", "wallet"} for m in markers)
    return low, empty


def _build_discovery_tasks(envs: list[RequestEnvelope], low_data: bool, empty: bool) -> list[CrumbDiscoveryTask]:
    root = _domain_root(envs)
    if not root:
        return []
    seen_routes = {_clean_ui_url(e.url) for e in envs if "/api/" not in e.url.lower() and "graphql" not in e.url.lower()}
    roles = sorted({e.role.value for e in envs if e.role in {Role.ATTACKER, Role.VICTIM}}) or ["attacker"]
    route_budget = int(os.getenv("ALISX_CRUMB_ROUTE_BUDGET", "10"))
    chosen: list[str] = []
    for r in DISCOVERY_ROUTES:
        url = root.rstrip("/") + r
        if url not in seen_routes or low_data or empty:
            chosen.append(url)
        if len(chosen) >= route_budget:
            break
    tasks: list[CrumbDiscoveryTask] = []
    for role in roles:
        for idx, url in enumerate(chosen, 1):
            expected = ["email", "user_id", "session", "kyc_status", "account_id", "balance", "transaction_id", "affiliate_userId"]
            tasks.append(CrumbDiscoveryTask(
                task_id=f"crumb_{role}_{idx:03d}", role=role, target=url,
                objective="Use current tab navigation/clicks only; do not reload in a loop; capture natural API traffic and private/business markers.",
                expected_markers=expected, no_refresh=True,
            ))
    return tasks[: int(os.getenv("ALISX_CRUMB_TASK_LIMIT", "40"))]


class CrumbExpander:
    """Small-account intelligence layer: turn sparse captures into safe discovery work.

    It does not exploit. It classifies sparse/empty-account evidence, creates current-tab
    UI/API discovery tasks, and gives downstream chain builders a minimal marker map.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports"):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> CrumbExpansionReport:
        envs = load_dir(self.input_dir)
        markers = _extract_markers(envs)
        low, empty = _low_data(envs, markers)
        enabled = _env_on("ALISX_CRUMB_EXPANDER", "true") or _env_on("ALISX_SMALL_ACCOUNT_MODE", "true")
        tasks = _build_discovery_tasks(envs, low, empty) if enabled and (low or empty or _env_on("ALISX_ALWAYS_RUN_CRUMB_DISCOVERY", "false")) else []
        mode = "small_account" if empty else "low_data" if low else "normal"
        report = CrumbExpansionReport(
            mode=mode,
            low_data=low,
            empty_account_likely=empty,
            markers=markers,
            discovery_tasks=tasks,
            next_action="run UI/current-tab discovery, then rebuild chains and validate as-is" if tasks else "enough data for normal chain validation",
        )
        self.write(report)
        return report

    def write(self, report: CrumbExpansionReport) -> None:
        data = asdict(report)
        (self.reports_dir / "CRUMB_EXPANDER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        (self.reports_dir / "CRUMB_DISCOVERY_TASKS.json").write_text(json.dumps({"tasks": [asdict(t) for t in report.discovery_tasks]}, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Crumb Expander", "", "Small-account mode: build a proof path from sparse evidence instead of waiting for rich accounts.", ""]
        lines += [f"- mode: **{report.mode}**", f"- low_data: **{report.low_data}**", f"- empty_account_likely: **{report.empty_account_likely}**", f"- markers: **{len(report.markers)}**", f"- discovery_tasks: **{len(report.discovery_tasks)}**", ""]
        lines.append("## Marker crumbs")
        for m in report.markers[:60]:
            safe_val = m.value[:140].replace("\n", " ")
            lines.append(f"- `{m.role}` **{m.kind}** `{safe_val}` confidence={m.confidence}")
        lines += ["", "## Discovery tasks"]
        for t in report.discovery_tasks[:80]:
            lines.append(f"- `{t.role}` `{t.method} {t.target}` — {t.objective} no_refresh={t.no_refresh}")
        lines += ["", "## Rule", "Do not refresh pages in a loop. Prefer current-tab clicks/tabs/details/search filters and capture natural API calls."]
        (self.reports_dir / "CRUMB_EXPANDER.md").write_text("\n".join(lines), encoding="utf-8")


def run_crumb_expander(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> CrumbExpansionReport:
    return CrumbExpander(input_dir, reports_dir).run()
