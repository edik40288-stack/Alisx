from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths, classify_method
from alisx.analyzers.extractors import flatten
from alisx.analyzers.noise import is_public_reference_only

URL_RE = re.compile(r"(?P<url>https?://[^\"'\\\s<>]+|/(?:api|graphql|affiliate|en|user|wallet|account|kyc|auth|session|withdraw|deposit|transactions)[^\"'\\\s<>]*)", re.I)
GRAPHQL_OP_RE = re.compile(r"\b(query|mutation)\s+([A-Za-z0-9_]+)?|\b([A-Za-z0-9_]+)\s*\(", re.I)
ID_KEY_RE = re.compile(r"(^|[._\-])(?:id|user[_-]?id|owner[_-]?id|account[_-]?id|wallet[_-]?id|kyc[_-]?id|session[_-]?id|referral[_-]?id|affiliate[_-]?id)($|[._\-])", re.I)
RISKY_FIELD_RE = re.compile(r"(?:role|roles|admin|isAdmin|is_admin|permission|scope|status|verified|isVerified|ownerId|owner_id|userId|user_id|accountId|walletId|kycId)", re.I)
SURFACE_SIGNAL_TERMS = (
    "profile", "user", "session", "security", "affiliate", "referral", "wallet", "account", "balance",
    "deposit", "withdraw", "transactions", "activity", "kyc", "graphql", "settings", "api_key", "auth",
)
NOISE_TERMS = ("_next/", "/cdn/", "/cdn-cgi/", ".js", ".css", "countries", "currencies", "news", "cointelegraph", "charting_library")

@dataclass
class SurfaceItem:
    kind: str
    endpoint: str
    method: str = "GET"
    score: int = 0
    reason: list[str] = field(default_factory=list)
    roles_seen: list[str] = field(default_factory=list)
    source: str = ""

@dataclass
class BusinessRisk:
    endpoint: str
    method: str
    category: str
    score: int
    evidence_paths: list[str]
    reason: str
    proof_strategy: list[str]
    source: str

@dataclass
class NoMoneyReport:
    surfaces: list[SurfaceItem]
    risks: list[BusinessRisk]
    graphql_reads: list[SurfaceItem]
    js_discovered: list[SurfaceItem]
    coverage_actions: list[str]


def _blob_text(value: Any, limit: int = 500_000) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:limit]
    try:
        return json.dumps(value, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(value)[:limit]


def _is_noise(endpoint: str) -> bool:
    e = endpoint.lower()
    return any(x in e for x in NOISE_TERMS) and not any(t in e for t in ("wallet", "account", "user", "kyc", "affiliate"))


def _score_endpoint(endpoint: str, body_text: str = "") -> tuple[int, list[str]]:
    text = (endpoint + " " + body_text[:4000]).lower()
    score = 0
    reasons: list[str] = []
    for term in SURFACE_SIGNAL_TERMS:
        if term in text:
            score += 12
            reasons.append(f"contains:{term}")
    if ID_KEY_RE.search(text):
        score += 15
        reasons.append("has_identifier_key")
    if RISKY_FIELD_RE.search(text):
        score += 20
        reasons.append("has_client_controlled_or_privileged_field")
    if "graphql" in text:
        score += 10
        reasons.append("graphql_surface")
    if _is_noise(endpoint):
        score -= 80
        reasons.append("noise_downranked")
    return max(0, min(100, score)), sorted(set(reasons))


def _endpoint_from_url(url: str) -> str:
    if url.startswith("http"):
        return normalize_endpoint(url)
    return url.split("?")[0]


def _extract_js_endpoints(envs: list[RequestEnvelope]) -> list[SurfaceItem]:
    found: dict[str, SurfaceItem] = {}
    for e in envs:
        text = _blob_text(e.response_body)
        if not text:
            continue
        # JS chunks or large text responses often contain hidden routes/API names.
        if not (".js" in e.url.lower() or len(text) > 3000):
            continue
        for m in URL_RE.finditer(text):
            raw = m.group("url").rstrip(");,]")
            endpoint = _endpoint_from_url(raw)
            if len(endpoint) < 4 or _is_noise(endpoint):
                continue
            score, reason = _score_endpoint(endpoint)
            if score < 10:
                continue
            item = found.get(endpoint)
            if not item or item.score < score:
                found[endpoint] = SurfaceItem("js_discovered_endpoint", endpoint, "GET", score, reason, [e.role.value], e.source)
            else:
                item.roles_seen = sorted(set(item.roles_seen + [e.role.value]))
    return sorted(found.values(), key=lambda x: x.score, reverse=True)[:80]


def _extract_graphql_reads(envs: list[RequestEnvelope]) -> list[SurfaceItem]:
    out: dict[str, SurfaceItem] = {}
    for e in envs:
        if "/graphql" not in e.url.lower():
            continue
        body_text = _blob_text(e.body)
        if "mutation" in body_text.lower():
            continue
        names = set()
        for match in GRAPHQL_OP_RE.finditer(body_text):
            for g in match.groups():
                if g and g.lower() not in {"query", "mutation", "variables", "data"}:
                    names.add(g)
        endpoint = normalize_endpoint(e.url)
        score, reason = _score_endpoint(endpoint, body_text)
        if names:
            score += min(20, len(names) * 3)
            reason.append("operation_names:" + ",".join(sorted(list(names))[:6]))
        key = endpoint + ":" + ",".join(sorted(names))[:80]
        item = out.get(key)
        if not item:
            out[key] = SurfaceItem("graphql_read_surface", endpoint, e.method, min(100, score), sorted(set(reason)), [e.role.value], e.source)
        else:
            item.roles_seen = sorted(set(item.roles_seen + [e.role.value]))
            item.score = max(item.score, min(100, score))
    return sorted(out.values(), key=lambda x: x.score, reverse=True)[:60]


def _business_risks(envs: list[RequestEnvelope]) -> list[BusinessRisk]:
    risks: list[BusinessRisk] = []
    for e in envs:
        endpoint = normalize_endpoint(e.url)
        if _is_noise(endpoint):
            continue
        body_paths = []
        risky_paths = []
        for p, v in flatten(e.body) if e.body is not None else []:
            body_paths.append(p)
            if RISKY_FIELD_RE.search(p) or RISKY_FIELD_RE.search(str(v)[:200]):
                risky_paths.append(p)
        resp_paths = sensitive_paths(e.response_body)
        text = (endpoint + " " + _blob_text(e.body, 4000) + " " + _blob_text(e.response_body, 4000)).lower()
        method_class = classify_method(e.method, e.body).value
        score, reasons = _score_endpoint(endpoint, text)
        if risky_paths:
            risks.append(BusinessRisk(
                endpoint=endpoint,
                method=e.method,
                category="client_controlled_privileged_field",
                score=min(100, score + 25),
                evidence_paths=sorted(set(risky_paths))[:20],
                reason="Request/body contains owner/role/status/verification style fields that must be server-side controlled.",
                proof_strategy=[
                    "Replay baseline on the same authorized account.",
                    "Add harmless/no-op privileged fields only in test scope.",
                    "Read independent after-state and confirm protected state did not change.",
                ],
                source=e.source,
            ))
        if resp_paths and not is_public_reference_only(resp_paths):
            risks.append(BusinessRisk(
                endpoint=endpoint,
                method=e.method,
                category="private_data_boundary",
                score=min(100, score + 20),
                evidence_paths=resp_paths[:20],
                reason="Response contains non-public sensitive paths; verify anonymous/bad_auth and cross-user boundaries.",
                proof_strategy=[
                    "Authenticated control response.",
                    "Anonymous and bad_auth replay must be denied or sanitized.",
                    "Attacker token with victim object must not return victim markers.",
                ],
                source=e.source,
            ))
        if method_class == "mutation" and any(t in text for t in ["withdraw", "deposit", "submit", "cancel", "approve", "verify", "status"]):
            risks.append(BusinessRisk(
                endpoint=endpoint,
                method=e.method,
                category="workflow_state_transition",
                score=min(100, score + 18),
                evidence_paths=sorted(set(body_paths[:15] + resp_paths[:15])),
                reason="Captured state/action endpoint; business rules may fail around order, duplicate submit, or stale state.",
                proof_strategy=[
                    "Capture before-state through independent read endpoint.",
                    "Execute only safe/no-op authorized transition in test scope.",
                    "Replay stale/duplicate action and verify no second effect.",
                ],
                source=e.source,
            ))
    # De-duplicate by category/method/endpoint/evidence.
    uniq: dict[str, BusinessRisk] = {}
    for r in risks:
        key = f"{r.category}:{r.method}:{r.endpoint}:{','.join(r.evidence_paths[:5])}"
        if key not in uniq or uniq[key].score < r.score:
            uniq[key] = r
    return sorted(uniq.values(), key=lambda x: x.score, reverse=True)[:100]


def _direct_surfaces(envs: list[RequestEnvelope]) -> list[SurfaceItem]:
    by_ep: dict[tuple[str, str], SurfaceItem] = {}
    for e in envs:
        endpoint = normalize_endpoint(e.url)
        if _is_noise(endpoint):
            continue
        score, reasons = _score_endpoint(endpoint, _blob_text(e.body, 2000) + " " + _blob_text(e.response_body, 3000))
        if score < 10:
            continue
        sp = sensitive_paths(e.response_body)
        if sp and not is_public_reference_only(sp):
            score += 20
            reasons.append("returns_private_sensitive_paths")
        key = (e.method, endpoint)
        item = by_ep.get(key)
        if not item:
            by_ep[key] = SurfaceItem("captured_no_money_surface", endpoint, e.method, min(100, score), sorted(set(reasons)), [e.role.value], e.source)
        else:
            item.roles_seen = sorted(set(item.roles_seen + [e.role.value]))
            item.score = max(item.score, min(100, score))
            item.reason = sorted(set(item.reason + reasons))
    return sorted(by_ep.values(), key=lambda x: x.score, reverse=True)[:100]


def build_no_money_report(input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports") -> NoMoneyReport:
    envs = load_dir(input_dir)
    report_path = Path(report_dir)
    report_path.mkdir(parents=True, exist_ok=True)
    surfaces = _direct_surfaces(envs)
    js = _extract_js_endpoints(envs)
    gql = _extract_graphql_reads(envs)
    risks = _business_risks(envs)
    coverage_actions = _coverage_actions(surfaces, risks)
    report = NoMoneyReport(surfaces=surfaces, risks=risks, graphql_reads=gql, js_discovered=js, coverage_actions=coverage_actions)
    _write_reports(report, report_path)
    return report


def _coverage_actions(surfaces: list[SurfaceItem], risks: list[BusinessRisk]) -> list[str]:
    text = "\n".join([s.endpoint for s in surfaces] + [r.endpoint for r in risks]).lower()
    actions = []
    targets = {
        "profile/security/session": ["profile", "session", "security"],
        "wallet/account overview": ["wallet", "account", "balance"],
        "affiliate/referral": ["affiliate", "referral"],
        "deposit address/preview": ["deposit"],
        "withdraw form/limits/preview": ["withdraw"],
        "transactions/activity": ["transaction", "activity"],
        "GraphQL me/account/wallet queries": ["graphql"],
    }
    for label, terms in targets.items():
        if not any(t in text for t in terms):
            actions.append(f"Missing no-money flow: open {label} on both attacker and victim accounts.")
    if not actions:
        actions.append("No-money coverage looks broad; next run should focus on same flows in both roles and then verify top risks.")
    return actions


def _write_reports(rep: NoMoneyReport, out: Path) -> None:
    md = [
        "# ALIS NEXUS — No-Money Hunter & Business Logic Surface",
        "",
        "This report is built for new/empty accounts. It does not require deposits or completed KYC; it ranks profile/session/affiliate/wallet/deposit-preview/GraphQL surfaces and business-logic proof paths.",
        "",
        "## Summary",
        f"- captured no-money surfaces: {len(rep.surfaces)}",
        f"- JS-discovered endpoints/routes: {len(rep.js_discovered)}",
        f"- GraphQL read surfaces: {len(rep.graphql_reads)}",
        f"- business risks/proof paths: {len(rep.risks)}",
        "",
        "## Highest-priority business risks",
        "",
    ]
    for i, r in enumerate(rep.risks[:30], 1):
        md += [
            f"### {i}. {r.category} — score {r.score}",
            f"- endpoint: `{r.method} {r.endpoint}`",
            f"- reason: {r.reason}",
            f"- evidence paths: `{', '.join(r.evidence_paths[:12]) or 'n/a'}`",
            "- proof strategy:",
        ]
        md += [f"  - {s}" for s in r.proof_strategy]
        md.append("")
    md += ["## Top no-money surfaces", ""]
    for i, s in enumerate(rep.surfaces[:40], 1):
        md.append(f"{i}. **{s.score}** `{s.method} {s.endpoint}` — roles={','.join(s.roles_seen)} — {', '.join(s.reason[:6])}")
    md += ["", "## GraphQL read surfaces", ""]
    for i, s in enumerate(rep.graphql_reads[:30], 1):
        md.append(f"{i}. **{s.score}** `{s.method} {s.endpoint}` — roles={','.join(s.roles_seen)} — {', '.join(s.reason[:8])}")
    md += ["", "## JS-discovered hidden endpoints/routes", ""]
    for i, s in enumerate(rep.js_discovered[:40], 1):
        md.append(f"{i}. **{s.score}** `{s.endpoint}` — {', '.join(s.reason[:6])}")
    md += ["", "## Coverage actions for empty accounts", ""]
    md += [f"- {a}" for a in rep.coverage_actions]
    (out / "NO_MONEY_HUNTER.md").write_text("\n".join(md), encoding="utf-8")
    (out / "NO_MONEY_HUNTER.json").write_text(json.dumps(asdict(rep), ensure_ascii=False, indent=2), encoding="utf-8")
