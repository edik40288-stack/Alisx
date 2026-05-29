from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.guided_hunter import GuidedCase, build_guided_cases
from alisx.nexus.logic_fusion import build_logic_fusion

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

HIGH_VALUE_FLOWS = {
    "kyc": 95,
    "wallet": 90,
    "payment": 90,
    "transaction": 88,
    "pnl": 85,
    "session": 82,
    "security": 82,
    "mfa": 82,
    "affiliate": 75,
    "profile": 68,
    "graphql_read": 74,
    "graphql_mutation": 70,
}

NOISE_HINTS = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "sentry.io", "posthog.com", "google-analytics.com", "countries", "currencies", "cointelegraph")

STATE_HINTS = ("status", "state", "step", "stage", "verified", "pending", "submitted", "active", "mfa", "kyc", "approval", "limit", "balance")
OWNER_HINTS = ("user_id", "userid", "owner", "account_id", "wallet_id", "payment_id", "transaction_id", "affiliate", "slug")

@dataclass
class FlowObservation:
    flow_id: str
    name: str
    roles_seen: list[str]
    endpoints: list[str]
    states: list[str]
    objects: list[str]
    missing_for_proof: list[str] = field(default_factory=list)

@dataclass
class NoviceCase:
    case_id: str
    title: str
    confidence: str
    score: int
    category: str
    endpoint: str
    why_this_is_first: list[str]
    do_this_now: list[str]
    one_command: str
    bug_if: str
    protected_if: str
    next_if_protected: str
    needs_more_data_if: str
    expected_time: str = "2–5 минут"
    risk_control: str = "Read/preview only. Не нажимать submit/confirm для денег, KYC, MFA, паролей и переводов."
    source_case: str | None = None
    chain_id: str | None = None
    chain_bonus: int = 0


def _j(v: Any) -> str:
    try:
        return json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return str(v)


def _is_noise(url: str) -> bool:
    return any(x in url.lower() for x in NOISE_HINTS)


def _endpoint(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


def _category_from_blob(url: str, body: Any = None, resp: Any = None) -> str:
    blob = (url + " " + _j(body)[:1500] + " " + _j(resp)[:2500]).lower()
    if "graphql" in blob:
        return "graphql_mutation" if "mutation" in blob else "graphql_read"
    for c in ("kyc", "wallet", "payment", "transaction", "pnl", "affiliate", "profile", "session", "security", "mfa"):
        if c in blob:
            return c
    return "api"


def _flatten(v: Any, prefix: str = "") -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(v, dict):
        for k, val in v.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.append((p, val))
            out.extend(_flatten(val, p))
    elif isinstance(v, list):
        for i, val in enumerate(v[:25]):
            p = f"{prefix}[{i}]"
            out.append((p, val))
            out.extend(_flatten(val, p))
    return out


def _states(e: RequestEnvelope) -> list[str]:
    hits: list[str] = []
    for path, val in _flatten(e.response_body) + _flatten(e.body):
        low = path.lower().replace("-", "_")
        if any(h in low for h in STATE_HINTS):
            if isinstance(val, (str, int, float, bool)):
                hits.append(f"{path}={val}")
            else:
                hits.append(path)
    return sorted(set(hits))[:12]


def _objects(e: RequestEnvelope) -> list[str]:
    ids = sorted(set(UUID_RE.findall(e.url + " " + _j(e.body) + " " + _j(e.response_body))))[:8]
    owner_paths = []
    for path, val in _flatten(e.response_body) + _flatten(e.body):
        low = path.lower().replace("-", "_")
        if any(h in low for h in OWNER_HINTS):
            if isinstance(val, (str, int, float, bool)):
                owner_paths.append(f"{path}={val}")
            else:
                owner_paths.append(path)
    return ids + sorted(set(owner_paths))[:10]


def build_flow_observations(input_dir: str | Path) -> list[FlowObservation]:
    envs = [e for e in load_dir(input_dir) if not _is_noise(e.url)]
    buckets: dict[str, list[RequestEnvelope]] = {}
    for e in envs:
        cat = _category_from_blob(e.url, e.body, e.response_body)
        if cat == "api":
            continue
        buckets.setdefault(cat, []).append(e)
    flows: list[FlowObservation] = []
    for idx, (cat, items) in enumerate(sorted(buckets.items()), 1):
        endpoints = sorted({_endpoint(e.url) for e in items})[:12]
        roles = sorted({e.role.value for e in items})
        states: list[str] = []
        objects: list[str] = []
        for e in items[:50]:
            states.extend(_states(e))
            objects.extend(_objects(e))
        missing: list[str] = []
        if not {"attacker", "victim"}.issubset(set(roles)):
            missing.append("нужен paired attacker/victim traffic для этого flow")
        if not objects:
            missing.append("не найдены object ids/owner markers")
        if cat in {"payment", "wallet", "transaction", "pnl"} and not any("balance" in s.lower() or "status" in s.lower() for s in states):
            missing.append("нужен before/after state snapshot по balance/status")
        flows.append(FlowObservation(
            flow_id=f"FLOW-{idx:03d}",
            name=cat,
            roles_seen=roles,
            endpoints=endpoints,
            states=sorted(set(states))[:20],
            objects=sorted(set(objects))[:20],
            missing_for_proof=missing,
        ))
    return sorted(flows, key=lambda f: HIGH_VALUE_FLOWS.get(f.name, 10), reverse=True)


def _confidence(score: int, missing_count: int) -> str:
    adjusted = score - missing_count * 12
    if adjusted >= 95:
        return "VERY_HIGH"
    if adjusted >= 75:
        return "HIGH"
    if adjusted >= 55:
        return "MEDIUM"
    return "LOW"


def _case_from_guided(c: GuidedCase, idx: int, input_dir: str | Path) -> NoviceCase:
    base = HIGH_VALUE_FLOWS.get(c.category, 45) + min(45, c.priority // 2)
    if len(c.roles_seen) >= 2:
        base += 15
    if "UUID" in " ".join(c.why_it_matters) or re.search(UUID_RE, c.endpoint):
        base += 15
    missing = 0
    prereq_blob = " ".join(c.prerequisites).lower()
    if "paired" in prereq_blob or "желательно" in prereq_blob:
        missing += 1
    score = max(0, min(100, base - missing * 10))
    confidence = _confidence(score, missing)
    case_id = f"START-{idx:03d}"
    endpoint_short = c.endpoint.replace("https://", "")
    why = [
        f"Категория `{c.category}` обычно даёт реальные баги чаще, чем статика/справочники.",
        f"Увиден endpoint: {endpoint_short}",
    ] + c.why_it_matters[:3]
    steps = [
        "Убедись, что открыты две живые Chrome-сессии: attacker на 9222 и victim на 9333.",
        "Сделай свежий attach-capture именно по этому flow в обоих аккаунтах: открой страницу/раздел, где появился endpoint.",
        "Не выполняй destructive submit. Нужны только read/preview/details/navigation действия.",
        "Запусти команду ниже. Бот сначала проверит replay оригинала, потом даст protected/suspect/confirmed по safe proof-contract.",
    ]
    one_cmd = f"python scripts/alisx.py precision --input {input_dir} --top 80 --min-score 25 --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333"
    return NoviceCase(
        case_id=case_id,
        title=f"Проверь сначала: {c.category.upper()} — {endpoint_short}",
        confidence=confidence,
        score=score,
        category=c.category,
        endpoint=c.endpoint,
        why_this_is_first=why,
        do_this_now=steps,
        one_command=one_cmd,
        bug_if=c.confirmed_if,
        protected_if=c.protected_if,
        next_if_protected="Если protected — переходи к следующему START-case. Не долби этот endpoint повторно без нового состояния.",
        needs_more_data_if="Если REPLAY_FAILED/BAD_CAPTURE — обнови токены: снова attach, открой тот же flow в обоих аккаунтах, затем Ctrl+C.",
        source_case=c.case_id,
    )


def build_novice_cases(input_dir: str | Path, reports_dir: str | Path = "data/reports", *, top: int = 5, min_score: int = 25) -> list[NoviceCase]:
    guided = build_guided_cases(input_dir, reports_dir, top=max(top * 4, 20), min_score=min_score)
    logic_cases = build_logic_fusion(input_dir, reports_dir, top=max(top * 2, 8))
    best_chain_by_flow = {c.flow: c for c in sorted(logic_cases, key=lambda x: x.score, reverse=True)}
    cases = []
    for idx, gc in enumerate(guided):
        nc = _case_from_guided(gc, idx + 1, input_dir)
        chain = best_chain_by_flow.get(nc.category)
        if chain:
            nc.chain_id = chain.chain_id
            nc.chain_bonus = min(18, max(0, chain.score // 6))
            nc.score = min(100, nc.score + nc.chain_bonus)
            nc.why_this_is_first.append(f"Logic Fusion связал это с `{chain.chain_id}`: flow={chain.flow}, roles={','.join(chain.roles_seen)}, objects={len(chain.objects)}, states={len(chain.states)}.")
            if chain.next_action:
                nc.do_this_now.insert(2, f"Logic Fusion next action: {chain.next_action}")
            if chain.state_mutations:
                nc.do_this_now.append("State mutation safe-plan: " + chain.state_mutations[0])
            if chain.adaptive_retries:
                nc.next_if_protected = "Если protected — " + chain.adaptive_retries[0]
        cases.append(nc)
    cases = sorted(cases, key=lambda c: c.score, reverse=True)[:top]
    flows = build_flow_observations(input_dir)
    write_novice_reports(cases, flows, reports_dir)
    return cases


def _md_case(c: NoviceCase) -> str:
    lines = [
        f"## {c.case_id} — {c.title}",
        f"- confidence: **{c.confidence}**",
        f"- score: **{c.score}/100**",
        f"- category: `{c.category}`",
        f"- endpoint: `{c.endpoint}`",
        f"- logic chain: `{c.chain_id or 'none'}` bonus={c.chain_bonus}",
        f"- expected time: {c.expected_time}",
        "",
        "### Почему это первая цель",
    ]
    lines += [f"- {x}" for x in c.why_this_is_first]
    lines += ["", "### Сделай сейчас"]
    lines += [f"{i}. {x}" for i, x in enumerate(c.do_this_now, 1)]
    lines += [
        "",
        "### Одна команда",
        "```powershell",
        c.one_command,
        "```",
        "",
        "### Как понять результат",
        f"- БАГ если: {c.bug_if}",
        f"- НЕ БАГ если: {c.protected_if}",
        f"- ПЛОХОЙ СБОР если: {c.needs_more_data_if}",
        "",
        "### Дальше",
        f"- {c.next_if_protected}",
        f"- safety: {c.risk_control}",
        "",
    ]
    return "\n".join(lines)


def write_novice_reports(cases: list[NoviceCase], flows: list[FlowObservation], reports_dir: str | Path) -> None:
    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "NOVICE_START_HERE.json").write_text(json.dumps({"cases": [asdict(c) for c in cases], "flows": [asdict(f) for f in flows]}, ensure_ascii=False, indent=2), encoding="utf-8")
    md = [
        "# ALIS Novice Mode — Start Here",
        "",
        "Цель отчёта: не завалить тебя 50 гипотезами, а дать 3–5 проверок в правильном порядке. Каждый кейс должен отвечать: что сделать, почему, что считается багом, что считается защитой.",
        "",
        "## Если ты новичок — порядок такой",
        "1. Бери только CASE-001 / START-001.",
        "2. Делай ровно команду и шаги из кейса.",
        "3. Если PROTECTED — не спорь с endpoint, переходи к следующему.",
        "4. Если REPLAY_FAILED — проблема не в баге, а в старых токенах/плохом capture.",
        "5. Если SUSPECT/CONFIRMED — сохраняй отчёт и проверяй руками минимальное доказательство.",
        "",
        "## Что бот понял о бизнес-flow",
    ]
    if not flows:
        md.append("- Пока нет сильных flow. Нужен capture с profile/security/session/wallet/affiliate/KYC/transaction.")
    for f in flows[:8]:
        md += [
            f"### {f.flow_id} — {f.name}",
            f"- roles: {', '.join(f.roles_seen) if f.roles_seen else 'none'}",
            f"- endpoints: {len(f.endpoints)}",
            f"- objects/owner markers: {len(f.objects)}",
            f"- states: {len(f.states)}",
        ]
        if f.missing_for_proof:
            md += ["- missing:"] + [f"  - {x}" for x in f.missing_for_proof]
        if f.endpoints:
            md += ["- examples:"] + [f"  - `{x}`" for x in f.endpoints[:3]]
        md.append("")
    md += ["## Top проверок", ""]
    if not cases:
        md.append("Нет готовых новичковых кейсов. Сначала сделай capture с двумя аккаунтами и включи --keep-secrets.")
    else:
        md.extend(_md_case(c) for c in cases)
    (out / "NOVICE_START_HERE.md").write_text("\n".join(md), encoding="utf-8")


def run_novice_triage(input_dir: str = "data/input", reports_dir: str = "data/reports", top: int = 5, min_score: int = 25) -> list[NoviceCase]:
    return build_novice_cases(input_dir, reports_dir, top=top, min_score=min_score)


def run_best_case(input_dir: str = "data/input", reports_dir: str = "data/reports", min_score: int = 25) -> NoviceCase | None:
    cases = build_novice_cases(input_dir, reports_dir, top=1, min_score=min_score)
    return cases[0] if cases else None
