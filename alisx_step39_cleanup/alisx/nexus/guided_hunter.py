from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+\-]+@[a-zA-Z0-9\-]+\.[a-zA-Z0-9.\-]+")

NOISE = (
    "/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "sentry.io", "posthog.com",
    "google-analytics.com", "favicon", "/fonts/", "/assets/", "cointelegraph", "countries", "currencies",
)
HIGH_VALUE = (
    "graphql", "kyc", "pnl", "wallet", "balance", "payment", "transaction", "account", "affiliate",
    "referral", "profile", "session", "security", "mfa", "api", "key", "limit", "settings", "withdraw", "deposit",
)
STATE_WORDS = (
    "status", "approval_status", "kyc_status", "mfa_status", "verified", "pending", "submitted", "active",
    "disabled", "enabled", "limit", "step", "stage", "state", "role", "fee_group", "commission", "balance",
)
CRITICAL_BODY_FIELDS = (
    "user_id", "userId", "account_id", "wallet_id", "payment_id", "transaction_id", "owner", "owner_id",
    "role", "admin", "is_admin", "verified", "status", "approval_status", "kyc_status", "commissionPlanId",
    "fee_group_id", "limit_group", "mfa_status", "amount", "balance", "slug", "email", "phone",
)

@dataclass
class GuidedCase:
    case_id: str
    title: str
    category: str
    priority: int
    endpoint: str
    method: str
    roles_seen: list[str]
    why_it_matters: list[str]
    weak_spot: str
    prerequisites: list[str]
    safe_manual_steps: list[str]
    expected_protected: str
    confirmed_if: str
    protected_if: str
    suggested_tool_run: str
    notes: list[str] = field(default_factory=list)
    source_examples: list[str] = field(default_factory=list)


def _json(v: Any) -> str:
    try:
        return json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return str(v)


def _flatten(v: Any, prefix: str = "") -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(v, dict):
        for k, val in v.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.append((p, val))
            out.extend(_flatten(val, p))
    elif isinstance(v, list):
        for i, val in enumerate(v[:30]):
            p = f"{prefix}[{i}]"
            out.append((p, val))
            out.extend(_flatten(val, p))
    return out


def _endpoint(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


def _is_noise(url: str) -> bool:
    u = url.lower()
    return any(x in u for x in NOISE)


def _ids(env: RequestEnvelope) -> set[str]:
    return set(UUID_RE.findall(env.url + " " + _json(env.body) + " " + _json(env.response_body)))


def _emails(env: RequestEnvelope) -> set[str]:
    return set(EMAIL_RE.findall(_json(env.response_body)))


def _critical_paths(value: Any) -> list[str]:
    hits = []
    for path, _val in _flatten(value):
        low = path.lower().replace("-", "_")
        if any(f.lower() in low for f in CRITICAL_BODY_FIELDS) or any(s in low for s in STATE_WORDS):
            hits.append(path)
    return sorted(set(hits))[:40]


def _category(env: RequestEnvelope) -> str:
    blob = (env.url + " " + _json(env.body)[:1200] + " " + _json(env.response_body)[:1200]).lower()
    if "graphql" in blob:
        if "mutation" in blob:
            return "graphql_mutation"
        return "graphql_read"
    for c in ("kyc", "wallet", "pnl", "payment", "transaction", "account", "affiliate", "profile", "session", "security", "mfa", "withdraw", "deposit", "settings", "referral"):
        if c in blob:
            return c
    return "api"


def _score(env: RequestEnvelope) -> int:
    if _is_noise(env.url):
        return 0
    blob = (env.url + " " + _json(env.body)[:1600] + " " + _json(env.response_body)[:2500]).lower()
    score = 0
    for term in HIGH_VALUE:
        if term in blob:
            score += 10
    if _ids(env):
        score += 20
    if _emails(env):
        score += 8
    cp = _critical_paths(env.body) + _critical_paths(env.response_body)
    score += min(45, len(cp) * 4)
    if env.status and 200 <= int(env.status) < 300:
        score += 8
    if env.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        score += 10
    return score


def _roles_for_endpoint(envs: list[RequestEnvelope], endpoint: str) -> list[str]:
    roles = sorted({str(e.role.value) for e in envs if _endpoint(e.url) == endpoint})
    return roles or ["unknown"]


def _flow_steps(envs: list[RequestEnvelope], role: Role, limit: int = 8) -> list[str]:
    seq = []
    for e in envs:
        if e.role == role and not _is_noise(e.url):
            seq.append(f"{e.method} {_endpoint(e.url)} -> {e.status or 'unknown'} ({_category(e)})")
        if len(seq) >= limit:
            break
    return seq


def _manual_steps_for(env: RequestEnvelope, case_id: str) -> tuple[list[str], str, str, str]:
    cat = _category(env)
    if cat in {"kyc", "account", "wallet", "payment", "transaction", "pnl", "affiliate", "profile", "session"} or _ids(env):
        steps = [
            "Сделай свежий attach-capture с keep-secrets, чтобы токены/куки были живыми.",
            "Открой этот же flow в attacker и victim, чтобы появились парные объекты/ответы.",
            "Запусти precision/guided replay: сначала оригинал должен повториться в Chrome-контексте, иначе кейс помечается REPLAY_FAILED.",
            "Если оригинал валиден, проверь только read/preview-вариант: attacker-context -> victim-owned identifier, без изменения чужих данных.",
            "Сравни семантические маркеры: owner/user_id/email/status/balance/kyc/payment_id. Не считай одинаковый публичный ответ багом.",
        ]
        return steps, "403/404 или ответ без чужих приватных маркеров.", "200 + приватный marker другого пользователя/объекта или успешный доступ к restricted summary там, где должен быть deny.", "403/404/empty scoped result, либо ответ содержит только данные текущего пользователя."
    if cat.startswith("graphql"):
        steps = [
            "Сделай свежий capture на странице, которая породила эту GraphQL operation.",
            "Выполни browser-native replay оригинальной operation через тот же Chrome-контекст.",
            "Сравни auth matrix: attacker, victim, no-auth, bad-auth. Для no/bad-auth ожидай GraphQL auth error.",
            "Если операция read-only, проверь pagination/limit только в безопасных пределах и сравни owner markers.",
            "Для mutation не выполняй destructive replay; сделай proof-plan и ищи безопасный preview/no-op вариант.",
        ]
        return steps, "AUTH_GUARD error для no/bad-auth; scoped data только текущего пользователя для auth-context.", "GraphQL возвращает приватные поля без валидного auth или возвращает чужой owner marker в контексте другого пользователя.", "AUTH_GUARD_NO_JWT_FOUND / JWT_TOKEN_NOT_AUTHORIZED или корректно scoped response."
    steps = [
        "Проверь, что endpoint не является публичным reference/static ресурсом.",
        "Сделай browser-native replay оригинального запроса.",
        "Проверь auth/no-auth/bad-auth только если endpoint содержит приватные маркеры.",
    ]
    return steps, "Публичные данные или deny для protected endpoint.", "Protected endpoint отдаёт приватные данные без корректного доступа.", "Публичный/статический ответ или корректный deny."


def _weak_spot(env: RequestEnvelope) -> tuple[str, list[str], list[str]]:
    cat = _category(env)
    body_paths = _critical_paths(env.body)
    resp_paths = _critical_paths(env.response_body)
    ids = sorted(_ids(env))[:6]
    why = []
    notes = []
    if ids:
        why.append(f"В запросе/ответе есть объектные UUID: {', '.join(ids[:3])}.")
    if resp_paths:
        why.append(f"Ответ содержит state/owner/security поля: {', '.join(resp_paths[:6])}.")
    if body_paths:
        why.append(f"Тело запроса содержит управляемые клиентом поля: {', '.join(body_paths[:6])}.")
    if env.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        why.append("Метод меняет или инициирует действие, поэтому нужен before/after snapshot и safe/no-op replay.")
    if cat == "graphql_read":
        why.append("GraphQL read-operation может возвращать больше полей, чем UI реально показывает.")
    if cat == "graphql_mutation":
        why.append("GraphQL mutation — зона бизнес-логики; автоматом не выполнять без safe preview/no-op.")
    if not why:
        why.append("Endpoint выглядит приватным/прикладным, но нужен fresh replay для проверки контекста.")
    if cat in {"kyc", "wallet", "payment", "transaction", "pnl", "account"}:
        weak = "ownership/state boundary: проверить, правильно ли сервер связывает объект с текущим пользователем."
    elif cat in {"affiliate", "profile", "settings"}:
        weak = "client-trust/mass-assignment boundary: проверить, игнорируются ли запрещённые поля и нет ли 500 на допустимых no-op вариациях."
    elif cat.startswith("graphql"):
        weak = "GraphQL permission boundary: проверить scope, auth guard, overfetching и безопасную pagination-границу."
    elif cat in {"session", "security", "mfa"}:
        weak = "session/security state boundary: проверить, не выдаются ли security-маркеры в неверном контексте."
    else:
        weak = "auth boundary: проверить, private ли endpoint и корректно ли работает deny."
    notes.append("Реальные bypass-векторы для ручной проверки: lost ownership check, stale object id, role/state drift, overbroad GraphQL field, duplicate JSON keys, pagination limit abuse, cache/scope mismatch, CSRF/header mismatch. Проверять только как minimal proof, без выгрузки/изменения чужих данных.")
    if any(w in env.url.lower() for w in ("withdraw", "payment", "transfer", "order")):
        notes.append("Финансовый/опасный flow: не выполнять action. Нужен только preview/read/snapshot или sandbox-объект.")
    return weak, why, notes


def build_guided_cases(input_dir: str | Path, reports_dir: str | Path = "data/reports", *, top: int = 40, min_score: int = 25) -> list[GuidedCase]:
    envs = load_dir(input_dir)
    scored = sorted(((e, _score(e)) for e in envs if not _is_noise(e.url)), key=lambda x: x[1], reverse=True)
    selected: list[RequestEnvelope] = []
    seen = set()
    for e, s in scored:
        if s < min_score:
            continue
        key = (e.method.upper(), _endpoint(e.url), _category(e))
        if "graphql" in e.url.lower():
            body = e.body if isinstance(e.body, dict) else {}
            key = (e.method.upper(), _endpoint(e.url), str(body.get("operationName") or body.get("query", "")[:80]))
        if key in seen:
            continue
        seen.add(key)
        selected.append(e)
        if len(selected) >= top:
            break
    cases: list[GuidedCase] = []
    for idx, e in enumerate(selected, start=1):
        case_id = f"CASE-{idx:03d}"
        ep = _endpoint(e.url)
        cat = _category(e)
        weak, why, notes = _weak_spot(e)
        steps, expected, confirmed, protected = _manual_steps_for(e, case_id)
        roles = _roles_for_endpoint(envs, ep)
        prereq = [
            "Свежий capture с двумя живыми Chrome-сессиями attacker/victim.",
            "Оригинальный запрос должен replay'иться через CDP-native engine с тем же статусом/семантикой.",
        ]
        if len(roles) < 2 and cat not in {"graphql_read", "graphql_mutation"}:
            prereq.append("Желательно получить paired attacker/victim traffic для этого же flow; без пары ownership-proof будет слабым.")
        if e.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            prereq.append("Нужен before/after snapshot; destructive action запрещён, ищи preview/no-op/sandbox вариант.")
        cases.append(GuidedCase(
            case_id=case_id,
            title=f"{cat.upper()} boundary check on {ep}",
            category=cat,
            priority=_score(e),
            endpoint=ep,
            method=e.method.upper(),
            roles_seen=roles,
            why_it_matters=why,
            weak_spot=weak,
            prerequisites=prereq,
            safe_manual_steps=steps,
            expected_protected=expected,
            confirmed_if=confirmed,
            protected_if=protected,
            suggested_tool_run=f"python scripts/alisx.py precision --input {input_dir} --top 120 --min-score 25 --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333",
            notes=notes,
            source_examples=[e.source],
        ))
    write_guided_reports(cases, envs, reports_dir)
    return cases


def _write_md_case(c: GuidedCase) -> str:
    lines = [
        f"## {c.case_id} — {c.title}",
        f"- priority: **{c.priority}**",
        f"- category: `{c.category}`",
        f"- method: `{c.method}`",
        f"- endpoint: `{c.endpoint}`",
        f"- roles seen: {', '.join(c.roles_seen)}",
        "",
        "### Почему это слабое место",
    ]
    lines += [f"- {x}" for x in c.why_it_matters]
    lines += ["", "### Где может быть ошибка", f"- {c.weak_spot}", "", "### Что должно быть готово"]
    lines += [f"- {x}" for x in c.prerequisites]
    lines += ["", "### Как проверить безопасно вручную"]
    lines += [f"{i}. {x}" for i, x in enumerate(c.safe_manual_steps, start=1)]
    lines += [
        "",
        "### Контракт доказательства",
        f"- protected if: {c.protected_if}",
        f"- confirmed if: {c.confirmed_if}",
        f"- expected protected result: {c.expected_protected}",
        "",
        "### Команда для связанного анализа",
        f"```powershell\n{c.suggested_tool_run}\n```",
        "",
        "### Реальные bypass-кейсы для ручной проверки (без автообхода)",
    ]
    lines += [f"- {x}" for x in c.notes]
    lines += ["", "### Источник", *[f"- `{s}`" for s in c.source_examples], ""]
    return "\n".join(lines)


def write_guided_reports(cases: list[GuidedCase], envs: list[RequestEnvelope], reports_dir: str | Path) -> None:
    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "GUIDED_THINKING_CASES.json").write_text(json.dumps([asdict(c) for c in cases], ensure_ascii=False, indent=2), encoding="utf-8")
    flow_att = _flow_steps(envs, Role.ATTACKER)
    flow_vic = _flow_steps(envs, Role.VICTIM)
    md = [
        "# ALIS Guided Thinking Layer",
        "",
        "Этот отчёт не является авто-взломом. Это proof-oriented карта: где вероятна слабость, почему, как проверить минимальным безопасным доказательством и какой результат считать багом.",
        "",
        "## Быстрая карта наблюденных flow",
        "",
        "### attacker flow sample",
        *([f"- {x}" for x in flow_att] if flow_att else ["- нет attacker flow"]),
        "",
        "### victim flow sample",
        *([f"- {x}" for x in flow_vic] if flow_vic else ["- нет victim flow"]),
        "",
        "## Как пользоваться",
        "1. Запусти свежий attach-capture с живыми attacker/victim Chrome.",
        "2. Накликай flow из выбранного CASE, чтобы получить актуальные токены/куки и paired traffic.",
        "3. Запусти precision hunter через CDP-native replay.",
        "4. Смотри только proof contract: CONFIRMED есть только при фактическом mismatch, не по теории.",
        "",
        "## Cases",
        "",
    ]
    if not cases:
        md.append("Нет сильных кейсов. Нужен более богатый capture: profile/security/session/wallet/affiliate/KYC flows.")
    else:
        md.extend(_write_md_case(c) for c in cases)
    (out / "GUIDED_THINKING_CASES.md").write_text("\n".join(md), encoding="utf-8")


def run_guided_hunter(input_dir: str = "data/input", reports_dir: str = "data/reports", top: int = 40, min_score: int = 25) -> list[GuidedCase]:
    return build_guided_cases(input_dir, reports_dir, top=top, min_score=min_score)
