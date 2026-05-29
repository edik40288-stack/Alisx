from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

NOISE = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "sentry.io", "posthog.com", "google-analytics.com", "favicon", "fonts")
DANGEROUS_ACTION_HINTS = ("withdraw", "transfer", "delete", "remove", "password", "mfa", "kyc/submit", "order", "trade", "confirm")
FLOW_KEYWORDS = {
    "auth": ("login", "auth", "cognito", "session", "validate", "logout"),
    "security": ("security", "mfa", "2fa", "api key", "apikey", "anti_phishing"),
    "profile": ("profile", "settings", "user"),
    "kyc": ("kyc", "verification", "sumsub"),
    "wallet": ("wallet", "balance", "deposit", "withdraw", "currency"),
    "transaction": ("transaction", "payment", "pnl", "activity"),
    "affiliate": ("affiliate", "referral", "commission", "slug"),
    "graphql": ("graphql",),
}
STATE_WORDS = ("status", "state", "step", "stage", "verified", "pending", "submitted", "active", "disabled", "enabled", "approval", "limit", "balance", "mfa", "kyc")
OWNER_WORDS = ("user_id", "userid", "userId", "owner", "owner_id", "account_id", "wallet_id", "payment_id", "transaction_id", "affiliate", "session")

@dataclass
class ChainStep:
    role: str
    method: str
    url: str
    endpoint: str
    flow: str
    action: str
    status: int | None
    objects: list[str] = field(default_factory=list)
    states: list[str] = field(default_factory=list)
    source: str = ""

@dataclass
class ScenarioChainCase:
    chain_id: str
    flow: str
    roles_seen: list[str]
    steps: list[ChainStep]
    objects: list[str]
    states: list[str]
    weak_spots: list[str]
    state_mutations: list[str]
    adaptive_retries: list[str]
    proof_goal: str
    next_action: str
    score: int
    status: str = "READY_TO_TEST"


def _j(v: Any) -> str:
    try:
        return json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return str(v)


def _endpoint(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


def _is_noise(url: str) -> bool:
    return any(x in url.lower() for x in NOISE)


def _flow(env: RequestEnvelope) -> str:
    blob = (env.url + " " + _j(env.body)[:1000] + " " + _j(env.response_body)[:1600]).lower()
    # More specific before graphql because every body can be GraphQL but the operation itself may be wallet/session/etc.
    for name in ("kyc", "wallet", "transaction", "affiliate", "security", "auth", "profile"):
        if any(k.lower() in blob for k in FLOW_KEYWORDS[name]):
            return name
    if "graphql" in blob:
        return "graphql"
    return "api"


def _action(env: RequestEnvelope) -> str:
    m = env.method.upper()
    blob = (env.url + " " + _j(env.body)[:1000]).lower()
    if "graphql" in env.url.lower() and "mutation" in blob:
        return "mutate"
    if m in {"GET", "HEAD"}:
        if "validate" in blob:
            return "validate"
        if any(x in blob for x in ("summary", "activity", "transactions", "payments")):
            return "list/read-summary"
        return "read"
    if m in {"POST", "PUT", "PATCH"}:
        if any(x in blob for x in ("preview", "quote", "validate", "check")):
            return "preview/validate"
        if "slug" in blob or "profile" in blob or "settings" in blob:
            return "safe-profile-update"
        return "state-change-candidate"
    return "unknown"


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


def _states(env: RequestEnvelope) -> list[str]:
    out: list[str] = []
    for path, val in _flatten(env.body) + _flatten(env.response_body):
        low = path.lower().replace("-", "_")
        if any(w in low for w in STATE_WORDS):
            if isinstance(val, (str, int, float, bool)):
                out.append(f"{path}={val}")
            else:
                out.append(path)
    return sorted(set(out))[:20]


def _objects(env: RequestEnvelope) -> list[str]:
    blob = env.url + " " + _j(env.body) + " " + _j(env.response_body)
    ids = list(sorted(set(UUID_RE.findall(blob))))[:12]
    fields: list[str] = []
    for path, val in _flatten(env.body) + _flatten(env.response_body):
        low = path.lower().replace("-", "_")
        if any(w.lower() in low for w in OWNER_WORDS):
            if isinstance(val, (str, int, float, bool)):
                fields.append(f"{path}={val}")
            else:
                fields.append(path)
    return ids + sorted(set(fields))[:16]


def _sort_key(env: RequestEnvelope) -> str:
    return str(env.captured_at or env.source)


class ScenarioChainer:
    """Builds stateful business-flow chains from passive capture.

    It does not execute destructive operations. It converts raw traffic into proof-ready chains:
    flow -> state -> cross-user/object edge -> next safe check.
    """

    def __init__(self, envs: list[RequestEnvelope]):
        self.envs = [e for e in envs if e.role in {Role.ATTACKER, Role.VICTIM} and not _is_noise(e.url)]

    def build_steps(self) -> list[ChainStep]:
        steps: list[ChainStep] = []
        for e in sorted(self.envs, key=_sort_key):
            flow = _flow(e)
            if flow == "api":
                continue
            steps.append(ChainStep(
                role=e.role.value,
                method=e.method,
                url=e.url,
                endpoint=_endpoint(e.url),
                flow=flow,
                action=_action(e),
                status=e.status,
                objects=_objects(e),
                states=_states(e),
                source=e.source,
            ))
        return steps

    def build_cases(self, top: int = 12) -> list[ScenarioChainCase]:
        steps = self.build_steps()
        buckets: dict[str, list[ChainStep]] = {}
        for s in steps:
            buckets.setdefault(s.flow, []).append(s)
        cases: list[ScenarioChainCase] = []
        for idx, (flow, group) in enumerate(sorted(buckets.items()), 1):
            roles = sorted({s.role for s in group})
            objects = sorted({o for s in group for o in s.objects})[:30]
            states = sorted({st for s in group for st in s.states})[:30]
            weak = self._weak_spots(flow, group, roles, objects, states)
            muts = StateMutationPlanner().plan(flow, group, states, objects)
            retries = AdaptiveRetryPlanner().plan(flow, group, roles, objects)
            score = self._score(flow, group, roles, objects, states, weak, muts, retries)
            cases.append(ScenarioChainCase(
                chain_id=f"CHAIN-{idx:03d}",
                flow=flow,
                roles_seen=roles,
                steps=group[:12],
                objects=objects,
                states=states,
                weak_spots=weak,
                state_mutations=muts,
                adaptive_retries=retries,
                proof_goal=self._proof_goal(flow, roles, objects),
                next_action=self._next_action(flow, roles, objects, states),
                score=score,
            ))
        return sorted(cases, key=lambda c: c.score, reverse=True)[:top]

    def _weak_spots(self, flow: str, steps: list[ChainStep], roles: list[str], objects: list[str], states: list[str]) -> list[str]:
        out: list[str] = []
        if len(roles) >= 2 and objects:
            out.append("cross-user ownership boundary: есть два пользователя и object/owner markers для сравнения")
        if states:
            out.append("state boundary: найдены status/state поля, можно искать неправильный переход или drift")
        if any(s.action == "state-change-candidate" for s in steps):
            out.append("mutation boundary: есть запрос, похожий на изменение состояния; нужен before/after snapshot")
        if flow == "graphql":
            out.append("GraphQL boundary: проверить overfetching, pagination limit и auth matrix для read operations")
        if flow in {"wallet", "transaction", "pnl"}:
            out.append("financial read boundary: проверять только read/summary/preview, искать scope mismatch без действий")
        if not out:
            out.append("insufficient signal: нужен свежий capture с двумя ролями и объектными маркерами")
        return out

    def _proof_goal(self, flow: str, roles: list[str], objects: list[str]) -> str:
        if len(roles) >= 2 and objects:
            return "Доказать, что cross-user read/summary корректно deny/scope: attacker не видит victim marker и наоборот."
        if flow in {"wallet", "transaction", "pnl"}:
            return "Доказать корректность financial summary scope: no/bad-auth deny, свой токен видит только свои данные."
        if flow == "graphql":
            return "Доказать корректность GraphQL permission boundary: no/bad-auth auth error, read fields scoped current user."
        return "Доказать корректность auth/state boundary через browser-native replay и semantic diff."

    def _next_action(self, flow: str, roles: list[str], objects: list[str], states: list[str]) -> str:
        if len(roles) < 2:
            return f"Сделай этот же {flow} flow во втором аккаунте, чтобы появилась attacker/victim пара."
        if not objects:
            return f"Открой details/summary страницы в {flow}, чтобы появились object ids/owner markers."
        if not states and flow in {"kyc", "wallet", "affiliate", "profile"}:
            return f"Сделай safe navigation/details в {flow}, чтобы появились status/state поля; submit не нажимать."
        return "Запусти run-best/novice: этот chain готов к safe proof-check."

    def _score(self, flow: str, steps: list[ChainStep], roles: list[str], objects: list[str], states: list[str], weak: list[str], muts: list[str], retries: list[str]) -> int:
        base = {"kyc": 85, "wallet": 82, "transaction": 82, "pnl": 78, "security": 75, "affiliate": 70, "profile": 62, "graphql": 72, "auth": 65}.get(flow, 35)
        if len(roles) >= 2:
            base += 10
        if objects:
            base += 10
        if states:
            base += 8
        if any(s.action == "state-change-candidate" for s in steps):
            base += 6
        base += min(8, len(muts) * 2) + min(6, len(retries) * 2)
        return max(0, min(100, base))


class StateMutationPlanner:
    """Suggests safe state-mutation checks. It does not execute destructive transitions."""

    def plan(self, flow: str, steps: list[ChainStep], states: list[str], objects: list[str]) -> list[str]:
        out: list[str] = []
        state_blob = " ".join(states).lower()
        if flow == "kyc":
            if any(x in state_blob for x in ("pending", "submitted", "partial", "404")) or objects:
                out.append("partial-kyc read check: открыть KYC/details до завершения и проверить scope attacker↔victim")
            out.append("state-gate check: unverified user должен получать deny/limited response на verified-only pages")
        if flow in {"wallet", "transaction", "pnl"}:
            out.append("before/after snapshot: открыть overview -> details -> transactions, сравнить balance/status без submit")
            out.append("preview-only check: deposit/withdraw pages inspect only; не нажимать confirm/submit")
        if flow in {"affiliate", "profile"}:
            out.append("safe profile no-op: проверить slug/preference/profile optional fields; forbidden fields должны игнорироваться/400, не 500")
        if flow == "graphql":
            out.append("GraphQL read variation: безопасно проверить pagination/extra variable на read operation")
        if any(any(h in s.url.lower() for h in DANGEROUS_ACTION_HINTS) for s in steps):
            out.append("dangerous-flow guard: только read/preview; action-submit требует ручного подтверждения и sandbox")
        return list(dict.fromkeys(out))[:8]


class AdaptiveRetryPlanner:
    """Plans next safe variations after protected/replay-failed results."""

    def plan(self, flow: str, steps: list[ChainStep], roles: list[str], objects: list[str]) -> list[str]:
        out: list[str] = [
            "validation-first: если оригинал не replayится через Chrome, обновить capture/токены и не считать результат багом",
            "auth matrix: сравнить keep-auth / no-auth / bad-auth; баг только если private body совпадает с auth-control",
        ]
        if len(roles) >= 2 and objects:
            out.append("cross-user retry: повторить read endpoint с object marker второго пользователя через тот же Chrome-context")
        if flow == "graphql":
            out.append("GraphQL retry: если field denied, пробовать только read-only sibling operation из capture, не brute-force schema")
        if flow in {"wallet", "transaction", "pnl"}:
            out.append("financial retry: если пусто, собрать before/after по overview+transactions в обоих аккаунтах")
        if flow in {"affiliate", "profile"}:
            out.append("profile retry: если 500, сначала replay оригинала 1-в-1; только потом no-op forbidden-field probe")
        return out[:8]


def build_logic_fusion(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 12) -> list[ScenarioChainCase]:
    envs = load_dir(input_dir)
    cases = ScenarioChainer(envs).build_cases(top=top)
    write_logic_fusion_report(cases, reports_dir)
    return cases


def write_logic_fusion_report(cases: list[ScenarioChainCase], reports_dir: str | Path) -> None:
    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    payload = {"cases": [asdict(c) for c in cases]}
    (out / "LOGIC_FUSION.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    lines = [
        "# ALIS Logic Fusion — Scenario Chaining / State Mutation / Adaptive Retry",
        "",
        "Этот отчёт соединяет бизнес-flow, состояние, ownership и retry-стратегию. Он не выполняет destructive actions; он превращает capture в проверяемые proof-cases.",
        "",
    ]
    if not cases:
        lines.append("Нет сильных chains. Сделай attach-capture в обоих аккаунтах: profile/session/wallet/transactions/affiliate/KYC.")
    for c in cases:
        lines += [
            f"## {c.chain_id} — {c.flow.upper()} score={c.score}/100",
            f"- status: **{c.status}**",
            f"- roles: {', '.join(c.roles_seen) if c.roles_seen else 'none'}",
            f"- objects/owner markers: {len(c.objects)}",
            f"- states: {len(c.states)}",
            "",
            "### Weak spots",
        ]
        lines += [f"- {x}" for x in c.weak_spots]
        lines += ["", "### State mutation plan (safe)"]
        lines += [f"- {x}" for x in c.state_mutations] or ["- no safe mutation plan"]
        lines += ["", "### Adaptive retry plan"]
        lines += [f"- {x}" for x in c.adaptive_retries]
        lines += ["", "### Proof goal", c.proof_goal, "", "### Next action", c.next_action, "", "### Example steps"]
        for s in c.steps[:8]:
            lines.append(f"- `{s.role}` `{s.method}` `{s.endpoint}` -> `{s.status}` action=`{s.action}` objects={len(s.objects)} states={len(s.states)}")
        lines.append("")
    (out / "LOGIC_FUSION.md").write_text("\n".join(lines), encoding="utf-8")
