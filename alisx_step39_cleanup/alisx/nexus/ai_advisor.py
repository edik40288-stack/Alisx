from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only


def _bool_env(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: str, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(os.getenv(name, default))))
    except Exception:
        return int(default)


def _read_json(path: Path, fallback: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return fallback


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _redact_text(text: str, limit: int = 16000) -> str:
    import re
    text = text or ""
    # Do not ship raw auth material to any model.
    text = re.sub(r"(?i)(authorization|cookie|set-cookie|x-csrf-token|x-xsrf-token)\s*[:=]\s*[^\n,}]+", r"\1: <REDACTED>", text)
    text = re.sub(r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer <REDACTED>", text)
    text = re.sub(r"(?i)(token|secret|password|api[_-]?key)\"?\s*[:=]\s*\"?[^\"\n,}]+", r"\1: <REDACTED>", text)
    return text[:limit]


@dataclass
class AIAdvice:
    id: str
    source: str
    category: str
    priority: int
    confidence: str
    title: str
    rationale: str
    safe_next_steps: list[str] = field(default_factory=list)
    proof_contract: str = ""
    expected_protected: str = ""
    report_files: list[str] = field(default_factory=list)
    llm_used: bool = False
    raw_model_excerpt: str = ""


class DeepSeekClient:
    """Small OpenAI-compatible chat client for DeepSeek-style endpoints.

    It is intentionally optional. If no key is present, the advisor falls back to
    deterministic local reasoning so the project remains fully functional offline.
    """

    def __init__(self) -> None:
        self.api_key = os.getenv("DEEPSEEK_API_KEY") or os.getenv("ALISX_AI_API_KEY", "")
        self.base_url = (os.getenv("DEEPSEEK_BASE_URL") or os.getenv("ALISX_AI_BASE_URL") or "https://api.deepseek.com").rstrip("/")
        self.model = os.getenv("DEEPSEEK_MODEL") or os.getenv("ALISX_AI_MODEL") or "deepseek-reasoner"
        self.timeout = _int_env("ALISX_AI_TIMEOUT_SEC", "45", 5, 180)
        self.max_tokens = _int_env("ALISX_AI_MAX_TOKENS", "1800", 256, 6000)
        self.temperature = float(os.getenv("ALISX_AI_TEMPERATURE", "0.1"))

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def complete(self, prompt: str, *, system: str = "You are a precise AppSec assistant. Return concise JSON when asked.") -> str:
        """Compatibility wrapper used by older project modules.

        It intentionally redacts secrets before sending text and returns a plain
        string so callers that expect `.complete()` do not break the pipeline.
        """
        data = self.chat_json(system=system, user=_redact_text(prompt, 50000))
        if isinstance(data, dict):
            if "summary" in data and isinstance(data.get("summary"), str):
                return data["summary"]
            return json.dumps(data, ensure_ascii=False, default=str)
        return str(data)

    def chat_json(self, system: str, user: str) -> dict[str, Any]:
        if not self.enabled:
            raise RuntimeError("DeepSeek API key is not configured")
        url = self.base_url + "/chat/completions"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "response_format": {"type": "json_object"},
        }
        req = urllib.request.Request(
            url=url,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "User-Agent": "ALISX-kraeved-ai-advisor/1.0",
            },
            data=json.dumps(payload).encode("utf-8"),
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            body = e.read(2000).decode("utf-8", errors="replace")
            raise RuntimeError(f"AI HTTP {e.code}: {body[:500]}") from e
        content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        try:
            return json.loads(content)
        except Exception:
            return {"advice": [], "summary": content[:2000], "parse_error": True}


class AIAdvisor:
    """AI-assisted research layer.

    The advisor is not an auto-exploit engine. It ranks business-logic risk,
    explains proof contracts, and gives bounded safe next steps that existing
    executors can use. Dangerous exploit generation is explicitly excluded.
    """

    def __init__(
        self,
        input_dir: str | Path = "data/input",
        reports_dir: str | Path = "data/reports",
        proofs_dir: str | Path = "data/proofs",
        *,
        top: int = 35,
        aggression: int | None = None,
    ) -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.proofs_dir = Path(proofs_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.proofs_dir.mkdir(parents=True, exist_ok=True)
        self.top = top
        self.cfg = SafetyConfig.from_env()
        self.aggression = _int_env("ALISX_AI_AGGRESSION_LEVEL", "2", 0, 6) if aggression is None else max(0, min(6, aggression))
        self.client = DeepSeekClient()
        self.enabled = _bool_env("ALISX_AI_ADVISOR", os.getenv("ALISX_ENABLE_AI_ADVISOR", "false"))
        self.allow_network = _bool_env("ALISX_AI_ALLOW_NETWORK", "true")

    def run(self) -> list[AIAdvice]:
        ctx = self._build_context()
        local = self._local_advice(ctx)
        used_model = False
        model_advices: list[AIAdvice] = []
        if self.enabled and self.allow_network and self.client.enabled:
            try:
                model_advices = self._model_advice(ctx)
                used_model = bool(model_advices)
            except Exception as exc:
                local.insert(0, AIAdvice(
                    id="ai_error",
                    source="ai_advisor",
                    category="status",
                    priority=1,
                    confidence="low",
                    title="AI advisor call failed; local reasoning used",
                    rationale=str(exc)[:700],
                    safe_next_steps=["Check DEEPSEEK_API_KEY/BASE_URL/MODEL or set ALISX_AI_ADVISOR=false."],
                    llm_used=False,
                ))
        merged = self._merge(local, model_advices)
        self._write_reports(merged, ctx, used_model)
        return merged

    def _build_context(self) -> dict[str, Any]:
        envs = load_dir(self.input_dir) if self.input_dir.exists() else []
        endpoints: dict[str, dict[str, Any]] = {}
        high_terms = ("account", "wallet", "billing", "subscription", "invoice", "payment", "developer", "api", "key", "session", "security", "profile", "privacy", "org", "team", "role", "invite", "affiliate", "referral", "graphql", "kyc")
        for e in envs:
            norm = f"{e.method.upper()} {normalize_endpoint(e.url)}"
            item = endpoints.setdefault(norm, {"endpoint": norm, "roles": set(), "statuses": set(), "hits": 0, "sensitive_paths": set(), "score": 0})
            item["roles"].add(e.role.value)
            if e.status is not None:
                item["statuses"].add(int(e.status))
            item["hits"] += 1
            blob = (e.url + " " + json.dumps(e.body, default=str)[:1500] + " " + json.dumps(e.response_body, default=str)[:2500]).lower()
            for t in high_terms:
                if t in blob:
                    item["score"] += 8
            sp = sensitive_paths(e.response_body)
            if sp and not is_public_reference_only(sp):
                item["score"] += min(40, len(sp) * 5)
                item["sensitive_paths"].update(sp[:20])
        top_endpoints = sorted(endpoints.values(), key=lambda x: x["score"], reverse=True)[: self.top]
        for item in top_endpoints:
            item["roles"] = sorted(item["roles"])
            item["statuses"] = sorted(item["statuses"])
            item["sensitive_paths"] = sorted(item["sensitive_paths"])[:20]
        reports = {}
        for name in (
            "SCENARIO_ENGINE.json", "CHAIN_BUILDER.json", "ADAPTIVE_ATTACK_PLANNER.json",
            "BUSINESS_LOGIC_DIRECTOR.json", "TARGET_PROFILE_PACKS.json", "ACCOUNT_STATE_BUILDER.json",
            "EVIDENCE_CHAIN_EXECUTOR.json", "NEXUS_AUTO_ATTACK.json", "PRECISION_HUNTER.json",
            "WIDE_HUNTER_MATRIX.json", "MODULE_EFFECTIVENESS.json",
        ):
            path = self.reports_dir / name
            if path.exists():
                data = _read_json(path, None)
                reports[name] = data[:20] if isinstance(data, list) else data
        return {
            "operator": os.getenv("ALISX_OPERATOR", "kraeved"),
            "target_url": self.cfg.target_url,
            "target_domains": self.cfg.target_domains,
            "aggression": self.aggression,
            "request_count": len(envs),
            "top_endpoints": top_endpoints,
            "reports": reports,
        }

    def _system_prompt(self) -> str:
        return (
            "You are ALISX AI Advisor, an evidence-first authorized bug-bounty research assistant. "
            "You must be precise, skeptical, and avoid fantasy. Do not invent endpoints, tokens, credentials, vulnerabilities, or confirmations. "
            "Never provide destructive exploitation, RCE, SSRF exploitation, smuggling exploitation, credential theft, persistence, stealth, or data exfiltration steps. "
            "Your job is to rank captured business-logic risks, propose safe proof contracts, and explain what existing safe checks should validate. "
            "Aggression level 0-6 only changes prioritization depth and number of safe hypotheses, not safety boundaries. "
            "Return strict JSON with key advice: list of objects {id, category, priority 1-100, confidence low|medium|high, title, rationale, safe_next_steps, proof_contract, expected_protected}. "
            "If data is insufficient, say exactly what coverage is missing."
        )

    def _user_prompt(self, ctx: dict[str, Any]) -> str:
        compact = json.dumps(ctx, ensure_ascii=False, default=str)[:24000]
        return _redact_text(
            "Analyze this ALISX captured-target context. Focus on business logic, chain quality, role/state gaps, and proof-ready safe checks. "
            "Prefer concrete next checks over generic advice. Mark anything unproven as SUSPECT, never CONFIRMED. JSON context:\n" + compact,
            limit=26000,
        )

    def _model_advice(self, ctx: dict[str, Any]) -> list[AIAdvice]:
        data = self.client.chat_json(self._system_prompt(), self._user_prompt(ctx))
        items = data.get("advice") or []
        out: list[AIAdvice] = []
        for i, item in enumerate(items[: max(5, self.top)], 1):
            out.append(AIAdvice(
                id=str(item.get("id") or f"llm_{i}"),
                source="deepseek",
                category=str(item.get("category") or "business_logic"),
                priority=int(item.get("priority") or 50),
                confidence=str(item.get("confidence") or "medium"),
                title=str(item.get("title") or "AI-ranked hypothesis"),
                rationale=str(item.get("rationale") or ""),
                safe_next_steps=[str(x) for x in item.get("safe_next_steps", [])][:8],
                proof_contract=str(item.get("proof_contract") or ""),
                expected_protected=str(item.get("expected_protected") or ""),
                llm_used=True,
                raw_model_excerpt=json.dumps(item, ensure_ascii=False, default=str)[:1200],
            ))
        return out

    def _local_advice(self, ctx: dict[str, Any]) -> list[AIAdvice]:
        adv: list[AIAdvice] = []
        top = ctx.get("top_endpoints", []) or []
        categories = [
            ("identity_security", ("session", "security", "mfa", "login", "recovery"), "Check role/session boundary and device/session ownership."),
            ("org_roles", ("org", "team", "role", "invite", "member"), "Check owner/member/invited/removed state boundaries."),
            ("billing_subscription", ("billing", "invoice", "subscription", "payment", "payout"), "Check plan/owner/viewer scoping without financial actions."),
            ("developer_api", ("developer", "api", "key", "token", "app"), "Check API key metadata ownership and read boundary."),
            ("wallet_accounting", ("wallet", "balance", "account", "transaction", "pnl"), "Check accounting read scope and cross-role object substitution."),
            ("graphql_surface", ("graphql",), "Check read operation auth boundary and schema/field exposure."),
            ("privacy_profile", ("profile", "privacy", "email", "phone"), "Check PII scoping and profile/settings ownership."),
        ]
        for ep in top:
            text = json.dumps(ep, ensure_ascii=False, default=str).lower()
            for cat, terms, reason in categories:
                if any(t in text for t in terms):
                    priority = min(100, int(ep.get("score", 0)) + 30 + self.aggression * 3)
                    adv.append(AIAdvice(
                        id=f"local_{cat}_{len(adv)+1}",
                        source="local_ai_fallback",
                        category=cat,
                        priority=priority,
                        confidence="medium" if ep.get("roles") else "low",
                        title=f"Prioritize {cat.replace('_', ' ')} boundary: {ep.get('endpoint')}",
                        rationale=f"{reason} Captured roles={ep.get('roles')} statuses={ep.get('statuses')} sensitive_paths={len(ep.get('sensitive_paths', []))}.",
                        safe_next_steps=[
                            "Validate original replay in live CDP context before any mutation.",
                            "Compare attacker/victim same-request replay for scoped response differences.",
                            "Run no-auth and bad-auth boundary checks; expect 401/403 or sanitized body.",
                            "If response has private markers, create proof with redacted diff only.",
                        ],
                        proof_contract="SUSPECT only if 2xx response exposes private-looking markers or cross-role same body where role scoping should differ.",
                        expected_protected="401/403/404, sanitized response, or scoped different body.",
                    ))
                    break
        if not adv:
            adv.append(AIAdvice(
                id="local_coverage_gap",
                source="local_ai_fallback",
                category="coverage",
                priority=40,
                confidence="high",
                title="Not enough high-value captured business flows",
                rationale="No strong session/org/billing/developer/wallet/privacy endpoints were visible in captured input.",
                safe_next_steps=["Use Browser Agent/Scenario Engine to cover account settings, security sessions, org/team, billing/subscription, developer/API and privacy flows."],
                proof_contract="New captures should contain paired attacker/victim flows with object identifiers and state transitions.",
                expected_protected="Coverage report clearly lists missing flows.",
            ))
        return sorted(adv, key=lambda x: x.priority, reverse=True)[: self.top]

    def _merge(self, local: list[AIAdvice], model: list[AIAdvice]) -> list[AIAdvice]:
        # Model advice ranks first when enabled, but local advice remains as deterministic backup.
        all_items = model + local
        seen: set[str] = set()
        out: list[AIAdvice] = []
        for item in sorted(all_items, key=lambda x: (x.llm_used, x.priority), reverse=True):
            key = (item.category + "|" + item.title[:80]).lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
            if len(out) >= self.top:
                break
        return out

    def _write_reports(self, advices: list[AIAdvice], ctx: dict[str, Any], used_model: bool) -> None:
        data = [asdict(a) for a in advices]
        _write_json(self.reports_dir / "AI_ADVISOR.json", {"used_model": used_model, "aggression": self.aggression, "items": data})
        lines = [
            "# ALISX AI Advisor",
            "",
            f"- enabled: `{self.enabled}`",
            f"- model_used: `{used_model}`",
            f"- aggression: `{self.aggression}/6`",
            f"- target_url: `{ctx.get('target_url')}`",
            f"- target_domains: `{', '.join(ctx.get('target_domains') or [])}`",
            f"- captured_requests: `{ctx.get('request_count')}`",
            "",
            "## Strict rules",
            "- AI is advisor/ranker only; it does not become the main executor.",
            "- No raw secrets are sent; headers/tokens/cookies are redacted in prompts.",
            "- CONFIRMED still requires local proof contracts and response evidence.",
            "",
        ]
        for i, a in enumerate(advices, 1):
            lines += [
                f"## {i}. {a.title}",
                f"- source: `{a.source}`",
                f"- category: `{a.category}`",
                f"- priority: **{a.priority}**",
                f"- confidence: `{a.confidence}`",
                f"- rationale: {a.rationale}",
                f"- proof contract: {a.proof_contract or 'n/a'}",
                f"- expected protected: {a.expected_protected or 'n/a'}",
                "- safe next steps:",
            ]
            for step in a.safe_next_steps:
                lines.append(f"  - {step}")
            lines.append("")
        (self.reports_dir / "AI_ADVISOR.md").write_text("\n".join(lines), encoding="utf-8")


def run_ai_advisor(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int = 35,
    aggression: int | None = None,
) -> list[AIAdvice]:
    return AIAdvisor(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=top, aggression=aggression).run()


if __name__ == "__main__":
    items = run_ai_advisor()
    print(json.dumps([asdict(x) for x in items], indent=2, ensure_ascii=False))
