# ai_orchestrator.py (integration-fixed version)
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.nexus.ai_advisor import DeepSeekClient, _redact_text


def _bool_env(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: str, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(os.getenv(name, default))))
    except Exception:
        return int(default)


CORE_FOCUS_ZONES = [
    "graphql", "kyc", "wallet", "sessions", "affiliate", "api_keys", "account",
    "customer", "limits", "withdraw", "deposit", "transactions", "security", "profile",
    "admin", "internal", "config", "transfer", "p2p", "billing"
]

DEFAULT_DEPRIORITIZED = [
    "_next/static", "/_next/", ".js", ".css", ".png", ".jpg", ".svg", "favicon",
    "cointelegraph", "/news", "/terms", "/privacy", "analytics", "captcha",
]

DANGEROUS_WORDS: list[str] = []


@dataclass
class AIOrchestratorPlan:
    model_used: bool
    model_error: str = ""
    platform_type: str = "unknown"
    focus_zones: list[str] = field(default_factory=list)
    priority_terms: list[str] = field(default_factory=list)
    deprioritized_patterns: list[str] = field(default_factory=list)
    chain_selection: list[str] = field(default_factory=list)
    executor_order: list[str] = field(default_factory=list)
    proof_contract: list[str] = field(default_factory=list)
    safety_notes: list[str] = field(default_factory=list)
    top_endpoints: list[str] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)


def _safe_list(values: Any, *, fallback: list[str], limit: int = 40) -> list[str]:
    if not isinstance(values, list):
        values = fallback

    out: list[str] = []

    for v in values:
        s = str(v).strip()[:160]
        if not s:
            continue

        if s not in out:
            out.append(s)

        if len(out) >= limit:
            break

    return out or fallback[:limit]


def _read_json(path: Path, fallback: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return fallback


def _endpoint_score(url: str, body: Any, resp: Any) -> int:
    blob = (
        url
        + " "
        + json.dumps(body, default=str)[:2500]
        + " "
        + json.dumps(resp, default=str)[:3500]
    ).lower()

    score = 0

    for term in CORE_FOCUS_ZONES + [
        "mfa", "token", "owner", "user_id", "balance", "commission", "limit", "p2p", "trade"
    ]:
        if term.replace("_", "") in blob.replace("_", ""):
            score += 15

    sp = sensitive_paths(resp)

    if sp and not is_public_reference_only(sp):
        score += min(60, len(sp) * 8)

    if any(p in blob for p in DEFAULT_DEPRIORITIZED):
        score -= 40

    return score


def _build_context(input_dir: Path, reports_dir: Path, top: int) -> dict[str, Any]:
    envs = load_dir(input_dir) if input_dir.exists() else []
    by_ep: dict[str, dict[str, Any]] = {}

    for e in envs:
        ep = f"{e.method.upper()} {normalize_endpoint(e.url)}"

        item = by_ep.setdefault(
            ep,
            {
                "endpoint": ep,
                "roles": set(),
                "hits": 0,
                "score": 0,
                "statuses": set(),
                "sensitive_paths": set(),
            },
        )

        item["roles"].add(e.role.value)
        item["hits"] += 1

        if e.status is not None:
            item["statuses"].add(int(e.status))

        item["score"] += _endpoint_score(e.url, e.body, e.response_body)

        for p in sensitive_paths(e.response_body)[:20]:
            item["sensitive_paths"].add(p)

    endpoints = []

    for item in by_ep.values():
        endpoints.append(
            {
                "endpoint": item["endpoint"],
                "roles": sorted(item["roles"]),
                "hits": item["hits"],
                "score": item["score"],
                "statuses": sorted(item["statuses"]),
                "sensitive_paths": sorted(item["sensitive_paths"])[:16],
            }
        )

    endpoints = sorted(endpoints, key=lambda x: x["score"], reverse=True)[:top]

    return {
        "request_count": len(envs),
        "roles": sorted({e.role.value for e in envs}),
        "top_endpoints": endpoints,
        "operator": os.getenv("ALISX_OPERATOR", "kraeved"),
    }


def _system_prompt() -> str:
    return (
        "You are ALIS X Architect-Orchestrator and Lead Security Researcher for an authorized testing pipeline. "
        "Your reasoning is intentionally broad: infer product model, role boundaries, state transitions, owner/entity relationships, "
        "likely business-impact paths, replay weaknesses, and proof contracts. Do not be a passive reviewer: turn reasoning into an "
        "ordered execution plan that downstream safe validators can run. Never hallucinate facts: mark missing evidence as capture_gaps. "
        "Return ONLY JSON with keys: platform_type, focus_zones, priority_terms, deprioritized_patterns, chain_selection, "
        "executor_order, proof_contract, capture_gaps, state_assumptions, ownership_checks, noise_rules, safety_notes."
    )


def _user_prompt(ctx: dict[str, Any]) -> str:
    compact = json.dumps(ctx, ensure_ascii=False, default=str)[:50000]

    return _redact_text(
        "Analyze the provided CONTEXT_JSON and build a critical-first execution plan. "
        f"CONTEXT_JSON:\n{compact}",
        60000,
    )


def _fallback_plan(ctx: dict[str, Any], reason: str = "") -> AIOrchestratorPlan:
    return AIOrchestratorPlan(
        model_used=False,
        model_error=reason[:500],
        platform_type="unknown",
        focus_zones=CORE_FOCUS_ZONES,
        priority_terms=["graphql", "wallet", "session", "account"],
        deprioritized_patterns=DEFAULT_DEPRIORITIZED,
        chain_selection=["cross_role_impact", "ownership_validation"],
        executor_order=["living_context", "chain_builder", "task_runner"],
        proof_contract=["Confirm only deterministic ownership mismatch."],
        safety_notes=["Authorized testing only."],
        top_endpoints=[],
        settings={"ai_controls_execution": True, "deterministic_verdict": True, "ai_to_taskrunner": True},
    )


def _validate_model_plan(raw: Any, ctx: dict[str, Any]) -> AIOrchestratorPlan:
    if not isinstance(raw, dict):
        return _fallback_plan(ctx, "model returned non-object JSON")

    fb = _fallback_plan(ctx)

    return AIOrchestratorPlan(
        model_used=True,
        platform_type=str(raw.get("platform_type") or fb.platform_type)[:80],
        focus_zones=_safe_list(raw.get("focus_zones"), fallback=fb.focus_zones, limit=30),
        priority_terms=_safe_list(raw.get("priority_terms"), fallback=fb.priority_terms, limit=50),
        deprioritized_patterns=_safe_list(raw.get("deprioritized_patterns"), fallback=fb.deprioritized_patterns, limit=40),
        chain_selection=_safe_list(raw.get("chain_selection"), fallback=fb.chain_selection, limit=40),
        executor_order=_safe_list(raw.get("executor_order"), fallback=fb.executor_order, limit=20),
        proof_contract=_safe_list(raw.get("proof_contract"), fallback=fb.proof_contract, limit=30),
        safety_notes=_safe_list(raw.get("safety_notes"), fallback=fb.safety_notes, limit=30),
        top_endpoints=fb.top_endpoints,
        settings={
            "ai_controls_execution": True,
            "deterministic_verdict": True,
            "ai_to_taskrunner": True,
            "architect_reasoning": {
                "capture_gaps": _safe_list(raw.get("capture_gaps"), fallback=[], limit=30),
                "state_assumptions": _safe_list(raw.get("state_assumptions"), fallback=[], limit=30),
                "ownership_checks": _safe_list(raw.get("ownership_checks"), fallback=[], limit=30),
                "noise_rules": _safe_list(raw.get("noise_rules"), fallback=[], limit=30),
            },
        },
    )


def run_ai_orchestrator(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int | None = None,
) -> AIOrchestratorPlan:
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    top = top or _int_env("ALISX_AI_ORCHESTRATOR_TOP", "100", 20, 300)

    ctx = _build_context(input_dir, reports_dir, top)

    client = DeepSeekClient()
    enabled = _bool_env("ALISX_AI_ORCHESTRATOR", "true")
    allow_network = _bool_env(
        "ALISX_AI_ORCHESTRATOR_ALLOW_NETWORK",
        os.getenv("ALISX_AI_ALLOW_NETWORK", "true"),
    )

    plan: AIOrchestratorPlan
    raw_model: Any = None

    if enabled and allow_network and client.enabled:
        try:
            raw_model = client.chat_json(
                system=_system_prompt(),
                user=_user_prompt(ctx),
            )
            plan = _validate_model_plan(raw_model, ctx)
        except Exception as exc:
            plan = _fallback_plan(ctx, f"DeepSeek failed: {type(exc).__name__}: {exc}")
    else:
        plan = _fallback_plan(ctx, "disabled")

    data = asdict(plan)

    (reports_dir / "AI_ORCHESTRATOR_PLAN.json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )

    (reports_dir / "AI_ORCHESTRATOR_PROMPTS.md").write_text(
        "# ALIS X — AI Orchestrator Prompts\n\n"
        "## System prompt\n```text\n"
        + _system_prompt()
        + "\n```\n\n"
        "## User prompt template\n```text\n"
        + _user_prompt(ctx)
        + "\n```\n",
        encoding="utf-8",
    )

    return plan


def _load_plan(reports_dir: str | Path = "data/reports") -> dict[str, Any]:
    path = Path(reports_dir) / "AI_ORCHESTRATOR_PLAN.json"

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def ai_priority_delta(
    url: str,
    method: Any = "GET",
    body: Any = None,
    response_body: Any = None,
    reports_dir: str | Path = "data/reports",
) -> int:
    # Backward compatible signatures:
    #   ai_priority_delta(url, method="GET", reports_dir=...)
    #   ai_priority_delta(url, body, response_body, reports_dir)
    # Older wide/precision hunters pass body/response/reports_dir as positional args.
    if isinstance(response_body, (str, Path)) and not isinstance(method, str):
        reports_dir = response_body
        response_body = body
        body = method
        method = "POST" if body is not None else "GET"
    elif isinstance(body, (str, Path)) and response_body is None and isinstance(method, str):
        reports_dir = body
        body = None
    if not isinstance(method, str):
        method = "POST" if method is not None else "GET"
    plan = _load_plan(reports_dir)

    if not plan:
        return 0

    blob = (f"{method.upper()} {url} " + json.dumps(body, default=str)[:1500] + " " + json.dumps(response_body, default=str)[:2500]).lower()
    compact = blob.replace("_", "").replace("-", "")

    delta = 0

    for term in plan.get("priority_terms", []) or []:
        s = str(term).lower().strip()

        if s and s.replace("_", "").replace("-", "") in compact:
            delta += 18

    if method.upper() in {"POST", "PATCH", "PUT", "DELETE"}:
        delta += 20

    if "graphql" in compact:
        delta += 25

    return max(-100, min(150, delta))


def ai_should_skip_url(
    url: str,
    reports_dir: str | Path = "data/reports",
) -> bool:
    plan = _load_plan(reports_dir)

    blob = str(url).lower()

    patterns = (
        plan.get("deprioritized_patterns", [])
        if plan
        else DEFAULT_DEPRIORITIZED
    )

    if any(str(p).lower() in blob for p in patterns):
        return True

    return False