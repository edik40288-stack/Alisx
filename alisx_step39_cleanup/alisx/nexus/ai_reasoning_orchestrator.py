from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.nexus.ai_advisor import DeepSeekClient, _redact_text

HIGH_VALUE_TERMS = (
    "account", "wallet", "balance", "transaction", "kyc", "session", "security",
    "profile", "privacy", "affiliate", "referral", "billing", "subscription", "invoice",
    "developer", "api", "key", "org", "team", "role", "invite", "permission",
    "graphql", "notification", "mfa", "fee", "payout", "withdraw", "deposit",
)
PUBLIC_NOISE_TERMS = (
    "_next/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "rum",
    "charting_library", "sentry", "analytics", "cointelegraph", "countries", "currencies",
)
SAFE_MODES = {"auto_safe", "guarded", "guided", "guided_oob"}


def _env_on(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, low: int = 0, high: int = 9999) -> int:
    try:
        return max(low, min(high, int(os.getenv(name, str(default)))))
    except Exception:
        return default


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _is_noise_endpoint(endpoint: str) -> bool:
    low = (endpoint or "").lower()
    return any(t in low for t in PUBLIC_NOISE_TERMS)


def _safe_endpoint(endpoint: str) -> str:
    endpoint = re.sub(r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer <REDACTED>", endpoint or "")
    endpoint = re.sub(r"(?i)(token|code|state|secret|password|api[_-]?key)=([^&\s]+)", r"\1=<REDACTED>", endpoint)
    return endpoint[:900]


@dataclass
class PlatformMemory:
    target_url: str
    target_domains: list[str]
    request_count: int
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    object_graph: list[dict[str, Any]] = field(default_factory=list)
    role_matrix: dict[str, Any] = field(default_factory=dict)
    high_value_surfaces: list[dict[str, Any]] = field(default_factory=list)
    known_blockers: list[str] = field(default_factory=list)
    previous_failures: list[dict[str, Any]] = field(default_factory=list)
    report_inputs: dict[str, Any] = field(default_factory=dict)


@dataclass
class StrategyDirective:
    directive_id: str
    source: str
    family: str
    priority: int
    confidence: str
    title: str
    rationale: str
    target_endpoint: str
    role: str = "attacker"
    method: str = "GET"
    mode: str = "auto_safe"
    chain_steps: list[dict[str, Any]] = field(default_factory=list)
    proof_contract: dict[str, Any] = field(default_factory=dict)
    fallback_plan: list[dict[str, Any]] = field(default_factory=list)
    required_inputs: list[str] = field(default_factory=list)


class AIReasoningOrchestrator:
    """Semantic cortex for ALISX.

    This is not an external helper stacked above the organism. It is the
    semantic interpretation part of the same control/memory loop: it reads the
    observed platform memory, compresses it into meaning, marks uncertainty, and
    emits bounded directives that deterministic proof modules can verify. It
    never executes requests and never bypasses the safety boundary.

    The historical class/function names are kept for compatibility, but the
    canonical output is now SEMANTIC_CORTEX.*.
    """

    def __init__(
        self,
        input_dir: str | Path = "data/input",
        reports_dir: str | Path = "data/reports",
        proofs_dir: str | Path = "data/proofs",
        *,
        top: int | None = None,
        aggression: int | None = None,
    ) -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.proofs_dir = Path(proofs_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.proofs_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = SafetyConfig.from_env()
        self.top = top or _env_int("ALISX_AI_REASONING_TOP", 50, 5, 250)
        self.aggression = aggression if aggression is not None else _env_int("ALISX_AI_REASONING_AGGRESSION", _env_int("ALISX_AI_AGGRESSION_LEVEL", 2, 0, 6), 0, 6)
        self.client = DeepSeekClient()
        self.use_network = _env_on("ALISX_AI_REASONING_ALLOW_NETWORK", os.getenv("ALISX_AI_ALLOW_NETWORK", "true"))
        self.enabled = _env_on("ALISX_SEMANTIC_CORTEX", os.getenv("ALISX_AI_REASONING_ORCHESTRATOR", "true"))

    def run(self) -> dict[str, Any]:
        started = time.time()
        memory = self.build_memory()
        directives = self.local_strategy(memory)
        model_status = {"used": False, "error": ""}
        if self.enabled and self.use_network and self.client.enabled:
            try:
                ai_directives = self.model_strategy(memory)
                directives = self.merge_directives(directives, ai_directives)
                model_status["used"] = bool(ai_directives)
            except Exception as exc:
                model_status["error"] = str(exc)[:700]
                directives.insert(0, StrategyDirective(
                    directive_id="ai_reasoning_model_error",
                    source="ai_reasoning_orchestrator",
                    family="pipeline_health",
                    priority=10,
                    confidence="low",
                    title="DeepSeek reasoning unavailable; local strategy used",
                    rationale=model_status["error"],
                    target_endpoint="",
                    mode="guided",
                    required_inputs=["Check DEEPSEEK_API_KEY/BASE_URL/MODEL or disable ALISX_AI_REASONING_ORCHESTRATOR."],
                ))
        directives = self.post_process(memory, directives)
        result = {
            "started_at": started,
            "finished_at": time.time(),
            "duration_sec": round(time.time() - started, 2),
            "model": model_status,
            "aggression": self.aggression,
            "memory": asdict(memory),
            "semantic_map": self.build_semantic_map(memory, directives),
            "directives": [asdict(d) for d in directives[: self.top]],
        }
        self.write_reports(memory, directives, result)
        return result

    def build_memory(self) -> PlatformMemory:
        envs = load_dir(self.input_dir) if self.input_dir.exists() else []
        endpoint_map: dict[str, dict[str, Any]] = {}
        role_matrix: dict[str, Any] = {"roles_seen": set(), "paired_endpoints": 0, "endpoints_by_role": {}}
        objects: dict[tuple[str, str], dict[str, Any]] = {}
        high_surfaces: list[dict[str, Any]] = []
        failures: list[dict[str, Any]] = []

        for e in envs:
            norm = f"{e.method.upper()} {normalize_endpoint(e.url)}"
            if _is_noise_endpoint(norm):
                continue
            item = endpoint_map.setdefault(norm, {
                "endpoint": _safe_endpoint(norm), "roles": set(), "statuses": set(), "hits": 0,
                "sensitive_paths": set(), "score": 0, "examples": [], "graphql": "graphql" in e.url.lower(),
            })
            item["roles"].add(e.role.value)
            item["statuses"].add(e.status)
            item["hits"] += 1
            if len(item["examples"]) < 3:
                item["examples"].append(str(getattr(e, "source_file", getattr(e, "id", "capture"))))
            role_matrix["roles_seen"].add(e.role.value)
            role_matrix["endpoints_by_role"].setdefault(e.role.value, 0)
            role_matrix["endpoints_by_role"][e.role.value] += 1
            blob = _redact_text((e.url or "") + "\n" + json.dumps(e.body, default=str)[:4000] + "\n" + json.dumps(e.response_body, default=str)[:6000], 12000).lower()
            for t in HIGH_VALUE_TERMS:
                if t in blob:
                    item["score"] += 7
            sp = sensitive_paths(e.response_body)
            if sp and not is_public_reference_only(sp):
                item["score"] += min(60, len(sp) * 6)
                item["sensitive_paths"].update(sp[:40])
            for typ, val in self.extract_entity_markers(blob):
                key = (typ, val)
                obj = objects.setdefault(key, {"type": typ, "value": val, "roles": set(), "endpoints": set(), "score": 0})
                obj["roles"].add(e.role.value)
                obj["endpoints"].add(_safe_endpoint(norm))
                obj["score"] += item["score"]

        paired = 0
        for item in endpoint_map.values():
            if {"attacker", "victim"}.issubset(set(item["roles"])):
                paired += 1
        role_matrix["paired_endpoints"] = paired
        role_matrix["roles_seen"] = sorted(role_matrix["roles_seen"])

        endpoints = sorted(endpoint_map.values(), key=lambda x: (x["score"], x["hits"]), reverse=True)[: self.top * 2]
        for item in endpoints:
            item["roles"] = sorted(item["roles"])
            item["statuses"] = sorted([x for x in item["statuses"] if x is not None])[:10]
            item["sensitive_paths"] = sorted(item["sensitive_paths"])[:25]
            if item["score"] >= 25:
                high_surfaces.append({"endpoint": item["endpoint"], "score": item["score"], "roles": item["roles"], "sensitive_paths": item["sensitive_paths"][:8]})

        object_graph = []
        for obj in sorted(objects.values(), key=lambda x: x["score"], reverse=True)[: self.top * 3]:
            roles = sorted(obj["roles"])
            endpoints_for_obj = sorted(obj["endpoints"])[:8]
            object_graph.append({"type": obj["type"], "value": obj["value"], "roles": roles, "endpoints": endpoints_for_obj, "score": obj["score"]})

        report_inputs = self.load_report_inputs()
        blockers = []
        audit = report_inputs.get("PIPELINE_AUDIT.json") or {}
        if isinstance(audit, dict):
            blockers.extend(audit.get("blockers") or [])
        precision = report_inputs.get("PRECISION_HUNTER.json") or {}
        if isinstance(precision, dict):
            for r in (precision.get("results") or [])[:30]:
                if r.get("verdict") == "REPLAY_FAILED":
                    failures.append({"endpoint": r.get("endpoint"), "reason": r.get("reason"), "actual": r.get("actual"), "expected": r.get("expected")})

        return PlatformMemory(
            target_url=self.cfg.target_url,
            target_domains=list(self.cfg.target_domains),
            request_count=len(envs),
            endpoints=endpoints[: self.top],
            object_graph=object_graph[: self.top * 2],
            role_matrix=role_matrix,
            high_value_surfaces=high_surfaces[: self.top],
            known_blockers=blockers[:30],
            previous_failures=failures[:30],
            report_inputs=report_inputs,
        )

    def extract_entity_markers(self, text: str) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        for m in re.findall(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", text, flags=re.I):
            found.append(("uuid", m))
        for m in re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text):
            found.append(("email", m.lower()))
        for name in ("user_id", "account_id", "wallet_id", "kyc_id", "session_id", "affiliate_id", "customer_id"):
            if name in text:
                found.append(("semantic_key", name))
        # keep only sane markers; no base64/static garbage
        clean = []
        for typ, val in found:
            if len(val) > 120 or val.startswith("data:") or "base64" in val:
                continue
            clean.append((typ, val))
        return list(dict.fromkeys(clean))

    def load_report_inputs(self) -> dict[str, Any]:
        names = [
            "PIPELINE_AUDIT.json", "NEXUS_PLAN.json", "GRAPHQL_OPERATION_INVENTORY.json",
            "IMPACT_CHAINS.json", "HIGH_ORDER_BUSINESS_CHAINS.json", "FINAL_CHAIN_SYNTHESIS.json",
            "EVIDENCE_CHAIN_EXECUTOR.json", "ADAPTIVE_ATTACK_PLANNER.json", "BUSINESS_LOGIC_DIRECTOR.json",
            "PRECISION_HUNTER.json", "NEXUS_VERIFIED.json", "AI_ADVISOR.json", "UNIFIED_MEMORY.json", "CONTROL_BRAIN.json",
        ]
        out: dict[str, Any] = {}
        for name in names:
            path = self.reports_dir / name
            if not path.exists():
                continue
            data = _load_json(path, None)
            if isinstance(data, list):
                out[name] = data[:80]
            elif isinstance(data, dict):
                clipped = dict(data)
                for key, value in list(clipped.items()):
                    if isinstance(value, list):
                        clipped[key] = value[:80]
                out[name] = clipped
        return out

    def local_strategy(self, memory: PlatformMemory) -> list[StrategyDirective]:
        out: list[StrategyDirective] = []
        # 1. paired high-value endpoint directives
        for idx, ep in enumerate(memory.high_value_surfaces[: self.top]):
            roles = set(ep.get("roles") or [])
            family = self.classify_family(ep.get("endpoint", ""), ep.get("sensitive_paths") or [])
            missing = []
            if not {"attacker", "victim"}.issubset(roles):
                missing.append("paired attacker/victim traffic for same endpoint")
            priority = int(ep.get("score", 40)) + (30 if not missing else 0)
            out.append(StrategyDirective(
                directive_id=f"ai_pair_{idx:03d}",
                source="ai_reasoning_local",
                family=family,
                priority=priority,
                confidence="medium" if not missing else "low",
                title=f"Build proof chain around {family} boundary",
                rationale="High-value endpoint with semantic/private markers; validate as a chain, not as a single replay.",
                target_endpoint=ep.get("endpoint", ""),
                role="attacker",
                method=ep.get("endpoint", "GET").split(" ", 1)[0] if " " in ep.get("endpoint", "") else "GET",
                mode="auto_safe" if not missing else "guided",
                chain_steps=[
                    {"name": "baseline_attacker", "contract": "authenticated control response"},
                    {"name": "baseline_victim", "contract": "victim control response with unique marker"},
                    {"name": "ownership_bridge", "contract": "attacker context must not receive victim marker"},
                    {"name": "semantic_diff", "contract": "compare owner/email/status/balance/kyc/session markers"},
                    {"name": "minimal_impact_readback", "contract": "only safe read/preview proof; no destructive action"},
                ],
                proof_contract={
                    "protected_if": "403/404/empty scoped result or current-user-only response",
                    "confirmed_if": "2xx response exposes victim-unique non-public marker in attacker context",
                    "reject_if": "public reference data, static route, same user marker, or unpaired traffic",
                },
                fallback_plan=self.failure_fallbacks(),
                required_inputs=missing,
            ))
        # 2. failure-driven directives
        for idx, fail in enumerate(memory.previous_failures[:20]):
            endpoint = _safe_endpoint(fail.get("endpoint") or "")
            out.append(StrategyDirective(
                directive_id=f"ai_failure_{idx:03d}",
                source="ai_reasoning_local",
                family="failure_adaptation",
                priority=55 - idx,
                confidence="medium",
                title="Replay failed; adapt validation path instead of dropping chain",
                rationale=f"Previous failure: {fail.get('reason') or fail.get('actual')}. Treat this as a state/context mismatch, not proof absence.",
                target_endpoint=endpoint,
                method=endpoint.split(" ", 1)[0] if " " in endpoint else "GET",
                mode="guided",
                chain_steps=[
                    {"name": "classify_failure", "contract": "stale token vs SSO callback vs RSC route vs one-time POST"},
                    {"name": "use_capture_first", "contract": "do not refresh browser before captured-first analysis"},
                    {"name": "route_or_operation_replay", "contract": "only if original replay cannot validate"},
                ],
                proof_contract={"protected_if": "failure caused by login/challenge/one-time auth flow", "confirmed_if": "not applicable; use to repair chain preconditions"},
                fallback_plan=self.failure_fallbacks(),
                required_inputs=["fresh paired flow"],
            ))
        return out

    def classify_family(self, endpoint: str, paths: list[str]) -> str:
        blob = (endpoint + " " + " ".join(paths)).lower()
        if "kyc" in blob:
            return "kyc_ownership"
        if "session" in blob or "mfa" in blob or "security" in blob:
            return "session_security"
        if "wallet" in blob or "balance" in blob or "transaction" in blob or "withdraw" in blob or "deposit" in blob:
            return "wallet_accounting"
        if "affiliate" in blob or "referral" in blob:
            return "affiliate_referral"
        if "graphql" in blob:
            return "graphql_permission_boundary"
        if "billing" in blob or "subscription" in blob or "invoice" in blob:
            return "billing_subscription"
        return "business_logic"

    def failure_fallbacks(self) -> list[dict[str, Any]]:
        return [
            {"if": "missing paired traffic", "then": "mark NEEDS_CAPTURE_PAIR; do not downgrade real chain"},
            {"if": "replay failed on oauth/token/idpresponse", "then": "exclude from attack chain; treat as auth bootstrap only"},
            {"if": "RSC route status differs 307->200", "then": "compare semantic body instead of strict status"},
            {"if": "GraphQL body is batch/persisted", "then": "split operations and reason per operationName/hash"},
            {"if": "no victim marker", "then": "request same flow on victim; keep guided task"},
        ]

    def model_strategy(self, memory: PlatformMemory) -> list[StrategyDirective]:
        system = (
            "You are ALISX Semantic Cortex for authorized defensive bug-bounty research. "
            "Think like the semantic cortex inside the organism: convert evidence into meaning, uncertainty, chains and next-best safe checks. Do not invent facts. "
            "Do not provide destructive exploitation, stealth, credential theft, RCE, SSRF exploitation, smuggling exploitation, or mass data extraction. "
            "Your output is JSON only. Build safe proof-chain directives from the provided captured memory. "
            "Each directive must be a chain, not a single endpoint test."
        )
        user = _redact_text(json.dumps({
            "task": "Build a semantic map and stateful safe proof-chain strategy from this platform memory.",
            "aggression": self.aggression,
            "rules": [
                "Use only observed endpoints/entities/reports.",
                "Prefer paired attacker/victim evidence.",
                "Reject public/static/reference data.",
                "For failures, propose safe fallback/precondition, not exploit bypass.",
                "Return concise JSON: {directives:[...]}; each directive must include meaning, uncertainty or required evidence.",
            ],
            "memory": asdict(memory),
        }, ensure_ascii=False, default=str), 52000)
        data = self.client.chat_json(system, user)
        directives: list[StrategyDirective] = []
        for idx, item in enumerate((data.get("directives") or [])[: self.top]):
            endpoint = _safe_endpoint(str(item.get("target_endpoint") or item.get("endpoint") or ""))
            if not endpoint or _is_noise_endpoint(endpoint):
                continue
            mode = str(item.get("mode") or "guided")
            if mode not in SAFE_MODES:
                mode = "guided"
            directives.append(StrategyDirective(
                directive_id=f"ai_model_{idx:03d}",
                source="deepseek_reasoning",
                family=str(item.get("family") or "business_logic")[:80],
                priority=max(1, min(250, int(item.get("priority") or 60))),
                confidence=str(item.get("confidence") or "medium")[:20],
                title=str(item.get("title") or "AI generated proof-chain directive")[:180],
                rationale=str(item.get("rationale") or "")[:1000],
                target_endpoint=endpoint,
                role=str(item.get("role") or "attacker")[:40],
                method=str(item.get("method") or "GET").upper()[:12],
                mode=mode,
                chain_steps=[x for x in (item.get("chain_steps") or []) if isinstance(x, dict)][:8],
                proof_contract=item.get("proof_contract") if isinstance(item.get("proof_contract"), dict) else {},
                fallback_plan=[x for x in (item.get("fallback_plan") or self.failure_fallbacks()) if isinstance(x, dict)][:8],
                required_inputs=[str(x)[:160] for x in (item.get("required_inputs") or [])[:8]],
            ))
        return directives

    def merge_directives(self, local: list[StrategyDirective], model: list[StrategyDirective]) -> list[StrategyDirective]:
        merged = list(model) + list(local)
        return self.post_process(None, merged)

    def post_process(self, memory: PlatformMemory | None, directives: list[StrategyDirective]) -> list[StrategyDirective]:
        out: list[StrategyDirective] = []
        seen = set()
        for d in sorted(directives, key=lambda x: x.priority, reverse=True):
            if not d.target_endpoint and d.family != "pipeline_health":
                continue
            if _is_noise_endpoint(d.target_endpoint):
                continue
            if d.mode not in SAFE_MODES:
                d.mode = "guided"
            if d.method not in {"GET", "HEAD", "POST", "OPTIONS"}:
                d.method = "GET"
            # POST is guarded unless explicitly read-only GraphQL/replay proof.
            if d.method == "POST" and d.mode == "auto_safe" and "graphql" not in d.target_endpoint.lower():
                d.mode = "guarded"
            key = (d.family, d.role, d.method, d.target_endpoint, d.title[:60])
            if key in seen:
                continue
            seen.add(key)
            out.append(d)
        return out[: self.top]


    def build_semantic_map(self, memory: PlatformMemory, directives: list[StrategyDirective]) -> dict[str, Any]:
        """Create the cortex-level view consumed by the control brain.

        It is deliberately compact and deterministic: DeepSeek may enrich the
        directives, but the organism must still be understandable and testable
        offline.
        """
        families: dict[str, dict[str, Any]] = {}
        for d in directives:
            fam = families.setdefault(d.family, {"count": 0, "max_priority": 0, "targets": [], "missing_evidence": []})
            fam["count"] += 1
            fam["max_priority"] = max(fam["max_priority"], d.priority)
            if d.target_endpoint and d.target_endpoint not in fam["targets"]:
                fam["targets"].append(d.target_endpoint)
            for req in d.required_inputs:
                if req not in fam["missing_evidence"]:
                    fam["missing_evidence"].append(req)
        role_seen = set(memory.role_matrix.get("roles_seen") or [])
        paired = int(memory.role_matrix.get("paired_endpoints") or 0)
        contradictions: list[dict[str, Any]] = []
        if memory.request_count and not {"attacker", "victim"}.issubset(role_seen):
            contradictions.append({"type": "role_gap", "detail": "captured traffic exists but attacker/victim pair is incomplete"})
        if memory.request_count and paired == 0 and memory.high_value_surfaces:
            contradictions.append({"type": "pairing_gap", "detail": "high-value surfaces exist without paired endpoint coverage"})
        for f in memory.previous_failures[:20]:
            contradictions.append({"type": "execution_gap", "endpoint": _safe_endpoint(f.get("endpoint") or ""), "detail": str(f.get("reason") or f.get("actual") or "replay failed")[:300]})
        next_best_actions: list[dict[str, Any]] = []
        for d in directives[:20]:
            next_best_actions.append({
                "action_id": d.directive_id,
                "family": d.family,
                "priority": d.priority,
                "mode": d.mode,
                "target_endpoint": d.target_endpoint,
                "why": d.rationale,
                "required_evidence": d.required_inputs,
                "handoff_to": "task_runner" if not d.required_inputs else "capture_or_pairing",
            })
        return {
            "name": "semantic_cortex",
            "role": "meaning_and_next_best_action_inside_control_loop",
            "request_count": memory.request_count,
            "paired_endpoints": paired,
            "semantic_families": families,
            "contradictions": contradictions[:50],
            "next_best_actions": next_best_actions,
            "truth_policy": "AI proposes meaning; deterministic modules prove or reject it; safety boundary stops before violation.",
        }

    def write_reports(self, memory: PlatformMemory, directives: list[StrategyDirective], result: dict[str, Any]) -> None:
        _write_json(self.reports_dir / "SEMANTIC_CORTEX_MEMORY.json", asdict(memory))
        _write_json(self.reports_dir / "SEMANTIC_CORTEX_DIRECTIVES.json", {"directives": [asdict(d) for d in directives]})
        _write_json(self.reports_dir / "SEMANTIC_CORTEX.json", result)
        # Compatibility outputs for older modules/tests.
        _write_json(self.reports_dir / "AI_REASONING_MEMORY.json", asdict(memory))
        _write_json(self.reports_dir / "AI_STRATEGY_DIRECTIVES.json", {"directives": [asdict(d) for d in directives]})
        _write_json(self.reports_dir / "AI_REASONING_ORCHESTRATOR.json", result)
        self.write_cortex_md(result)
        self.write_orchestrator_md(result)
        self.write_memory_md(memory)
        self.write_strategy_md(directives, result)
        self.write_failure_md(memory, directives)
        self.write_operator_directives_md(directives)



    def write_cortex_md(self, result: dict[str, Any]) -> None:
        mem = result.get("memory", {})
        sm = result.get("semantic_map", {})
        lines = [
            "# ALIS X — Semantic Cortex",
            "",
            "DeepSeek/local reasoning is now the semantic cortex inside the unified organism, not a separate advisor.",
            "",
            f"- model_used: **{result.get('model', {}).get('used')}**",
            f"- model_error: `{result.get('model', {}).get('error', '')}`",
            f"- captured_requests: **{mem.get('request_count', 0)}**",
            f"- paired_endpoints: **{sm.get('paired_endpoints', 0)}**",
            f"- semantic_families: **{len(sm.get('semantic_families', {}))}**",
            f"- contradictions: **{len(sm.get('contradictions', []))}**",
            f"- next_best_actions: **{len(sm.get('next_best_actions', []))}**",
            "",
            "## Truth policy",
            sm.get("truth_policy", "AI proposes meaning; deterministic modules prove or reject it."),
            "",
            "## Semantic families",
        ]
        for name, row in sorted((sm.get("semantic_families") or {}).items(), key=lambda x: x[1].get("max_priority", 0), reverse=True):
            lines.append(f"- `{name}` count={row.get('count')} max_priority={row.get('max_priority')} targets={len(row.get('targets') or [])}")
        lines += ["", "## Contradictions / gaps"]
        lines += [f"- `{c.get('type')}`: {c.get('detail', c)}" for c in (sm.get("contradictions") or [])[:30]] or ["- none"]
        lines += ["", "## Next best actions"]
        for a in (sm.get("next_best_actions") or [])[:25]:
            lines.append(f"- priority={a.get('priority')} family=`{a.get('family')}` handoff=`{a.get('handoff_to')}` target=`{a.get('target_endpoint')}`")
        (self.reports_dir / "SEMANTIC_CORTEX.md").write_text("\n".join(lines), encoding="utf-8")

    def write_orchestrator_md(self, result: dict[str, Any]) -> None:
        mem = result.get("memory", {})
        lines = [
            "# AI Reasoning Orchestrator / Compatibility View",
            "",
            "Compatibility report. Canonical reasoning output is SEMANTIC_CORTEX.md/json.",
            "",
            f"- model_used: **{result.get('model', {}).get('used')}**",
            f"- model_error: `{result.get('model', {}).get('error', '')}`",
            f"- aggression: **{result.get('aggression')}**",
            f"- captured_requests: **{mem.get('request_count', 0)}**",
            f"- endpoints_in_memory: **{len(mem.get('endpoints', []))}**",
            f"- object_markers: **{len(mem.get('object_graph', []))}**",
            f"- directives: **{len(result.get('directives', []))}**",
            "",
            "## Six reasoning capabilities",
            "- Persistent platform memory",
            "- Object/role graph",
            "- Strategy layer",
            "- Semantic/business understanding",
            "- Multi-step proof-chain reasoning",
            "- Failure-driven adaptation",
            "",
            "## Output files",
            "- `AI_REASONING_MEMORY.md/json`",
            "- `AI_STRATEGY_DIRECTIVES.md/json`",
            "- `AI_FAILURE_ADAPTATION.md`",
            "- `AI_OPERATOR_DIRECTIVES.md`",
        ]
        (self.reports_dir / "AI_REASONING_ORCHESTRATOR.md").write_text("\n".join(lines), encoding="utf-8")

    def write_memory_md(self, memory: PlatformMemory) -> None:
        lines = [
            "# Semantic Cortex Memory",
            "",
            "Platform memory used by DeepSeek/local semantic cortex. Secrets are redacted before model calls.",
            "",
            f"- target: `{memory.target_url}`",
            f"- domains: `{', '.join(memory.target_domains)}`",
            f"- captured requests: **{memory.request_count}**",
            f"- paired endpoints: **{memory.role_matrix.get('paired_endpoints', 0)}**",
            f"- high-value surfaces: **{len(memory.high_value_surfaces)}**",
            f"- object markers: **{len(memory.object_graph)}**",
            "",
            "## Top surfaces",
        ]
        for ep in memory.high_value_surfaces[:30]:
            lines += [f"- score={ep.get('score')} roles={ep.get('roles')} `{ep.get('endpoint')}`"]
        lines += ["", "## Known blockers"]
        for b in memory.known_blockers[:20]:
            lines.append(f"- {b}")
        (self.reports_dir / "SEMANTIC_CORTEX_MEMORY.md").write_text("\n".join(lines), encoding="utf-8")
        (self.reports_dir / "AI_REASONING_MEMORY.md").write_text("\n".join(lines), encoding="utf-8")

    def write_strategy_md(self, directives: list[StrategyDirective], result: dict[str, Any]) -> None:
        lines = [
            "# Semantic Cortex Directives",
            "",
            "Semantic cortex directives. These are safe proof-chain directions for deterministic validators, not execution authority.",
            "",
            f"- model_used: **{result.get('model', {}).get('used')}**",
            f"- model_error: `{result.get('model', {}).get('error', '')}`",
            f"- directives: **{len(directives)}**",
            "",
        ]
        for d in directives[:50]:
            lines += [
                f"## {d.directive_id} — {d.family}",
                f"- priority: **{d.priority}**",
                f"- confidence: `{d.confidence}`",
                f"- mode: `{d.mode}`",
                f"- target: `{d.target_endpoint}`",
                f"- title: {d.title}",
                f"- rationale: {d.rationale}",
                "- chain steps:",
            ]
            for s in d.chain_steps[:8]:
                lines.append(f"  - `{s.get('name', 'step')}`: {s.get('contract', s)}")
            if d.required_inputs:
                lines.append("- required inputs:")
                for r in d.required_inputs:
                    lines.append(f"  - {r}")
            lines.append("")
        (self.reports_dir / "SEMANTIC_CORTEX_DIRECTIVES.md").write_text("\n".join(lines), encoding="utf-8")
        (self.reports_dir / "AI_STRATEGY_DIRECTIVES.md").write_text("\n".join(lines), encoding="utf-8")

    def write_failure_md(self, memory: PlatformMemory, directives: list[StrategyDirective]) -> None:
        lines = ["# AI Failure Adaptation", "", "How the reasoning layer prevents first-run breakage and dead ends.", ""]
        if not memory.previous_failures:
            lines.append("- No replay failures imported from precision report.")
        for f in memory.previous_failures[:30]:
            lines += [f"## `{_safe_endpoint(f.get('endpoint') or '')}`", f"- reason: {f.get('reason')}", f"- expected: `{f.get('expected')}` actual: `{f.get('actual')}`", "- adaptation:"]
            for fb in self.failure_fallbacks():
                lines.append(f"  - if {fb['if']} → {fb['then']}")
            lines.append("")
        (self.reports_dir / "SEMANTIC_CORTEX_FAILURE_ADAPTATION.md").write_text("\n".join(lines), encoding="utf-8")
        (self.reports_dir / "AI_FAILURE_ADAPTATION.md").write_text("\n".join(lines), encoding="utf-8")

    def write_operator_directives_md(self, directives: list[StrategyDirective]) -> None:
        lines = [
            "# Semantic Cortex Operator Directives",
            "",
            "Short next-step queue for the operator and downstream evidence/task runner.",
            "",
        ]
        for d in directives[:20]:
            lines += [
                f"## {d.directive_id}",
                f"- do: {d.title}",
                f"- target: `{d.target_endpoint}`",
                f"- mode: `{d.mode}`",
                f"- proof: `{d.proof_contract.get('confirmed_if', 'victim-unique non-public marker in wrong context')}`",
                "",
            ]
        (self.reports_dir / "SEMANTIC_CORTEX_OPERATOR_DIRECTIVES.md").write_text("\n".join(lines), encoding="utf-8")
        (self.reports_dir / "AI_OPERATOR_DIRECTIVES.md").write_text("\n".join(lines), encoding="utf-8")


def run_semantic_cortex(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int | None = None,
    aggression: int | None = None,
) -> dict[str, Any]:
    return AIReasoningOrchestrator(input_dir, reports_dir, proofs_dir, top=top, aggression=aggression).run()


def run_ai_reasoning_orchestrator(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int | None = None,
    aggression: int | None = None,
) -> dict[str, Any]:
    # Backward-compatible alias. Canonical name is run_semantic_cortex.
    return run_semantic_cortex(input_dir, reports_dir, proofs_dir, top=top, aggression=aggression)
