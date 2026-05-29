from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class EvidenceChainTask:
    task_id: str
    source: str
    chain_family: str
    priority: int
    role: str
    endpoint: str
    method: str
    contract: str
    expected: str
    mode: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


class EvidenceChainExecutor:
    """Evidence-first chain executor planner.

    It does not add destructive exploitation. It converts business-director,
    account-state and adaptive tasks into a single evidence-first queue consumed
    by TaskRunner and management reports.
    """

    def __init__(self, reports_dir: str | Path = "data/reports"):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.operator = os.getenv("ALISX_OPERATOR_ID", "kraeved")

    def run(self) -> list[EvidenceChainTask]:
        tasks: list[EvidenceChainTask] = []
        tasks.extend(self._from_final_chain_synthesis())
        tasks.extend(self._from_crumb_expander())
        tasks.extend(self._from_impact_chains())
        tasks.extend(self._from_high_order_business())
        tasks.extend(self._from_business_director())
        tasks.extend(self._from_account_state())
        tasks.extend(self._from_adaptive())
        tasks.extend(self._from_state_aware())
        tasks.extend(self._from_ai_strategy())
        tasks = self._dedupe(tasks)
        tasks.sort(key=lambda t: t.priority, reverse=True)
        tasks = tasks[: int(os.getenv("ALISX_EVIDENCE_CHAIN_LIMIT", "120"))]
        self.write(tasks)
        return tasks

    def _load(self, name: str, default: Any) -> Any:
        try:
            return json.loads((self.reports_dir / name).read_text(encoding="utf-8"))
        except Exception:
            return default


    def _from_final_chain_synthesis(self) -> list[EvidenceChainTask]:
        if not os.getenv("ALISX_FINAL_CHAIN_TO_EVIDENCE", "true").strip().lower() in {"1", "true", "yes", "on"}:
            return []
        data = self._load("FINAL_CHAIN_SYNTHESIS.json", {})
        out: list[EvidenceChainTask] = []
        for c in (data.get("chains") or [])[: int(os.getenv("ALISX_FINAL_CHAIN_VALIDATE_TOP", "25"))]:
            status = c.get("status") or ""
            blockers = c.get("blockers") or []
            if status not in {"READY_TO_VALIDATE", "REVIEW_FIRST", "NEEDS_PAIRING", "NEEDS_MORE_SIGNAL"}:
                continue
            if blockers and not os.getenv("ALISX_VALIDATE_AS_IS_ON_LOW_DATA", "true").strip().lower() in {"1", "true", "yes", "on"}:
                continue
            endpoints = c.get("endpoints") or []
            if not endpoints:
                continue
            roles = c.get("roles") or ["attacker"]
            for endpoint in endpoints[: int(os.getenv("ALISX_FINAL_CHAIN_ENDPOINTS_PER_CHAIN", "4"))]:
                method = "POST" if "graphql" in endpoint.lower() else "GET"
                for contract in ["authenticated_control", "no_auth_bad_auth_scope", "cross_role_entity_substitution", "minimal_impact_readback"]:
                    if contract == "cross_role_entity_substitution" and not c.get("evidence_ready") and not c.get("object_refs"):
                        continue
                    role = roles[0] if roles else "attacker"
                    out.append(EvidenceChainTask(
                        task_id=f"evidence_final_{c.get('chain_id')}_{contract}_{abs(hash(endpoint)) % 100000}",
                        source="final_chain_synthesis",
                        chain_family=c.get("family", "final_chain"),
                        priority=int(c.get("score", 50)) + (30 if status == "READY_TO_VALIDATE" else 12),
                        role=role, endpoint=endpoint, method=method, contract=contract,
                        expected="prove protected/current-user-only or capture concrete cross-role private marker",
                        mode="auto_safe" if method == "GET" else "guarded",
                        steps=[{"name": contract, "url": endpoint, "method": method}],
                        evidence={"final_chain": c.get("chain_id"), "status": status, "blockers": blockers, "next_actions": c.get("next_actions", []), "evidence_ready": c.get("evidence_ready", [])},
                    ))
        return out

    def _from_crumb_expander(self) -> list[EvidenceChainTask]:
        if not os.getenv("ALISX_CRUMB_EXPANDER", "true").strip().lower() in {"1", "true", "yes", "on"}:
            return []
        data = self._load("CRUMB_DISCOVERY_TASKS.json", {})
        out: list[EvidenceChainTask] = []
        for t in (data.get("tasks") or [])[: int(os.getenv("ALISX_CRUMB_TASK_LIMIT", "40"))]:
            endpoint = t.get("target")
            if not endpoint:
                continue
            out.append(EvidenceChainTask(
                task_id=f"evidence_{t.get('task_id')}", source="crumb_expander", chain_family="small_account_discovery",
                priority=95, role=t.get("role", "attacker"), endpoint=endpoint, method=(t.get("method") or "GET").upper(),
                contract="crumb_marker_discovery", expected="collect natural user/account markers or prove no signal", mode="auto_safe",
                steps=[{"name": "current_tab_navigation", "url": endpoint, "no_refresh": True}],
                evidence={"expected_markers": t.get("expected_markers", []), "objective": t.get("objective"), "no_refresh": True},
            ))
        return out

    def _from_impact_chains(self) -> list[EvidenceChainTask]:
        data = self._load("IMPACT_CHAINS.json", {})
        out = []
        for c in data.get("chains", []) or []:
            for t in (c.get("tasks") or [])[: int(os.getenv("ALISX_EVIDENCE_IMPACT_TASKS_PER_CHAIN", "8"))]:
                endpoint = t.get("endpoint")
                if not endpoint:
                    continue
                out.append(EvidenceChainTask(
                    task_id=f"evidence_impact_{t.get('task_id')}",
                    source="impact_chain_engine",
                    chain_family=c.get("family", "impact"),
                    priority=int(c.get("score", 50)) + 20,
                    role=t.get("role", "attacker"),
                    endpoint=endpoint,
                    method=(t.get("method") or "GET").upper(),
                    contract=t.get("contract", "impact_chain"),
                    expected=t.get("expected", "deny/scope/sanitize"),
                    mode=t.get("mode", "auto_safe"),
                    steps=[{"name": t.get("stage"), "url": endpoint, "method": (t.get("method") or "GET").upper(), "contract": t.get("contract")}],
                    evidence={"impact_chain": c.get("chain_id"), "story": c.get("story"), "evidence_needed": t.get("evidence_needed", []), "mutation_plan": t.get("mutation_plan", {})},
                ))
        return out


    def _from_high_order_business(self) -> list[EvidenceChainTask]:
        data = self._load("HIGH_ORDER_BUSINESS_CHAINS.json", {})
        out: list[EvidenceChainTask] = []
        for c in data.get("chains", []) or []:
            for s in (c.get("steps") or [])[: int(os.getenv("ALISX_EVIDENCE_HIGH_ORDER_STEPS", "10"))]:
                endpoint = s.get("endpoint") or (c.get("endpoints") or [""])[0]
                if not endpoint:
                    continue
                out.append(EvidenceChainTask(
                    task_id=f"evidence_hob_{c.get('chain_id')}_{s.get('stage')}",
                    source="high_order_business_logic",
                    chain_family=c.get("family", "business"),
                    priority=int(c.get("score", 50)) + 25,
                    role=s.get("role", "attacker"),
                    endpoint=endpoint,
                    method=(s.get("method") or "GET").upper(),
                    contract=s.get("contract", "high_order_business_chain"),
                    expected=s.get("expected", "deny/scope/sanitize"),
                    mode="auto_safe",
                    steps=[{"name": s.get("stage"), "url": endpoint, "method": (s.get("method") or "GET").upper(), "contract": s.get("contract")}],
                    evidence={"high_order_chain": c.get("chain_id"), "story": c.get("story"), "impact_hypothesis": c.get("impact_hypothesis"), "evidence_needed": s.get("evidence_needed", [])},
                ))
        return out

    def _from_business_director(self) -> list[EvidenceChainTask]:
        data = self._load("BUSINESS_LOGIC_DIRECTOR.json", {})
        out = []
        for d in data.get("directives", []) or []:
            for t in (d.get("tasks") or [])[: int(os.getenv("ALISX_EVIDENCE_TASKS_PER_DIRECTIVE", "12"))]:
                endpoint = t.get("url")
                if not endpoint:
                    continue
                out.append(EvidenceChainTask(
                    task_id=f"evidence_bd_{t.get('task_id')}", source="business_director", chain_family=d.get("playbook", "business"),
                    priority=int(d.get("priority", 50)) + 8, role=t.get("role", "attacker"), endpoint=endpoint,
                    method=(t.get("method") or "GET").upper(), contract=t.get("contract", "auth_boundary"),
                    expected=t.get("expected", "deny/scope/sanitize"), mode=t.get("mode", "auto_safe"),
                    steps=[{"name": "execute_directed_task", "url": endpoint, "method": (t.get("method") or "GET").upper(), "role": t.get("role", "attacker")}],
                    evidence={"directive": d.get("directive_id"), "operator": self.operator},
                ))
        return out

    def _from_account_state(self) -> list[EvidenceChainTask]:
        data = self._load("ACCOUNT_STATE_BUILDER.json", {})
        out = []
        for p in data.get("plans", []) or []:
            for t in (p.get("tasks") or [])[: int(os.getenv("ALISX_EVIDENCE_STATE_TASKS", "16"))]:
                routes = []
                for s in t.get("safe_steps", []) or []:
                    routes.extend(s.get("candidate_routes") or [])
                endpoint = next((r for r in routes if r), "")
                if not endpoint:
                    continue
                for contract in (t.get("proof_contracts") or ["state_gate"])[:3]:
                    out.append(EvidenceChainTask(
                        task_id=f"evidence_state_{t.get('task_id')}_{contract}", source="account_state_builder", chain_family=t.get("profile", "state"),
                        priority=int(t.get("priority", 50)) + 4, role=t.get("role", "attacker"), endpoint=endpoint,
                        method="GET", contract=contract, expected="state-scoped response", mode="auto_safe",
                        steps=t.get("safe_steps", [])[:6], evidence={"desired_state": t.get("desired_state"), "needed": t.get("needed_from_user", [])},
                    ))
        return out

    def _from_adaptive(self) -> list[EvidenceChainTask]:
        data = self._load("ADAPTIVE_ATTACK_PLANNER.json", [])
        if isinstance(data, dict):
            data = data.get("plans", [])
        out = []
        for p in data or []:
            for t in (p.get("tasks") or [])[:8]:
                endpoint = t.get("url")
                if not endpoint:
                    continue
                out.append(EvidenceChainTask(
                    task_id=f"evidence_adaptive_{t.get('task_id')}", source="adaptive_planner", chain_family=p.get("flow", "adaptive"),
                    priority=int(p.get("priority", 50)) + 2, role=t.get("role", "attacker"), endpoint=endpoint,
                    method=(t.get("method") or "GET").upper(), contract=t.get("template", "adaptive_check"),
                    expected=t.get("expected", "deny_or_sanitize"), mode=t.get("safe_mode", "auto_safe"),
                    steps=[{"name": t.get("template", "adaptive"), "url": endpoint, "method": (t.get("method") or "GET").upper()}],
                    evidence={"plan": p.get("plan_id")},
                ))
        return out

    def _from_state_aware(self) -> list[EvidenceChainTask]:
        data = self._load("STATE_AWARE_CHAIN_EXECUTOR.json", {})
        out: list[EvidenceChainTask] = []
        for t in (data.get("tasks") or [])[: int(os.getenv("ALISX_EVIDENCE_STATE_AWARE_TASKS", "100"))]:
            endpoint = t.get("endpoint_hint") or ""
            if not endpoint and t.get("mode") != "guided":
                continue
            out.append(EvidenceChainTask(
                task_id=f"evidence_stateaware_{t.get('task_id')}",
                source="state_aware_chain_executor",
                chain_family=t.get("scenario", "state_aware"),
                priority=int(t.get("priority", 50)) + 16,
                role="attacker",
                endpoint=endpoint or "CAPTURE_REQUIRED",
                method="GET",
                contract=(t.get("proof_contract") or {}).get("confirmed_if") or "state-aware proof chain",
                expected=(t.get("proof_contract") or {}).get("protected_if") or "deny/scope/current-user-only",
                mode=t.get("mode") if t.get("mode") in {"auto_safe", "guarded", "guided"} else "guided",
                steps=t.get("chain_steps") or [],
                evidence={"state_task": t.get("task_id"), "blockers": t.get("blockers", []), "target_state": t.get("target_state")},
            ))
        return out


    def _from_ai_strategy(self) -> list[EvidenceChainTask]:
        if not os.getenv("ALISX_AI_REASONING_ORCHESTRATOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
            return []
        data = self._load("AI_STRATEGY_DIRECTIVES.json", {})
        out: list[EvidenceChainTask] = []
        for d in (data.get("directives") or [])[: int(os.getenv("ALISX_EVIDENCE_AI_DIRECTIVES", "80"))]:
            endpoint = d.get("target_endpoint")
            if not endpoint:
                continue
            method = (d.get("method") or "GET").upper()
            mode = d.get("mode") if d.get("mode") in {"auto_safe", "guarded", "guided", "guided_oob"} else "guided"
            out.append(EvidenceChainTask(
                task_id=f"evidence_ai_{d.get('directive_id')}",
                source="ai_reasoning_orchestrator",
                chain_family=d.get("family", "ai_strategy"),
                priority=int(d.get("priority", 50)) + 18,
                role=d.get("role", "attacker"),
                endpoint=endpoint,
                method=method,
                contract=(d.get("proof_contract") or {}).get("confirmed_if") or d.get("title") or "ai_strategy_proof_chain",
                expected=(d.get("proof_contract") or {}).get("protected_if") or "deny/scope/sanitize",
                mode=mode,
                steps=d.get("chain_steps") or [],
                evidence={"ai_directive": d.get("directive_id"), "rationale": d.get("rationale"), "required_inputs": d.get("required_inputs", []), "fallback_plan": d.get("fallback_plan", [])},
            ))
        return out

    def _dedupe(self, tasks: list[EvidenceChainTask]) -> list[EvidenceChainTask]:
        seen = set(); out = []
        for t in tasks:
            key = (t.role, t.method, t.endpoint, t.contract)
            if key in seen:
                continue
            seen.add(key); out.append(t)
        return out

    def write(self, tasks: list[EvidenceChainTask]) -> None:
        data = {"tasks": [asdict(t) for t in tasks], "operator": self.operator}
        (self.reports_dir / "EVIDENCE_CHAIN_EXECUTOR.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# Evidence-First Chain Executor", "", "Unified prioritized task queue for evidence-first business logic validation.", ""]
        for t in tasks[:60]:
            lines += [f"## {t.task_id}", f"- priority: **{t.priority}**", f"- source: `{t.source}`", f"- role/method: `{t.role} {t.method}`", f"- endpoint: `{t.endpoint}`", f"- contract: `{t.contract}`", f"- mode: `{t.mode}`", ""]
        (self.reports_dir / "EVIDENCE_CHAIN_EXECUTOR.md").write_text("\n".join(lines), encoding="utf-8")


def build_evidence_chain_executor(reports_dir: str | Path = "data/reports") -> list[EvidenceChainTask]:
    return EvidenceChainExecutor(reports_dir).run()


def run_evidence_chain_executor(reports_dir: str | Path = "data/reports") -> list[EvidenceChainTask]:
    return build_evidence_chain_executor(reports_dir)
