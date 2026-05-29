from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.nexus.chain_builder import AttackChain, build_chains


@dataclass
class AdaptivePlan:
    plan_id: str
    chain_id: str
    flow: str
    priority: int
    mode: str
    attack_order: list[str]
    tasks: list[dict[str, Any]] = field(default_factory=list)
    if_fail: list[dict[str, Any]] = field(default_factory=list)
    proof_contract: dict[str, str] = field(default_factory=dict)
    reason: str = ""


def _mode(chain: AttackChain) -> str:
    task_types = {t.template for t in chain.tasks}
    if any(str(t).startswith("scenario_role_permission") or "role_permission" in str(t) for t in task_types):
        return "scenario_role_permission_matrix"
    if any("scenario_state_gate" in t for t in task_types) or chain.states:
        return "scenario_state_gate_assault"
    if "cross_flow_entity_bridge" in task_types:
        return "cross_flow_business_bridge"
    if "cross_role_entity_replay" in task_types and chain.score >= 75:
        return "entity_ownership_assault"
    if any("trust" in t for t in task_types):
        return "client_trust_state_gate"
    if chain.flow in {"wallet", "account", "pnl", "transaction", "wallet_transaction", "account_wallet"}:
        return "financial_boundary_diff"
    if chain.flow in {"session", "security", "mfa", "identity_security", "identity_session"}:
        return "session_security_boundary"
    if "graphql" in chain.flow:
        return "graphql_read_expansion"
    if chain.flow in {"affiliate_referral", "affiliate", "referral"}:
        return "affiliate_referral_ownership"
    return "adaptive_safe_proof"


def _order(chain: AttackChain) -> list[str]:
    base = ["scenario_context_load", "original_validation", "auth_boundary_diff"]
    templates = {t.template for t in chain.tasks}
    if any("scenario" in t for t in templates):
        base.append("scenario_proof_contract")
    if any(t in templates for t in {"cross_role_entity_replay", "cross_flow_entity_bridge"}):
        base.append("entity_substitution")
        base.append("cross_role_entity_replay")
    if any(t == "graphql_read_boundary" or "graphql" in t for t in templates):
        base.append("graphql_read_boundary")
    if any("trust" in t for t in templates):
        base.append("client_trust_guarded_probe")
    if any(t == "sequence_state_mismatch" or "state_gate" in t for t in templates):
        base.append("state_before_after_read")
        base.append("sequence_state_mismatch")
    base += ["deep_semantic_oracle", "feedback_branch", "proof_writer"]
    return list(dict.fromkeys(base))


def _if_fail(chain: AttackChain) -> list[dict[str, Any]]:
    return [
        {"on": "401/403", "try": "switch role context and repeat only read-safe templates", "safe": True, "enabled_by": "ALISX_ADAPTIVE_ROLE_SHIFT"},
        {"on": "404", "try": "pull same-kind entity from EntityWarehouse substitution_pairs", "safe": True, "enabled_by": "ALISX_ADAPTIVE_ENTITY_SUBSTITUTION"},
        {"on": "400/415", "try": "format shift JSON ↔ form/query using non-destructive fields", "safe": True, "enabled_by": "ALISX_ADAPTIVE_FORMAT_SHIFT"},
        {"on": "500", "try": "minimize payload fields and classify server error; do not escalate destructive", "safe": True, "enabled_by": "ALISX_ADAPTIVE_PAYLOAD_MINIMIZE"},
        {"on": "same_hash", "try": "add semantic owner/state diff markers and move to related chain", "safe": True, "enabled_by": "ALISX_SEMANTIC_OWNER_DIFF"},
        {"on": "graphql_error", "try": "reduce field selection to id/status/owner markers then expand safely", "safe": True, "enabled_by": "ALISX_ADAPTIVE_GRAPHQL_EXPAND"},
        {"on": "missing_state", "try": "ask ScenarioEngine/BrowserAgent for safe coverage route", "safe": True, "enabled_by": "ALISX_SCENARIO_ENGINE"},
    ]


def _contract(mode: str) -> dict[str, str]:
    return {
        "confirmed": "2xx response in forbidden context with private/owner/state marker confirmed by semantic oracle",
        "suspect": "2xx/private-looking response or stable server error on guarded payload requiring manual validation",
        "protected": "401/403/404/sanitized or scoped response in alternate context",
        "replay_failed": "original validation failed, do not trust derived checks",
        "mode": mode,
    }


def build_adaptive_plan(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 25) -> list[AdaptivePlan]:
    reports = Path(reports_dir); reports.mkdir(parents=True, exist_ok=True)
    chains = build_chains(input_dir, reports_dir, top=max(top, 40))
    plans: list[AdaptivePlan] = []
    for c in chains[:top]:
        mode = _mode(c)
        max_tasks = int(os.getenv("ALISX_ADAPTIVE_MAX_TASKS_PER_PLAN", "25"))
        tasks = [asdict(t) for t in sorted(c.tasks, key=lambda t: t.priority, reverse=True)[:max_tasks]]
        priority = min(100, c.score + (12 if tasks else 0) + (8 if any("scenario" in t.get("template", "") for t in tasks) else 0))
        reason = "; ".join(c.why[:5]) if c.why else "chain has executable safe proof tasks"
        if c.blockers:
            reason += " | blockers: " + "; ".join(c.blockers[:3])
        plans.append(AdaptivePlan(f"plan_{c.chain_id}", c.chain_id, c.flow, priority, mode, _order(c), tasks, _if_fail(c), _contract(mode), reason))
    plans.sort(key=lambda p: p.priority, reverse=True)
    _write(plans, reports)
    return plans


def _write(plans: list[AdaptivePlan], reports_dir: Path) -> None:
    data = [asdict(p) for p in plans]
    (reports_dir / "ADAPTIVE_ATTACK_PLANNER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# Adaptive Attack Planner 9.5", "", "Decision engine: mode, order, failure branches, proof contract.", ""]
    for p in plans:
        lines += [f"## {p.plan_id} — {p.mode}", f"- priority: **{p.priority}/100**", f"- chain: `{p.chain_id}`", f"- flow: `{p.flow}`", f"- reason: {p.reason}", f"- order: `{' → '.join(p.attack_order)}`", "- tasks:"]
        for t in p.tasks[:8]:
            lines.append(f"  - `{t.get('template')}` priority={t.get('priority')} mode={t.get('safe_mode')} target=`{t.get('method')} {t.get('url')}`")
        lines.append("- if fail:")
        for f in p.if_fail:
            lines.append(f"  - on `{f['on']}` → {f['try']}")
        lines.append("")
    (reports_dir / "ADAPTIVE_ATTACK_PLANNER.md").write_text("\n".join(lines), encoding="utf-8")
