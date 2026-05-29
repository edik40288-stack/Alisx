from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TRUTHY = {"1", "true", "yes", "on"}

def _env_on(name: str, default: str = "false") -> bool:
    candidates = [name]
    if name.startswith("ALISX_"):
        candidates.append(name[6:])
    else:
        candidates.append("ALISX_" + name)
    for key in candidates:
        if key in os.environ:
            return os.getenv(key, default).strip().lower() in TRUTHY
    return str(default).strip().lower() in TRUTHY

from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.core.loader import load_dir
from alisx.nexus.env_policy import runtime_policy

HIGH_VALUE_FAMILIES = (
    "graphql", "kyc", "wallet", "transaction", "withdraw", "deposit", "account",
    "session", "security", "settings", "profile", "affiliate", "api", "customer", "pnl",
)
PUBLIC_NOISE = ("_next", "static", "chunk", "css", "js", "news", "terms", "privacy", "about", "careers", "whitepapers")


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _family(url: str) -> str:
    u = url.lower()
    for f in HIGH_VALUE_FAMILIES:
        if f in u:
            return f
    return "general"


@dataclass
class LivingContext:
    platform_type: str
    request_count: int
    attacker_requests: int
    victim_requests: int
    empty_account_mode: bool
    account_surface_mode: str = "normal"
    high_value_endpoints: list[dict[str, Any]] = field(default_factory=list)
    ready_chain_ids: list[str] = field(default_factory=list)
    focus_families: list[str] = field(default_factory=list)
    execution_policy: dict[str, Any] = field(default_factory=dict)
    bottlenecks: list[str] = field(default_factory=list)
    next_pipeline: list[str] = field(default_factory=list)


class LivingContextBuilder:
    """Single shared brain/context for the project.

    This does not add exploit capability. It normalizes what every existing module
    already discovered into one compact object: platform, account state, high-value
    endpoints, ready chains, bottlenecks, and the next safe execution order. The
    executor and reports can then prioritize the same truth instead of each module
    guessing separately.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> LivingContext:
        envs = load_dir(self.input_dir) if self.input_dir.exists() else []
        ti = _load_json(self.reports_dir / "TARGET_INTELLIGENCE.json", {})
        impact = _load_json(self.reports_dir / "IMPACT_CHAINS.json", {})
        final = _load_json(self.reports_dir / "FINAL_CHAIN_SYNTHESIS.json", {})
        audit = _load_json(self.reports_dir / "PIPELINE_AUDIT.json", {})

        by_endpoint: dict[str, dict[str, Any]] = {}
        family_counts: dict[str, int] = {}
        attacker = victim = 0
        private_hits = 0
        for e in envs:
            if getattr(e, "role", None) and e.role.value == "attacker":
                attacker += 1
            elif getattr(e, "role", None) and e.role.value == "victim":
                victim += 1
            fam = _family(e.url)
            family_counts[fam] = family_counts.get(fam, 0) + 1
            sp = sensitive_paths(e.response_body)
            private = bool(sp and not is_public_reference_only(sp))
            if private:
                private_hits += 1
            noise = any(x in e.url.lower() for x in PUBLIC_NOISE) and fam == "general"
            score = (40 if private else 0) + (25 if fam != "general" else 0) + (15 if e.status and 200 <= int(e.status) < 300 else 0) - (50 if noise else 0)
            key = f"{e.method.upper()} {normalize_endpoint(e.url)}"
            row = by_endpoint.setdefault(key, {"endpoint": key, "roles": set(), "hits": 0, "score": 0, "sensitive_paths": set(), "family": fam})
            row["roles"].add(e.role.value)
            row["hits"] += 1
            row["score"] += score
            row["family"] = fam if fam != "general" else row.get("family", "general")
            row["sensitive_paths"].update(sp[:20])

        endpoints = []
        for row in by_endpoint.values():
            row["roles"] = sorted(row["roles"])
            row["sensitive_paths"] = sorted(row["sensitive_paths"])[:20]
            # Paired attacker/victim endpoints are much more useful for ownership checks.
            if len(row["roles"]) >= 2:
                row["score"] += 30
            endpoints.append(row)
        endpoints.sort(key=lambda r: r["score"], reverse=True)

        ready: list[str] = []
        for src in (impact, final):
            items = src.get("chains") if isinstance(src, dict) else src
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    status = str(item.get("status") or item.get("verdict") or "").upper()
                    cid = str(item.get("chain_id") or item.get("id") or item.get("case_id") or "")
                    if cid and ("READY" in status or "VALIDATION" in status or item.get("score", 0) >= 80):
                        ready.append(cid)

        focus = [k for k, _ in sorted(family_counts.items(), key=lambda kv: kv[1], reverse=True) if k != "general"][:10]
        platform = str(ti.get("platform_type") or "unknown")
        # Sparse/pre-KYC accounts are not a failure. They are a dedicated
        # onboarding/boundary surface. Keep the flag for downstream modules,
        # but do not downgrade the run just because the account is empty.
        empty_mode = private_hits < 8 or not ready
        account_surface_mode = "empty_account_attack_surface" if empty_mode else "normal_authenticated_surface"
        blockers = []
        for b in audit.get("blockers") or []:
            blockers.append(str(b))
        if empty_mode:
            blockers.append("EMPTY_ACCOUNT_ATTACK_SURFACE")
        if not ready:
            blockers.append("NO_READY_CHAINS_YET")
        rp = runtime_policy()
        rp.write_report(self.reports_dir)
        policy = {
            "safe_read_only_first": rp.safe_read_only_first,
            "pressure_hunt": rp.pressure_hunt,
            "hard_boundary_only": rp.hard_boundary_only,
            "soft_risk_bypass": rp.soft_risk_bypass,
            "pre_boundary_pressure": rp.pre_boundary_pressure,
            "chain_limit": int(os.getenv("ALISX_LIVING_CHAIN_LIMIT", "60" if rp.pressure_hunt else "30")),
            "target_timeout_sec": int(os.getenv("ALISX_EXECUTOR_TARGET_TIMEOUT_SEC", "45" if rp.pressure_hunt else "30")),
            "skip_heavy_six_cycles": not rp.run_heavy_six_cycles,
            "stop_on_waf": rp.stop_on_waf,
            "human_pace_profile": rp.human_pace_profile,
            "max_actions_per_role": rp.max_actions_per_role,
            "allow_page_reload": rp.allow_page_reload,
        }
        ctx = LivingContext(
            platform_type=platform,
            request_count=len(envs),
            attacker_requests=attacker,
            victim_requests=victim,
            empty_account_mode=empty_mode,
            account_surface_mode=account_surface_mode,
            high_value_endpoints=endpoints[:60],
            ready_chain_ids=list(dict.fromkeys(ready))[:60],
            focus_families=focus,
            execution_policy=policy,
            bottlenecks=list(dict.fromkeys(blockers))[:12],
            next_pipeline=[
                "pipeline_audit_pre", "nexus_build", "target_intelligence", "account_state_matrix",
                "living_context", "graphql_operation_inventory", "scenario/chain builders",
                "precision_hunter", "task_runner/evidence", "auto_attack_executor", "final_operator_summary",
            ],
        )
        self.write(ctx)
        return ctx

    def write(self, ctx: LivingContext) -> None:
        data = asdict(ctx)
        (self.reports_dir / "LIVING_CONTEXT.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = [
            "# ALIS X — Living Context",
            "",
            "Single shared brain for the run: platform → state → focus → chains → execution policy.",
            "",
            f"- platform_type: **{ctx.platform_type}**",
            f"- requests: **{ctx.request_count}** attacker={ctx.attacker_requests} victim={ctx.victim_requests}",
            f"- empty_account_mode: **{ctx.empty_account_mode}**",
            f"- account_surface_mode: **{ctx.account_surface_mode}**",
            f"- ready_chains: **{len(ctx.ready_chain_ids)}**",
            "",
            "## Focus families",
        ]
        lines += [f"- {x}" for x in ctx.focus_families] or ["- none"]
        if ctx.bottlenecks:
            lines += ["", "## Bottlenecks"] + [f"- {b}" for b in ctx.bottlenecks]
        lines += ["", "## Top high-value endpoints"]
        for row in ctx.high_value_endpoints[:20]:
            lines.append(f"- score={row.get('score')} roles={','.join(row.get('roles', []))} family={row.get('family')} `{row.get('endpoint')}`")
        lines += ["", "## Unified next pipeline"] + [f"- {s}" for s in ctx.next_pipeline]
        (self.reports_dir / "LIVING_CONTEXT.md").write_text("\n".join(lines), encoding="utf-8")


def run_living_context(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> LivingContext:
    return LivingContextBuilder(input_dir, reports_dir).run()
