from __future__ import annotations

"""Boundary / execution ladder.

Normal mode stays bounded and safe.  ALISX_LAB_MAX_POWER is owned by
RuntimeDecisionAuthority; in that mode the ladder must not emit report-only or
"always stop" tasks.  It must materialize executable requests, execute to impact
inside authorized scope, require readback, and leave final verdicts to
DecisionEngine.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from alisx.core.env_policy import lab_max_power_enabled
from alisx.core.policy_authority import runtime_decision_authority, PolicyAction
from typing import Any


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


FAMILY_RE = re.compile(r"(wallet|account|transaction|kyc|withdraw|deposit|session|security|affiliate|billing|graphql|profile|settings|state|capability|oauth|auth|onboarding)", re.I)
IMPACT_ORDER = ["settings", "profile", "oauth", "auth", "onboarding", "affiliate", "session", "account", "graphql", "state", "capability", "transaction", "billing", "kyc", "deposit", "withdraw", "wallet"]


@dataclass
class LadderStep:
    step: int
    objective: str
    evidence_needed: list[str]
    allowed_action: str
    stop_condition: str


@dataclass
class BoundaryLadder:
    ladder_id: str
    family: str
    endpoint: str
    priority: int
    confidence: str
    safe_stop: str
    steps: list[LadderStep] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    verdict: str = "BOUNDARY_LADDER_READY"
    execution_mode: str = "normal_safe_boundary"
    policy_action: str = "REPORT_ONLY"
    executable: bool = False
    requires_materialization: bool = True
    requires_readback: bool = True


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("results", "findings", "items", "threads", "directives", "coverage", "transitions", "boundary_opportunities", "capabilities", "edges", "tasks", "surfaces", "directions", "top_signals"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def _endpoint(item: dict[str, Any]) -> str:
    for k in ("endpoint", "target", "url", "root_surface"):
        if item.get(k):
            return str(item.get(k))
    if item.get("evidence_endpoints") and isinstance(item.get("evidence_endpoints"), list) and item["evidence_endpoints"]:
        return str(item["evidence_endpoints"][0])
    if item.get("endpoints") and isinstance(item.get("endpoints"), list) and item["endpoints"]:
        return str(item["endpoints"][0])
    if item.get("capability_id"):
        return "capability://" + str(item.get("capability_id"))
    if item.get("source") and item.get("target"):
        return "state://" + str(item.get("source")) + "->" + str(item.get("target"))
    text = json.dumps(item, default=str)[:1000]
    m = re.search(r"https?://[^\s'\"]+", text)
    return m.group(0) if m else "unknown"


def _family(item: dict[str, Any], endpoint: str) -> str:
    text = (endpoint + " " + json.dumps(item, default=str, ensure_ascii=False)).lower()
    found = FAMILY_RE.findall(text)
    if found:
        return found[0].lower()
    return "business_logic"


def _priority(family: str, item: dict[str, Any]) -> int:
    base = 500
    if family in IMPACT_ORDER:
        base += 50 * (IMPACT_ORDER.index(family) + 1)
    verdict = str(item.get("verdict") or item.get("confidence") or "").upper()
    if "BOUNDARY" in verdict:
        base += 250
    if "PROTECTED" in verdict:
        base += 120
    if "REPLAY_FAILED" in verdict:
        base -= 80
    return base


def _boundary_policy(family: str):
    return runtime_decision_authority().decide_boundary_plan(family=family, source="boundary_ladder")


def _steps(family: str) -> list[LadderStep]:
    policy = _boundary_policy(family)
    max_power = policy.action == PolicyAction.EXECUTE_TO_IMPACT
    if family in {"state", "capability", "oauth", "auth", "onboarding"}:
        base = [
            LadderStep(1, "Preserve state/capability evidence", ["source state", "target state", "role", "endpoint"], "read captured evidence and reports only", "missing state or capability evidence"),
            LadderStep(2, "Map expected gate before the next capability", ["state dependency", "guard marker", "capability edge"], "semantic planning", "no expected gate can be established"),
            LadderStep(3, "Compare attacker/victim transition behavior", ["paired role evidence", "status divergence", "response marker divergence"], "paired comparison using captured or executable evidence", "route cannot be paired"),
            LadderStep(4, "Promote the weak signal to next higher business state", ["next capability", "impact relation", "owner or account marker"], "planning through canonical policy authority", "no higher state/capability relation"),
        ]
    else:
        base = [
            LadderStep(1, "Preserve original observed request/response and role context", ["raw request", "raw response", "role", "status"], "read captured evidence", "missing role or source evidence"),
            LadderStep(2, "Pair the same route across attacker and victim sessions", ["attacker route", "victim route", "same normalized endpoint"], "paired comparison using captured or executable evidence", "route cannot be paired"),
            LadderStep(3, "Extract ownership, entity, state and capability markers", ["entity id", "owner/account/user marker", "state marker", "capability marker"], "parse captured body/response", "no owner/entity/state/capability marker"),
            LadderStep(4, "Check whether the weak finding links to a stronger state transition", ["semantic family", "related route", "state dependency", "capability edge"], "planning through canonical policy authority", "no higher-impact transition"),
        ]
    if max_power:
        return base + [
            LadderStep(5, "Materialize executable request through RuntimeDecisionAuthority", ["method", "url", "headers/session", "body for mutating requests", "actor role"], "materialize executable request; forbidden to downgrade to report-only", "requires materialized URL/body/session"),
            LadderStep(6, "Execute boundary-crossing check to impact", ["execution result", "status code", "response marker", "mutation result"], "MAX_POWER execute_to_impact inside authorized scope", "requires in-scope executable request"),
            LadderStep(7, "Verify impact with readback and paired actor comparison", ["baseline", "post-state", "attacker/victim readback", "owner/capability marker"], "readback verification before final decision", "requires readback or state/owner delta"),
            LadderStep(8, "Write confirmed/refuted/inconclusive proof through DecisionEngine", ["execution evidence", "readback evidence", "policy decision"], "DecisionEngine final verdict only", "requires DecisionEngine requirements"),
        ]
    return base + [
        LadderStep(5, "Attempt safe confirmation one step before boundary", ["protected/prohibited response", "access-control signal", "no foreign private data returned"], "bounded read-safe check only", "private data or money movement would be next"),
        LadderStep(6, "Stop and write boundary-ready proof thread", ["why next step is prohibited", "impact hypothesis", "reproduction outline", "state/capability path"], "report only", "always stop before violation"),
    ]


def run_boundary_ladder(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 30) -> list[BoundaryLadder]:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    candidates: list[tuple[int, str, dict[str, Any], str]] = []
    for name in ["TOP3_DIRECTION_ENGINE.json", "MICRO_SIGNAL_HUNTER.json", "STATE_GRAPH_ENGINE.json", "CAPABILITY_GRAPH.json", "EMPTY_ACCOUNT_STRATEGY.json", "OWNERSHIP_PROOF_ENGINE.json", "SEMANTIC_CORTEX_DIRECTIVES.json", "ROOT_CAUSE_ENGINE.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json", "TASK_RUNNER.json"]:
        for item in _rows(_read(reports_dir / name, [])):
            endpoint = _endpoint(item)
            fam = _family(item, endpoint)
            blob = json.dumps(item, default=str, ensure_ascii=False).lower()
            if any(x in blob for x in ["boundary", "protected", "ownership", "wallet", "account", "kyc", "transaction", "session", "graphql", "empty_account", "onboarding", "pre_kyc", "gate", "state", "capability", "transition", "oauth", "micro", "direction", "top3"]):
                candidates.append((_priority(fam, item), name, item, endpoint))
    seen: set[str] = set()
    ladders: list[BoundaryLadder] = []
    for priority, source, item, endpoint in sorted(candidates, key=lambda x: x[0], reverse=True):
        fam = _family(item, endpoint)
        key = f"{fam}:{endpoint}"
        if key in seen:
            continue
        seen.add(key)
        policy = _boundary_policy(fam)
        max_power = policy.action == PolicyAction.EXECUTE_TO_IMPACT
        ladders.append(BoundaryLadder(
            ladder_id=f"ladder_{len(ladders)+1:03d}",
            family=fam,
            endpoint=endpoint,
            priority=priority,
            confidence=str(item.get("confidence") or ("medium" if priority > 700 else "low")),
            safe_stop=("MAX_POWER execution policy: execute through boundary to impact and verify readback." if max_power else "Stop before foreign/private data exposure, wallet movement, payout/withdrawal, KYC/account mutation, or destructive state change."),
            steps=_steps(fam),
            sources=[source],
            verdict=("MAX_POWER_LADDER_EXECUTABLE" if max_power else "BOUNDARY_LADDER_READY"),
            execution_mode=("max_power_execute_to_impact" if max_power else "normal_safe_boundary"),
            policy_action=policy.action.value,
            executable=bool(max_power),
            requires_materialization=True,
            requires_readback=True,
        ))
        if len(ladders) >= top:
            break
    _write(ladders, reports_dir, proofs_dir)
    return ladders


def _write(ladders: list[BoundaryLadder], reports_dir: Path, proofs_dir: Path) -> None:
    data = [asdict(x) for x in ladders]
    (reports_dir / "BOUNDARY_LADDER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    max_power = lab_max_power_enabled()
    lines = ["# ALIS X — Boundary Ladder", "", ("MAX_POWER execution ladder: signals must be materialized, executed, read back and decided by the canonical policy/DecisionEngine." if max_power else "Multi-step safe escalation plan from small signals to the highest safe confirmation boundary."), "", f"Total ladders: **{len(ladders)}**", ""]
    for lad in ladders[:40]:
        policy_label = "execution policy" if max_power else "safe stop"
        condition_label = "requires" if max_power else "stop"
        lines += [f"## {lad.ladder_id} — `{lad.family}`", f"- endpoint: `{lad.endpoint}`", f"- priority: **{lad.priority}**", f"- confidence: `{lad.confidence}`", f"- verdict: `{lad.verdict}`", f"- execution_mode: `{lad.execution_mode}`", f"- policy_action: `{lad.policy_action}`", f"- executable: **{str(lad.executable).lower()}**", f"- {policy_label}: {lad.safe_stop}", "", "### Steps"]
        for st in lad.steps:
            lines.append(f"{st.step}. **{st.objective}** — action: {st.allowed_action}; {condition_label}: {st.stop_condition}")
        lines.append("")
    text = "\n".join(lines)
    (reports_dir / "BOUNDARY_LADDER.md").write_text(text, encoding="utf-8")
    (proofs_dir / "BOUNDARY_LADDER.md").write_text(text, encoding="utf-8")
