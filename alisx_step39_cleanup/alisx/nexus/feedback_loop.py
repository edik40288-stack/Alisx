from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope
from alisx.nexus.entity_warehouse import EntityWarehouse


@dataclass
class FeedbackAction:
    source: str
    url: str
    method: str
    status: int | None
    next_strategy: str
    variant: dict[str, Any]
    reason: str
    priority: int = 0
    execute_hint: str = "gated"


class SelfLearningFeedbackLoop:
    """Self-learning feedback planner 8.5.

    It converts failures/protections into concrete next actions for the payload
    generator and TaskRunner: role context shifts, format shifts, entity
    substitution, payload minimization, and coverage debt. It is strategy memory,
    not blind brute force.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports"):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.warehouse = EntityWarehouse()

    def build(self) -> list[FeedbackAction]:
        out: list[FeedbackAction] = []
        for e in load_dir(self.input_dir):
            status = int(e.status) if e.status is not None and str(e.status).isdigit() else None
            blob = (e.url + " " + json.dumps(e.body, default=str)[:1000]).lower()
            if status in {401, 403}:
                out.append(FeedbackAction(e.source, e.url, e.method, status, "auth_context_shift", {"try": ["same request in other role", "anonymous diff", "bad-auth diff", "cookie-vs-bearer diff"], "execute": True}, "access denied; compare role/session contexts", 80, "auto_safe"))
                if e.method.upper() in {"POST", "PUT", "PATCH"}:
                    out.append(FeedbackAction(e.source, e.url, e.method, status, "format_shift", {"from": "json", "to": ["form-data", "x-www-form-urlencoded"], "execute": False}, "denied mutation may depend on content-type/CSRF; generate guided format variants", 60, "guided"))
            elif status and status >= 500:
                out.append(FeedbackAction(e.source, e.url, e.method, status, "minimize_payload", {"strategy": "remove fields one by one", "execute": False}, "server error; isolate field causing crash", 90, "guided"))
                out.append(FeedbackAction(e.source, e.url, e.method, status, "stable_replay_validation", {"repeat": 2, "execute": e.method.upper() == "GET"}, "server error; confirm deterministic signal", 70, "auto_safe" if e.method.upper() == "GET" else "guided"))
            elif status == 404:
                out.append(FeedbackAction(e.source, e.url, e.method, status, "entity_substitution", {"source": "EntityWarehouse", "pairs_available": len(self.warehouse.substitution_pairs(50)), "execute": e.method.upper() == "GET"}, "not found; try role-owned entity substitution when safe", 75, "auto_safe" if e.method.upper() == "GET" else "guarded"))
            elif status and 200 <= status < 300:
                if any(x in blob for x in ("id", "user", "account", "wallet", "kyc", "session")):
                    out.append(FeedbackAction(e.source, e.url, e.method, status, "chain_expand", {"source": "EntityWarehouse", "execute": True}, "successful object request; expand into chain/entity substitutions", 65, "auto_safe"))
            if "graphql" in blob:
                out.append(FeedbackAction(e.source, e.url, e.method, status, "graphql_strategy", {"try": ["captured read replay", "introspection", "safe field probes", "bad-auth/no-auth diff"]}, "GraphQL endpoint benefits from operation-aware follow-up", 72, "auto_safe"))
        out.extend(self._from_task_runner())
        out.extend(self._from_scenarios())
        out.sort(key=lambda x: x.priority, reverse=True)
        # de-duplicate by strategy/url/method
        seen=set(); dedup=[]
        for a in out:
            key=(a.next_strategy,a.url,a.method,a.execute_hint)
            if key in seen: continue
            seen.add(key); dedup.append(a)
        return dedup

    def _from_task_runner(self) -> list[FeedbackAction]:
        path = self.reports_dir / "TASK_RUNNER.json"
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return []
        out=[]
        for r in rows[:1000]:
            status = r.get("status")
            target = r.get("target") or ""
            method = r.get("method") or "GET"
            verdict = r.get("verdict") or ""
            if verdict == "REPLAY_FAILED":
                out.append(FeedbackAction("TASK_RUNNER", target, method, status, "browser_context_revalidation", {"try": ["CDP same-tab fetch", "refresh route", "retry with captured origin"], "execute": True}, "replay failed; rebuild browser context before trusting result", 88, "auto_safe"))
            elif verdict == "SUSPECT":
                out.append(FeedbackAction("TASK_RUNNER", target, method, status, "proof_minimization", {"try": ["minimize payload", "same request other role", "semantic owner diff"], "execute": True}, "suspect result needs minimal reproducible proof", 92, "auto_safe" if method.upper()=="GET" else "guarded"))
            for na in r.get("next_actions") or []:
                out.append(FeedbackAction("TASK_RUNNER", target, method, status, str(na.get("strategy", "next_action")), na, "TaskRunner proposed follow-up", 70, str(na.get("execute_by", "gated"))))
        return out

    def _from_scenarios(self) -> list[FeedbackAction]:
        path = self.reports_dir / "SCENARIO_ENGINE.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return []
        out=[]
        for sc in data.get("scenarios", []) or []:
            for miss in sc.get("missing_coverage") or []:
                url = (sc.get("urls") or [""])[0]
                out.append(FeedbackAction("SCENARIO_ENGINE", url, "GET", None, "coverage_repair", {"scenario": sc.get("scenario_id"), "missing": miss, "safe_routes": sc.get("urls", [])[:8]}, "scenario lacks coverage required for stronger business proof", 78, "browser_agent"))
            for pc in sc.get("proof_contracts") or []:
                if pc.get("name") in {"role_permission_matrix", "state_gate"}:
                    url = (sc.get("urls") or [""])[-1]
                    out.append(FeedbackAction("SCENARIO_ENGINE", url, "GET", None, "business_contract_execution", {"contract": pc, "scenario": sc.get("scenario_id")}, "high-value business proof contract should be attempted through TaskRunner", 84, "auto_safe"))
        return out

    def write(self) -> dict[str, Any]:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        actions = self.build()
        data = {"total": len(actions), "actions": [asdict(x) for x in actions[:1500]]}
        (self.reports_dir / "FEEDBACK_LOOP.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        by_strategy: dict[str, int] = {}
        for a in actions:
            by_strategy[a.next_strategy] = by_strategy.get(a.next_strategy, 0) + 1
        lines = ["# Self-Learning Feedback Loop 9.2", "", f"Actions: **{len(actions)}**", "", "## By strategy"]
        for k, v in sorted(by_strategy.items(), key=lambda x: x[1], reverse=True): lines.append(f"- {k}: {v}")
        lines += ["", "## Top actions"]
        for a in actions[:250]:
            lines.append(f"- priority={a.priority} `{a.method} {a.url}` status=`{a.status}` → **{a.next_strategy}** mode=`{a.execute_hint}` — {a.reason}")
        (self.reports_dir / "FEEDBACK_LOOP.md").write_text("\n".join(lines), encoding="utf-8")
        return data


def run_feedback_loop(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> dict[str, Any]:
    return SelfLearningFeedbackLoop(input_dir, reports_dir).write()
