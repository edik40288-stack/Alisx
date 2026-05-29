from __future__ import annotations

import asyncio
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from alisx.core.execution_artifacts import classify_executable
from alisx.core.execution_contract import normalize_execution_contract, ContractDecision, stamp_contract

from alisx.core.models import Role
from alisx.nexus.payload_generators import ActivePayloadGenerator, PayloadCandidate
from alisx.nexus.wide_hunter import CDPFetcher
from alisx.nexus.entity_warehouse import EntityWarehouse
from alisx.nexus.semantic_oracle import DeepSemanticOracle
from alisx.nexus.before_after_state_executor import BeforeAfterStateExecutor, should_use_before_after
from alisx.nexus.env_policy import runtime_policy
from alisx.core.env_policy import lab_max_power_enabled
from alisx.nexus.advanced_active_executors import supports_advanced_executor, run_advanced_executor
from alisx.nexus.boundary_action_model import classify_boundary_action


# Hard stop terms: these are the final-door boundaries.  Pressure mode must not
# confuse aggressive authorized checks with violations; it stops only here.
FOREIGN_BOUNDARY_TERMS = ("foreign data", " чуж", "other user", "victim wallet", "external wallet", "withdraw", "transfer", "payout", "bulk", "private records")
STOP_BOUNDARY_TERMS = ("foreign data", "other user data", "victim data", "foreign wallet", "victim wallet", "external wallet", "withdraw", "transfer", "payout", "money movement", "bulk enumeration", "destructive", "confirm withdrawal", "submit withdrawal", "private_key", "seed phrase", "token/export")
HARD_BOUNDARY_WRITE_TERMS = ("withdraw", "payout", "transfer", "execute withdrawal", "confirm withdrawal", "money movement", "external wallet", "foreign wallet", "delete", "remove", "revoke", "disable", "kyc/submit", "submit kyc")
HARD_BOUNDARY_READ_TERMS = ("private_key", "seed phrase", "token/export", "bulk enumeration")
HIGH_VALUE_BOUNDARY_TERMS = ("graphql", "kyc", "wallet", "balance", "beneficiary", "session", "account", "security", "oauth", "token", "affiliate", "profile", "withdraw", "deposit", "transaction", "api_key")


@dataclass
class TaskResult:
    name: str
    module: str
    target: str
    method: str
    role: str
    mode: str
    verdict: str
    status: int | None
    reason: str
    semantic_score: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)
    next_actions: list[dict[str, Any]] = field(default_factory=list)


def _env_on(name: str, default: str = "false") -> bool:
    """Env bool with ALISX/non-ALISX alias support.

    Several operator templates use short names like PRESSURE_HUNT while the
    canonical code uses ALISX_PRESSURE_HUNT.  Treat both as one switch so the
    organism does not silently fall back to cautious mode because of a naming
    mismatch.
    """
    candidates = [name]
    if name.startswith("ALISX_"):
        candidates.append(name[6:])
    else:
        candidates.append("ALISX_" + name)
    for key in candidates:
        if key in os.environ:
            return os.getenv(key, default).strip().lower() in {"1", "true", "yes", "on"}
    return str(default).strip().lower() in {"1", "true", "yes", "on"}


class TaskRunner:
    """Autonomous Chain Executor 8.5.

    The runner executes generated payloads with validation-first logic:
    1. classify the payload execution mode;
    2. block destructive targets unless explicitly allowed;
    3. execute auto_safe/guarded probes through live Chrome/CDP where possible;
    4. run semantic oracle scoring on the response;
    5. write verdicts and hand failed cases to the feedback loop.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.fetcher = CDPFetcher(attacker_cdp, victim_cdp)
        self.warehouse = EntityWarehouse()
        self.generator = ActivePayloadGenerator(input_dir, reports_dir)
        self.oracle = DeepSemanticOracle(input_dir, reports_dir)
        self.operator = os.getenv("ALISX_OPERATOR_ID", "kraeved")
        self.max_concurrency = max(1, min(12, int(os.getenv("ALISX_TASK_RUNNER_CONCURRENCY", "5"))))

    def run(self, limit: int | None = None) -> list[TaskResult]:
        return asyncio.run(self.arun(limit=limit))

    async def arun(self, limit: int | None = None) -> list[TaskResult]:
        base_limit = limit or int(os.getenv("ALISX_TASK_RUNNER_LIMIT", "250"))
        brain_env = os.getenv("ALISX_REQUIRE_BRAIN_APPROVED_HANDS")
        brain_queue_exists = (self.reports_dir / "BRAIN_APPROVED_HANDS_QUEUE.json").exists()
        require_brain_queue = _env_on("ALISX_REQUIRE_BRAIN_APPROVED_HANDS", "true") if brain_env is not None else brain_queue_exists
        if require_brain_queue:
            # Canonical organism mode: TaskRunner has no side-channel task sources.
            # Every executable item must be approved by Control Brain through
            # brain_to_hands_router and stored in BRAIN_APPROVED_HANDS_QUEUE.json.
            payloads = self._load_brain_approved_payloads(base_limit)
        else:
            # Compatibility mode only. Not used by the Golden Pipeline unless the
            # operator explicitly disables brain-governed execution.
            payloads = self.generator.generate(base_limit)
            payloads = self._merge_adaptive_tasks(payloads, base_limit)
        results: list[TaskResult] = []

        max_stage_sec = max(30, int(os.getenv("ALISX_TASK_RUNNER_MAX_STAGE_SEC", "600")))
        single_timeout = max(5, int(os.getenv("ALISX_TASK_RUNNER_SINGLE_TIMEOUT_SEC", "45")))
        no_progress_sec = max(single_timeout + 5, int(os.getenv("ALISX_TASK_RUNNER_NO_PROGRESS_SEC", str(single_timeout + 20))))
        rate_sleep = max(0, int(os.getenv("ALISX_RATE_LIMIT_MS", "150"))) / 1000.0
        started = time.time()
        last_progress = time.time()
        pending_payloads = list(payloads)
        active: dict[asyncio.Task, PayloadCandidate] = {}
        stage_capped = False

        async def one(p: PayloadCandidate) -> TaskResult:
            await asyncio.sleep(rate_sleep)
            return await asyncio.wait_for(self.execute_payload(p), timeout=single_timeout)

        def launch_more() -> None:
            while pending_payloads and len(active) < self.max_concurrency:
                p = pending_payloads.pop(0)
                active[asyncio.create_task(one(p))] = p

        try:
            launch_more()
            while active:
                elapsed = time.time() - started
                if elapsed > max_stage_sec:
                    stage_capped = True
                    results.append(TaskResult("task_runner_stage_cap", "TaskRunner", "", "", "unknown", "bounded", "SKIPPED", None, f"TaskRunner reached hard stage cap {max_stage_sec}s; cancelled {len(active)} active and {len(pending_payloads)} pending tasks"))
                    break
                wait_slice = min(5.0, max(0.5, max_stage_sec - elapsed))
                done, _pending = await asyncio.wait(active.keys(), timeout=wait_slice, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    if time.time() - last_progress > no_progress_sec:
                        results.append(TaskResult("task_runner_no_progress_watchdog", "TaskRunner", "", "", "unknown", "bounded", "TIMEOUT", None, f"no completed task for {int(time.time()-last_progress)}s; cancelling {len(active)} active tasks"))
                        stage_capped = True
                        break
                    continue
                last_progress = time.time()
                for t in done:
                    p = active.pop(t)
                    try:
                        results.append(t.result())
                    except asyncio.TimeoutError:
                        results.append(TaskResult("task_timeout", p.module, p.target_url, p.method, p.role, p.mode, "TIMEOUT", None, f"single task timeout>{single_timeout}s"))
                    except asyncio.CancelledError:
                        results.append(TaskResult("task_cancelled", p.module, p.target_url, p.method, p.role, p.mode, "TIMEOUT", None, "task cancelled by watchdog"))
                    except Exception as exc:
                        results.append(TaskResult("task_error", p.module, p.target_url, p.method, p.role, p.mode, "ERROR", None, f"{type(exc).__name__}: {str(exc)[:500]}"))
                launch_more()
        finally:
            if active:
                for t in active:
                    t.cancel()
                await asyncio.gather(*active.keys(), return_exceptions=True)
            try:
                await asyncio.wait_for(self.fetcher.close(), timeout=8)
            except Exception:
                pass
        if stage_capped:
            # Write immediately usable partial evidence instead of hanging before reports/proofs.
            pass
        results.sort(key=lambda r: (0 if r.verdict.startswith("CONFIRMED") else 1 if r.verdict == "SUSPECT" else 2, -r.semantic_score, r.module))
        self.write(results)
        return results


    def _task_dict_to_payload(self, task: dict[str, Any]) -> PayloadCandidate | None:
        contract = normalize_execution_contract(task, source_module=str(task.get("source") or task.get("module") or "task_runner"))
        if contract.decision != ContractDecision.PASS_TO_HANDS:
            return None
        task = stamp_contract(task, source_module=str(task.get("source") or task.get("module") or "task_runner"))
        url = str(task.get("target_url") or task.get("url") or task.get("endpoint") or "")
        if not url.startswith(("http://", "https://", "ws://", "wss://")):
            return None
        method = str(task.get("method") or "GET").upper()
        raw_mode = str(task.get("mode") or "auto_safe")
        if raw_mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"}:
            mode = "guarded" if method not in {"GET", "HEAD", "OPTIONS"} else "auto_safe"
        elif raw_mode in {"auto_safe", "guarded", "guided", "guided_oob"}:
            mode = raw_mode
        else:
            mode = "auto_safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded"
        payload = None if method in {"GET", "HEAD", "OPTIONS"} else (task.get("payload") or task.get("body") or task.get("json") or task.get("proof_contract"))
        meta = dict(task.get("meta") or {})
        meta.setdefault("brain_approved", True)
        meta.setdefault("canonical_queue", "BRAIN_APPROVED_HANDS_QUEUE.json")
        meta.setdefault("source_execution_mode", raw_mode)
        meta.setdefault("execution_contract", contract.to_dict())
        meta.setdefault("single_execution_contract", True)
        return PayloadCandidate(
            module=str(task.get("module") or task.get("source") or "BrainApprovedTask"),
            target_url=url,
            method=method,
            role=str(task.get("role") or "attacker"),
            mode=mode,
            payload=payload,
            reason=str(task.get("reason") or meta.get("brain_reason") or "brain-approved bounded verification task"),
            risk=str(task.get("risk") or ("safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded")),
            headers=task.get("headers") if isinstance(task.get("headers"), dict) else {"X-ALIS-Brain-Approved": "true"},
            expected=str(task.get("expected") or "deny_or_sanitize"),
            operator=str(task.get("operator") or self.operator),
            meta=meta,
        )

    def _load_brain_approved_payloads(self, limit: int) -> list[PayloadCandidate]:
        path = self.reports_dir / "BRAIN_APPROVED_HANDS_QUEUE.json"
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from alisx.nexus.brain_to_hands_router import run_brain_to_hands_router
                data = run_brain_to_hands_router(input_dir=self.input_dir, reports_dir=self.reports_dir, top=max(25, min(limit, 300)))
                raw = data.get("approved_tasks", []) if isinstance(data, dict) else []
            except Exception:
                raw = []
        payloads: list[PayloadCandidate] = []
        seen: set[tuple[str, str, str, str]] = set()
        for task in raw or []:
            if not isinstance(task, dict):
                continue
            p = self._task_dict_to_payload(task)
            if not p:
                continue
            sig = (p.module, p.method.upper(), p.target_url, json.dumps(p.payload, sort_keys=True, default=str)[:500])
            if sig in seen:
                continue
            seen.add(sig)
            payloads.append(p)
            if len(payloads) >= limit:
                break
        return payloads

    def _merge_adaptive_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        plan_path = self.reports_dir / "ADAPTIVE_ATTACK_PLANNER.json"
        try:
            plans = json.loads(plan_path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from alisx.nexus.adaptive_planner import build_adaptive_plan
                plans = [x.__dict__ for x in build_adaptive_plan(self.input_dir, self.reports_dir, top=40)]
            except Exception:
                return payloads
        merged = list(payloads)
        for plan in plans:
            for task in plan.get("tasks", [])[:int(os.getenv("ALISX_TASKS_PER_PLAN", "18"))]:
                url = task.get("url")
                method = (task.get("method") or "GET").upper()
                if not url:
                    continue
                mode = task.get("safe_mode") or "auto_safe"
                if mode == "guided_sequence":
                    # sequence tasks are represented as guided because they need
                    # prior state/context confirmation, but still appear in reports.
                    mode = "guided"
                payload = None
                if task.get("mutation_plan"):
                    payload = {"alis_chain_task": task.get("task_id"), "plan": task.get("mutation_plan")}
                merged.append(PayloadCandidate(
                    module="Adaptive Chain Task",
                    target_url=url,
                    method=method,
                    role=task.get("role") or "attacker",
                    mode=("guarded" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} and method not in {"GET", "HEAD", "OPTIONS"} else ("auto_safe" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} else (mode if mode in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"))),
                    payload=payload,
                    reason=f"{plan.get('mode')} / {task.get('template')}: {task.get('reason')}",
                    risk="safe" if method == "GET" else "guarded",
                    headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator},
                    expected=task.get("expected") or "deny_or_sanitize",
                ))
                if len(merged) >= limit:
                    return merged[:limit]
        merged = self._merge_scenario_contracts(merged, limit)
        merged = self._merge_business_director_tasks(merged, limit)
        merged = self._merge_evidence_chain_tasks(merged, limit)
        merged = self._merge_chain_module_router_tasks(merged, limit)
        merged = self._merge_ai_strategy_tasks(merged, limit)
        merged = self._merge_organism_architect_tasks(merged, limit)
        merged = self._merge_finding_pursuit_tasks(merged, limit)
        merged = self._merge_safe_boundary_tasks(merged, limit)
        merged = self._merge_focused_hunt_tasks(merged, limit)
        merged = self._merge_relentless_investigator_tasks(merged, limit)
        merged = self._merge_ai_task_bridge_tasks(merged, limit)
        merged = self._merge_stateful_impact_tasks(merged, limit)
        merged = self._merge_account_state_tasks(merged, limit)
        merged = self._merge_active_hands_tasks(merged, limit)
        return merged[:limit]


    def _merge_active_hands_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        """Merge centralized Active Hands tasks into the single TaskRunner queue.

        ActiveHands is intentionally not a second executor. It is a planner that
        writes TASK_RUNNER_ACTIVE_HANDS.json; this method converts those records
        into native PayloadCandidate instances so all execution still passes
        through the existing CDP fetcher, semantic oracle, dangerous-action gate,
        rate limits and reports.
        """
        if not _env_on("ALISX_ACTIVE_HANDS", "true"):
            return payloads
        # Canonical path: Control Brain / Semantic Cortex approve the hands first.
        # ActiveHands may generate candidates, but TaskRunner must not execute raw
        # candidates unless the operator explicitly disables brain enforcement.
        approved_path = self.reports_dir / "BRAIN_APPROVED_HANDS_QUEUE.json"
        raw_path = self.reports_dir / "TASK_RUNNER_ACTIVE_HANDS.json"
        require_brain = _env_on("ALISX_REQUIRE_BRAIN_APPROVED_HANDS", "true")
        try:
            raw = json.loads(approved_path.read_text(encoding="utf-8"))
        except Exception:
            if require_brain:
                try:
                    from alisx.nexus.brain_to_hands_router import run_brain_to_hands_router
                    data = run_brain_to_hands_router(input_dir=self.input_dir, reports_dir=self.reports_dir, top=max(25, min(limit, 300)))
                    raw = data.get("approved_tasks", []) if isinstance(data, dict) else []
                except Exception:
                    return payloads
            else:
                try:
                    raw = json.loads(raw_path.read_text(encoding="utf-8"))
                except Exception:
                    try:
                        from alisx.nexus.active_hands import run_active_hands
                        data = run_active_hands(input_dir=self.input_dir, reports_dir=self.reports_dir, top=max(25, min(limit, 300)))
                        raw = data.get("tasks", []) if isinstance(data, dict) else []
                    except Exception:
                        return payloads
        merged = list(payloads)
        seen = {(p.module, p.method.upper(), p.target_url, json.dumps(p.payload, sort_keys=True, default=str)[:500]) for p in merged}
        for task in raw or []:
            if not isinstance(task, dict):
                continue
            executable = classify_executable(task)
            if not executable.executable:
                continue
            url = str(task.get("target_url") or task.get("url") or task.get("endpoint") or "")
            method = str(task.get("method") or "GET").upper()
            raw_mode = str(task.get("mode") or "auto_safe")
            if raw_mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"}:
                mode = "guarded" if method not in {"GET", "HEAD", "OPTIONS"} else "auto_safe"
            elif raw_mode in {"auto_safe", "guarded", "guided", "guided_oob"}:
                mode = raw_mode
            else:
                mode = "auto_safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded"
            payload = task.get("payload") if method not in {"GET", "HEAD", "OPTIONS"} else None
            module = str(task.get("module") or "ActiveHands")
            sig = (module, method, url, json.dumps(payload, sort_keys=True, default=str)[:500])
            if sig in seen:
                continue
            seen.add(sig)
            merged.append(PayloadCandidate(
                module=module,
                target_url=url,
                method=method,
                role=str(task.get("role") or "attacker"),
                mode=mode,
                payload=payload,
                reason=str(task.get("reason") or "active hands generated verification task"),
                risk=str(task.get("risk") or ("safe" if mode == "auto_safe" else "guarded")),
                headers=task.get("headers") if isinstance(task.get("headers"), dict) else {"X-ALIS-Hand": str(task.get("hand_id") or "active_hands")},
                expected=str(task.get("expected") or "deny_or_sanitize"),
                operator=str(task.get("operator") or self.operator),
                meta=task.get("meta") if isinstance(task.get("meta"), dict) else {"hand_id": task.get("hand_id"), "brain_approved": not require_brain},
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]

    def _merge_organism_architect_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_ORGANISM_ARCHITECT", "true"):
            return payloads
        path = self.reports_dir / "ORGANISM_TASK_QUEUE.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from alisx.nexus.organism_architect import run_organism_architect
                data = {"tasks": [x for x in run_organism_architect(reports_dir=self.reports_dir).tasks]}
            except Exception:
                return payloads
        tasks = data.get("tasks") if isinstance(data, dict) else data
        merged = list(payloads)
        for task in (tasks or [])[:int(os.getenv("ALISX_ORGANISM_TASK_RUNNER_LIMIT", "90"))]:
            if hasattr(task, "endpoint"):
                task = task.__dict__
            if not isinstance(task, dict):
                continue
            executable = classify_executable({**task, "target_url": task.get("endpoint") or task.get("target_url") or task.get("url")})
            if not executable.executable:
                continue
            url = str(task.get("endpoint") or task.get("target_url") or task.get("url") or "")
            method = str(task.get("method") or "GET").upper()
            mode = str(task.get("mode") or "auto_safe")
            payload = None if method in {"GET", "HEAD", "OPTIONS"} else {"alis_organism_task": task.get("task_id"), "proof_contract": task.get("proof_contract")}
            merged.append(PayloadCandidate(
                module="Organism Architect",
                target_url=url,
                method=method,
                role=str(task.get("role") or "attacker"),
                mode=("guarded" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} and method not in {"GET", "HEAD", "OPTIONS"} else ("auto_safe" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} else (mode if mode in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"))),
                payload=payload,
                reason=str(task.get("objective") or "organism-wide bounded validation task"),
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "X-ALIS-Source": "organism_architect"},
                expected=json.dumps(task.get("proof_contract") or {}, ensure_ascii=False)[:900],
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]


    def _merge_finding_pursuit_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_FINDING_PURSUIT_ENGINE", "true"):
            return payloads
        path = self.reports_dir / "FINDING_PURSUIT_TASKS.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from alisx.nexus.finding_pursuit_engine import run_finding_pursuit_engine
                data = {"tasks": [asdict(x) for x in run_finding_pursuit_engine(reports_dir=self.reports_dir).tasks]}
            except Exception:
                return payloads
        tasks = data.get("tasks") if isinstance(data, dict) else data
        merged = list(payloads)
        for task in (tasks or [])[:int(os.getenv("ALISX_PURSUIT_TASK_RUNNER_LIMIT", "160"))]:
            if not isinstance(task, dict):
                continue
            executable = classify_executable({**task, "target_url": task.get("endpoint") or task.get("target_url") or task.get("url")})
            if not executable.executable:
                continue
            url = str(task.get("endpoint") or task.get("target_url") or task.get("url") or "")
            method = str(task.get("method") or "GET").upper()
            mode = str(task.get("mode") or "auto_safe")
            payload = task.get("payload")
            if payload is None and method not in {"GET", "HEAD", "OPTIONS"}:
                payload = {"alis_pursuit_task": task.get("task_id"), "proof_contract": task.get("proof_contract")}
            merged.append(PayloadCandidate(
                module="Finding Pursuit Engine",
                target_url=url,
                method=method,
                role=str(task.get("role") or "attacker"),
                mode=("guarded" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} and method not in {"GET", "HEAD", "OPTIONS"} else ("auto_safe" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} else (mode if mode in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"))),
                payload=payload,
                reason=str(task.get("objective") or "close high-value suspect with deterministic evidence"),
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "X-ALIS-Source": "finding_pursuit"},
                expected=json.dumps(task.get("proof_contract") or {}, ensure_ascii=False)[:900],
                meta={"source_task_id": task.get("task_id"), "parent_id": task.get("parent_id")},
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]


    def _merge_safe_boundary_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_SAFE_CONFIRMATION_BOUNDARY", "true"):
            return payloads
        path = self.reports_dir / "SAFE_BOUNDARY_TASKS.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from alisx.nexus.safe_confirmation_boundary import run_safe_confirmation_boundary
                result = run_safe_confirmation_boundary(reports_dir=self.reports_dir)
                data = {"tasks": [asdict(t) for th in result.threads for t in th.tasks]}
            except Exception:
                return payloads
        tasks = data.get("tasks") if isinstance(data, dict) else data
        merged = list(payloads)
        for task in (tasks or [])[:int(os.getenv("ALISX_SAFE_BOUNDARY_TASK_RUNNER_LIMIT", "160"))]:
            if not isinstance(task, dict):
                continue
            executable = classify_executable({**task, "target_url": task.get("endpoint") or task.get("target_url") or task.get("url")})
            if not executable.executable:
                continue
            url = str(task.get("endpoint") or task.get("target_url") or task.get("url") or "")
            method = str(task.get("method") or "GET").upper()
            mode = str(task.get("mode") or "auto_safe")
            payload = task.get("payload") if method not in {"GET", "HEAD", "OPTIONS"} else None
            expected = json.dumps(task.get("proof_contract") or {}, ensure_ascii=False)[:900]
            merged.append(PayloadCandidate(
                module="Safe Confirmation Boundary",
                target_url=url,
                method=method,
                role=str(task.get("role") or "attacker"),
                mode=("guarded" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} and method not in {"GET", "HEAD", "OPTIONS"} else ("auto_safe" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} else (mode if mode in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"))),
                payload=payload,
                reason=str(task.get("objective") or "safe boundary validation one step before policy violation"),
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "X-ALIS-Source": "safe_boundary"},
                expected=expected or "safe confirmation boundary",
                meta={"source_task_id": task.get("task_id"), "thread_id": task.get("thread_id"), "stop_before": task.get("stop_before")},
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]


    def _merge_focused_hunt_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_FOCUSED_HUNT_MODE", "true"):
            return payloads
        path = self.reports_dir / "FOCUSED_HUNT_TASKS.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from alisx.nexus.focused_hunt_mode import run_focused_hunt_mode
                result = run_focused_hunt_mode(reports_dir=self.reports_dir)
                data = {"tasks": [asdict(t) for th in result.threads for t in th.tasks]}
            except Exception:
                return payloads
        tasks = data.get("tasks") if isinstance(data, dict) else data
        merged = list(payloads)
        for task in (tasks or [])[:int(os.getenv("ALISX_FOCUSED_HUNT_TASK_RUNNER_LIMIT", "120"))]:
            if not isinstance(task, dict):
                continue
            executable = classify_executable({**task, "target_url": task.get("endpoint") or task.get("target_url") or task.get("url")})
            if not executable.executable:
                continue
            url = str(task.get("endpoint") or task.get("target_url") or task.get("url") or "")
            method = str(task.get("method") or "GET").upper()
            mode = str(task.get("mode") or "auto_safe")
            payload = task.get("payload")
            if payload is None and method not in {"GET", "HEAD", "OPTIONS"}:
                payload = {"alis_focused_hunt_task": task.get("task_id"), "proof_contract": task.get("proof_contract")}
            merged.append(PayloadCandidate(
                module="Focused Hunt Mode",
                target_url=url,
                method=method,
                role=str(task.get("role") or "attacker"),
                mode=("guarded" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} and method not in {"GET", "HEAD", "OPTIONS"} else ("auto_safe" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} else (mode if mode in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"))),
                payload=payload,
                reason=str(task.get("objective") or "focused top-3 thread closure task"),
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "X-ALIS-Source": "focused_hunt"},
                expected=json.dumps(task.get("proof_contract") or {}, ensure_ascii=False)[:900],
                meta={"source_task_id": task.get("task_id"), "thread_id": task.get("thread_id"), "depth": task.get("depth")},
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]



    def _merge_relentless_investigator_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_RELENTLESS_INVESTIGATOR", "true"):
            return payloads
        path = self.reports_dir / "RELENTLESS_TASKS.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            try:
                from dataclasses import asdict
                from alisx.nexus.relentless_investigator import run_relentless_investigator
                result = run_relentless_investigator(reports_dir=self.reports_dir)
                data = {"tasks": [asdict(t) for th in result.threads for t in th.tasks]}
            except Exception:
                return payloads
        tasks = data.get("tasks") if isinstance(data, dict) else data
        merged = list(payloads)
        for task in (tasks or [])[:int(os.getenv("ALISX_RELENTLESS_TASK_RUNNER_LIMIT", "140"))]:
            if not isinstance(task, dict):
                continue
            executable = classify_executable({**task, "target_url": task.get("endpoint") or task.get("target_url") or task.get("url")})
            if not executable.executable:
                continue
            url = str(task.get("endpoint") or task.get("target_url") or task.get("url") or "")
            method = str(task.get("method") or "GET").upper()
            mode = str(task.get("mode") or "auto_safe")
            payload = task.get("payload")
            if payload is None and method not in {"GET", "HEAD", "OPTIONS"}:
                payload = {"alis_relentless_task": task.get("task_id"), "proof_contract": task.get("proof_contract")}
            merged.append(PayloadCandidate(
                module="Relentless Investigator",
                target_url=url,
                method=method,
                role=str(task.get("role") or "attacker"),
                mode=("guarded" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} and method not in {"GET", "HEAD", "OPTIONS"} else ("auto_safe" if mode in {"max_power_execute_to_impact", "execute_to_impact", "MAX_POWER_EXECUTION_READY"} else (mode if mode in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe"))),
                payload=payload,
                reason=str(task.get("objective") or "relentless focused thread closure task"),
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "X-ALIS-Source": "relentless_investigator"},
                expected=json.dumps(task.get("proof_contract") or {}, ensure_ascii=False)[:900],
                meta={"source_task_id": task.get("task_id"), "thread_id": task.get("thread_id"), "phase": task.get("phase"), "depth": task.get("depth")},
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]

    def _merge_ai_task_bridge_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_AI_TASK_BRIDGE", "true"):
            return payloads
        path = self.reports_dir / "AI_TASK_BRIDGE.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        if isinstance(data, dict):
            data = data.get("tasks") or []
        for task in (data or [])[:int(os.getenv("ALISX_AI_TASK_BRIDGE_LIMIT", "40"))]:
            if not isinstance(task, dict):
                continue
            hint = str(task.get("target_hint") or "")
            if not hint.startswith("http"):
                continue
            method = "POST" if "graphql" in hint.lower() else "GET"
            payload = {"query": "query KraevedAITaskProbe { __typename }"} if method == "POST" else None
            merged.append(PayloadCandidate(
                module="AI Task Bridge",
                target_url=hint,
                method=method,
                role="attacker",
                mode="auto_safe",
                payload=payload,
                reason=str(task.get("objective") or "AI generated bounded validation task"),
                risk="safe" if method == "GET" else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "Content-Type": "application/json"},
                expected="deterministic owner/impact evidence required",
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]

    def _merge_stateful_impact_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_STATEFUL_IMPACT_EXECUTOR", "true"):
            return payloads
        path = self.reports_dir / "STATEFUL_IMPACT_EXECUTOR.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        if isinstance(data, dict):
            data = data.get("tasks") or []
        for task in (data or [])[:int(os.getenv("ALISX_STATEFUL_TASK_RUNNER_LIMIT", "50"))]:
            if not isinstance(task, dict):
                continue
            url = str(task.get("endpoint") or "")
            if not url.startswith("http"):
                continue
            method = "POST" if "graphql" in url.lower() else "GET"
            payload = {"query": "query KraevedStatefulProbe { __typename }"} if method == "POST" else None
            merged.append(PayloadCandidate(
                module="Stateful Impact Executor",
                target_url=url,
                method=method,
                role="attacker",
                mode="auto_safe",
                payload=payload,
                reason=str(task.get("objective") or "stateful impact validation"),
                risk="safe" if method == "GET" else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "Content-Type": "application/json"},
                expected="state -> entity -> boundary -> impact",
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]

    def _merge_evidence_chain_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_EVIDENCE_CHAIN_EXECUTOR", "true"):
            return payloads
        path = self.reports_dir / "EVIDENCE_CHAIN_EXECUTOR.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        for task in (data.get("tasks") or [])[:int(os.getenv("ALISX_EVIDENCE_CHAIN_TASK_RUNNER_LIMIT", "80"))]:
            url = task.get("endpoint")
            if not url:
                continue
            method = (task.get("method") or "GET").upper()
            payload = None if method in {"GET", "HEAD"} else {"alis_evidence_chain_task": task.get("task_id"), "contract": task.get("contract")}
            merged.append(PayloadCandidate(
                module="Evidence Chain Executor",
                target_url=url,
                method=method,
                role=task.get("role") or "attacker",
                mode=task.get("mode") if task.get("mode") in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe",
                payload=payload,
                reason=f"{task.get('chain_family')} / {task.get('contract')}: evidence-first chain task",
                risk="safe" if method == "GET" else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "Content-Type": "application/json"},
                expected=task.get("expected") or "deny_or_sanitize",
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]



    def _merge_chain_module_router_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_CHAIN_MODULE_ROUTER", "true"):
            return payloads
        path = self.reports_dir / "CHAIN_MODULE_ROUTER.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        for task in (data.get("tasks") or [])[:int(os.getenv("ALISX_ROUTED_TASK_RUNNER_LIMIT", "160"))]:
            url = task.get("endpoint")
            if not url:
                continue
            method = (task.get("method") or "GET").upper()
            headers = dict(task.get("headers") or {})
            headers.setdefault("X-ALIS-Operator", self.operator)
            headers.setdefault("X-Requested-By", self.operator)
            headers["X-ALIS-Routed-Module"] = task.get("module", "Chain Module Router")
            payload = task.get("payload") if method not in {"GET", "HEAD", "OPTIONS"} else None
            merged.append(PayloadCandidate(
                module=task.get("module") or "Chain Module Router",
                target_url=url, method=method, role=task.get("role") or "attacker",
                mode=task.get("mode") if task.get("mode") in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe",
                payload=payload, reason=task.get("reason") or "routed proof-chain validation module",
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers=headers, expected=task.get("expected") or "deny_or_sanitize",
                meta={"credentials": task.get("credentials", "include"), "source_task_id": task.get("source_task_id")},
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]

    def _merge_ai_strategy_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_SEMANTIC_CORTEX", os.getenv("ALISX_AI_REASONING_ORCHESTRATOR", "true")):
            return payloads
        path = self.reports_dir / "SEMANTIC_CORTEX_DIRECTIVES.json"
        if not path.exists():
            path = self.reports_dir / "AI_STRATEGY_DIRECTIVES.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        for d in (data.get("directives") or [])[:int(os.getenv("ALISX_TASK_RUNNER_AI_DIRECTIVES", "60"))]:
            url = d.get("target_endpoint")
            if not url:
                continue
            method = (d.get("method") or "GET").upper()
            mode = d.get("mode") if d.get("mode") in {"auto_safe", "guarded", "guided", "guided_oob"} else "guided"
            payload = None if method in {"GET", "HEAD", "OPTIONS"} else {"alis_ai_strategy_directive": d.get("directive_id"), "proof_contract": d.get("proof_contract")}
            merged.append(PayloadCandidate(
                module="Semantic Cortex",
                target_url=url,
                method=method,
                role=d.get("role") or "attacker",
                mode=mode,
                payload=payload,
                reason=f"{d.get('family')} / {d.get('title')}: {d.get('rationale')}",
                risk="safe" if method in {"GET", "HEAD", "OPTIONS"} else "guarded",
                headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "Content-Type": "application/json"},
                expected=(d.get("proof_contract") or {}).get("protected_if") or "deny_or_sanitize",
            ))
            if len(merged) >= limit:
                return merged[:limit]
        return merged[:limit]

    def _merge_account_state_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_ACCOUNT_STATE_BUILDER", "true"):
            return payloads
        path = self.reports_dir / "ACCOUNT_STATE_BUILDER.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        for plan in (data.get("plans") or [])[:5]:
            for task in (plan.get("tasks") or [])[:int(os.getenv("ALISX_ACCOUNT_STATE_TASK_RUNNER_LIMIT", "30"))]:
                routes = []
                for step in task.get("safe_steps", []) or []:
                    routes.extend(step.get("candidate_routes") or [])
                url = next((r for r in routes if r), None)
                if not url:
                    continue
                merged.append(PayloadCandidate(
                    module="Account State Builder",
                    target_url=url,
                    method="GET",
                    role=task.get("role") or "attacker",
                    mode="auto_safe" if not task.get("needed_from_user") else "guided",
                    payload=None,
                    reason=f"prepare/check {task.get('role')} -> {task.get('desired_state')}: {task.get('purpose')}",
                    risk="safe",
                    headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator},
                    expected="state-scoped response",
                ))
                if len(merged) >= limit:
                    return merged[:limit]
        return merged[:limit]

    def _merge_business_director_tasks(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_BUSINESS_DIRECTOR", "true"):
            return payloads
        path = self.reports_dir / "BUSINESS_LOGIC_DIRECTOR.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        for directive in data.get("directives", []) or []:
            for task in (directive.get("tasks") or [])[:int(os.getenv("ALISX_BUSINESS_DIRECTOR_TASKS_PER_DIRECTIVE", "24"))]:
                url = task.get("url")
                if not url:
                    continue
                method = (task.get("method") or "GET").upper()
                payload = None
                mp = task.get("mutation_plan") or {}
                if method == "POST" and mp.get("graphql_read_probe"):
                    payload = {"query": mp.get("query") or "query KraevedBusinessProbe { __typename }"}
                elif method not in {"GET", "HEAD"}:
                    payload = {"alis_business_director_task": task.get("task_id"), "plan": mp}
                merged.append(PayloadCandidate(
                    module="Business Logic Director",
                    target_url=url,
                    method=method,
                    role=task.get("role") or "attacker",
                    mode=task.get("mode") if task.get("mode") in {"auto_safe", "guarded", "guided", "guided_oob"} else "auto_safe",
                    payload=payload,
                    reason=f"{directive.get('playbook')} / {task.get('contract')}: {task.get('reason')}",
                    risk="safe" if method == "GET" else "guarded",
                    headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "Content-Type": "application/json"},
                    expected=task.get("expected") or "deny_or_sanitize",
                ))
                if len(merged) >= limit:
                    return merged[:limit]
        return merged[:limit]

    def _merge_scenario_contracts(self, payloads: list[PayloadCandidate], limit: int) -> list[PayloadCandidate]:
        if not _env_on("ALISX_TASK_RUNNER_SCENARIOS", "true"):
            return payloads
        path = self.reports_dir / "SCENARIO_ENGINE.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return payloads
        merged = list(payloads)
        for sc in data.get("scenarios", []) or []:
            urls = sc.get("urls") or []
            if not urls:
                continue
            role = (sc.get("roles") or ["attacker"])[0]
            for pc in (sc.get("proof_contracts") or [])[:8]:
                name = pc.get("name", "scenario_contract")
                method = "POST" if name == "graphql_field_exposure" and any("graphql" in u.lower() for u in urls) else "GET"
                target = next((u for u in urls if ("graphql" in u.lower()) == (name == "graphql_field_exposure")), urls[0])
                mode = "auto_safe" if name in {"auth_boundary", "cross_role_replay", "entity_substitution", "graphql_field_exposure"} else "guided"
                payload = None
                if name == "graphql_field_exposure":
                    payload = {"query": "query KraevedScenarioProbe { __typename }"}
                merged.append(PayloadCandidate(
                    module="Scenario Proof Contract",
                    target_url=target,
                    method=method,
                    role=role,
                    mode=mode,
                    payload=payload,
                    reason=f"{sc.get('family')} / {name}: {pc.get('bug_if')}",
                    risk="safe" if method == "GET" else "guarded",
                    headers={"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator, "Content-Type": "application/json"},
                    expected=pc.get("expected") or "deny_or_sanitize",
                ))
                if len(merged) >= limit:
                    return merged[:limit]
        return merged[:limit]

    def _is_safe_boundary_payload(self, p: PayloadCandidate) -> bool:
        if lab_max_power_enabled():
            return False
        meta = p.meta or {}
        if meta.get("stop_before"):
            return True
        return p.module in {"Safe Confirmation Boundary", "SAFE_CONFIRMATION_BOUNDARY"}

    def _boundary_stop_contract(self, p: PayloadCandidate) -> list[str]:
        if lab_max_power_enabled():
            return []
        meta = p.meta or {}
        raw = meta.get("stop_before") or []
        if isinstance(raw, str):
            raw = [raw]
        return [str(x).lower() for x in raw]

    def _compact_safe_boundary_evidence(self, resp: dict[str, Any]) -> dict[str, Any]:
        # Safe-boundary tasks prove the boundary by status/schema/hash/markers.
        # They must not become a foreign-data dump in reports.
        body = resp.get("body")
        schema = None
        if isinstance(body, dict):
            schema = sorted([str(k) for k in body.keys()])[:50]
        elif isinstance(body, list):
            schema = ["list", f"len={len(body)}"]
            if body and isinstance(body[0], dict):
                schema += sorted([str(k) for k in body[0].keys()])[:50]
        else:
            schema = type(body).__name__
        return {
            "status": resp.get("status"),
            "engine": resp.get("engine"),
            "body_hash": resp.get("body_hash"),
            "sensitive_paths": (resp.get("sensitive_paths") or [])[:80],
            "schema": schema,
            "error": resp.get("error"),
            "safe_boundary_note": "content withheld; boundary evidence uses status/schema/hash/marker names only",
        }


    def _pressure_mode(self) -> bool:
        return runtime_policy().pressure_hunt

    def _hard_boundary_stop(self, p: PayloadCandidate) -> bool:
        """Stop only at the real final door, not at scary words.

        wallet/withdraw/KYC/session/token/etc. are high-value surfaces. They are
        allowed pressure targets until the next action would actually extract
        foreign/private data, move money, perform destructive confirmation or
        bulk-enumerate.
        """
        decision = classify_boundary_action(
            url=p.target_url,
            method=p.method,
            payload=p.payload,
            reason=p.reason,
            expected=p.expected,
            mode=p.mode,
        )
        try:
            if p.meta is not None:
                p.meta.setdefault("boundary_action_model", decision.to_dict())
        except Exception:
            pass
        if lab_max_power_enabled():
            return False
        return decision.hard_stop

    def _pre_boundary_pressure_allowed(self, p: PayloadCandidate) -> bool:
        """Aggressive-until-boundary execution gate.

        The system is allowed to run strong authorized checks, including guided
        ownership/mutation/workflow probes, as long as they do not cross the hard
        boundary.  Soft risk, low confidence and scary-looking business words are
        not blockers here.
        """
        if not runtime_policy().pre_boundary_pressure:
            return False
        if self._hard_boundary_stop(p):
            return False
        if self._pressure_mode():
            return True
        method = p.method.upper()
        if method in {"GET", "HEAD", "OPTIONS"}:
            return True
        if "graphql" in p.target_url.lower():
            try:
                body = json.dumps(p.payload or {}, default=str).lower()
            except Exception:
                body = str(p.payload or "").lower()
            return body.strip().startswith('{"query"') or "__typename" in body or "query " in body
        return False

    def _safe_boundary_verdict(self, p: PayloadCandidate, resp: dict[str, Any], score: int, markers: list[str], fallback_verdict: str, fallback_reason: str) -> tuple[str, str]:
        status = resp.get("status")
        if status is None:
            return fallback_verdict, fallback_reason
        if status in {401, 403, 404, 409, 422}:
            return "PROTECTED", "safe-boundary probe denied before violation boundary"
        try:
            status_i = int(status)
        except Exception:
            return fallback_verdict, fallback_reason
        blob = (p.target_url + " " + json.dumps(resp.get("body"), default=str)[:4000] + " " + json.dumps(markers, default=str)).lower()
        high_value = any(x in blob for x in HIGH_VALUE_BOUNDARY_TERMS)
        has_schema_or_marker = bool(markers) or score >= int(os.getenv("ALISX_SAFE_BOUNDARY_SEMANTIC_SCORE", "25")) or bool(resp.get("sensitive_paths"))
        if 200 <= status_i < 300 and high_value and has_schema_or_marker:
            if lab_max_power_enabled():
                return "MAX_POWER_IMPACT_SURFACE_REACHED", "MAX_POWER: protected business surface reached; continue through mutation/readback to impact verification"
            return "SAFE_BOUNDARY_CONFIRMED", "protected business surface reached with marker/schema evidence; next step would cross stop boundary, so execution stops here"
        if 200 <= status_i < 300 and high_value:
            if lab_max_power_enabled():
                return "MAX_POWER_IMPACT_SURFACE_READY", "MAX_POWER: protected business surface reachable; continue to owner/impact readback instead of stopping"
            return "SAFE_BOUNDARY_REACHED", "protected business surface reachable up to safe boundary; needs owner/impact marker before confirmed boundary"
        return fallback_verdict, fallback_reason

    async def execute_payload(self, p: PayloadCandidate) -> TaskResult:
        if supports_advanced_executor(p):
            try:
                advanced_timeout = max(10, int(os.getenv("ALISX_ADVANCED_EXECUTOR_TIMEOUT_SEC", os.getenv("ALISX_TASK_RUNNER_SINGLE_TIMEOUT_SEC", "45"))))
                adv = await asyncio.wait_for(run_advanced_executor(p, self.fetcher, self.oracle, self.operator), timeout=advanced_timeout)
                next_actions = self.next_actions(p, adv.status, {"status": adv.status, "body": None}, adv.semantic_score)
                return TaskResult(
                    "advanced_active_execute",
                    p.module,
                    p.target_url,
                    p.method.upper(),
                    p.role,
                    p.mode,
                    adv.verdict,
                    adv.status,
                    adv.reason,
                    adv.semantic_score,
                    {**adv.evidence, "markers": adv.markers, "advanced_executor": adv.executor, "payload_reason": p.reason, "expected": p.expected, "stop_before": self._boundary_stop_contract(p)},
                    next_actions,
                )
            except asyncio.TimeoutError:
                return TaskResult("advanced_active_timeout", p.module, p.target_url, p.method.upper(), p.role, p.mode, "TIMEOUT", None, "advanced active executor timeout", evidence={"payload_reason": p.reason, "expected": p.expected})
            except Exception as exc:
                return TaskResult("advanced_active_error", p.module, p.target_url, p.method.upper(), p.role, p.mode, "ERROR", None, f"AdvancedActiveExecutors {type(exc).__name__}: {str(exc)[:500]}", evidence={"payload_reason": p.reason, "expected": p.expected})

        # Pressure Hunt rule: guided/guarded are execution modes, not parking
        # lots.  If the action model says this is still before the real hard
        # boundary, convert it to controlled execution.
        if p.mode in {"guided", "guided_oob", "guarded"} and self._pre_boundary_pressure_allowed(p):
            p.mode = "auto_safe"
        elif p.mode in {"guided", "guided_oob"} and not lab_max_power_enabled():
            return TaskResult("guided_task", p.module, p.target_url, p.method, p.role, p.mode, "GUIDED_ONLY", None, "payload requires manual validation or would cross configured hard boundary", evidence={"payload": p.payload, "expected": p.expected})
        elif p.mode in {"guided", "guided_oob"} and lab_max_power_enabled():
            p.mode = "auto_safe"
        elif p.mode == "guarded" and not runtime_policy().guarded_execution and not lab_max_power_enabled():
            return TaskResult("guarded_disabled", p.module, p.target_url, p.method, p.role, p.mode, "SKIPPED_POLICY", None, "guarded execution disabled by env outside pressure mode", evidence={"policy": "TASK_RUNNER_GUARDED=false"})
        elif p.mode == "guarded" and lab_max_power_enabled():
            p.mode = "auto_safe"
        if self._hard_boundary_stop(p) and not lab_max_power_enabled():
            return TaskResult("hard_boundary_stopped", p.module, p.target_url, p.method, p.role, p.mode, "HARD_BOUNDARY_STOPPED", None, "stopped exactly before violation boundary", evidence={"payload": p.payload, "stop_before": self._boundary_stop_contract(p), "boundary_action_model": classify_boundary_action(url=p.target_url, method=p.method, payload=p.payload, reason=p.reason, expected=p.expected, mode=p.mode).to_dict()})
        if self._is_dangerous(p) and not self._pressure_mode() and not runtime_policy().soft_risk_bypass and not allow_legacy_destructive():
            return TaskResult("dangerous_blocked", p.module, p.target_url, p.method, p.role, p.mode, "BLOCKED", None, "dangerous target/action term blocked", evidence={"payload": p.payload})

        role = Role.ATTACKER if p.role == "attacker" else Role.VICTIM if p.role == "victim" else Role.ATTACKER
        method = p.method.upper()
        headers = dict(p.headers or {})
        headers.setdefault("X-ALIS-Operator", self.operator)
        headers.setdefault("X-Requested-By", self.operator)
        body = p.payload if method not in {"GET", "HEAD"} else None
        credentials = "include"
        try:
            credentials = (p.meta or {}).get("credentials", "include")
        except Exception:
            credentials = "include"
        fetch_timeout = max(5, int(os.getenv("ALISX_TASK_RUNNER_FETCH_TIMEOUT_SEC", os.getenv("ALISX_TASK_RUNNER_SINGLE_TIMEOUT_SEC", "45"))))

        if self._pressure_mode() and p.mode == "guarded" and self._pre_boundary_pressure_allowed(p):
            # In Pressure Hunt, guarded means "execute with proof controls", not
            # "park halfway".  Hard-boundary checks have already run above.
            p.mode = "auto_safe"

        if should_use_before_after(p):
            try:
                state_exec = BeforeAfterStateExecutor(self.fetcher, self.oracle, self.operator)
                state_result = await asyncio.wait_for(state_exec.run(p, role, headers, body, credentials=credentials), timeout=fetch_timeout * 3)
                next_actions = self.next_actions(p, state_result.status, {"status": state_result.status, "body": None}, state_result.semantic_score)
                return TaskResult(
                    "before_after_state_execute",
                    p.module,
                    p.target_url,
                    method,
                    p.role,
                    p.mode,
                    state_result.verdict,
                    state_result.status,
                    state_result.reason,
                    state_result.semantic_score,
                    {**state_result.evidence, "markers": state_result.markers, "stop_before": self._boundary_stop_contract(p)},
                    next_actions,
                )
            except asyncio.TimeoutError:
                return TaskResult("before_after_timeout", p.module, p.target_url, method, p.role, p.mode, "TIMEOUT", None, f"before/after state executor timeout>{fetch_timeout * 3}s", evidence={"payload_reason": p.reason, "expected": p.expected})
            except Exception as exc:
                return TaskResult("before_after_error", p.module, p.target_url, method, p.role, p.mode, "ERROR", None, f"BeforeAfterStateExecutor {type(exc).__name__}: {str(exc)[:500]}", evidence={"payload_reason": p.reason, "expected": p.expected})

        try:
            resp = await asyncio.wait_for(self.fetcher.fetch(role, method, p.target_url, headers, body, credentials=credentials), timeout=fetch_timeout)
        except asyncio.TimeoutError:
            resp = {"status": None, "body": None, "body_hash": "", "sensitive_paths": [], "error": f"fetch_timeout>{fetch_timeout}s", "engine": "task_runner:fetch_timeout"}
        status = resp.get("status")
        sem_score, markers = self.oracle.analyze_body(resp.get("body"))
        verdict, reason = self.verdict_from_response(p, resp, sem_score, markers)
        next_actions = self.next_actions(p, status, resp, sem_score)
        if self._is_safe_boundary_payload(p):
            verdict, reason = self._safe_boundary_verdict(p, resp, sem_score, markers, verdict, reason)
            evidence_response = self._compact_safe_boundary_evidence(resp)
        else:
            evidence_response = resp
        return TaskResult("execute_payload", p.module, p.target_url, method, p.role, p.mode, verdict, status, reason, sem_score, {"response": evidence_response, "markers": markers, "payload_reason": p.reason, "expected": p.expected, "stop_before": self._boundary_stop_contract(p)}, next_actions)

    def _is_dangerous(self, p: PayloadCandidate) -> bool:
        decision = classify_boundary_action(
            url=p.target_url, method=p.method, payload=p.payload,
            reason=p.reason, expected=p.expected, mode=p.mode,
        )
        # In pressure mode, only final-door actions are dangerous. High-value
        # surface terms are evidence targets, not blockers.
        if lab_max_power_enabled():
            return False
        if self._pressure_mode():
            return decision.hard_stop
        # Outside pressure mode, retain cautious behaviour but still avoid
        # blocking purely because a URL contains wallet/KYC/withdraw words.
        if p.method.upper() in {"GET", "HEAD", "OPTIONS"}:
            return decision.hard_stop
        central = classify_request(p.method, p.target_url, p.payload, action_type=p.mode, profile=p.role, scope=p.meta)
        return decision.hard_stop or (is_blocked_classification(central) and not allow_legacy_destructive())

    def verdict_from_response(self, p: PayloadCandidate, resp: dict[str, Any], score: int, markers: list[str]) -> tuple[str, str]:
        status = resp.get("status")
        if status is None:
            return "REPLAY_FAILED", resp.get("error") or "no response"
        if status == 200 and score >= int(os.getenv("ALISX_TASK_SEMANTIC_CONFIRMED_SCORE", "80")):
            return "CONFIRMED_ACCESS_PROOF", "2xx response with high semantic private-data score"
        if status == 200 and ("owner_mismatch" in markers or "cross_role_private_marker" in markers):
            return "CONFIRMED_ACCESS_PROOF", "2xx response contains owner/cross-role mismatch marker"
        if status == 200 and score >= int(os.getenv("ALISX_TASK_SEMANTIC_SUSPECT_SCORE", "45")):
            return "SUSPECT", "2xx response with private/business markers"
        if int(status) >= 500:
            return "SUSPECT", "server error on generated payload; needs minimization"
        if status in {400, 401, 403, 404, 409, 422}:
            return "PROTECTED", "target rejected/denied payload"
        if status and 200 <= int(status) < 300:
            return "CHECKED", "2xx without strong semantic signal"
        return "CHECKED", f"status={status} without strong signal"

    def next_actions(self, p: PayloadCandidate, status: int | None, resp: dict[str, Any], score: int) -> list[dict[str, Any]]:
        actions: list[dict[str, Any]] = []
        if status in {401, 403}:
            actions.append({"strategy": "role_context_shift", "try": ["other live role", "anonymous diff", "bad-auth diff"], "execute_by": "executor"})
        if status and int(status) >= 500:
            actions.append({"strategy": "payload_minimization", "try": "remove generated fields one by one", "execute_by": "feedback_loop"})
        if status == 404:
            actions.append({"strategy": "entity_substitution", "source": "EntityWarehouse", "execute_by": "payload_generators"})
        if p.module in {"GraphQL Introspection Burst", "GraphQL Read Field Probe"} and status == 200 and score < 45:
            actions.append({"strategy": "graphql_field_expansion", "try": "captured operation names and safe read fields", "execute_by": "payload_generators"})
        return actions

    def write(self, results: list[TaskResult]) -> None:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        data = [asdict(x) for x in results]
        (self.reports_dir / "TASK_RUNNER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        counts: dict[str, int] = {}
        by_module: dict[str, dict[str, int]] = {}
        for r in results:
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
            by_module.setdefault(r.module, {})[r.verdict] = by_module.setdefault(r.module, {}).get(r.verdict, 0) + 1
        lines = ["# Autonomous TaskRunner 9.2", "", "## Counts"]
        for k, v in sorted(counts.items()):
            lines.append(f"- {k}: {v}")
        lines += ["", "## By module"]
        for mod, vals in sorted(by_module.items()):
            lines.append(f"- **{mod}**: " + ", ".join(f"{k}={v}" for k, v in sorted(vals.items())))
        lines += ["", "## Top Results"]
        for r in results[:300]:
            lines.append(f"- **{r.verdict}** score={r.semantic_score} {r.module} `{r.method} {r.target}` mode=`{r.mode}` status=`{r.status}` — {r.reason}")
            if r.next_actions:
                lines.append(f"  - next: {json.dumps(r.next_actions[:2], ensure_ascii=False)}")
        (self.reports_dir / "TASK_RUNNER.md").write_text("\n".join(lines), encoding="utf-8")


def run_task_runner(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[TaskResult]:
    return TaskRunner(input_dir, reports_dir, attacker_cdp, victim_cdp).run()
