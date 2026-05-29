from __future__ import annotations

"""Unified ALISX Pipeline.

This is the canonical end-to-end spine:
load_config -> validate_scope -> attach_identities -> capture_or_load_input
-> build_surface_map -> build_entity_warehouse -> build_state_capability_graph
-> generate_hypotheses -> run_verification_engines -> decide_findings -> build_reports.

External mini-verifiers are not required by this flow. Existing engines may feed
hypotheses or evidence, but final status is produced through the Decision
Contract and written to the unified decisions/evidence outputs.
"""

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from alisx.core.env_policy import lab_max_power_enabled, env_target_url, env_bool
from alisx.core.decision_contract import (
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    stable_id,
)
from alisx.executor.safety_gate import SafetyGate
from alisx.core.runtime_matrix import execution_values
from alisx.executor.unified_executor import UnifiedExecutor, ExecutorStatus
from alisx.executor.replay_kpi import replay_kpis_from_attempts
from alisx.decisions.decision_engine import DecisionEngine
from alisx.corpus.graphql_operation_store import GraphQLOperationStore
from alisx.corpus.request_canonicalizer import canonicalize_corpus, write_canonical_corpus
from alisx.model.surface_map import build_surface_map
from alisx.model.entity_warehouse import build_entity_warehouse as build_entity_warehouse_model
from alisx.model.state_capability_graph import build_state_capability_graph as build_state_capability_graph_model
from alisx.model.semantic_diff_engine import semantic_diff
from alisx.verification.scheduler import VerificationScheduler
from alisx.verification.orchestrator import VerificationBudget, VerificationOrchestrator, OrchestrationResult
from alisx.reporting.report_builder import ReportBuilder
from alisx.reporting.runtime_confirmation_bridge import merge_runtime_confirmations
from alisx.operator_ux import build_operator_summary, status_counts_to_counter_metrics, write_operator_summary
from alisx.engines.authorization.engine import AuthorizationEngine
from alisx.engines.graphql_api.engine import GraphQLAPIEngine
from alisx.engines.workflow.engine import WorkflowEngine
from alisx.engines.race.engine import RaceEngine
from alisx.engines.session_auth.engine import SessionAuthEngine
from alisx.engines.misconfig.engine import MisconfigurationEngine
from alisx.engines.cve_kev.engine import CVEKEVEngine
from alisx.engines.llm_security.engine import LLMSecurityEngine
from alisx.engines.frontend_client_trust.engine import FrontendClientTrustEngine
from alisx.organism.quality_gates import evaluate_run_quality, validate_decisions, validate_stage_order
from alisx.production.readiness import evaluate_readiness
from alisx.organism.run_context import RunContext
from alisx.organism.stage_contracts import PipelineRunResult, StageResult

PIPELINE_STAGES = [
    "load_config",
    "validate_scope",
    "attach_identities",
    "capture_or_load_input",
    "canonicalize_corpus",
    "build_surface_map",
    "build_entity_warehouse",
    "build_state_capability_graph",
    "generate_hypotheses",
    "run_verification_engines",
    "decide_findings",
    "build_reports",
]


class UnifiedPipeline:
    def __init__(self, context: RunContext) -> None:
        self.ctx = context
        self.stages: list[StageResult] = []

    def run(self) -> PipelineRunResult:
        self.ctx.ensure_dirs()
        old_pipeline_dry_run = os.environ.get("ALISX_PIPELINE_DRY_RUN")
        old_door_campaign = os.environ.get("ALISX_DOOR_CAMPAIGN_ENABLED")
        old_decision_only = os.environ.get("ALISX_DECISION_ONLY_MODE")
        decision_only = _decision_only_mode(self.ctx.mode)
        if self.ctx.mode == "dry-run":
            os.environ["ALISX_PIPELINE_DRY_RUN"] = "1"
        else:
            os.environ.pop("ALISX_PIPELINE_DRY_RUN", None)
        if decision_only:
            # Final Decision/Evidence mode must consume already-produced runtime
            # receipts; it must not start the mandatory live mutation campaign
            # again while merely deciding/reporting.
            os.environ["ALISX_DOOR_CAMPAIGN_ENABLED"] = "false"
            os.environ["ALISX_DECISION_ONLY_MODE"] = "true"
        try:
            for name in PIPELINE_STAGES:
                self._run_stage(name, getattr(self, name))
        finally:
            if old_pipeline_dry_run is None:
                os.environ.pop("ALISX_PIPELINE_DRY_RUN", None)
            else:
                os.environ["ALISX_PIPELINE_DRY_RUN"] = old_pipeline_dry_run
            if old_door_campaign is None:
                os.environ.pop("ALISX_DOOR_CAMPAIGN_ENABLED", None)
            else:
                os.environ["ALISX_DOOR_CAMPAIGN_ENABLED"] = old_door_campaign
            if old_decision_only is None:
                os.environ.pop("ALISX_DECISION_ONLY_MODE", None)
            else:
                os.environ["ALISX_DECISION_ONLY_MODE"] = old_decision_only
        quality_errors = validate_stage_order(self.stages) + validate_decisions(self.ctx.artifacts.get("decisions", []))
        run_quality = self.ctx.artifacts.get("quality_gate")
        quality_gate_failed = bool(run_quality and not getattr(run_quality, "passed", False))
        warning_or_gate_errors = any(str(e).startswith(("WARNING:", "QUALITY_GATE:")) for e in self.ctx.errors)
        status = "OK" if not any(stage.errors for stage in self.stages) and not quality_errors and not quality_gate_failed and not warning_or_gate_errors else "PARTIAL"
        if quality_errors:
            self.ctx.errors.extend(quality_errors)
        result_metrics = {**self.ctx.metrics, "quality_errors": quality_errors, "quality_gate_failed": quality_gate_failed}
        result_metrics.update(status_counts_to_counter_metrics(self.ctx.artifacts.get("decisions", [])))
        result = PipelineRunResult(
            run_id=self.ctx.run_id,
            status=status,
            stages=self.stages,
            reports_dir=str(self.ctx.reports_dir),
            evidence_dir=str(self.ctx.evidence_dir),
            decisions_path=str(self.ctx.decisions_path),
            metrics=result_metrics,
        )
        return result

    def _run_stage(self, name: str, func: Callable[[], Any]) -> None:
        started = time.time()
        errors: list[str] = []
        metrics: dict[str, Any] = {}
        input_artifact = self.ctx.artifacts.get("last_artifact_name")
        try:
            output = func()
            if isinstance(output, dict):
                metrics.update(output.get("metrics", output))
        except Exception as exc:  # pipeline remains auditable even on partial runs
            errors.append(f"{type(exc).__name__}: {exc}")
            self.ctx.errors.extend(errors)
        output_artifact = self.ctx.artifacts.get("last_artifact_name")
        self.stages.append(
            StageResult(
                name=name,
                status="OK" if not errors else "ERROR",
                input_artifact=input_artifact,
                output_artifact=output_artifact,
                metrics=metrics,
                errors=errors,
                started_at=started,
                finished_at=time.time(),
            )
        )

    def _artifact(self, name: str, value: Any) -> dict[str, Any]:
        self.ctx.artifacts[name] = value
        self.ctx.artifacts["last_artifact_name"] = name
        if isinstance(value, list):
            return {"metrics": {f"{name}_count": len(value)}}
        if isinstance(value, dict):
            return {"metrics": {f"{name}_keys": len(value)}}
        return {"metrics": {name: type(value).__name__}}

    def load_config(self) -> dict[str, Any]:
        config = {
            "mode": self.ctx.mode,
            "run_id": self.ctx.run_id,
            "input_dir": str(self.ctx.input_dir),
            "reports_dir": str(self.ctx.reports_dir),
            "evidence_dir": str(self.ctx.evidence_dir),
            "decisions_path": str(self.ctx.decisions_path),
            "seed_data": str(self.ctx.seed_data_dir),
            "seed_data_is_file": self.ctx.seed_data_dir.is_file(),
            "target_url": self.ctx.target_url,
            "external_mini_verifier_required": False,
            "stage_order": PIPELINE_STAGES,
            "scope_policy": self.ctx.scope_policy.to_dict() if self.ctx.scope_policy else {},
        }
        self.ctx.metrics["external_mini_verifier_required"] = False
        return self._artifact("config", config)

    def validate_scope(self) -> dict[str, Any]:
        # Real target runs validate only the env-owned target. No profile/seed/demo
        # fallback may become the target.
        urls = [self.ctx.target_url] if self.ctx.target_url else []
        gate = SafetyGate(self.ctx.scope_policy)
        decisions = [gate.scope_gate.check_url(str(url)).to_dict() for url in urls]
        self.ctx.metrics["scope_checked"] = len(decisions)
        self.ctx.metrics["env_target_url"] = self.ctx.target_url or ""
        return self._artifact("scope_validation", decisions)

    def attach_identities(self) -> dict[str, Any]:
        identities = [
            {"profile": "attacker", "role": "attacker", "paired_context": True},
            {"profile": "victim", "role": "victim", "paired_context": True},
        ]
        return self._artifact("identity_profiles", identities)

    def capture_or_load_input(self) -> dict[str, Any]:
        target = self.ctx.target_url or env_target_url()
        os.environ["ALISX_INPUT_DIR"] = str(self.ctx.input_dir)
        os.environ["ALISX_REPORTS_DIR"] = str(self.ctx.reports_dir)
        source = "input_dir"

        requests = self._load_requests_from_path(self.ctx.input_dir)
        if target and not requests and not _decision_only_mode(self.ctx.mode) and env_bool("LIVE_TARGET_BOOTSTRAP", True):
            # Env-only target is a capture fallback, not a separate analysis path.
            # Existing/manual capture wins; bootstrap only fills an empty intake.
            from alisx.capture.target_bootstrap import run_target_bootstrap_capture

            visits = run_target_bootstrap_capture(input_dir=self.ctx.input_dir, reports_dir=self.ctx.reports_dir, target_url=target)
            self.ctx.metrics["target_bootstrap_visits"] = len(visits)
            source = "env_target_bootstrap"
            requests = self._load_requests_from_path(self.ctx.input_dir)

        if target:
            # Active API discovery is part of normal target intake, not an optional
            # side scanner.  It mines first-party API endpoints from captured
            # HTML/JS/config/OpenAPI hints and feeds them into the same filter,
            # lane scheduler, triage and proof pipeline as observed requests.
            from alisx.core.api_scope import materialize_discovered_api_requests, write_api_lane_report

            discovered_api_requests = materialize_discovered_api_requests(requests, target_url=target)
            if discovered_api_requests:
                existing = {str(r.get("url") or r.get("endpoint") or "") for r in requests if isinstance(r, dict)}
                requests = list(requests) + [r for r in discovered_api_requests if str(r.get("url") or "") not in existing]
                self.ctx.metrics["active_api_discovery_requests"] = len(discovered_api_requests)
            write_api_lane_report(requests, self.ctx.reports_dir, target_url=target)
            requests = self._filter_requests_to_target(requests, target)
            source = source if requests else "env_target_no_capture"
        else:
            # Seed data is permitted only when there is no env target.  It is never
            # allowed to choose the live target for an env-driven run.
            if not requests:
                requests = self._load_requests_from_path(self.ctx.seed_data_dir)
                source = "seed_data_file" if self.ctx.seed_data_dir.is_file() else "seed_data_dir"

        live_enabled = execution_values().live_execution
        if self.ctx.mode == "dry-run" or (source.startswith("seed_data") and not live_enabled):
            requests = [dict(req, dry_run=True, offline=True) for req in requests]
        self.ctx.metrics["input_source"] = source
        self.ctx.metrics["captured_requests_count"] = len(requests)
        self.ctx.metrics["seed_data_path_type"] = "file" if self.ctx.seed_data_dir.is_file() else "directory"
        self.ctx.metrics["target_source"] = "env" if target else "none"
        return self._artifact("captured_requests", requests)

    def canonicalize_corpus(self) -> dict[str, Any]:
        raw_requests = self.ctx.artifacts.get("captured_requests", [])
        corpus = canonicalize_corpus(raw_requests)
        paths = write_canonical_corpus(corpus, self.ctx.evidence_dir / "corpus")
        canonical_requests = [row.to_dict() for row in corpus.requests]
        self.ctx.artifacts["canonical_corpus"] = corpus.to_dict()
        self.ctx.artifacts["request_families"] = corpus.family_map
        self.ctx.artifacts["replay_envelopes"] = [row.replay_envelope() for row in corpus.requests]
        self.ctx.metrics.update(corpus.metrics)
        self.ctx.metrics["canonical_corpus_paths"] = paths
        if corpus.warnings:
            self.ctx.errors.extend([f"WARNING:{w}" for w in corpus.warnings])
        return self._artifact("captured_requests", canonical_requests)

    def build_surface_map(self) -> dict[str, Any]:
        requests = self.ctx.artifacts.get("captured_requests", [])
        surface = build_surface_map(requests)
        gql_store = GraphQLOperationStore()
        gql_store.add_many_from_requests(requests)
        self.ctx.artifacts["graphql_operations"] = gql_store.all()
        self.ctx.metrics["graphql_operation_count"] = len(gql_store.all())
        return self._artifact("surface_map", surface)

    def build_entity_warehouse(self) -> dict[str, Any]:
        requests = self.ctx.artifacts.get("captured_requests", [])
        warehouse = build_entity_warehouse_model(requests)
        self.ctx.artifacts["entity_groups"] = warehouse.get("groups", {})
        self.ctx.metrics["entity_count"] = warehouse.get("metrics", {}).get("entity_count", 0)
        self.ctx.metrics["safe_to_force_entity_count"] = warehouse.get("metrics", {}).get("safe_to_force_count", 0)
        return self._artifact("entity_warehouse", warehouse.get("entities", []))

    def build_state_capability_graph(self) -> dict[str, Any]:
        graph = build_state_capability_graph_model(
            surface_map=self.ctx.artifacts.get("surface_map", []),
            entity_warehouse=self.ctx.artifacts.get("entity_warehouse", []),
            graphql_operations=self.ctx.artifacts.get("graphql_operations", []),
            identity_profiles=self.ctx.artifacts.get("identity_profiles", []),
            requests=self.ctx.artifacts.get("captured_requests", []),
        )
        metrics = graph.get("metrics", {}) if isinstance(graph, dict) else {}
        self.ctx.metrics["capability_count"] = metrics.get("capability_count", 0)
        self.ctx.metrics["workflow_transition_count"] = metrics.get("workflow_transition_count", 0)
        self.ctx.metrics["ownership_edge_count"] = metrics.get("ownership_edge_count", 0)
        return self._artifact("state_capability_graph", graph)

    def generate_hypotheses(self) -> dict[str, Any]:
        requests = self.ctx.artifacts.get("captured_requests", [])
        raw_candidates: list[dict[str, Any]] = []
        for req in requests:
            method = req.get("method", "GET").upper()
            if method not in {"GET", "HEAD", "OPTIONS"} and not lab_max_power_enabled():
                continue
            response_body = req.get("response_body") or req.get("body") or ""
            diff = semantic_diff("", response_body)
            raw_candidates.append({
                "candidate_id": stable_id({"url": req.get("url"), "method": method, "role": req.get("role")}, prefix="cand"),
                "url": req.get("url"),
                "method": method,
                "role": req.get("role"),
                "executable": True,
                "authenticated": bool(req.get("headers") or req.get("request_headers")),
                "owner_markers": [str(req.get("owner_id"))] if req.get("owner_id") else diff.get("owner_markers", []),
                "capability_markers": diff.get("new_capability_visible", []),
                "foreign_owner_marker_visible": diff.get("foreign_owner_marker_visible", False),
                "semantic_diff": diff,
            })
        scheduled = VerificationScheduler().schedule(raw_candidates)
        candidates: list[FindingCandidate] = []
        for item in scheduled:
            req_candidate = item.candidate
            candidate = FindingCandidate(
                candidate_id=str(req_candidate["candidate_id"]),
                title="Authorization boundary hypothesis",
                source="unified_pipeline.generate_hypotheses",
                target={"url": req_candidate.get("url"), "method": req_candidate.get("method"), "role": req_candidate.get("role")},
                hypothesis="Captured readable object may require cross-identity replay validation before any confirmation.",
                impact="Potential authorization boundary exposure if live replay proves foreign-object access.",
                safety_classification="SAFE_READ",
                metadata={
                    "source_request_id": next((r.get("id") for r in requests if r.get("url") == req_candidate.get("url")), None),
                    "noise_assessment": item.assessment.to_dict(),
                    "verification_queue": item.queue,
                    "semantic_diff": req_candidate.get("semantic_diff", {}),
                    "scheduler_reasons": item.reasons,
                },
            )
            candidates.append(candidate)
        self.ctx.metrics["scheduled_hypothesis_count"] = len(candidates)
        self.ctx.metrics["noise_suppressed_count"] = len(raw_candidates) - len(candidates)
        return self._artifact("hypotheses", candidates)

    def run_verification_engines(self) -> dict[str, Any]:
        requests = self.ctx.artifacts.get("captured_requests", [])
        candidates: list[FindingCandidate] = self.ctx.artifacts.get("hypotheses", [])
        attempts: list[VerificationAttempt] = []
        evidence_refs: dict[str, EvidenceRef] = {}
        store = self.ctx.evidence_store

        # The organism Step 3 is a final Decision/Evidence pass.  It must not
        # silently become a second full live attack/check phase after Step 2 has
        # already generated runtime/proof reports.  In decision-only mode we skip
        # live verification and let decide_findings() merge runtime confirmations
        # from reports via runtime_confirmation_bridge.
        if _decision_only_mode(self.ctx.mode):
            orchestration = OrchestrationResult(metrics={"decision_only_mode": True, "live_verification_skipped": True})
            self.ctx.artifacts["verification_orchestration"] = orchestration
            self.ctx.artifacts["orchestrated_engine_decisions"] = []
            self.ctx.artifacts["evidence_refs_by_candidate"] = evidence_refs
            self.ctx.metrics["decision_only_mode"] = True
            self.ctx.metrics["live_verification_skipped"] = True
            self.ctx.metrics["unified_baseline_executed"] = 0
            self.ctx.metrics["unified_baseline_skipped_by_budget"] = len(candidates)
            return self._artifact("verification_attempts", attempts)

        gate = SafetyGate(self.ctx.scope_policy)
        executor = UnifiedExecutor(gate)
        by_url = {str(req.get("url")): req for req in requests}

        # Baseline execution attempts for scheduler-produced hypotheses.
        # Step 3 used to run every scheduled candidate with live replay before the
        # orchestrator budget started.  On slow/hanging targets this made the
        # final Decision/Evidence stage look frozen for minutes or hours.  Keep
        # the baseline pass bounded and make the bound visible in metrics.
        baseline_started = time.monotonic()
        baseline_max_runtime = _float_env("ALISX_UNIFIED_BASELINE_MAX_RUNTIME_SECONDS", 180.0)
        baseline_max_candidates = _int_env("ALISX_UNIFIED_BASELINE_MAX_CANDIDATES", 40)
        baseline_timeout_s = _float_env("ALISX_UNIFIED_REPLAY_TIMEOUT_SEC", 3.0)
        baseline_executed = 0
        baseline_skipped = 0
        for idx, candidate in enumerate(candidates):
            if baseline_executed >= baseline_max_candidates or (time.monotonic() - baseline_started) >= baseline_max_runtime:
                baseline_skipped = len(candidates) - idx
                break
            req = dict(by_url.get(str(candidate.target.get("url")), {}) or {})
            req.setdefault("timeout_s", baseline_timeout_s)
            execution = executor.execute({"candidate_id": candidate.candidate_id, "request": req, "engine": "unified_pipeline.executor"}, engine="unified_pipeline.executor")
            baseline_executed += 1
            safety = execution.safety or gate.evaluate(req, engine="unified_pipeline.verifier")
            replay = execution.replay
            refs: list[EvidenceRef] = []
            if execution.status == ExecutorStatus.EXECUTED and replay is not None and replay.passed_quality_gate and store is not None:
                record = store.add_record(
                    request_metadata={
                        "method": req.get("method", "GET"),
                        "url": req.get("url"),
                        "headers": req.get("request_headers", {}),
                    },
                    response_metadata={
                        "status": req.get("status"),
                        "headers": req.get("response_headers", {}),
                    },
                    response_body=req.get("response_body") or req.get("body") or "",
                    replay_attempt_ids=[f"attempt_{candidate.candidate_id}"],
                    role_information={"role": req.get("role", "unknown")},
                    owner_markers=[str(req.get("owner_id"))] if req.get("owner_id") else [],
                    private_markers=[],
                    capability_markers=["safe_read"],
                    source="unified_pipeline",
                )
                ref = EvidenceRef(ref_id=record.evidence_id, kind="http_capture", path=str(store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))
                refs.append(ref)
                evidence_refs[candidate.candidate_id] = ref
            attempt = VerificationAttempt(
                attempt_id=f"attempt_{candidate.candidate_id}",
                engine="unified_pipeline.verifier_engines",
                executed_check=bool(execution.executed_check and replay is not None and replay.passed_quality_gate),
                status=execution.final_status_hint,
                evidence_refs=refs,
                reproducibility="replay_production_stable" if replay is not None and replay.production_ready else ("replay_stable" if replay is not None and replay.passed_quality_gate else "REPLAY_WEAK"),
                safety_classification=safety.classification.value,
                details={
                    "safety": safety.to_dict(),
                    "execution": execution.to_dict(),
                    "replay_fidelity": replay.to_dict() if replay is not None else None,
                    "candidate_stage": replay.candidate_stage if replay is not None else execution.status.value,
                    "external_mini_verifier_required": False,
                },
            )
            attempts.append(attempt)

        self.ctx.metrics["unified_baseline_executed"] = baseline_executed
        self.ctx.metrics["unified_baseline_skipped_by_budget"] = baseline_skipped
        self.ctx.metrics["unified_baseline_runtime_seconds"] = round(time.monotonic() - baseline_started, 3)
        self.ctx.metrics["unified_baseline_timeout_s"] = baseline_timeout_s

        engine_max_requests = _int_env("ALISX_UNIFIED_ENGINE_MAX_REQUESTS", 20)
        engine_max_runtime = _float_env("ALISX_UNIFIED_ENGINE_MAX_RUNTIME_SECONDS", 90.0)
        engine_max_candidates = _int_env("ALISX_UNIFIED_ENGINE_MAX_CANDIDATES_PER_CLASS", 20)
        self.ctx.metrics["unified_engine_max_requests"] = engine_max_requests
        self.ctx.metrics["unified_engine_max_runtime_seconds"] = engine_max_runtime
        self.ctx.metrics["unified_engine_max_candidates_per_class"] = engine_max_candidates
        orchestrator = VerificationOrchestrator(
            budget=VerificationBudget(max_requests_per_engine=engine_max_requests, max_runtime_seconds=engine_max_runtime, max_concurrency=1, max_candidates_per_class=engine_max_candidates),
            executor=executor,
            decision_engine=DecisionEngine(),
            evidence_store=store,
            safety_gate=gate,
        )
        semantic_diffs = [
            candidate.metadata.get("semantic_diff", {})
            for candidate in candidates
            if isinstance(candidate.metadata.get("semantic_diff", {}), dict)
        ]
        orchestration = orchestrator.run({
            "requests": requests,
            "entity_warehouse": self.ctx.artifacts.get("entity_warehouse", []),
            "state_capability_graph": self.ctx.artifacts.get("state_capability_graph", {}),
            "surface_map": self.ctx.artifacts.get("surface_map", []),
            "graphql_operations": self.ctx.artifacts.get("graphql_operations", []),
            "identity_profiles": self.ctx.artifacts.get("identity_profiles", []),
            "semantic_diffs": semantic_diffs,
            "components": self.ctx.artifacts.get("components", []),
            "legacy_artifacts": self.ctx.artifacts.get("legacy_artifacts", []),
        })
        attempts.extend(orchestration.attempts)

        # Engine-generated candidates are hypotheses too, but final decisions are
        # still aggregated/created by DecisionEngine through the orchestrator.
        existing_ids = {candidate.candidate_id for candidate in self.ctx.artifacts.get("hypotheses", [])}
        engine_candidates = []
        for probe in orchestration.probes:
            candidate = getattr(probe, "candidate", None)
            if candidate is not None and candidate.candidate_id not in existing_ids:
                engine_candidates.append(candidate)
                existing_ids.add(candidate.candidate_id)
        self.ctx.artifacts["hypotheses"] = [*self.ctx.artifacts.get("hypotheses", []), *engine_candidates]
        self.ctx.artifacts["verification_orchestration"] = orchestration
        self.ctx.artifacts["orchestrated_engine_decisions"] = orchestration.aggregated_decisions
        self.ctx.artifacts["evidence_refs_by_candidate"] = evidence_refs
        self.ctx.metrics.update({f"orchestrator_{k}": v for k, v in orchestration.metrics.items()})
        overall_kpi = replay_kpis_from_attempts(attempts, orchestration.aggregated_decisions)
        self.ctx.artifacts["replay_kpi"] = overall_kpi
        self.ctx.metrics.update(overall_kpi.to_dict())
        self.ctx.metrics["engine_generated_hypothesis_count"] = len(engine_candidates)
        return self._artifact("verification_attempts", attempts)

    def decide_findings(self) -> dict[str, Any]:
        candidates: list[FindingCandidate] = self.ctx.artifacts.get("hypotheses", [])
        attempts: list[VerificationAttempt] = self.ctx.artifacts.get("verification_attempts", [])
        attempts_by_candidate: dict[str, list[VerificationAttempt]] = {}
        for attempt in attempts:
            candidate_id = attempt.attempt_id.replace("attempt_", "")
            probe = (attempt.details or {}).get("probe")
            if isinstance(probe, dict):
                cand = probe.get("candidate")
                if isinstance(cand, dict) and cand.get("candidate_id"):
                    candidate_id = str(cand["candidate_id"])
            attempts_by_candidate.setdefault(candidate_id, []).append(attempt)
        engine = DecisionEngine()
        decisions: list[VerificationDecision] = []
        for candidate in candidates:
            candidate_attempts = attempts_by_candidate.get(candidate.candidate_id, [])
            decisions.append(engine.decide(candidate, candidate_attempts, impact=candidate.impact))
        runtime_before = len(decisions)
        decisions = merge_runtime_confirmations(decisions, self.ctx.reports_dir)
        self.ctx.metrics["runtime_confirmed_bridge_added"] = max(0, len(decisions) - runtime_before)
        self.ctx.metrics["decision_engine"] = "alisx.decisions.decision_engine.DecisionEngine"
        self.ctx.metrics.update(status_counts_to_counter_metrics(decisions))
        return self._artifact("decisions", decisions)

    def build_reports(self) -> dict[str, Any]:
        decisions: list[VerificationDecision] = self.ctx.artifacts.get("decisions", [])
        attempts: list[VerificationAttempt] = self.ctx.artifacts.get("verification_attempts", [])
        candidates: list[FindingCandidate] = self.ctx.artifacts.get("hypotheses", [])

        quality_gate = evaluate_run_quality(self.ctx)
        self.ctx.artifacts["quality_gate"] = quality_gate
        self.ctx.metrics["quality_gate_status"] = quality_gate.status
        self.ctx.metrics["operator_warnings"] = list(quality_gate.warnings)
        self.ctx.metrics.update({f"quality_gate_{k}": v for k, v in quality_gate.metrics.items()})
        if quality_gate.warnings:
            self.ctx.errors.extend([f"WARNING:{w}" for w in quality_gate.warnings])
        if quality_gate.errors:
            self.ctx.errors.extend([f"QUALITY_GATE:{e}" for e in quality_gate.errors])
        if quality_gate.suppress_confirmed_reports:
            decisions = self._quality_blocking_decisions(decisions, quality_gate)
            self.ctx.artifacts["decisions"] = decisions

        report_result = ReportBuilder(self.ctx.reports_dir).build(
            decisions=decisions,
            candidates=candidates,
            evidence_dir=self.ctx.evidence_dir,
            run_id=self.ctx.run_id,
            pipeline_metrics={**self.ctx.metrics, "attempt_count": len(attempts), "quality_gate": quality_gate.to_dict()},
            errors=self.ctx.errors,
        )

        # Keep the context decisions path as a compatibility alias while the
        # canonical report output is FINAL_DECISIONS.json.
        final_path = self.ctx.reports_dir / "FINAL_DECISIONS.json"
        if final_path.exists():
            self.ctx.decisions_path.write_text(final_path.read_text(encoding="utf-8"), encoding="utf-8")

        self.ctx.metrics["candidate_count"] = len(candidates)
        self.ctx.metrics["attempt_count"] = len(attempts)
        self.ctx.metrics.update(status_counts_to_counter_metrics(decisions))
        summary = {
            "run_id": self.ctx.run_id,
            "status_counts": _status_counts(decisions),
            "stage_order": PIPELINE_STAGES,
            "external_mini_verifier_required": False,
            "reports_produced": list(report_result.files),
            "evidence_dir": str(self.ctx.evidence_dir),
            "candidate_count": len(candidates),
            "attempt_count": len(attempts),
            "decision_count": len(decisions),
            "errors": list(self.ctx.errors),
            "report_metrics": report_result.metrics,
            "quality_gate": self.ctx.artifacts.get("quality_gate").to_dict() if self.ctx.artifacts.get("quality_gate") else None,
        }
        readiness = evaluate_readiness(project_root=Path.cwd(), metrics={**self.ctx.metrics, "attempt_count": len(attempts)})
        summary["production_readiness"] = readiness.to_dict()
        (self.ctx.reports_dir / "PRODUCTION_READINESS.json").write_text(json.dumps(readiness.to_dict(), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        readiness_lines = [
            "# ALISX Production Readiness",
            "",
            f"Roadmap coverage: **{readiness.roadmap_coverage:.2%}**",
            f"Structural score: **{readiness.structural_score:.2%}**",
            f"Runtime score: **{readiness.runtime_score:.2%}**",
            f"Overall score: **{readiness.overall_score:.2%}**",
            f"Production proven: **{str(readiness.production_proven).lower()}**",
            "",
            "Production proof requires live authorized replay/execution metrics, not dry-run artifacts.",
        ]
        if readiness.issues:
            readiness_lines += ["", "## Issues"]
            readiness_lines.extend([f"- `{i.code}` ({i.severity}): {i.message}" for i in readiness.issues])
        (self.ctx.reports_dir / "PRODUCTION_READINESS.md").write_text("\n".join(readiness_lines), encoding="utf-8")
        summary["reports_produced"] = [*summary["reports_produced"], "UNIFIED_PIPELINE.json", "UNIFIED_PIPELINE.md", "PRODUCTION_READINESS.json", "PRODUCTION_READINESS.md", self.ctx.decisions_path.name]
        (self.ctx.reports_dir / "UNIFIED_PIPELINE.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = [
            "# ALISX Unified Pipeline",
            "",
            "Canonical path: `capture → model → probe planning → safety gate → execution → replay validation → evidence → final decision → report`.",
            "",
            "External mini-verifier required: **false**.",
            "",
            "Reports are generated from final DecisionEngine decisions only.",
            "",
            "## Stage order",
        ]
        lines.extend([f"{idx}. `{stage}`" for idx, stage in enumerate(PIPELINE_STAGES, 1)])
        lines += ["", "## Final status counts"]
        lines.extend([f"- `{key}`: {value}" for key, value in sorted(summary["status_counts"].items())])
        if summary["quality_gate"] and summary["quality_gate"].get("status") not in {"PASS", "PASS_DRY_RUN", "PASS_STRUCTURAL", "PASS_LIVE"}:
            lines += ["", "## Operator warnings", f"Quality gate: **{summary['quality_gate'].get('status')}**"]
            lines.extend([f"- `{w}`" for w in summary["quality_gate"].get("warnings", [])])
            lines.extend([f"- `{e}`" for e in summary["quality_gate"].get("errors", [])])
        if summary["status_counts"].get("CONFIRMED", 0) == 0:
            lines += ["", "0 confirmed findings is not a success signal; it means the strict verification contract did not pass."]
        lines += ["", "## Outputs", f"- decisions: `{self.ctx.decisions_path}`", f"- evidence: `{self.ctx.evidence_dir}`", f"- reports: `{self.ctx.reports_dir}`"]
        (self.ctx.reports_dir / "UNIFIED_PIPELINE.md").write_text("\n".join(lines), encoding="utf-8")
        operator_summary = build_operator_summary(type("PipelineLike", (), {"status": "PARTIAL" if not quality_gate.passed else "OK", "metrics": self.ctx.metrics, "reports_dir": str(self.ctx.reports_dir), "evidence_dir": str(self.ctx.evidence_dir), "decisions_path": str(self.ctx.decisions_path)})())
        write_operator_summary(self.ctx.reports_dir, operator_summary, self.stages)
        summary["operator_summary"] = operator_summary.to_dict()
        return self._artifact("reports", summary)

    def _quality_blocking_decisions(self, decisions: list[VerificationDecision], quality_gate: Any) -> list[VerificationDecision]:
        downgraded: list[VerificationDecision] = []
        for decision in decisions:
            if decision.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}:
                downgraded.append(VerificationDecision(
                    status=quality_gate.final_status,
                    candidate_id=decision.candidate_id,
                    reason="quality_gate_suppressed_confirmed_report:" + str(quality_gate.blocked_reason or "run_quality_failed"),
                    evidence_refs=decision.evidence_refs,
                    attempts=decision.attempts,
                    impact=decision.impact,
                    reproducibility=decision.reproducibility,
                    safety_classification=decision.safety_classification,
                    executed_check=decision.executed_check,
                    metadata={**{k: v for k, v in decision.metadata.items() if k != "original_status"}, "original_status_suppressed": True, "quality_gate": quality_gate.to_dict()},
                ))
            else:
                downgraded.append(decision)
        if not downgraded:
            downgraded.append(VerificationDecision(
                status=quality_gate.final_status,
                candidate_id="run_quality_gate",
                reason=str(quality_gate.blocked_reason or "run_quality_failed"),
                metadata={"quality_gate": quality_gate.to_dict()},
            ))
        return downgraded

    @staticmethod
    def _filter_requests_to_target(requests: list[dict[str, Any]], target_url: str) -> list[dict[str, Any]]:
        from urllib.parse import urlparse
        from alisx.core.api_scope import discovered_allowed_api_hosts
        from alisx.core.env_policy import env_host_allowed_for_target

        target_host = urlparse(target_url).hostname or ""
        if not target_host:
            return []
        discovered_hosts = discovered_allowed_api_hosts(requests, target_url=target_url)
        out: list[dict[str, Any]] = []
        for req in requests:
            url = str(req.get("url") or req.get("endpoint") or req.get("target_url") or "")
            host = (urlparse(url).hostname or "").lower().strip("[]")
            if host == target_host.lower().strip("[]") or host in discovered_hosts or env_host_allowed_for_target(host):
                if host in discovered_hosts and isinstance(req, dict):
                    req.setdefault("api_lane", "api_lane:" + host)
                    meta = req.setdefault("metadata", {})
                    if isinstance(meta, dict):
                        meta.setdefault("api_lane", "api_lane:" + host)
                        meta.setdefault("discovered_allowed_api", True)
                out.append(req)
        return out

    @staticmethod
    def _load_requests_from_path(path: Path) -> list[dict[str, Any]]:
        """Load request artifacts from either a JSON file or a directory of JSON files.

        UX rule: --seed-data may point to seed_data/ or seed_data/requests.json.
        A file path must not be treated as an empty directory because that creates
        misleading quality-gate failures and hides valid seed artifacts.
        """
        if not path.exists():
            return []
        files = [path] if path.is_file() else sorted(path.glob("*.json"))
        requests: list[dict[str, Any]] = []
        for file in files:
            if file.suffix.lower() != ".json":
                continue
            try:
                payload = json.loads(file.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(payload, list):
                requests.extend([item for item in (_normalize_request_artifact(x, file) for x in payload) if isinstance(item, dict)])
            elif isinstance(payload, dict):
                if isinstance(payload.get("requests"), list):
                    requests.extend([item for item in (_normalize_request_artifact(x, file) for x in payload["requests"]) if isinstance(item, dict)])
                else:
                    normalized = _normalize_request_artifact(payload, file)
                    if isinstance(normalized, dict):
                        requests.append(normalized)
        return requests

    # Backward-compatible alias for older tests/imports. New code should use
    # _load_requests_from_path because both files and directories are valid.
    _load_requests_from_dir = _load_requests_from_path


def _normalize_request_artifact(payload: Any, file: Path | None = None) -> dict[str, Any] | None:
    """Normalize captured browser traffic without mixing attacker/victim roles.

    Dual-browser capture writes ALIS traffic envelopes with nested request/response
    objects and an explicit capture_role.  The unified pipeline must preserve that
    role before canonicalization; otherwise attacker/victim requests can collapse
    into ``unknown`` and be de-duplicated or grouped together.
    """
    if not isinstance(payload, dict):
        return None
    req = payload.get("request") if isinstance(payload.get("request"), dict) else None
    if req is None and (payload.get("url") or payload.get("endpoint") or payload.get("request_url")):
        out = dict(payload)
    elif req is not None:
        res = payload.get("response") if isinstance(payload.get("response"), dict) else {}
        role = _normalize_role(payload.get("capture_role") or payload.get("role") or (payload.get("capture_context") or {}).get("role"))
        out = {
            "id": payload.get("capture_id") or payload.get("id") or (file.stem if file else None),
            "source_artifact": str(file) if file else payload.get("source_artifact"),
            "url": req.get("url") or payload.get("url"),
            "method": (req.get("method") or payload.get("method") or "GET"),
            "headers": req.get("headers") or payload.get("headers") or {},
            "request_headers": req.get("headers") or payload.get("request_headers") or {},
            "body": req.get("body"),
            "status": res.get("status") or payload.get("status"),
            "response_headers": res.get("headers") or {},
            "response_body": res.get("body") if "body" in res else payload.get("response_body"),
            "role": role,
            "capture_role": role,
            "capture_context": dict(payload.get("capture_context") or {}),
            "session_id": payload.get("session_id") or payload.get("auth_context_id"),
            "profile_id": payload.get("profile_id") or f"profile_{role}",
            "captured_at": payload.get("captured_at") or payload.get("saved_at"),
        }
    else:
        return None
    if not (out.get("url") or out.get("endpoint") or out.get("request_url")):
        return None
    role = _normalize_role(out.get("role") or out.get("capture_role"))
    out["role"] = role
    out["capture_role"] = role
    out.setdefault("profile_id", f"profile_{role}")
    return out


def _normalize_role(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    if text in {"attacker", "victim", "anonymous", "bad_auth"}:
        return text
    if "attacker" in text:
        return "attacker"
    if "victim" in text:
        return "victim"
    return "unknown"


def _status_counts(decisions: list[VerificationDecision]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for decision in decisions:
        counts[decision.status.value] = counts.get(decision.status.value, 0) + 1
    return counts


def _float_env(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except Exception:
        return default


def _int_env(name: str, default: int) -> int:
    try:
        return max(0, int(os.getenv(name, str(default))))
    except Exception:
        return default


def _decision_only_mode(mode: str | None) -> bool:
    normalized = str(mode or "").strip().lower().replace("-", "_")
    return normalized in {"final_decision", "final_decision_only", "decision_only", "confirm_only", "confirmed_only"}


def run_unified_pipeline(
    *,
    mode: str = "full",
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    evidence_dir: str | Path = "data/evidence",
    decisions_path: str | Path | None = None,
    seed_data_dir: str | Path = "seed_data",
    target_url: str | None = None,
) -> PipelineRunResult:
    context = RunContext.build(
        mode=mode,
        input_dir=input_dir,
        reports_dir=reports_dir,
        evidence_dir=evidence_dir,
        decisions_path=decisions_path,
        seed_data_dir=seed_data_dir,
        target_url=target_url,
    )
    return UnifiedPipeline(context).run()
