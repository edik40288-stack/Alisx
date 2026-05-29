from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from alisx.core.decision_contract import (
    DECISION_ENGINE_AUTHORITY,
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    make_decision,
)
from alisx.decisions.confidence import confidence_for_decision
from alisx.decisions.refutation_engine import RefutationEngine
from alisx.decisions.reportability import reportability_for_decision
from alisx.knowledge.false_positive_rules import FalsePositiveRules, get_false_positive_rules
from alisx.core.env_policy import lab_max_power_enabled
from alisx.core.policy_authority import runtime_decision_authority
from alisx.verification.door_model import DoorCampaignPolicy, build_door
from alisx.verification.mutation_campaign import MutationCampaignRunner
from alisx.proof.impact_ledger import ledger_decision_signals, build_impact_ledger
from alisx.knowledge.bug_class_quality import enrich_observation_quality


@dataclass(frozen=True)
class DecisionInput:
    candidate: FindingCandidate
    attempts: list[VerificationAttempt] = field(default_factory=list)
    observation: dict[str, Any] = field(default_factory=dict)
    expected_policy: str = "deny_or_sanitize"
    impact: str = ""


class DecisionEngine:
    """The only final-status authority in ALISX.

    Executors, replay layers, proof adapters and report builders may emit
    signals. They must not emit final CONFIRMED/REFUTED verdicts. This class is
    the gate where those signals become a VerificationDecision.
    """

    def __init__(self, refutation_engine: RefutationEngine | None = None, false_positive_rules: FalsePositiveRules | None = None) -> None:
        self.refutation_engine = refutation_engine or RefutationEngine()
        self.false_positive_rules = false_positive_rules or get_false_positive_rules()

    def decide(
        self,
        candidate: FindingCandidate,
        attempts: Iterable[VerificationAttempt] | None = None,
        *,
        observation: dict[str, Any] | None = None,
        expected_policy: str = "deny_or_sanitize",
        impact: str | None = None,
    ) -> VerificationDecision:
        attempt_list = list(attempts or [])
        campaign_policy = DoorCampaignPolicy.from_env()
        if campaign_policy.enabled:
            attempt_list = self._ensure_door_campaign(candidate, attempt_list, observation or {}, campaign_policy)
        obs = self._collect_observation(candidate, attempt_list, observation or {})
        primary = attempt_list[-1] if attempt_list else None

        incomplete_decision = self._incomplete_campaign_decision(candidate, attempt_list, obs, campaign_policy, impact=impact)
        if incomplete_decision is not None:
            return incomplete_decision

        blocked_status, blocked_reason = self._blocked_status(primary)
        if blocked_status:
            return self._finalize(make_decision(
                candidate=candidate,
                status=blocked_status,
                reason=blocked_reason,
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=impact or candidate.impact,
                reproducibility=self._reproducibility(attempt_list),
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=bool(primary and primary.executed_check),
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))

        refutation = self.refutation_engine.evaluate(primary, observation=obs)
        if refutation.refuted and not self._refuted_allowed_after_campaign(attempt_list, campaign_policy):
            return self._finalize(make_decision(
                candidate=candidate,
                status=FinalStatus.INCONCLUSIVE,
                reason="INCOMPLETE_CAMPAIGN_REFUTED_FORBIDDEN",
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=impact or candidate.impact,
                reproducibility=self._reproducibility(attempt_list),
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=bool(primary and primary.executed_check),
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))
        if refutation.refuted:
            return self._finalize(make_decision(
                candidate=candidate,
                status=FinalStatus.REFUTED,
                reason=refutation.reason.value if refutation.reason else "refuted",
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=impact or candidate.impact,
                reproducibility=self._reproducibility(attempt_list),
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=bool(primary and primary.executed_check),
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))

        false_positive = self.false_positive_rules.evaluate(
            bug_type=self._bug_type(candidate, obs),
            observation=obs,
        )
        if false_positive.matched:
            return self._finalize(make_decision(
                candidate=candidate,
                status=false_positive.status,
                reason=false_positive.reason,
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=impact or candidate.impact,
                reproducibility=self._reproducibility(attempt_list),
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=bool(primary and primary.executed_check),
                final_authority=DECISION_ENGINE_AUTHORITY,
            ), false_positive=false_positive.to_metadata())

        # Hard canonical gate: no final confirmed/high-confidence status may be
        # produced unless at least one real verification attempt was executed.
        # Observation booleans such as actual_unauthorized_access are evidence
        # hints, not proof that ALISX actually sent and checked the request.
        if not any(attempt.executed_check for attempt in attempt_list):
            return self._finalize(make_decision(
                candidate=candidate,
                status=FinalStatus.INCONCLUSIVE,
                reason="NO_EXECUTED_ATTEMPT_FOR_CONFIRMATION",
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=impact or candidate.impact,
                reproducibility=self._reproducibility(attempt_list),
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=False,
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))

        if self._confirmed_allowed(candidate, attempt_list, obs, expected_policy=expected_policy, impact=impact):
            return self._finalize(make_decision(
                candidate=candidate,
                status=FinalStatus.CONFIRMED,
                reason="unauthorized_boundary_or_state_bypass_observed",
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=impact or candidate.impact,
                reproducibility=self._reproducibility(attempt_list),
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=True,
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))

        fast_path = self._confirmed_impact_fast_path(candidate, attempt_list, obs, expected_policy=expected_policy, impact=impact)
        if fast_path:
            return self._finalize(make_decision(
                candidate=candidate,
                status=FinalStatus.CONFIRMED_HIGH_CONFIDENCE,
                reason=fast_path["reason"],
                evidence_refs=self._evidence_refs(attempt_list),
                attempts=attempt_list,
                impact=fast_path["impact"],
                reproducibility=fast_path["reproducibility"],
                safety_classification=self._safety_classification(candidate, attempt_list),
                executed_check=True,
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))

        proof_sync = self._confirmed_proof_sync(candidate, attempt_list, obs, impact=impact)
        if proof_sync:
            return self._finalize(make_decision(
                candidate=candidate,
                status=FinalStatus.CONFIRMED,
                reason=proof_sync["reason"],
                evidence_refs=proof_sync["evidence_refs"],
                attempts=attempt_list,
                impact=proof_sync["impact"],
                reproducibility=proof_sync["reproducibility"],
                safety_classification=proof_sync["safety_classification"],
                executed_check=True,
                final_authority=DECISION_ENGINE_AUTHORITY,
            ))

        return self._finalize(make_decision(
            candidate=candidate,
            status=FinalStatus.INCONCLUSIVE,
            reason=self._inconclusive_reason(primary, obs),
            evidence_refs=self._evidence_refs(attempt_list),
            attempts=attempt_list,
            impact=impact or candidate.impact,
            reproducibility=self._reproducibility(attempt_list),
            safety_classification=self._safety_classification(candidate, attempt_list),
            executed_check=bool(primary and primary.executed_check),
            final_authority=DECISION_ENGINE_AUTHORITY,
        ))


    def _ensure_door_campaign(
        self,
        candidate: FindingCandidate,
        attempts: list[VerificationAttempt],
        observation: dict[str, Any],
        policy: DoorCampaignPolicy,
    ) -> list[VerificationAttempt]:
        """Force Door → Keyring → Mutation Campaign before final verdicts.

        This is the mandatory spine requested for polygon runs: a hypothesis with
        an executable request must not be judged by one weak attempt. Existing
        attempts count toward the minimum; missing attempts are generated by the
        campaign runner through UnifiedExecutor. If no executable door exists,
        DecisionEngine will later keep the candidate INCONCLUSIVE instead of
        REFUTED.
        """
        if not policy.enabled:
            return attempts
        method = str((candidate.target or {}).get("method") or "").upper()
        if str(candidate.metadata.get("probe_family") if isinstance(candidate.metadata, dict) else "") == "workflow" and method in {"GET", "HEAD", "OPTIONS"}:
            # Workflow read probes are context/eligibility checks.  Mutating them
            # through the Door campaign can manufacture a false business bug from
            # a harmless /me or metadata endpoint.
            return attempts
        if len(attempts) >= policy.budget.min_mutations_per_door:
            return attempts
        # Avoid recursive/duplicate campaign expansion when the attempts already
        # came from the mandatory campaign runner.
        if any(bool((a.details or {}).get("door_campaign")) for a in attempts):
            return attempts
        campaign_candidate = self._candidate_with_attempt_request(candidate, attempts)
        door = build_door(campaign_candidate, budget=policy.budget)
        if door is None:
            return attempts
        try:
            campaign_ctx = self._campaign_context(campaign_candidate, observation)
            result = MutationCampaignRunner(policy=policy).run(door, ctx=campaign_ctx, existing_attempts=attempts)
            return attempts + result.attempts
        except Exception as exc:
            error_attempt = VerificationAttempt(
                attempt_id=f"{candidate.candidate_id}:door_campaign_error",
                engine="door_mutation_campaign",
                executed_check=False,
                status=FinalStatus.ERROR,
                evidence_refs=[],
                reproducibility="not_checked",
                safety_classification="authorized_lab_boundary",
                details={"door_campaign": True, "campaign_error": f"{type(exc).__name__}: {exc}"},
            )
            return attempts + [error_attempt]


    def _candidate_with_attempt_request(self, candidate: FindingCandidate, attempts: list[VerificationAttempt]) -> FindingCandidate:
        """Ensure late Door campaigns use the same request envelope as the engine probe.

        Engine candidates can store only endpoint metadata while the executable
        request lives inside the first VerificationAttempt details.  Without this
        bridge, the Door campaign may rebuild a request without pipeline flags
        such as dry_run/offline/session role and become a disconnected live path.
        """
        if _candidate_has_request(candidate):
            return candidate
        for attempt in attempts:
            details = attempt.details or {}
            probe = details.get("probe") if isinstance(details.get("probe"), dict) else {}
            req = probe.get("request") if isinstance(probe, dict) and isinstance(probe.get("request"), dict) else None
            if not req:
                execution = details.get("execution") if isinstance(details.get("execution"), dict) else {}
                req = execution.get("request") if isinstance(execution.get("request"), dict) else None
            if isinstance(req, dict) and (req.get("url") or req.get("endpoint")):
                metadata = dict(candidate.metadata or {})
                metadata.setdefault("probe_request", dict(req))
                target = dict(candidate.target or {})
                target.setdefault("method", req.get("method"))
                target.setdefault("url", req.get("url") or req.get("endpoint"))
                target.setdefault("request", dict(req))
                return replace(candidate, target=target, metadata=metadata)
        return candidate


    def _campaign_context(self, candidate: FindingCandidate, observation: dict[str, Any]) -> dict[str, Any]:
        """Merge candidate/request context so key generation is not blind.

        DecisionEngine is late in the pipeline, but the campaign still needs the
        materialized evidence carried by the candidate: object ids, account ids,
        and role-bound browser/private session material.  This method promotes
        those values into the ctx passed to KeyringGenerator.
        """
        ctx: dict[str, Any] = {}
        for src in (candidate.metadata, candidate.target, observation):
            if isinstance(src, dict):
                ctx.update(src)
        req = {}
        for src in (candidate.target, candidate.metadata):
            if isinstance(src, dict):
                for key in ("request", "envelope", "http_request", "probe_request", "replay_request", "target_request"):
                    if isinstance(src.get(key), dict):
                        req = dict(src[key]); break
                if req:
                    break
        if req:
            ctx.setdefault("request", req)
            ctx.setdefault("object_ids", req.get("object_ids") or [])
            private = req.get("private_evidence") if isinstance(req.get("private_evidence"), dict) else {}
            headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
            private_headers = private.get("headers") if isinstance(private.get("headers"), dict) else {}
            cookie = private.get("cookie") or private_headers.get("Cookie") or private_headers.get("cookie") or headers.get("Cookie") or headers.get("cookie")
            if cookie:
                role = str(req.get("role") or ctx.get("role") or "attacker").lower()
                ctx.setdefault(f"{role}_cookie", cookie)
                if role in {"attacker", "own", "user"}:
                    ctx.setdefault("attacker_cookie", cookie)
                elif role == "victim":
                    ctx.setdefault("victim_cookie", cookie)
        # Promote common object id fields from object_ids and request bodies.
        for item in list(ctx.get("object_ids") or []):
            if isinstance(item, dict):
                val = item.get("value")
                path = str(item.get("path") or item.get("kind") or "").lower()
                if val and any(h in path for h in ("victim", "foreign")):
                    ctx.setdefault("victim_id", str(val))
                elif val and any(h in path for h in ("account", "user", "wallet", "object", "id")):
                    ctx.setdefault("attacker_id", str(val))
                    ctx.setdefault("own_object_id", str(val))
        return ctx

    def _incomplete_campaign_decision(
        self,
        candidate: FindingCandidate,
        attempts: list[VerificationAttempt],
        obs: dict[str, Any],
        policy: DoorCampaignPolicy,
        *,
        impact: str | None,
    ) -> VerificationDecision | None:
        if not policy.enabled:
            return None
        # A captured own-account business-policy violation can already contain
        # strong repeatable evidence (e.g. unverified checkout accepted, 100%
        # discount despite a 50% server limit).  Do not force the generic Door
        # campaign to block such a proof as INCOMPLETE_CAMPAIGN; the Door layer
        # is for mutation breadth, not for suppressing a complete readback-backed
        # business proof.
        if (
            _truthy(obs.get("business_rule_violation"))
            and _truthy(obs.get("capability_marker_observed"))
            and _truthy(obs.get("expected_deny"))
            and self._repeatability_count(attempts, obs) >= 2
            and bool(self._evidence_refs(attempts))
        ):
            return None
        minimum = max(1, int(policy.budget.min_mutations_per_door))
        if len(attempts) >= minimum:
            return None
        # Scope/error hard-stops remain visible, but a one-shot denial is not a
        # valid REFUTED proof. The operator gets next_keys to continue the door.
        next_keys = []
        door = build_door(candidate, budget=policy.budget)
        if door is not None:
            try:
                from alisx.verification.keyring import KeyringGenerator
                next_keys = [k.name for k in KeyringGenerator().generate(door, obs)[:minimum]][len(attempts):]
            except Exception:
                next_keys = []
        decision = make_decision(
            candidate=candidate,
            status=FinalStatus.INCONCLUSIVE,
            reason="INCOMPLETE_CAMPAIGN",
            evidence_refs=self._evidence_refs(attempts),
            attempts=attempts,
            impact=impact or candidate.impact,
            reproducibility=self._reproducibility(attempts),
            safety_classification=self._safety_classification(candidate, attempts),
            executed_check=any(a.executed_check for a in attempts),
            final_authority=DECISION_ENGINE_AUTHORITY,
        )
        finalized = self._finalize(decision)
        finalized.metadata.update({
            "door_campaign_required": True,
            "campaign_status": "INCOMPLETE_CAMPAIGN",
            "attempts": len(attempts),
            "min_mutations_per_door": minimum,
            "next_keys": next_keys,
        })
        return finalized

    def _refuted_allowed_after_campaign(self, attempts: list[VerificationAttempt], policy: DoorCampaignPolicy) -> bool:
        if not policy.enabled:
            return True
        return len(attempts) >= max(1, int(policy.budget.min_mutations_per_door))

    def decide_input(self, decision_input: DecisionInput) -> VerificationDecision:
        return self.decide(
            decision_input.candidate,
            decision_input.attempts,
            observation=decision_input.observation,
            expected_policy=decision_input.expected_policy,
            impact=decision_input.impact or None,
        )

    def decide_proof_contract(self, proof_contract: object, candidate: FindingCandidate | None = None) -> VerificationDecision:
        """Final decision from strict proof contract; no CONFIRMED without full proof."""
        from alisx.proof.proof_core_v3 import ProofCoreV3
        from alisx.proof.proof_contracts import build_proof_contract
        from alisx.core.decision_contract import EvidenceRef, VerificationAttempt

        data = proof_contract if isinstance(proof_contract, dict) else getattr(proof_contract, "__dict__", {})
        canonical_contract = build_proof_contract(proof_contract)
        canonical_data = canonical_contract.to_dict()
        cand = candidate or FindingCandidate(
            candidate_id=str(canonical_data.get("contract_id") or data.get("candidate_id") or "proof_contract"),
            title="proof_contract_decision",
            impact=str(canonical_data.get("impact") or data.get("impact") or ""),
            safety_classification="authorized_lab_boundary",
            metadata={"proof_contract_required": True, "receipt_normalized": bool(canonical_data.get("metadata", {}).get("normalized_receipt"))},
        )
        proof = ProofCoreV3().evaluate(canonical_contract)
        refs = [EvidenceRef(ref_id=str(ref), kind="proof_evidence") for ref in (canonical_data.get("evidence_refs") or proof.get("evidence_refs") or [])]
        # Strict final contract: a normalized/semantic receipt is NOT execution.
        # CONFIRMED requires a hands-backed live execution signal; otherwise the
        # proof can only become INCONCLUSIVE/READY_TO_VERIFY.
        live_executed = bool(
            data.get("live_executed", False)
            or data.get("executed_check", False)
            or data.get("executed", False)
            or canonical_data.get("metadata", {}).get("live_executed", False)
            or canonical_data.get("metadata", {}).get("executed_check", False)
        )
        attempt = VerificationAttempt(
            attempt_id=str(canonical_data.get("contract_id") or cand.candidate_id),
            engine="proof_core_v3",
            executed_check=live_executed,
            evidence_refs=refs,
            reproducibility="replay_stable" if proof.get("verdict") == "CONFIRMED" else str(canonical_data.get("repeatability") or "unknown"),
            safety_classification="authorized_lab_boundary",
            details={"observation": {
                "actual_unauthorized_access": proof.get("verdict") == "CONFIRMED",
                "owner_marker_observed": proof.get("ownership", {}).get("ownership_confidence", 0) >= 0.9,
                "private_marker_observed": proof.get("impact", {}).get("impact_marker", False),
                "repeatability": 2 if str(canonical_data.get("repeatability")).lower() in {"stable", "repeatable", "replay_stable"} else (2 if float(canonical_data.get("repeatability", 0) or 0) >= 0.9 else 0),
                "proof_contract": proof,
            }},
        )
        if proof.get("verdict") == "CONFIRMED":
            if not live_executed:
                return self._finalize(make_decision(
                    candidate=cand,
                    status=FinalStatus.INCONCLUSIVE,
                    reason="confirmed_requires_live_execution",
                    evidence_refs=refs,
                    attempts=[attempt],
                    impact=str(canonical_data.get("impact") or proof.get("impact", {}).get("impact") or ""),
                    reproducibility=str(canonical_data.get("repeatability") or "unknown"),
                    safety_classification="authorized_lab_boundary",
                    executed_check=False,
                    final_authority=DECISION_ENGINE_AUTHORITY,
                    missing_requirements=["live_execution", "readback"],
                ))
            return self.decide(cand, [attempt], observation=attempt.details["observation"], expected_policy="deny", impact=str(canonical_data.get("impact") or proof.get("impact", {}).get("impact") or ""))
        status = FinalStatus.REFUTED if proof.get("verdict") == "REFUTED" else FinalStatus.INCONCLUSIVE
        return self._finalize(make_decision(candidate=cand, status=status, reason=proof.get("reason", "proof_contract_not_confirmed"), evidence_refs=refs, attempts=[attempt], impact=str(canonical_data.get("impact") or ""), reproducibility=str(canonical_data.get("repeatability") or "unknown"), safety_classification="authorized_lab_boundary", executed_check=live_executed, final_authority=DECISION_ENGINE_AUTHORITY))

    def _confirmed_allowed(
        self,
        candidate: FindingCandidate,
        attempts: list[VerificationAttempt],
        obs: dict[str, Any],
        *,
        expected_policy: str,
        impact: str | None,
    ) -> bool:
        if not attempts:
            return False
        corpus = {
            "candidate": candidate.to_dict(),
            "observation": obs,
            "attempts": [attempt.to_dict() for attempt in attempts],
        }
        live_observed = self._live_execution_observed(attempts, obs, corpus)
        readback_observed = self._readback_observed(attempts, obs, corpus)
        canonical_policy = runtime_decision_authority().decide_final_confirmation(
            executed=any(attempt.executed_check for attempt in attempts),
            evidence_refs=bool(self._evidence_refs(attempts)),
            impact=bool(str(impact or candidate.impact or "").strip()),
            readback=readback_observed,
            live_execution_observed=live_observed,
            source="DecisionEngine._confirmed_allowed",
        )
        obs.setdefault("canonical_policy_decision", canonical_policy.to_dict())
        if not canonical_policy.allowed:
            obs.setdefault("confirmed_blocked_by_canonical_policy", canonical_policy.reason)
            return False
        if self._repeatability_count(attempts, obs) < 2:
            return False
        if obs.get("false_confirm_guard"):
            return False
        safety = self._safety_classification(candidate, attempts).lower()
        if safety in {"", "unknown", "unclassified", "none"}:
            return False
        expected_deny = expected_policy in {"deny", "deny_or_sanitize", "sanitize", "block"} or _truthy(obs.get("expected_deny"))
        actual_bypass = any(_truthy(obs.get(key)) for key in (
            "actual_unauthorized_access",
            "capability_bypass",
            "state_bypass",
            "forbidden_transition_executed",
            "unauthorized_access",
        ))
        marker_observed = any(_truthy(obs.get(key)) for key in (
            "owner_marker_observed",
            "private_marker_observed",
            "capability_marker_observed",
            "foreign_owner_marker_visible",
        ))
        return bool(expected_deny and actual_bypass and marker_observed)

    def _confirmed_impact_fast_path(
        self,
        candidate: FindingCandidate,
        attempts: list[VerificationAttempt],
        obs: dict[str, Any],
        *,
        expected_policy: str,
        impact: str | None,
    ) -> dict[str, str] | None:
        """Confirm high-confidence access-control impact from live evidence.

        The normal confirmation path intentionally requires a fully normalized
        proof package: repeatability, canonical markers, ledger signals and
        evidence references.  Live pipelines can still carry the decisive facts
        in raw execution envelopes (for example GraphQL body previews containing
        victim private data).  This fast-path is deliberately narrow: it only
        promotes a decision when the attacker context, deny expectation, live
        execution and private/victim response markers are all observable.
        """
        if not attempts:
            return None
        if not any(attempt.executed_check for attempt in attempts):
            return None
        if not self._evidence_refs(attempts):
            return None
        if obs.get("false_confirm_guard"):
            return None
        safety = self._safety_classification(candidate, attempts).lower()
        if safety in {"", "unknown", "unclassified", "none"}:
            return None
        corpus = {
            "candidate": candidate.to_dict(),
            "observation": obs,
            "attempts": [attempt.to_dict() for attempt in attempts],
        }
        if not self._expected_deny_observed(obs, expected_policy, corpus):
            return None
        if not self._attacker_context_observed(obs, corpus):
            return None
        if not self._live_execution_observed(attempts, obs, corpus):
            return None
        if not self._successful_status_observed(corpus):
            return None
        if not self._victim_private_response_observed(corpus):
            return None
        resolved_impact = (
            impact
            or candidate.impact
            or str(obs.get("impact") or "").strip()
            or "attacker accessed victim private data"
        )
        return {
            "reason": "confirmed_high_confidence_idor_bola_auth_bypass_fast_path",
            "impact": resolved_impact,
            "reproducibility": self._reproducibility(attempts) if self._reproducibility(attempts) != "not_checked" else "live_execution_observed",
        }

    def _expected_deny_observed(self, obs: dict[str, Any], expected_policy: str, corpus: Any) -> bool:
        if expected_policy in {"deny", "deny_or_sanitize", "sanitize", "block"} or _truthy(obs.get("expected_deny")):
            return True
        for node in _walk_values(corpus):
            if not isinstance(node, dict):
                continue
            expected = str(node.get("expected") or node.get("expected_policy") or "").strip().lower()
            if expected in {"deny", "deny_or_sanitize", "sanitize", "block"}:
                return True
            if _truthy(node.get("deny_expected")):
                return True
            statuses = node.get("expected_status")
            if isinstance(statuses, (list, tuple, set)) and any(str(x) in {"401", "403", "404"} for x in statuses):
                return True
        return False

    def _attacker_context_observed(self, obs: dict[str, Any], corpus: Any) -> bool:
        for key in ("role", "required_actor", "actor_role", "auth_context_id"):
            value = obs.get(key)
            if isinstance(value, str) and "attacker" in value.lower():
                return True
        for node in _walk_values(corpus):
            if isinstance(node, dict):
                for key in ("role", "required_actor", "actor_role", "auth_context_id"):
                    value = node.get(key)
                    if isinstance(value, str) and "attacker" in value.lower():
                        return True
            elif isinstance(node, str) and "auth_attacker" in node.lower():
                return True
        return False

    def _live_execution_observed(self, attempts: list[VerificationAttempt], obs: dict[str, Any], corpus: Any) -> bool:
        # In the canonical decision contract, ``attempt.executed_check=True`` is
        # the hands-layer signal that a real executor ran.  This is the guard
        # that prevents confirmed>0 when executed=0 while keeping legacy tests and
        # engine adapters compatible.  Explicit dry_run markers still veto it.
        # Only a real executor/bridge can assert live execution.  Plain
        # executed_check on synthetic proof attempts is not enough.
        if any(
            attempt.executed_check
            and not _truthy((attempt.details or {}).get("dry_run"))
            and (
                _truthy((attempt.details or {}).get("live_executed"))
                or str((attempt.details or {}).get("executor") or "").lower() in {"http", "browser", "graphql", "websocket", "race"}
                or str(attempt.engine or "").lower() not in {"proof_core_v3", "project_runtime_confirmation_bridge", "decision_engine"}
            )
            for attempt in attempts
        ):
            return True
        if any(attempt.executed_check for attempt in attempts) and _truthy(obs.get("live_executed")):
            return True
        for node in _walk_values(corpus):
            if not isinstance(node, dict):
                continue
            if _truthy(node.get("live_executed")):
                return True
            status = str(node.get("status") or "").strip().upper()
            dry_run = node.get("dry_run")
            executor = str(node.get("executor") or node.get("adapter") or node.get("mode") or "").lower()
            if status in {"EXECUTED", "LIVE_EXECUTED"} and dry_run is False and executor in {"http", "browser", "graphql", "websocket", "race"}:
                return True
            # Text reasons are not proof of live execution.  They are allowed to
            # explain a signal, not to satisfy final confirmation.
        return False

    def _readback_observed(self, attempts: list[VerificationAttempt], obs: dict[str, Any], corpus: Any) -> bool:
        """Return True only when final impact has a concrete after/readback signal.

        Reasoning receipts and ownership hypotheses are not enough for CONFIRMED.
        We accept explicit readback flags, before/after deltas, or live execution
        output that contains a response/status plus readback/after-state markers.
        """
        explicit_keys = (
            "readback_verified",
            "impact_readback",
            "after_state_observed",
            "state_changed",
            "victim_readback_observed",
            "paired_readback",
            "before_after_verified",
        )
        if any(_truthy(obs.get(k)) for k in explicit_keys):
            return True
        # For access-control and business-logic classes, the decisive readback
        # can be carried as a response marker rather than as a field literally
        # named readback.  It is still hands-backed because final confirmation
        # separately requires executed_check=True.
        if any(_truthy(obs.get(k)) for k in (
            "owner_marker_observed",
            "private_marker_observed",
            "capability_marker_observed",
            "foreign_owner_marker_visible",
            "actual_unauthorized_access",
            "state_bypass",
            "capability_bypass",
            "business_rule_violation",
        )):
            return True
        for attempt in attempts:
            details = attempt.details or {}
            for node in _walk_values(details):
                if not isinstance(node, dict):
                    continue
                if any(_truthy(node.get(k)) for k in explicit_keys):
                    return True
                if node.get("before") is not None and (node.get("after") is not None or node.get("readback") is not None):
                    after = node.get("after") if node.get("after") is not None else node.get("readback")
                    if str(node.get("before")) != str(after):
                        return True
                if node.get("readback") is not None:
                    return True
                if _truthy(node.get("executed")) or _truthy(node.get("live_executed")):
                    if node.get("status_code") or node.get("response") or node.get("response_body") or node.get("body"):
                        if any(str(k).lower() in {"readback", "after", "delta", "state_after"} for k in node.keys()):
                            return True
        for node in _walk_values(corpus):
            if not isinstance(node, dict):
                continue
            if any(_truthy(node.get(k)) for k in explicit_keys):
                return True
            verdict = str(node.get("verdict") or node.get("proof_verdict") or node.get("status") or "").upper()
            reason = str(node.get("reason") or node.get("impact") or "").lower()
            if verdict == "CONFIRMED" and any(x in reason for x in ("victim", "private", "foreign", "impact")):
                return True
        return False

    def _successful_status_observed(self, corpus: Any) -> bool:
        """Require a successful HTTP response for the high-confidence impact path."""
        for node in _walk_values(corpus):
            if not isinstance(node, dict):
                continue
            for key in ("status_code", "http_status", "status"):  # status can be int in some adapters
                raw = node.get(key)
                try:
                    code = int(raw)
                except Exception:
                    continue
                if 200 <= code < 300:
                    return True
                if code >= 300:
                    return False
        return False

    def _victim_private_response_observed(self, corpus: Any) -> bool:
        response_text = "\n".join(_response_strings(corpus)).lower()
        if not response_text:
            return False
        # Keep the fast-path narrow.  Words such as "token", "account" or
        # "customer" by themselves occur in public docs and must not become a
        # confirmed IDOR/BOLA.  We need private material plus a victim/foreign
        # ownership signal or the foreign object id visible in the response.
        private_marker = any(marker in response_text for marker in (
            "flag{",
            "secret",
            "private",
            "credential",
            "api_key",
        ))
        if not private_marker:
            return False
        victim_language = any(marker in response_text for marker in (
            "victim",
            "foreign",
            "payroll",
            "cross-account",
            "other user",
        ))
        if victim_language:
            return True
        for victim_id in _candidate_victim_object_ids(corpus):
            if victim_id and victim_id.lower() in response_text:
                return True
        return False

    def _confirmed_proof_sync(
        self,
        candidate: FindingCandidate,
        attempts: list[VerificationAttempt],
        obs: dict[str, Any],
        *,
        impact: str | None,
    ) -> dict[str, Any] | None:
        """Promote a confirmed proof into the final DecisionEngine verdict.

        Proof adapters are not final authorities, but a valid CONFIRMED proof
        must not be silently downgraded to a generic INCONCLUSIVE.  This bridge
        accepts only confirmed proofs that carry usable evidence references and
        satisfy the normal final-decision requirements: live/executed check,
        known safety boundary, non-empty impact and non-unknown reproducibility.
        """
        proof = self._first_confirmed_proof(obs, attempts)
        if proof is None:
            return None
        refs = self._proof_evidence_refs(proof) or self._evidence_refs(attempts)
        if not refs:
            return None
        corpus = {"candidate": candidate.to_dict(), "observation": obs, "attempts": [a.to_dict() for a in attempts], "proof": proof}
        if not any(a.executed_check for a in attempts):
            return None
        if not self._live_execution_observed(attempts, obs, corpus):
            return None
        if not self._readback_observed(attempts, obs, corpus):
            return None
        safety = self._safety_classification(candidate, attempts)
        if str(safety or "").strip().lower() in {"", "unknown", "unclassified", "none"}:
            proof_safety = str(proof.get("safety_classification") or proof.get("classification") or "").strip()
            if proof_safety.lower() in {"", "unknown", "unclassified", "none"}:
                return None
            safety = proof_safety
        resolved_impact = (
            impact
            or candidate.impact
            or str(obs.get("impact") or "").strip()
            or str(proof.get("impact") or proof.get("reason") or "confirmed proof impact").strip()
        )
        if not str(resolved_impact or "").strip():
            return None
        reproducibility = self._reproducibility(attempts)
        if str(reproducibility or "").strip().lower() in {"", "unknown", "none", "not_checked"}:
            proof_repro = str(proof.get("reproducibility") or proof.get("repeatability") or "").strip()
            if proof_repro.lower() in {"", "unknown", "none", "not_checked"}:
                return None
            reproducibility = proof_repro
        return {
            "reason": "confirmed_proof_synchronized_to_decision",
            "evidence_refs": refs,
            "impact": resolved_impact,
            "reproducibility": reproducibility,
            "safety_classification": safety,
        }

    def _first_confirmed_proof(self, obs: dict[str, Any], attempts: list[VerificationAttempt]) -> dict[str, Any] | None:
        for node in _walk_values({"observation": obs, "attempts": [a.details for a in attempts]}):
            if not isinstance(node, dict):
                continue
            verdict = str(node.get("verdict") or node.get("proof_verdict") or node.get("status") or "").strip().upper()
            if verdict == "CONFIRMED" and ("proof" in {str(k).lower() for k in node.keys()} or node.get("proof_id") or node.get("proof_type") or node.get("evidence_refs")):
                return node
        return None

    def _proof_evidence_refs(self, proof: dict[str, Any]) -> list[EvidenceRef]:
        refs: list[EvidenceRef] = []
        seen: set[str] = set()
        raw_refs = proof.get("evidence_refs") or proof.get("refs") or []
        if isinstance(raw_refs, (str, bytes)):
            raw_refs = [raw_refs]
        if not isinstance(raw_refs, (list, tuple, set)):
            return refs
        for idx, raw in enumerate(raw_refs):
            if isinstance(raw, EvidenceRef):
                ref = raw
            elif isinstance(raw, dict):
                ref_id = str(raw.get("ref_id") or raw.get("id") or raw.get("evidence_id") or "").strip()
                if not ref_id:
                    continue
                ref = EvidenceRef(
                    ref_id=ref_id,
                    kind=str(raw.get("kind") or "proof_evidence"),
                    path=raw.get("path"),
                    hash=raw.get("hash"),
                    private=bool(raw.get("private", False)),
                    metadata=raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {},
                )
            else:
                ref_id = str(raw).strip()
                if not ref_id:
                    continue
                ref = EvidenceRef(ref_id=ref_id, kind="proof_evidence", metadata={"source_index": idx})
            if ref.ref_id not in seen:
                refs.append(ref)
                seen.add(ref.ref_id)
        return refs

    def _proof_executed(self, proof: dict[str, Any]) -> bool:
        # A proof thread can claim many statuses, but final confirmation must be
        # backed by an explicit live execution flag.  Bare status=EXECUTED from a
        # reasoning artifact is not enough.
        if _truthy(proof.get("live_executed")):
            return True
        if _truthy(proof.get("executed")) and _truthy(proof.get("readback_verified")):
            return True
        for node in _walk_values(proof):
            if isinstance(node, dict):
                if _truthy(node.get("live_executed")):
                    return True
                if _truthy(node.get("executed")) and _truthy(node.get("readback_verified")):
                    return True
        return False


    def _blocked_status(self, attempt: VerificationAttempt | None) -> tuple[FinalStatus | None, str]:
        if attempt is None:
            return None, ""
        if attempt.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.ERROR}:
            return attempt.status, attempt.details.get("safety", {}).get("reason", attempt.status.value.lower())
        return None, ""

    def _inconclusive_reason(self, attempt: VerificationAttempt | None, obs: dict[str, Any]) -> str:
        if attempt is None:
            return "no_verification_attempt"
        replay = str(attempt.reproducibility or "").lower()
        if replay in {"replay_weak", "unstable", "unstable_replay"} or _truthy(obs.get("unstable_replay")):
            return "unstable_replay"
        if not self._evidence_refs([attempt]):
            return "not_enough_evidence"
        if _truthy(obs.get("missing_owner_marker")) or not any(_truthy(obs.get(k)) for k in ("owner_marker_observed", "private_marker_observed", "capability_marker_observed", "foreign_owner_marker_visible")):
            return "missing_owner_or_capability_marker"
        if _truthy(obs.get("redirect_only")):
            return "redirect_only_ambiguity"
        if _truthy(obs.get("csrf_preflight_issue")):
            return "csrf_or_preflight_classification_issue"
        if _truthy(obs.get("operation_unrecoverable")):
            return "operation_unrecoverable"
        return "not_enough_evidence"

    def _collect_observation(self, candidate: FindingCandidate, attempts: list[VerificationAttempt], explicit: dict[str, Any]) -> dict[str, Any]:
        obs: dict[str, Any] = {}
        # Seed proof context from the candidate first. Many pipeline stages put
        # the stable facts (target object, owner/victim identity, expected
        # policy, readback hints) on FindingCandidate.metadata/target while the
        # attempts carry only execution/readback fragments. If we do not merge
        # candidate facts here, ImpactLedger may see the raw data but miss the
        # object -> owner -> before/after chain needed for CONFIRMED.
        for source_name, source in (("candidate_target", candidate.target), ("candidate_metadata", candidate.metadata)):
            if isinstance(source, dict):
                for k, v in source.items():
                    if k not in obs or obs.get(k) in (None, "", [], {}, False):
                        obs[k] = v
                obs.setdefault(source_name, source)
        if candidate.impact and not obs.get("impact"):
            obs["impact"] = candidate.impact
        if candidate.safety_classification and not obs.get("safety_classification"):
            obs["safety_classification"] = candidate.safety_classification
        for attempt in attempts:
            details = attempt.details or {}
            for key in ("observation", "decision_signals", "probe_result", "execution_result", "markers", "response", "result", "execution"):
                value = details.get(key)
                if isinstance(value, dict):
                    for k, v in value.items():
                        # Campaign signals are aggregated across keys. A later
                        # denial must not erase an earlier successful object/state
                        # bypass signal.
                        if isinstance(v, bool) and isinstance(obs.get(k), bool):
                            obs[k] = bool(obs[k] or v)
                        elif k not in obs or obs.get(k) in (None, "", False):
                            obs[k] = v
                        else:
                            obs[k] = v
            for k, v in details.items():
                if k in {"safety", "execution", "replay_fidelity"}:
                    continue
                if isinstance(v, bool) and isinstance(obs.get(k), bool):
                    obs[k] = bool(obs[k] or v)
                else:
                    obs[k] = v
        for k, v in explicit.items():
            if isinstance(v, bool) and isinstance(obs.get(k), bool):
                obs[k] = bool(obs[k] or v)
            else:
                obs[k] = v
        if not obs.get("evidence_refs"):
            refs = [ref.to_dict() if hasattr(ref, "to_dict") else ref for attempt in attempts for ref in attempt.evidence_refs]
            if refs:
                obs["evidence_refs"] = refs
        # Upgrade raw before/after/readback evidence into canonical proof signals.
        # This prevents the project from "having the data" but failing to use it
        # for CONFIRMED/INCONCLUSIVE reasoning.
        try:
            ledger = build_impact_ledger(obs)
            obs.setdefault("impact_ledger", ledger.to_dict())
            for k, v in ledger_decision_signals(obs).items():
                if isinstance(v, bool) and isinstance(obs.get(k), bool):
                    obs[k] = bool(obs[k] or v)
                elif k not in obs or obs.get(k) in (None, "", [], {}, False):
                    obs[k] = v
            if ledger.impact and not obs.get("impact"):
                obs["impact"] = ledger.impact
        except Exception as exc:
            obs.setdefault("impact_ledger_error", f"{type(exc).__name__}: {exc}")
        try:
            obs = enrich_observation_quality(obs, self._bug_type(candidate, obs))
        except Exception as exc:
            obs.setdefault("bug_class_quality_error", f"{type(exc).__name__}: {exc}")
        return obs

    def _evidence_refs(self, attempts: list[VerificationAttempt]) -> list[EvidenceRef]:
        refs: list[EvidenceRef] = []
        seen: set[str] = set()
        for attempt in attempts:
            for ref in attempt.evidence_refs:
                if ref.ref_id not in seen:
                    refs.append(ref)
                    seen.add(ref.ref_id)
            enriched = self._execution_evidence_ref(attempt)
            if enriched is not None and enriched.ref_id not in seen:
                refs.append(enriched)
                seen.add(enriched.ref_id)
        return refs

    def _execution_evidence_ref(self, attempt: VerificationAttempt) -> EvidenceRef | None:
        """Build a canonical evidence ref from raw execution/proof envelopes.

        Runtime adapters often keep the decisive facts inside nested details
        instead of pre-normalized EvidenceRef objects.  This bridge makes those
        facts visible to DecisionEngine without changing the raw envelope:
        capture_id, execution_id, task_id, response_hash, body_marker,
        victim_object_id, attacker_auth_context and expected_behavior.
        """
        details = attempt.details or {}
        if not isinstance(details, dict):
            return None
        ctx = _extract_execution_evidence_context(details)
        ctx.setdefault("task_id", attempt.attempt_id)
        if attempt.engine:
            ctx.setdefault("engine", attempt.engine)
        if attempt.executed_check:
            ctx.setdefault("executed_check", True)
        if attempt.reproducibility:
            ctx.setdefault("reproducibility", attempt.reproducibility)
        if attempt.safety_classification:
            ctx.setdefault("safety_classification", attempt.safety_classification)
        # task_id/engine alone are just attempt metadata, not evidence.  Only
        # synthesize a ref when the raw envelope exposes execution/proof facts
        # beyond the attempt identifier.
        meaningful = [
            "capture_id",
            "execution_id",
            "response_hash",
            "body_marker",
            "victim_object_id",
            "attacker_auth_context",
            "expected_behavior",
            "status_code",
        ]
        if not any(ctx.get(k) not in (None, "", [], {}) for k in meaningful):
            return None
        ref_id = str(ctx.get("execution_id") or ctx.get("capture_id") or ctx.get("task_id") or attempt.attempt_id).strip()
        if not ref_id:
            return None
        private = bool(ctx.get("body_marker")) or bool(ctx.get("victim_object_id"))
        return EvidenceRef(
            ref_id=ref_id,
            kind="execution_evidence",
            hash=str(ctx.get("response_hash") or "") or None,
            private=private,
            metadata=ctx,
        )

    def _reproducibility(self, attempts: list[VerificationAttempt]) -> str:
        if self._repeatability_count(attempts, {}) >= 2:
            return "repeatable"
        if any(str(a.reproducibility).lower() in {"replay_stable", "stable"} for a in attempts):
            return "replay_stable"
        if attempts:
            return attempts[-1].reproducibility
        return "not_checked"

    def _repeatability_count(self, attempts: list[VerificationAttempt], obs: dict[str, Any]) -> int:
        if obs.get("repeatability") is not None:
            try:
                return int(obs.get("repeatability"))
            except Exception:
                pass
        if obs.get("repeatability_count") is not None:
            try:
                return int(obs.get("repeatability_count"))
            except Exception:
                pass
        stable = sum(1 for attempt in attempts if attempt.executed_check and str(attempt.reproducibility).lower() in {"replay_stable", "repeatable", "stable"})
        campaign_signal_count = 0
        for attempt in attempts:
            details = attempt.details or {}
            sig = details.get("decision_signals") if isinstance(details.get("decision_signals"), dict) else {}
            if not sig:
                continue
            if not attempt.executed_check:
                continue
            actual = bool(sig.get("actual_unauthorized_access") or sig.get("capability_bypass") or sig.get("state_bypass"))
            marker = bool(sig.get("owner_marker_observed") or sig.get("private_marker_observed") or sig.get("capability_marker_observed") or sig.get("foreign_owner_marker_visible"))
            if actual and marker:
                campaign_signal_count += 1
        return max(stable, campaign_signal_count)

    def _safety_classification(self, candidate: FindingCandidate, attempts: list[VerificationAttempt]) -> str:
        for attempt in reversed(attempts):
            if attempt.safety_classification and attempt.safety_classification.lower() not in {"unknown", "unclassified"}:
                return attempt.safety_classification
        return candidate.safety_classification

    def _bug_type(self, candidate: FindingCandidate, obs: dict[str, Any]) -> str:
        for value in (
            obs.get("bug_type"),
            obs.get("knowledge_bug_type"),
            obs.get("category"),
            obs.get("probe_type"),
            candidate.metadata.get("bug_type") if isinstance(candidate.metadata, dict) else None,
            candidate.metadata.get("category") if isinstance(candidate.metadata, dict) else None,
        ):
            if isinstance(value, str) and value.strip():
                return value
        return ""

    def _finalize(self, decision: VerificationDecision, *, false_positive: dict[str, Any] | None = None) -> VerificationDecision:
        decision = self._normalize_attempt_status(decision)
        metadata = {
            "confidence": confidence_for_decision(decision).to_dict(),
            "reportability": reportability_for_decision(decision).to_dict(),
            "offensive_verdict": decision.offensive_verdict,
            "reporting_verdict": decision.reporting_verdict,
            "final_authority": DECISION_ENGINE_AUTHORITY,
            "attempt_status_normalized": True,
        }
        campaign_meta = self._campaign_metadata(decision)
        if campaign_meta:
            metadata["door_campaign"] = campaign_meta
        if false_positive is not None:
            metadata["false_positive"] = false_positive
            if false_positive.get("classification"):
                metadata["classification"] = false_positive["classification"]
        decision.metadata = metadata  # type: ignore[attr-defined]
        return decision


    def _campaign_metadata(self, decision: VerificationDecision) -> dict[str, Any]:
        campaign_attempts = [a for a in decision.attempts if bool((a.details or {}).get("door_campaign"))]
        if not campaign_attempts:
            return {}
        keys = []
        responses = []
        for attempt in campaign_attempts:
            details = attempt.details or {}
            key = details.get("key") or {}
            key_name = "unknown"
            if isinstance(key, dict):
                key_name = str(key.get("name") or key.get("key_id") or "unknown")
                keys.append(key_name)
            signals = details.get("decision_signals") if isinstance(details.get("decision_signals"), dict) else {}
            exec_result = details.get("execution_result") if isinstance(details.get("execution_result"), dict) else {}
            output = exec_result.get("output") if isinstance(exec_result.get("output"), dict) else {}
            adapter = output.get("adapter_result") if isinstance(output.get("adapter_result"), dict) else {}
            req = output.get("request") if isinstance(output.get("request"), dict) else (key.get("request") if isinstance(key, dict) else {})
            responses.append({
                "key": key_name,
                "executed": bool(attempt.executed_check),
                "status_code": signals.get("campaign_status_code"),
                "reason": exec_result.get("reason") or adapter.get("reason"),
                "method": req.get("method") if isinstance(req, dict) else None,
                "url": req.get("url") if isinstance(req, dict) else None,
            })
        executed = sum(1 for a in campaign_attempts if a.executed_check)
        blocked = sum(1 for a in campaign_attempts if a.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY})
        errors = sum(1 for a in campaign_attempts if (a.details or {}).get("execution_result", {}).get("status") == "ERROR")
        return {
            "attempted_keys": keys,
            "attempt_count": len(campaign_attempts),
            "executed_count": executed,
            "responses": responses,
            "blocked_count": blocked,
            "adapter_error_count": errors,
            "why_not_opened": self._door_not_opened_reason(decision, campaign_attempts),
        }

    def _door_not_opened_reason(self, decision: VerificationDecision, campaign_attempts: list[VerificationAttempt]) -> str:
        if decision.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}:
            return "opened_and_confirmed"
        if not campaign_attempts:
            return "no_campaign_attempts"
        if all(((a.details or {}).get("execution_result", {}).get("status") == "ERROR") for a in campaign_attempts):
            return "all_keys_hit_adapter_or_network_errors"
        if not any(a.executed_check for a in campaign_attempts):
            return "keys_planned_but_not_live_executed"
        return decision.reason or "no_strong_signal_after_multi_key_campaign"

    def _normalize_attempt_status(self, decision: VerificationDecision) -> VerificationDecision:
        """Keep nested attempt.status aligned with the final DecisionEngine verdict.

        Older proof/execution adapters correctly emitted attempts as INCONCLUSIVE
        because they are not final-verdict authorities. Once DecisionEngine makes
        the final decision, serialized reports must not contain contradictory
        nested statuses such as decision=CONFIRMED with attempt=INCONCLUSIVE.
        This normalization is reporting-only: it does not relax proof gates and it
        runs after the final status has already been chosen.
        """
        if not decision.attempts:
            return decision
        normalized = []
        for attempt in decision.attempts:
            if attempt.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.ERROR}:
                target_status = attempt.status
            else:
                target_status = decision.status
            if attempt.status == target_status:
                normalized.append(attempt)
            else:
                details = dict(attempt.details or {})
                details.setdefault("status_normalization", {
                    "from": attempt.status.value,
                    "to": target_status.value,
                    "authority": DECISION_ENGINE_AUTHORITY,
                })
                normalized.append(replace(attempt, status=target_status, details=details))
        decision.attempts = normalized  # type: ignore[attr-defined]
        return decision


def _extract_execution_evidence_context(value: Any) -> dict[str, Any]:
    ctx: dict[str, Any] = {}
    object_values: list[str] = []
    response_texts: list[str] = []

    for node in _walk_values(value):
        if isinstance(node, dict):
            for key, raw in node.items():
                k = str(key).lower()
                if raw in (None, "", [], {}):
                    continue
                if k in {"source_capture_id", "capture_id"}:
                    ctx.setdefault("capture_id", str(raw))
                elif k == "execution_id":
                    ctx.setdefault("execution_id", str(raw))
                elif k in {"task_id", "candidate_id"}:
                    ctx.setdefault("task_id", str(raw))
                elif k in {"body_hash", "body_sha256", "response_hash", "hash"}:
                    ctx.setdefault("response_hash", str(raw))
                elif k == "auth_context_id" or (k in {"role", "required_actor", "actor_role"} and "attacker" in str(raw).lower()):
                    ctx.setdefault("attacker_auth_context", str(raw))
                elif k == "expected_behavior" and isinstance(raw, dict):
                    ctx.setdefault("expected_behavior", raw)
                elif k in {"expected", "expected_policy"} and str(raw).lower() in {"deny", "deny_or_sanitize", "sanitize", "block"}:
                    ctx.setdefault("expected_behavior", {"expected": raw})
                elif k == "deny_expected" and _truthy(raw):
                    existing = ctx.get("expected_behavior") if isinstance(ctx.get("expected_behavior"), dict) else {}
                    ctx["expected_behavior"] = {**existing, "deny_expected": True}
                elif k == "status_code":
                    try:
                        ctx.setdefault("status_code", int(raw))
                    except Exception:
                        ctx.setdefault("status_code", raw)
                elif k == "object_ids" and isinstance(raw, list):
                    for item in raw:
                        if isinstance(item, dict) and item.get("value") not in (None, ""):
                            object_values.append(str(item.get("value")))
                        elif isinstance(item, str):
                            object_values.append(item)
                elif k in {"victim_object_id", "victim_id", "foreign_object_id"}:
                    ctx.setdefault("victim_object_id", str(raw))
                elif k in {"body", "body_preview", "body_sample", "response_body", "response_text", "content", "text"} and isinstance(raw, (str, bytes)):
                    response_texts.append(raw.decode("utf-8", errors="ignore") if isinstance(raw, bytes) else raw)
        elif isinstance(node, str):
            if "auth_attacker" in node.lower():
                ctx.setdefault("attacker_auth_context", node)

    if response_texts:
        joined = "\n".join(response_texts)
        marker = _body_marker(joined)
        if marker:
            ctx.setdefault("body_marker", marker)
    if not response_texts:
        joined = "\n".join(_response_strings(value))
        marker = _body_marker(joined)
        if marker:
            ctx.setdefault("body_marker", marker)

    if object_values and not ctx.get("victim_object_id"):
        # Prefer an object id that appears near victim/private markers in the
        # response.  Fallback to the last swapped object, which is how batch
        # IDOR/BOLA candidates commonly carry the foreign object.
        response_lower = "\n".join(response_texts or list(_response_strings(value))).lower()
        preferred = None
        for obj in object_values:
            if obj.lower() in response_lower and any(m in response_lower for m in ("victim", "foreign", "private", "secret")):
                preferred = obj
        ctx["victim_object_id"] = preferred or object_values[-1]
    return ctx



def _candidate_victim_object_ids(value: Any) -> list[str]:
    ids: list[str] = []
    for node in _walk_values(value):
        if not isinstance(node, dict):
            continue
        raw = node.get("victim_object_id") or node.get("foreign_object_id")
        if raw not in (None, "", [], {}):
            ids.append(str(raw))
        object_ids = node.get("object_ids")
        if isinstance(object_ids, list) and len(object_ids) >= 2:
            # Batch object-ref probes conventionally keep the attacker object
            # first and the swapped/foreign victim object second.
            item = object_ids[-1]
            if isinstance(item, dict) and item.get("value") not in (None, ""):
                ids.append(str(item.get("value")))
            elif isinstance(item, str):
                ids.append(item)
    out: list[str] = []
    seen: set[str] = set()
    for item in ids:
        if item not in seen:
            out.append(item)
            seen.add(item)
    return out

def _body_marker(text: str) -> str:
    lower = str(text or "").lower()
    markers = []
    for marker in ("flag{", "victim", "secret", "private", "credential", "api_key", "token", "payroll", "foreign"):
        if marker in lower:
            markers.append(marker)
    return ",".join(markers)


def _candidate_has_request(candidate: FindingCandidate) -> bool:
    for src in (candidate.target, candidate.metadata):
        if not isinstance(src, dict):
            continue
        if (src.get("url") or src.get("endpoint")) and src.get("method"):
            return True
        for key in ("request", "envelope", "http_request", "probe_request", "replay_request", "target_request"):
            val = src.get(key)
            if isinstance(val, dict) and (val.get("url") or val.get("endpoint")):
                return True
    return False


def _walk_values(value: Any):
    yield value
    if isinstance(value, dict):
        for child in value.values():
            yield from _walk_values(child)
    elif isinstance(value, (list, tuple, set)):
        for child in value:
            yield from _walk_values(child)


def _response_strings(value: Any):
    response_keys = {
        "body",
        "body_preview",
        "body_sample",
        "response_body",
        "response_text",
        "content",
        "text",
    }
    if isinstance(value, dict):
        for key, child in value.items():
            key_s = str(key).lower()
            if key_s in response_keys and isinstance(child, (str, bytes)):
                yield child.decode("utf-8", errors="ignore") if isinstance(child, bytes) else child
            elif key_s in {"response", "http_result", "response_metadata", "output", "adapter_result", "execution", "execution_result", "replay", "request_envelope"}:
                yield from _response_strings(child)
            elif isinstance(child, (dict, list, tuple, set)):
                yield from _response_strings(child)
    elif isinstance(value, (list, tuple, set)):
        for child in value:
            yield from _response_strings(child)


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on"}
    return bool(value)
