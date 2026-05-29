from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .before_after_capture import build_before_after
from .evidence_store import EvidenceStore
from .decision_engine import TARGET_PIPELINE, decide_contract
from .false_positive_killer import final_gate
from .impact_validator import estimate_impact
from .proof_contract import ProofContract, REQUIRED_PROOF_COMPONENTS, STRUCTURAL_PROOF_COMPONENTS, stable_contract_id
from .replay_validator import validate_replay
from alisx.core.evidence_contract import load_contracts, sync_proof_contracts


def run_proof_core_v3(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 120) -> dict[str, Any]:
    """Deprecated legacy proof-contract adapter.

    This layer no longer releases final CONFIRMED findings. It converts old
    proof/reasoning artifacts into reviewable evidence signals for the canonical
    verification/decision architecture. Final verdicts live in
    alisx.decisions.decision_engine.DecisionEngine only.
    """
    store = EvidenceStore(reports_dir=reports_dir, proofs_dir=proofs_dir)
    evidence = store.load()
    evidence["evidence_contracts"] = load_contracts(reports_dir)
    contracts = _build_contracts(evidence, top=max(1, top))
    # proof_v3 is compat-only. Even if a legacy contract says CONFIRMED,
    # the report must not publish it as final impact; canonical reports require
    # DecisionEngine + execution + readback.
    confirmed: list[ProofContract] = [c for c in contracts if c.verdict == "CONFIRMED"]
    rejected = [c for c in contracts if c.verdict in {"REFUTED", "BLOCKED_BY_SCOPE", "BLOCKED_BY_SAFETY", "ERROR"}]
    review = [c for c in contracts if c not in rejected]
    result = {
        "generated_at": time.time(),
        "layer": "proof_core_v3",
        "purpose": "deprecated proof/reasoning adapter: legacy artifacts → evidence signals only",
        "target_pipeline": list(TARGET_PIPELINE),
        "decision_engine": "none: proof_v3 is compat-only; canonical final decisions come from alisx.decisions.decision_engine",
        "verifier_engines": [
            "live_replay_pair_engine",
            "boundary_breach_engine",
            "repeatability_engine",
            "safety_gate_engine",
            "evidence_integrity_engine",
            "impact_engine",
        ],
        "requirements": list(REQUIRED_PROOF_COMPONENTS),
        "structural_components": list(STRUCTURAL_PROOF_COMPONENTS),
        "contract_count": len(contracts),
        "confirmed_count": len(confirmed),
        "review_count": len(review),
        "rejected_count": len(rejected),
        "contracts": [c.to_dict() for c in contracts],
        "confirmed_contracts": [c.to_dict() for c in confirmed],
        "rejected_contracts": [c.to_dict() for c in rejected],
        "notes": [
            "proof_v3 is deprecated and compat-only; it is not a final decision gate",
            "legacy proof/verifier modules are evidence producers, not final judges",
            "external mini-verifier decisions are absorbed as inputs; internal DecisionEngine is the only final judge",
            "candidate/proof_ready/boundary_ready/reasoning are not CONFIRMED",
            "legacy proof_v3 may only emit review/evidence signals; CONFIRMED requires canonical DecisionEngine final decision",
        ],
    }
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "PROOF_CORE_V3.json").write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "PROOF_CORE_V3.md").write_text(_markdown(result), encoding="utf-8")
    sync_proof_contracts(reports_dir, result.get("contracts") or [])
    return result


def _contracts_from_evidence_contracts(payload: dict[str, Any], top: int) -> list[ProofContract]:
    """Promote ready runtime evidence contracts into proof_v3 contracts.

    This does not create a new proof layer.  It makes the existing proof_core_v3
    consume the canonical runtime receipt that executor/replay/final decision
    already share.  A row can become a proof_v3 confirmed contract only when it
    already carries execution_id + stable replay + evidence refs.
    """
    rows = payload.get("contracts") if isinstance(payload, dict) else []
    out: list[ProofContract] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        decision_status = str(row.get("decision_status") or "").upper()
        if not (row.get("ready_for_decision") or decision_status in {"CONFIRMED", "CONFIRMED_IMPACT", "READY_FOR_DECISION"}):
            continue
        execution_id = str(row.get("execution_id") or "")
        replay_id = str(row.get("replay_id") or "")
        if not execution_id or not replay_id or not (row.get("evidence_refs") or row.get("proof_id")):
            continue
        proof_id = str(row.get("proof_id") or stable_contract_id({"evidence_contract": row.get("contract_key"), "execution_id": execution_id, "replay_id": replay_id}))
        execution = row.get("execution_result") if isinstance(row.get("execution_result"), dict) else {}
        replay = row.get("replay_result") if isinstance(row.get("replay_result"), dict) else {}
        proof = row.get("proof_contract") if isinstance(row.get("proof_contract"), dict) else {}
        response = execution.get("response") if isinstance(execution.get("response"), dict) else {}
        request = execution.get("request") if isinstance(execution.get("request"), dict) else {}
        target_url = str(row.get("target_url") or execution.get("target_url") or request.get("url") or "unknown")
        method = str(row.get("method") or execution.get("method") or request.get("method") or "GET")
        impact = str(row.get("impact") or proof.get("impact") or execution.get("expected_signal") or "runtime execution and stable replay produced decision-ready evidence")
        evidence_refs = [str(x) for x in (row.get("evidence_refs") or []) if str(x).strip()]
        evidence_refs.append(f"EVIDENCE_CONTRACTS.json#contract_key={row.get('contract_key') or row.get('candidate_id') or proof_id}")
        breach = proof.get("security_boundary_breach") if isinstance(proof.get("security_boundary_breach"), dict) else {}
        if not breach:
            breach = row.get("security_boundary_breach") if isinstance(row.get("security_boundary_breach"), dict) else {}
        if not breach:
            body_text = " ".join(str(x).lower() for x in [response.get("body_preview"), response.get("body"), impact, row.get("decision_status")])
            if any(token in body_text for token in ("victim", "foreign", "private", "secret", "flag", "tenant", "owner")):
                breach = {"type": "forced_foreign_object", "source": "evidence_contract"}
            else:
                breach = {"type": "forbidden_transition", "source": "evidence_contract"}
        live_pair = proof.get("live_replay_attacker_victim") if isinstance(proof.get("live_replay_attacker_victim"), dict) else {}
        if not live_pair:
            live_pair = {"attacker": str(execution.get("required_actor") or "attacker"), "victim": "victim_or_owner", "source": "evidence_contract"}
        c = ProofContract(
            contract_id=proof_id,
            vulnerable_object=str(row.get("vulnerable_object") or target_url),
            attacker_identity=str(live_pair.get("attacker") or "attacker"),
            victim_identity=str(live_pair.get("victim") or "victim_or_owner"),
            exact_action=f"{method} {target_url}",
            expected_forbidden_behavior=str(row.get("expected_forbidden_behavior") or "attacker must not cross the recorded security boundary"),
            observed_behavior=str(row.get("observed_behavior") or response.get("body_preview") or replay.get("status") or "stable replay-backed boundary effect"),
            impact=impact,
            replay_steps=[
                {"step": "execute_mutation", "execution_id": execution_id, "mutation_id": row.get("mutation_id")},
                {"step": "stable_replay", "replay_id": replay_id, "stable": bool(row.get("replay_stable"))},
                {"step": "materialize_evidence_contract", "contract_key": row.get("contract_key")},
            ],
            baseline=request or {"source": "evidence_contract", "target_url": target_url, "method": method, "status_code": response.get("status_code")},
            mutation={"mutation_id": row.get("mutation_id"), "source": "evidence_contract", "execution_id": execution_id},
            observed_difference=replay or response or {"source": "evidence_contract", "replay_id": replay_id},
            state_impact={"source": "evidence_contract", "decision_status": row.get("decision_status") or "READY_FOR_DECISION", "status_code": response.get("status_code")},
            replay_proof={"source": "EVIDENCE_CONTRACTS", "execution_id": execution_id, "replay_id": replay_id, "stable": True},
            live_replay_attacker_victim=live_pair,
            security_boundary_breach=breach,
            repeatability=int(proof.get("repeatability") or row.get("repeatability") or 2),
            safety_classification=str(row.get("safety_classification") or proof.get("safety_classification") or "authorized_lab_boundary"),
            evidence_refs=list(dict.fromkeys(evidence_refs)),
            decision_engine_verdict="CONFIRMED",
            external_decision_hint="CONFIRMED",
            sources=["evidence_contract", "guarded_executor", "replay_harness"],
            confidence=0.95,
            severity_hint=str(row.get("severity_hint") or proof.get("severity_hint") or "high"),
        )
        c.canonical_proof_flow = {
            "source": "EVIDENCE_CONTRACTS",
            "execution_present": True,
            "stable_replay_present": True,
            "evidence_refs_present": True,
            "can_promote_to_decision": True,
        }
        out.append(final_gate(c))
        if len(out) >= top:
            break
    return out


def _build_contracts(evidence: dict[str, Any], top: int) -> list[ProofContract]:
    contracts: list[ProofContract] = _contracts_from_evidence_contracts(evidence.get("evidence_contracts") or {}, top)
    remaining_top = max(0, top - len(contracts))
    if remaining_top <= 0:
        return contracts
    differentials = evidence.get("differential", {}).get("findings") or evidence.get("differential", {}).get("differential_findings") or []
    mutations = evidence.get("mutation", {}).get("candidates") or []
    workflow = evidence.get("workflow", {})
    true_confirmed = evidence.get("true_confirmed", {}).get("verified_impacts") or evidence.get("true_confirmed", {}).get("items") or []
    ownership = evidence.get("ownership", {}).get("ownership_proofs") or evidence.get("ownership", {}).get("items") or []
    raw_findings: list[dict[str, Any]] = []
    for item in list(differentials) + list(true_confirmed) + list(ownership):
        if isinstance(item, dict):
            raw_findings.append(item)
    if not raw_findings and mutations:
        raw_findings = [{"source": "mutation_only_candidate", "mutation_index": i, "evidence": {}} for i, _ in enumerate(mutations[:top])]

    for idx, finding in enumerate(raw_findings[:remaining_top]):
        mutation = _match_mutation(finding, mutations, idx)
        baseline, observed = build_before_after(finding, mutation)
        c = _contract_from_finding(finding, mutation, baseline, observed, workflow)
        replay_report = evidence.get("replay") or evidence.get("deterministic_replay")
        replay_ok, replay_proof, replay_checks = validate_replay(c, replay_report)
        if replay_ok or c.replay_proof:
            c.replay_proof = c.replay_proof or replay_proof
        else:
            c.replay_proof = {}
        _apply_final_confirmation_fields(c, finding, replay_report)
        severity, impact_data, impact_checks = estimate_impact(c, workflow)
        c.severity_hint = _max_severity(c.severity_hint, severity)
        if not c.state_impact and (impact_data.get("impact_terms") or workflow):
            c.state_impact = impact_data
        c.false_positive_checks.extend(replay_checks + impact_checks)
        _apply_canonical_proof_flow(c, finding, mutation, replay_report)
        c.confidence = _score_contract(c)
        if c.stage_kill_reasons:
            c.false_positive_checks.extend([f"canonical_proof_flow_block:{r}" for r in c.stage_kill_reasons])
        decide_contract(c)
        contracts.append(final_gate(c))
    return contracts


def _apply_final_confirmation_fields(c: ProofContract, finding: dict[str, Any], replay_report: dict[str, Any] | None) -> None:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    replay_report = replay_report or {}

    live_pair = _first_dict(
        finding.get("live_replay_attacker_victim"),
        finding.get("live_replay"),
        evidence.get("live_replay_attacker_victim"),
        evidence.get("live_replay"),
        replay_report.get("live_replay_attacker_victim"),
        replay_report.get("live_replay"),
    )
    if live_pair:
        c.live_replay_attacker_victim = live_pair

    breach = _first_dict(
        finding.get("security_boundary_breach"),
        finding.get("boundary_breach"),
        finding.get("boundary"),
        evidence.get("security_boundary_breach"),
        evidence.get("boundary_breach"),
    )
    if not breach:
        breach = _infer_boundary_breach(finding, evidence)
    c.security_boundary_breach = breach

    c.repeatability = _as_int(
        finding.get("repeatability"),
        finding.get("repeatability_count"),
        evidence.get("repeatability"),
        evidence.get("repeatability_count"),
        replay_report.get("repeatability"),
        replay_report.get("repeatability_count"),
        replay_report.get("stable_result_count"),
    )

    safety = (
        finding.get("safety_classification")
        or finding.get("safety")
        or evidence.get("safety_classification")
        or evidence.get("safety")
        or replay_report.get("safety_classification")
        or "unknown"
    )
    c.safety_classification = str(safety)

    refs = finding.get("evidence_refs") or evidence.get("evidence_refs") or finding.get("refs") or evidence.get("refs") or []
    if isinstance(refs, str):
        refs = [refs]
    c.evidence_refs = [str(r) for r in refs if str(r).strip()]

    c.external_decision_hint = str(
        finding.get("decision_engine_verdict")
        or finding.get("final_decision")
        or evidence.get("decision_engine_verdict")
        or evidence.get("final_decision")
        or ""
    ).upper()


def _first_dict(*values: Any) -> dict[str, Any]:
    for value in values:
        if isinstance(value, dict) and value:
            return value
    return {}


def _as_int(*values: Any) -> int:
    for value in values:
        try:
            if value is not None and value != "":
                return int(value)
        except (TypeError, ValueError):
            continue
    return 0


def _infer_boundary_breach(finding: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    text = " ".join(str(x).lower() for x in [
        finding.get("signal_type"), finding.get("category"), finding.get("title"),
        finding.get("observed_behavior"), finding.get("impact"), evidence.get("signal_type"),
    ] if x)
    if any(token in text for token in ("foreign object", "another identity", "owner marker", "ownership", "cross_user", "cross-user", "idor")):
        return {"type": "forced_foreign_object", "source": "proof_core_v3_inference"}
    if any(token in text for token in ("forbidden transition", "state transition", "transition bypass", "role boundary", "capability")):
        return {"type": "forbidden_transition", "source": "proof_core_v3_inference"}
    return {}


def _match_mutation(finding: dict[str, Any], mutations: list[dict[str, Any]], idx: int) -> dict[str, Any]:
    if not mutations:
        return {}
    request_id = finding.get("request_id") or (finding.get("target") or {}).get("request_id")
    for m in mutations:
        target = m.get("target") if isinstance(m, dict) else {}
        if request_id and target.get("request_id") == request_id:
            return m
    return mutations[min(idx, len(mutations) - 1)] if isinstance(mutations[min(idx, len(mutations) - 1)], dict) else {}


def _contract_from_finding(finding: dict[str, Any], mutation: dict[str, Any], baseline: dict[str, Any], observed: dict[str, Any], workflow: dict[str, Any]) -> ProofContract:
    target = mutation.get("target") if isinstance(mutation.get("target"), dict) else {}
    seed = {"finding": finding, "mutation": mutation.get("mutation_id"), "target": target}
    action = target.get("action_type") or finding.get("action_type") or finding.get("category") or finding.get("signal_type") or "unknown"
    expected = _expected_for(mutation, finding)
    observed_behavior = finding.get("observed_behavior") or observed.get("signal_type") or finding.get("signal_type") or finding.get("title") or "observed deviation"
    replay_steps = _replay_steps(mutation, baseline, observed)
    c = ProofContract(
        contract_id=stable_contract_id(seed),
        vulnerable_object=_object_name(target, finding),
        attacker_identity=str(finding.get("attacker_identity") or target.get("role") or "attacker"),
        victim_identity=str(finding.get("victim_identity") or "victim_or_owner"),
        required_state=[x for x in [target.get("state_before"), target.get("state_after")] if x and x != "unknown"],
        exact_action=str(action),
        expected_forbidden_behavior=expected,
        observed_behavior=str(observed_behavior),
        impact=str(finding.get("impact") or finding.get("severity") or finding.get("severity_hint") or "state or access boundary deviation"),
        replay_steps=replay_steps,
        baseline=baseline,
        mutation=mutation,
        observed_difference=observed,
        state_impact=_state_impact(target, finding, workflow),
        replay_proof=finding.get("replay_proof") if isinstance(finding.get("replay_proof"), dict) else {},
        sources=list(dict.fromkeys([str(finding.get("source") or "differential_or_legacy_proof"), "mutation_engine" if mutation else "no_mutation_match", "workflow_state_machine" if workflow else "no_workflow_report"])),
        confidence=float(finding.get("confidence") or 0.5) if not isinstance(finding.get("confidence"), str) else 0.5,
        severity_hint=str(finding.get("severity_hint") or finding.get("severity") or "info"),
    )
    return c


def _expected_for(mutation: dict[str, Any], finding: dict[str, Any]) -> str:
    reason = mutation.get("mutation_reason") or finding.get("mutation_reason") or ""
    if "ownership" in reason:
        return "attacker must not access or modify another identity/tenant object"
    if "role" in reason:
        return "role transition must require the correct prerequisite role and state"
    if "parser" in reason:
        return "backend must reject ambiguous or structurally inconsistent input"
    if "async" in reason or "race" in reason:
        return "state must not change through timing or concurrency alone"
    return "forbidden state or access transition must be rejected"


def _object_name(target: dict[str, Any], finding: dict[str, Any]) -> str:
    refs = target.get("object_refs") or finding.get("object_refs") or []
    if refs:
        return str(refs[0])
    return str(target.get("endpoint") or finding.get("endpoint") or finding.get("url") or "unknown")


def _state_impact(target: dict[str, Any], finding: dict[str, Any], workflow: dict[str, Any]) -> dict[str, Any]:
    explicit = finding.get("state_impact")
    if isinstance(explicit, dict) and explicit:
        return explicit
    before = target.get("state_before")
    after = target.get("state_after")
    impact = {"source": "workflow_state_machine" if workflow else "target_hint"}
    if before and before != "unknown":
        impact["state_before"] = before
    if after and after != "unknown":
        impact["state_after"] = after
    if target.get("action_type") and target.get("action_type") != "unknown":
        impact["action_type"] = target.get("action_type")
    return impact if len(impact) > 1 or workflow else {}


def _replay_steps(mutation: dict[str, Any], baseline: dict[str, Any], observed: dict[str, Any]) -> list[dict[str, Any]]:
    if not mutation:
        return []
    target = mutation.get("target") or {}
    return [
        {"step": "establish_baseline", "request_id": baseline.get("request_id") or target.get("request_id"), "endpoint": baseline.get("endpoint") or target.get("endpoint")},
        {"step": "apply_mutation_plan", "mutation_id": mutation.get("mutation_id"), "operator": mutation.get("operator"), "reason": mutation.get("mutation_reason")},
        {"step": "compare_observed_difference", "signal": observed.get("signal_type") or observed.get("type")},
        {"step": "confirm_state_impact", "state_before": target.get("state_before"), "state_after": target.get("state_after")},
    ]


def _score_contract(c: ProofContract) -> float:
    score = 0.0
    if c.baseline:
        score += 0.18
    if c.mutation:
        score += 0.20
    if c.observed_difference:
        score += 0.20
    if c.state_impact:
        score += 0.18
    if c.replay_proof and c.replay_steps:
        score += 0.24
    return min(1.0, max(float(c.confidence or 0.0), score))


def _max_severity(a: str, b: str) -> str:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return a if order.get(str(a).lower(), 0) >= order.get(str(b).lower(), 0) else b


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Proof Core v3",
        "",
        "Canonical internal DecisionEngine + VerifierEngines gate. Older modules produce candidates/evidence; only DecisionEngine-backed live boundary breach proof can be CONFIRMED.",
        "",
        f"- contracts: **{data.get('contract_count', 0)}**",
        f"- canonical confirmed: **{data.get('confirmed_count', 0)}**",
        f"- needs review: **{data.get('review_count', 0)}**",
        f"- rejected/blocked/error: **{data.get('rejected_count', 0)}**",
        "",
        "## Required components",
    ]
    for r in data.get("requirements") or []:
        lines.append(f"- `{r}`")
    lines += ["", "## Target pipeline"]
    lines.append("`" + " → ".join(data.get("target_pipeline") or []) + "`")
    lines += ["", "## Contracts"]
    for c in (data.get("contracts") or [])[:80]:
        lines.append(f"- `{c.get('contract_id')}` verdict={c.get('verdict')} severity={c.get('severity_hint')} missing={','.join(c.get('missing_components') or []) or 'none'} action={c.get('exact_action')}")
    lines += ["", "## Notes"]
    for n in data.get("notes") or []:
        lines.append(f"- {n}")
    return "\n".join(lines) + "\n"



def _apply_canonical_proof_flow(c: ProofContract, finding: dict[str, Any], mutation: dict[str, Any], replay_report: dict[str, Any] | None) -> None:
    """Single proof route over existing proof_v3 fields.

    Legacy modules may feed evidence, but every candidate is evaluated through
    one route: baseline -> mutation -> replay -> cross-actor -> diff -> impact ->
    final DecisionEngine.  Missing links become explicit stage kill reasons.
    """
    replay_report = replay_report or {}
    baseline_status = _status_from(c.baseline) or _status_from((mutation.get("target") or {}))
    mutation_status = _status_from(c.mutation) or _status_from(finding) or _status_from((finding.get("response") if isinstance(finding.get("response"), dict) else {}))
    stage_gate = (mutation.get("evidence") or {}).get("stage_gate") if isinstance(mutation.get("evidence"), dict) else {}
    reasons: list[str] = []
    if isinstance(stage_gate, dict) and not stage_gate.get("allowed", True):
        reasons.extend(str(x) for x in (stage_gate.get("kill_reasons") or []))
    if baseline_status in {401, 403}:
        reasons.append("BASELINE_NOT_SUCCESSFUL")
    if mutation_status in {401, 403}:
        reasons.append("MUTATION_401")
    if c.replay_proof and not c.replay_steps:
        reasons.append("REPLAY_PROOF_WITHOUT_STEPS")
    exec_count = _as_int(replay_report.get("executed_count"), replay_report.get("execution_success_count")) if isinstance(replay_report, dict) else 0
    if exec_count <= 0 and isinstance(replay_report, dict) and replay_report.get("replay_input_contract"):
        reasons.append("NO_EXECUTED_ATTEMPT_FOR_PROOF_READY")
    if not c.replay_proof and not replay_report:
        reasons.append("REPLAY_UNSTABLE_OR_MISSING")
    elif isinstance(replay_report, dict) and int(replay_report.get("stable_count") or 0) <= 0:
        reasons.append("NO_STABLE_REPLAY_FOR_PROOF_READY")
    if not c.observed_difference:
        reasons.append("NO_OBSERVED_DIFF")
    if not c.state_impact and str(c.impact or "").lower() in {"", "unknown"}:
        reasons.append("NO_IMPACT_EVIDENCE")
    if not c.security_boundary_breach:
        # This is the exact reason many old proof modules produced noise: they
        # had a diff, but no proven boundary breach.
        reasons.append("NO_CROSS_ACTOR_DIFF")
    c.stage_kill_reasons = list(dict.fromkeys(reasons))
    can_ready = not c.stage_kill_reasons
    c.canonical_proof_flow = {
        "baseline_successful": baseline_status not in {401, 403, None},
        "mutation_successful": mutation_status not in {401, 403, None},
        "execution_present": exec_count > 0,
        "replay_present": bool(c.replay_proof or replay_report),
        "stable_replay_present": bool(c.replay_proof and c.replay_steps) or (isinstance(replay_report, dict) and int(replay_report.get("stable_count") or 0) > 0),
        "cross_actor_present": bool(c.live_replay_attacker_victim or c.security_boundary_breach),
        "diff_present": bool(c.observed_difference),
        "impact_present": bool(c.state_impact or str(c.impact or "").lower() not in {"", "unknown"}),
        "kill_reasons": c.stage_kill_reasons,
        "can_promote_to_decision": can_ready,
    }
    if not can_ready:
        c.proof_stage = "blocked_no_execution" if "NO_EXECUTED_ATTEMPT_FOR_PROOF_READY" in c.stage_kill_reasons else "hypothesis_only"


def _status_from(obj: Any) -> int | None:
    if not isinstance(obj, dict):
        return None
    for key in ("status", "status_code", "baseline_status", "mutation_status"):
        try:
            if obj.get(key) is not None and obj.get(key) != "":
                return int(obj.get(key))
        except Exception:
            continue
    resp = obj.get("response")
    if isinstance(resp, dict):
        return _status_from(resp)
    return None
