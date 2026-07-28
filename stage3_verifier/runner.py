from __future__ import annotations

from pathlib import Path
from typing import Any
import json

from .artifact import atomic_write_text
from .config import Stage3Config
from .loader import load_findings, load_results, load_stage1_context, load_session_secrets, build_chain
from .models import ConfirmedBug, FalsePositive, UncertainFinding, RequestSpec, VerificationResult
from .replay import ProofReplayEngine
from .verifier import DifferentialVerifier, DeterminismChecker
from .impact import ImpactAssessor
from .poc_generator import PoCGenerator
from .exporter import write_confirmed_bugs, write_false_positives, write_uncertain, write_poc_library, write_verification_logs
from .report import generate_report
from .race_detector import RaceDetector
from .blind_injection import BlindInjectionDetector
from .xss_validator import XSSValidator


def _finding_id(finding: dict[str, Any], idx: int) -> str:
    return str(finding.get("id") or finding.get("finding_id") or finding.get("mutation_id") or f"finding_{idx:04d}")


def _severity(finding: dict[str, Any]) -> str:
    return str(finding.get("severity") or finding.get("confidence") or "medium").lower()


def _endpoint(chain: list[RequestSpec], finding: dict[str, Any]) -> str:
    if chain:
        return chain[-1].url
    return str(finding.get("endpoint") or finding.get("url") or "unknown")


def _anomaly(finding: dict[str, Any]) -> str:
    return str(finding.get("anomaly_type") or finding.get("type") or finding.get("category") or "status_change").lower()


def _first_request(*values: Any, label: str) -> RequestSpec | None:
    for value in values:
        if isinstance(value, dict):
            try:
                req = RequestSpec.from_dict(value)
                req.label = value.get("label") or label
                return req
            except Exception:
                continue
    return None


def _blind_pair(finding: dict[str, Any], chain: list[RequestSpec]) -> tuple[RequestSpec | None, RequestSpec | None]:
    true_req = _first_request(
        finding.get("true_request"),
        finding.get("time_true_request"),
        finding.get("blind_true_request"),
        finding.get("payload_true_request"),
        label="blind_true",
    )
    false_req = _first_request(
        finding.get("false_request"),
        finding.get("time_false_request"),
        finding.get("blind_false_request"),
        finding.get("payload_false_request"),
        label="blind_false",
    )
    if true_req and false_req:
        return true_req, false_req
    # If Stage 2 stored a two-request chain where the final two steps are false/true controls.
    if len(chain) >= 2 and any(k in finding for k in ("payload_true", "payload_false", "time_based")):
        a, b = chain[-2], chain[-1]
        a.label = a.label or "blind_false"
        b.label = b.label or "blind_true"
        return b, a
    return None, None


def _xss_target(finding: dict[str, Any], chain: list[RequestSpec]) -> tuple[str | None, str | None]:
    payload = finding.get("payload") or finding.get("xss_payload") or finding.get("mutated_value")
    url = finding.get("xss_url") or finding.get("render_url") or finding.get("url")
    if not url and chain:
        url = chain[-1].url
    return (str(url) if url else None, str(payload) if payload else None)


def _make_confirmed(
    fid: str,
    finding: dict[str, Any],
    chain: list[RequestSpec],
    result: VerificationResult,
    stage1_context: dict[str, Any],
    poc_gen: PoCGenerator,
    session: dict[str, Any],
    impact_assessor: ImpactAssessor,
) -> ConfirmedBug:
    impact = impact_assessor.assess({**finding, "endpoint": _endpoint(chain, finding)}, result, stage1_context)
    poc = poc_gen.generate_all(chain, session)
    return ConfirmedBug(
        finding_id=fid,
        title=str(finding.get("title") or f"Confirmed {result.anomaly_type}"),
        severity=impact.severity,
        endpoint=_endpoint(chain, finding),
        chain=chain,
        verification=result,
        impact=impact,
        poc=poc,
        recommendation=impact.recommendation,
        cwe_id=impact.cwe_id,
        source_finding=finding,
    )


async def verify_all(config: Stage3Config, finding_id: str | None = None) -> dict[str, Any]:
    config.ensure_output_dir()
    findings = load_findings(config.stage2_output_dir, finding_id=finding_id)
    if config.max_findings > 0:
        findings = findings[: config.max_findings]
    stage1_context = load_stage1_context(config.stage1_output_dir)
    session = load_session_secrets(config.stage1_output_dir)
    results = load_results(config.stage2_output_dir)
    edges = stage1_context.get("edges") or []

    confirmed: list[ConfirmedBug] = []
    false_positives: list[FalsePositive] = []
    uncertain: list[UncertainFinding] = []
    logs: list[dict[str, Any]] = []

    replay_engine = ProofReplayEngine(config)
    verifier = DifferentialVerifier()
    impact_assessor = ImpactAssessor()
    poc_gen = PoCGenerator(config.poc_include_secrets, config.max_poc_size_kb)
    determinism = DeterminismChecker()

    for idx, finding in enumerate(findings, 1):
        fid = _finding_id(finding, idx)
        sev = _severity(finding)
        anomaly = _anomaly(finding)
        chain = build_chain(finding, results, edges)
        if not chain:
            uncertain.append(UncertainFinding(fid, "could_not_build_replay_chain", finding))
            continue
        if sev in config.require_manual_review and not config.verify_manual_review_findings:
            uncertain.append(UncertainFinding(fid, f"severity_{sev}_requires_manual_review", finding))
            continue

        # Special validator: time-based/blind injection. Uses explicit true/false controls from Stage 2.
        if anomaly in {"time_based", "blind_injection", "sqli_time", "time_based_sqli"}:
            if not config.blind_injection_enabled:
                uncertain.append(UncertainFinding(fid, "blind_injection_validator_disabled", finding))
                continue
            true_req, false_req = _blind_pair(finding, chain)
            if not true_req or not false_req:
                uncertain.append(UncertainFinding(fid, "blind_injection_requires_true_false_requests", finding))
                continue
            blind = await BlindInjectionDetector().detect_time_based(true_req, false_req, session, config.allowed_hosts, config.blind_injection_wait_sec)
            result = VerificationResult(
                finding_id=fid,
                status="confirmed" if blind.confirmed else "false_positive",
                confirmed=blind.confirmed,
                reproducible=blind.confirmed,
                reproduction_count=1 if blind.confirmed else 0,
                total_attempts=1,
                success_rate=1.0 if blind.confirmed else 0.0,
                anomaly_type=anomaly,
                reason="time-based differential confirmed" if blind.confirmed else "time-based differential not reproduced",
                time_based=True,
                evidence={"true_duration_ms": blind.true_duration_ms, "false_duration_ms": blind.false_duration_ms, "delay_seconds": blind.delay_seconds},
            )
            logs.append({"finding_id": fid, "special_validator": "blind_injection", "result": result.to_dict()})
            if result.confirmed:
                confirmed.append(_make_confirmed(fid, finding, [false_req, true_req], result, stage1_context, poc_gen, session, impact_assessor))
            else:
                false_positives.append(FalsePositive(fid, anomaly, result.reason, 1, 0, finding))
            continue

        # Special validator: browser-backed XSS confirmation.
        if anomaly in {"xss", "reflected_xss", "stored_xss", "dom_xss"}:
            if not config.xss_validation_enabled:
                uncertain.append(UncertainFinding(fid, "xss_validator_disabled", finding))
                continue
            url, payload = _xss_target(finding, chain)
            if not url or not payload:
                uncertain.append(UncertainFinding(fid, "xss_requires_url_and_payload", finding))
                continue
            xss = await XSSValidator(config.allowed_hosts).validate(url, payload, session, config.xss_wait_ms)
            result = VerificationResult(
                finding_id=fid,
                status="confirmed" if xss.confirmed else "false_positive",
                confirmed=xss.confirmed,
                reproducible=xss.confirmed,
                reproduction_count=1 if xss.confirmed else 0,
                total_attempts=1,
                success_rate=1.0 if xss.confirmed else 0.0,
                anomaly_type=anomaly,
                reason=xss.reason,
                xss_confirmed=xss.confirmed,
                evidence={"url": xss.url, "payload": xss.payload},
            )
            logs.append({"finding_id": fid, "special_validator": "xss", "result": result.to_dict()})
            if result.confirmed:
                confirmed.append(_make_confirmed(fid, finding, chain, result, stage1_context, poc_gen, session, impact_assessor))
            else:
                false_positives.append(FalsePositive(fid, anomaly, result.reason, 1, 0, finding))
            continue

        attempts = await replay_engine.replay_chain(chain, session)
        det = determinism.summarize(attempts)
        success_count = det.success_count
        total = det.total_attempts
        baseline_resp = None
        mutated_resp = None
        for attempt in attempts:
            if len(attempt.responses) >= 2:
                baseline_resp = attempt.responses[-2]
                mutated_resp = attempt.responses[-1]
                break
            elif attempt.responses:
                mutated_resp = attempt.responses[-1]
        if mutated_resp is None:
            false_positives.append(FalsePositive(fid, anomaly, "no_response_replayed", total, success_count, finding))
            continue
        result = verifier.verify(fid, baseline_resp, mutated_resp, anomaly, context={"my_user_id": finding.get("my_user_id")})
        result.total_attempts = total
        result.reproduction_count = success_count
        result.success_rate = det.success_rate
        result.reproducible = det.stable
        result.evidence.update({"determinism": det.to_dict()})
        if det.stable and result.confirmed:
            confirmed.append(_make_confirmed(fid, finding, chain, result, stage1_context, poc_gen, session, impact_assessor))
        elif det.unstable:
            uncertain.append(UncertainFinding(fid, "unstable_reproduction_race_candidate", finding, total, success_count))
            if config.race_enabled:
                race = await RaceDetector().detect(chain, session, config.allowed_hosts, config.race_parallel_requests, config.race_timeout_ms)
                logs.append({"finding_id": fid, "race_result": race.__dict__})
        else:
            false_positives.append(FalsePositive(fid, anomaly, result.reason, total, success_count, finding))
        logs.append({"finding_id": fid, "attempts": [a.to_dict() for a in attempts], "verification": result.to_dict(), "determinism": det.to_dict()})

    write_confirmed_bugs(confirmed, config.output_dir)
    write_false_positives(false_positives, config.output_dir)
    write_uncertain(uncertain, config.output_dir)
    write_poc_library(confirmed, config.output_dir)
    write_verification_logs(logs, config.output_dir)
    stats = {"replayed_findings": len(logs), "replay_attempts": sum(len(x.get("attempts", [])) for x in logs)}
    report = generate_report(confirmed, false_positives, uncertain, stats)
    atomic_write_text(Path(config.output_dir, "report_verified.md"), report)
    atomic_write_text(Path(config.output_dir, "summary.json"), json.dumps({
        "confirmed": len(confirmed),
        "false_positives": len(false_positives),
        "uncertain": len(uncertain),
        "stats": stats,
        "rate_limit_events": replay_engine.rate_limiter.events,
    }, ensure_ascii=False, indent=2))
    return {"confirmed": len(confirmed), "false_positives": len(false_positives), "uncertain": len(uncertain), "output_dir": str(config.output_dir)}
