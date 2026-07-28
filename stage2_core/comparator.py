from __future__ import annotations

import json
import re
from typing import Any

from .config import Stage2Config
from .models import ResponseRecord, Mutation

ERROR_PATTERNS = re.compile(r"(sql syntax|traceback|stack trace|exception|undefined index|fatal error|segmentation fault|panic:|syntax error)", re.I)


def _json_keys(sample: str) -> set[str]:
    try:
        data = json.loads(sample)
    except Exception:
        return set()
    keys: set[str] = set()
    def walk(x: Any, prefix: str = "") -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                keys.add(path)
                walk(v, path)
        elif isinstance(x, list):
            for item in x[:3]:
                walk(item, prefix + "[]")
    walk(data)
    return keys


def _body_has_graphql_schema(sample: str) -> bool:
    text = (sample or "").lower()
    return "__schema" in text and ("querytype" in text or "mutationtype" in text or "types" in text)


def _looks_nontrivial_body(sample: str) -> bool:
    return bool(sample and len(sample.strip()) >= 80)


def compare_response(baseline: ResponseRecord, mutated: ResponseRecord, mutation: Mutation, config: Stage2Config) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    if baseline.error and not mutated.error:
        anomalies.append({"type": "mutation_recovered_error", "severity": "info", "detail": baseline.error})
    if mutated.error:
        anomalies.append({"type": "mutation_request_error", "severity": "info", "detail": mutated.error})
        return anomalies
    # Direct vulnerability-oriented predicates. These are candidates, not final proof.
    if mutation.mutation_type == "auth_bypass_no_credentials":
        if baseline.status in config.success_statuses and mutated.status in config.success_statuses and baseline.body_sha256 == mutated.body_sha256 and _looks_nontrivial_body(mutated.body_sample):
            anomalies.append({"type": "auth_bypass_same_response_without_credentials", "severity": "high", "baseline": baseline.status, "mutated": mutated.status})
        elif baseline.status in config.success_statuses and mutated.status in config.success_statuses and _looks_nontrivial_body(mutated.body_sample):
            anomalies.append({"type": "auth_bypass_success_without_credentials", "severity": "medium", "baseline": baseline.status, "mutated": mutated.status})

    if mutation.mutation_type == "graphql_probe" and mutated.status in config.success_statuses and _body_has_graphql_schema(mutated.body_sample):
        anomalies.append({"type": "graphql_introspection_or_schema_exposure", "severity": "high"})

    if mutation.mutation_type == "cors_probe_origin":
        acao = (mutated.headers.get("Access-Control-Allow-Origin") or mutated.headers.get("access-control-allow-origin") or "").strip()
        acac = (mutated.headers.get("Access-Control-Allow-Credentials") or mutated.headers.get("access-control-allow-credentials") or "").strip().lower()
        origin = str(mutation.mutated_value or "")
        if acao == origin and acac == "true":
            anomalies.append({"type": "credentialed_cors_origin_reflection", "severity": "high", "origin": origin})
        elif acao == "*" and acac == "true":
            anomalies.append({"type": "credentialed_cors_wildcard", "severity": "medium", "origin": origin})

    if baseline.status != mutated.status:
        severity = "medium"
        if baseline.status in config.access_denied_statuses and mutated.status in config.success_statuses:
            severity = "high"
        anomalies.append({"type": "status_change", "severity": severity, "baseline": baseline.status, "mutated": mutated.status})
    if baseline.body_sha256 and mutated.body_sha256 and baseline.body_sha256 != mutated.body_sha256:
        anomalies.append({"type": "body_hash_change", "severity": "info", "baseline_sha256": baseline.body_sha256, "mutated_sha256": mutated.body_sha256})
    if mutated.body_sample and ERROR_PATTERNS.search(mutated.body_sample):
        anomalies.append({"type": "technical_error_leak", "severity": "medium"})
    if baseline.body_sample and mutated.body_sample:
        b_keys = _json_keys(baseline.body_sample)
        m_keys = _json_keys(mutated.body_sample)
        added = sorted(m_keys - b_keys)[:20]
        removed = sorted(b_keys - m_keys)[:20]
        if added:
            anomalies.append({"type": "json_fields_added", "severity": "info", "fields": added})
        if removed:
            anomalies.append({"type": "json_fields_removed", "severity": "info", "fields": removed})
    if baseline.elapsed_seconds > 0:
        threshold = max(config.time_anomaly_min_seconds, baseline.elapsed_seconds * config.time_anomaly_multiplier)
        if mutated.elapsed_seconds >= threshold:
            anomalies.append({"type": "time_anomaly", "severity": "low", "baseline_seconds": baseline.elapsed_seconds, "mutated_seconds": mutated.elapsed_seconds})
    return anomalies


def finding_from_anomalies(endpoint_id: str, mutation: Mutation, anomalies: list[dict[str, Any]]) -> dict[str, Any] | None:
    important = [a for a in anomalies if a.get("severity") in {"high", "medium"}]
    if not important:
        return None
    vuln_signal_types = {
        "auth_bypass_same_response_without_credentials",
        "auth_bypass_success_without_credentials",
        "graphql_introspection_or_schema_exposure",
        "credentialed_cors_origin_reflection",
        "credentialed_cors_wildcard",
    }
    confidence = "strong_candidate" if any(a.get("type") in vuln_signal_types for a in important) else "candidate"
    return {
        "endpoint_id": endpoint_id,
        "mutation_id": mutation.id,
        "mutation_type": mutation.mutation_type,
        "parameter": mutation.parameter,
        "severity": "high" if any(a.get("severity") == "high" for a in important) else "medium",
        "status": "candidate_requires_manual_review",
        "anomalies": important,
        "confidence": confidence,
        "proof_note": "Candidate only. Proof replay/PoC generated when enabled; operator must confirm authorization and business context.",
    }
