from __future__ import annotations

import json
import re
from typing import Any

from .models import ResponseRecord, VerificationResult, DeterminismResult


SQL_ERROR_PATTERNS = [
    r"SQL syntax.*error",
    r"mysql_fetch",
    r"ORA-\d+",
    r"PostgreSQL.*ERROR",
    r"unclosed quotation mark",
    r"SQLiteException",
    r"ODBC SQL",
    r"SQLSTATE",
]
TRACE_PATTERNS = [r"Traceback \(most recent call last\)", r"Exception in thread", r"Stack trace", r"at [\w.$]+\([\w.$]+:\d+\)"]


class DifferentialVerifier:
    def verify(
        self,
        finding_id: str,
        baseline_response: ResponseRecord | None,
        mutated_response: ResponseRecord,
        anomaly_type: str,
        context: dict[str, Any] | None = None,
    ) -> VerificationResult:
        context = context or {}
        anomaly_type = anomaly_type or "unknown"
        evidence: dict[str, Any] = {}
        confirmed = False
        reason = "no matching oracle"

        if mutated_response.error:
            return VerificationResult(finding_id, "error", False, False, 0, 1, 0.0, anomaly_type, mutated_response.error)

        if anomaly_type in {"status_change", "unexpected_success", "auth_bypass", "idor", "bola"}:
            b_status = baseline_response.status if baseline_response else context.get("expected_baseline_status", 403)
            if b_status in {401, 403, 404} and 200 <= mutated_response.status < 300:
                confirmed = True
                reason = f"baseline/status expectation {b_status} changed to {mutated_response.status}"
                evidence["baseline_status"] = b_status
                evidence["mutated_status"] = mutated_response.status
            elif baseline_response and baseline_response.status != mutated_response.status:
                confirmed = True
                reason = f"status changed from {baseline_response.status} to {mutated_response.status}"

        if not confirmed and anomaly_type in {"foreign_data", "idor", "bola"}:
            my_id = context.get("my_user_id") or context.get("subject_id")
            body = mutated_response.json()
            if body is not None and my_id is not None and self._check_foreign_data(body, my_id):
                confirmed = True
                reason = "response contains foreign identifier"
                evidence["my_id"] = my_id

        if not confirmed and anomaly_type in {"technical_error", "sql_leak", "server_error"}:
            if self._check_sql_leak(mutated_response.body_text) or self._check_trace_leak(mutated_response.body_text):
                confirmed = True
                reason = "technical error / stack trace / SQL leak reproduced"

        if not confirmed and anomaly_type in {"schema_change", "new_fields", "field_leak"} and baseline_response:
            diff = self._json_shape_diff(baseline_response.json(), mutated_response.json())
            if diff:
                confirmed = True
                reason = "JSON response shape changed"
                evidence["shape_diff"] = diff[:50]

        status = "confirmed" if confirmed else "false_positive"
        return VerificationResult(
            finding_id=finding_id,
            status=status,
            confirmed=confirmed,
            reproducible=confirmed,
            reproduction_count=1 if confirmed else 0,
            total_attempts=1,
            success_rate=1.0 if confirmed else 0.0,
            anomaly_type=anomaly_type,
            reason=reason,
            evidence=evidence,
        )

    def _check_foreign_data(
        self,
        body: Any,
        my_id: str | int,
        id_fields: list[str] | None = None,
        *,
        depth: int = 0,
        max_depth: int = 20,
        seen: set[int] | None = None,
    ) -> bool:
        """Bounded recursive ID oracle.

        JSON produced by requests/json.loads is acyclic, but this guard keeps the
        verifier safe when unit tests or custom integrations pass Python objects
        with self-references or very deep nesting.
        """
        if depth > max_depth:
            return False
        id_fields = id_fields or ["id", "user_id", "userId", "account_id", "owner_id", "patient_id", "profile_id"]
        my = str(my_id)
        if seen is None:
            seen = set()
        if isinstance(body, (dict, list)):
            obj_id = id(body)
            if obj_id in seen:
                return False
            seen.add(obj_id)
        if isinstance(body, dict):
            for k, v in body.items():
                if k in id_fields and v is not None and str(v) != my:
                    return True
                if self._check_foreign_data(v, my_id, id_fields, depth=depth + 1, max_depth=max_depth, seen=seen):
                    return True
        elif isinstance(body, list):
            for x in body:
                if self._check_foreign_data(x, my_id, id_fields, depth=depth + 1, max_depth=max_depth, seen=seen):
                    return True
        return False

    def _check_sql_leak(self, body: str) -> bool:
        return any(re.search(p, body or "", re.I) for p in SQL_ERROR_PATTERNS)

    def _check_trace_leak(self, body: str) -> bool:
        return any(re.search(p, body or "", re.I) for p in TRACE_PATTERNS)

    def _json_shape_diff(
        self,
        a: Any,
        b: Any,
        prefix: str = "",
        *,
        depth: int = 0,
        max_depth: int = 20,
        seen: set[tuple[int, int]] | None = None,
    ) -> list[str]:
        """Return structural JSON differences with depth/cycle guards."""
        if depth > max_depth:
            return []
        if not isinstance(a, (dict, list)) or not isinstance(b, (dict, list)):
            return []
        if seen is None:
            seen = set()
        pair = (id(a), id(b))
        if pair in seen:
            return []
        seen.add(pair)
        diffs: list[str] = []
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) ^ set(b)):
                diffs.append(f"{prefix}.{key}" if prefix else str(key))
            for key in sorted(set(a) & set(b)):
                diffs.extend(
                    self._json_shape_diff(
                        a[key],
                        b[key],
                        f"{prefix}.{key}" if prefix else str(key),
                        depth=depth + 1,
                        max_depth=max_depth,
                        seen=seen,
                    )
                )
        elif isinstance(a, list) and isinstance(b, list) and a and b:
            diffs.extend(self._json_shape_diff(a[0], b[0], prefix + "[]", depth=depth + 1, max_depth=max_depth, seen=seen))
        return diffs


class DeterminismChecker:
    def summarize(self, attempts) -> DeterminismResult:
        total = len(attempts or [])
        if total == 0:
            return DeterminismResult(stable=False, unstable=False, failed=True, success_count=0, total_attempts=0, success_rate=0.0)
        success_count = sum(1 for a in attempts if getattr(a, "success", False))
        success_rate = success_count / total
        stable = success_rate == 1.0
        unstable = 0.0 < success_rate < 1.0
        failed = success_rate == 0.0
        return DeterminismResult(stable=stable, unstable=unstable, failed=failed, success_count=success_count, total_attempts=total, success_rate=success_rate)

    async def check(self, chain, session_secrets, replay_engine) -> DeterminismResult:
        attempts = await replay_engine.replay_chain(chain, session_secrets)
        return self.summarize(attempts)
