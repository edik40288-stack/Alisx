from __future__ import annotations

from typing import Any

from .models import ImpactAssessment, VerificationResult, ResponseRecord


class ImpactAssessor:
    SEVERITY_MAP = {
        "admin_access": "critical",
        "foreign_data_read": "high",
        "foreign_data_write": "high",
        "auth_bypass": "high",
        "sql_leak": "medium",
        "xss": "medium",
        "rate_limit_bypass": "low",
        "info_leak": "low",
    }

    def assess(self, finding: dict[str, Any], verification: VerificationResult, context: dict[str, Any] | None = None) -> ImpactAssessment:
        context = context or {}
        endpoint = str(finding.get("endpoint") or finding.get("url") or "")
        anomaly = verification.anomaly_type
        if not verification.confirmed:
            return ImpactAssessment("info", "unconfirmed", "Finding was not reproducible.", "Review manually or discard.")
        impact_type = self._impact_type(endpoint, anomaly, verification)
        severity = self.SEVERITY_MAP.get(impact_type, "medium")
        sensitivity = self._sensitivity_from_body(verification.evidence) or self._sensitivity_from_endpoint(endpoint)
        if sensitivity in {"pii", "financial", "medical", "admin"} and severity in {"medium", "low"}:
            severity = "high"
        return ImpactAssessment(
            severity=severity,  # type: ignore[arg-type]
            impact_type=impact_type,
            description=self._description(endpoint, impact_type, severity),
            recommendation=self._recommendation(impact_type),
            cwe_id=self._cwe(impact_type),
            sensitivity=sensitivity,
        )

    def _impact_type(self, endpoint: str, anomaly: str, verification: VerificationResult) -> str:
        e = endpoint.lower()
        if any(x in e for x in ("admin", "role", "permission", "manage", "staff", "console")):
            return "admin_access"
        if anomaly in {"idor", "bola", "foreign_data"}:
            return "foreign_data_read"
        if anomaly in {"auth_bypass", "unexpected_success"}:
            return "auth_bypass"
        if anomaly in {"technical_error", "sql_leak"}:
            return "sql_leak"
        if anomaly == "xss":
            return "xss"
        return "info_leak"

    def _sensitivity_from_endpoint(self, endpoint: str) -> str:
        e = endpoint.lower()
        if any(x in e for x in ("admin", "permission", "role")):
            return "admin"
        if any(x in e for x in ("invoice", "payment", "card", "bank", "balance")):
            return "financial"
        if any(x in e for x in ("patient", "medical", "health")):
            return "medical"
        if any(x in e for x in ("email", "phone", "profile", "address")):
            return "pii"
        return "unknown"

    def _sensitivity_from_body(self, evidence: dict[str, Any]) -> str | None:
        blob = str(evidence).lower()
        if any(x in blob for x in ("ssn", "passport", "email", "phone")):
            return "pii"
        if any(x in blob for x in ("card", "iban", "balance", "invoice")):
            return "financial"
        return None

    def _description(self, endpoint: str, impact_type: str, severity: str) -> str:
        return f"Confirmed {impact_type} on {endpoint or 'unknown endpoint'} with severity {severity}."

    def _recommendation(self, impact_type: str) -> str:
        mapping = {
            "admin_access": "Enforce server-side function-level authorization and role checks for every privileged endpoint.",
            "foreign_data_read": "Enforce object ownership checks on every object access path.",
            "foreign_data_write": "Enforce object ownership and write-scope checks before applying updates.",
            "auth_bypass": "Require authentication and authorization middleware on the endpoint and verify session binding.",
            "sql_leak": "Disable verbose errors and parameterize all database queries.",
            "xss": "Encode output, sanitize inputs, and apply a strict Content Security Policy.",
        }
        return mapping.get(impact_type, "Review access control and input validation for this endpoint.")

    def _cwe(self, impact_type: str) -> str | None:
        return {
            "admin_access": "CWE-285",
            "foreign_data_read": "CWE-639",
            "foreign_data_write": "CWE-639",
            "auth_bypass": "CWE-287",
            "sql_leak": "CWE-209",
            "xss": "CWE-79",
        }.get(impact_type)
