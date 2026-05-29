from __future__ import annotations

from typing import Any


def extract_legacy_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "request_metadata": payload.get("request_metadata") or payload.get("request") or {},
        "response_metadata": payload.get("response_metadata") or payload.get("response") or {},
        "request_body": payload.get("request_body") or payload.get("body") or "",
        "response_body": payload.get("response_body") or payload.get("observed_body") or "",
        "role_information": payload.get("role_information") or payload.get("roles") or {},
    }
