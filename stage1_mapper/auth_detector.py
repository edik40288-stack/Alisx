from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .config import MapperConfig
from .models import AuthMarker, CapturedEndpoint


TWO_FA_RE = re.compile(r"(2fa|mfa|otp|one[-_ ]?time|verify|verification|sms|totp|authenticator|challenge)", re.I)
LOGGED_IN_RE = re.compile(r"(dashboard|account|profile|settings|logout|signout|cabinet|console|home)", re.I)

def is_2fa_url_or_text(value: str) -> bool:
    return bool(TWO_FA_RE.search(value or ""))

def is_logged_in_url_or_text(value: str) -> bool:
    return bool(LOGGED_IN_RE.search(value or ""))


@dataclass(slots=True)
class NetworkLedger:
    requests: dict[str, CapturedEndpoint] = field(default_factory=dict)
    endpoints: list[CapturedEndpoint] = field(default_factory=list)
    markers: list[AuthMarker] = field(default_factory=list)

    def request_seen(self, request_id: str, url: str, method: str, headers: dict[str, Any] | None = None, post_data: str | None = None) -> None:
        ep = CapturedEndpoint(
            url=url,
            method=method.upper(),
            request_headers={str(k): str(v) for k, v in (headers or {}).items()},
            post_data=post_data,
        )
        self.requests[request_id] = ep

    def response_seen(self, request_id: str, status: int, headers: dict[str, Any] | None = None, content_type: str | None = None) -> CapturedEndpoint | None:
        ep = self.requests.get(request_id)
        if not ep:
            return None
        ep.status = int(status)
        ep.response_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        ep.content_type = content_type or ep.response_headers.get("content-type") or ep.response_headers.get("Content-Type")
        self.endpoints.append(ep)
        return ep


class AuthDetector:
    def __init__(self, config: MapperConfig) -> None:
        self.config = config
        self._compiled_patterns = [re.compile(re.escape(p), re.I) for p in config.auth_success_url_patterns]

    def is_auth_like_request(self, endpoint: CapturedEndpoint) -> bool:
        url_lower = endpoint.url.lower()
        if any(p.search(endpoint.url) for p in self._compiled_patterns):
            return True
        if endpoint.post_data:
            body = endpoint.post_data.lower()
            if any(name.lower() in body for name in self.config.login_operation_names):
                return True
            try:
                parsed = json.loads(endpoint.post_data)
                operation = str(parsed.get("operationName", "")).lower() if isinstance(parsed, dict) else ""
                query = str(parsed.get("query", "")).lower() if isinstance(parsed, dict) else ""
                if any(name.lower() in operation or name.lower() in query for name in self.config.login_operation_names):
                    return True
            except Exception:
                pass
        return any(token in url_lower for token in ("login", "signin", "oauth", "callback", "auth"))

    def marker_for(self, endpoint: CapturedEndpoint, request_id: str | None = None) -> AuthMarker | None:
        if endpoint.status not in self.config.auth_success_statuses:
            return None
        if not self.is_auth_like_request(endpoint):
            return None
        reason = f"status={endpoint.status}; auth-like endpoint/body"
        return AuthMarker(
            url=endpoint.url,
            method=endpoint.method,
            status=endpoint.status,
            reason=reason,
            request_id=request_id,
        )
