from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Mapping
from urllib.parse import urljoin, urlparse

PRIVILEGED_TERMS = {
    "admin", "administrator", "backoffice", "console", "control", "dashboard", "manage", "manager",
    "staff", "operator", "moderator", "moderation", "internal", "system", "root", "superuser",
    "security", "permissions", "roles", "role", "acl", "access", "billing", "invoice", "payment",
    "support", "crm", "cms", "portal", "panel", "ops", "operations", "reports", "audit",
}

HEADER_URL_RE = re.compile(r"https?://[^\s'\"<>;,]+", re.I)


@dataclass(slots=True)
class ScopeCandidate:
    url: str
    host: str
    scope_status: str
    score: float
    source: str
    signals: list[str] = field(default_factory=list)
    first_seen_in: str | None = None


class ScopeDiscovery:
    """Finds hidden privileged/scope candidates without requiring operator-defined names.

    The .env only decides boundaries. The classifier owns the discovery knowledge.
    """

    def __init__(self, config) -> None:
        self.config = config
        self._candidates: dict[str, ScopeCandidate] = {}

    def observe_url(self, url: str, source: str, first_seen_in: str | None = None) -> None:
        if not self.config.scope_discovery:
            return
        parsed = urlparse(urljoin(first_seen_in or self.config.target_url, url))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return
        full = parsed.geturl()
        host = parsed.hostname.lower()
        signals = self._signals(parsed)
        if not signals and self.config.is_allowed_url(full):
            return
        scope_status = "allowed" if self.config.is_allowed_url(full) else "out_of_scope_candidate"
        score = min(1.0, 0.12 * len(signals) + (0.25 if scope_status == "out_of_scope_candidate" else 0.0))
        if signals or scope_status == "out_of_scope_candidate":
            self._merge(full, host, scope_status, score, source, signals, first_seen_in)

    def observe_headers(self, headers: Mapping[str, str], source_url: str) -> None:
        if not self.config.scope_discovery:
            return
        for name, value in headers.items():
            lname = name.lower()
            if lname in {"location", "content-security-policy", "content-security-policy-report-only", "link", "access-control-allow-origin", "set-cookie"}:
                for match in HEADER_URL_RE.findall(value or ""):
                    self.observe_url(match, f"header:{name}", source_url)
            if lname == "set-cookie" and "domain=" in (value or "").lower():
                # Cookie domains are not URLs, but they reveal sibling scope candidates.
                for part in value.split(";"):
                    if part.strip().lower().startswith("domain="):
                        domain = part.split("=", 1)[1].strip().lstrip(".")
                        if domain:
                            self.observe_url(f"https://{domain}/", "header:set-cookie-domain", source_url)

    def _signals(self, parsed) -> list[str]:
        text = f"{parsed.hostname or ''} {parsed.path} {parsed.query}".lower()
        signals: list[str] = []
        for term in PRIVILEGED_TERMS:
            if re.search(rf"(^|[^a-z0-9]){re.escape(term)}([^a-z0-9]|$)", text):
                signals.append(f"privileged_term:{term}")
        if parsed.hostname and parsed.hostname != urlparse(self.config.target_url).hostname:
            signals.append("sibling_or_external_host")
        if any(code in parsed.path.lower() for code in ("/403", "/401", "forbidden", "unauthorized")):
            signals.append("access_control_hint")
        # High-value framework path hints, not operator configured.
        if any(x in parsed.path.lower() for x in ("/wp-admin", "/adminer", "/phpmyadmin", "/grafana", "/kibana")):
            signals.append("known_admin_surface_pattern")
        return sorted(set(signals))

    def _merge(self, url: str, host: str, status: str, score: float, source: str, signals: list[str], first_seen_in: str | None) -> None:
        if len(self._candidates) >= self.config.max_scope_candidates and url not in self._candidates:
            return
        old = self._candidates.get(url)
        if old:
            old.score = max(old.score, score)
            old.signals = sorted(set(old.signals + signals))[:50]
            if old.scope_status != "allowed" and status == "allowed":
                old.scope_status = "allowed"
            return
        self._candidates[url] = ScopeCandidate(url=url, host=host, scope_status=status, score=score, source=source, signals=signals, first_seen_in=first_seen_in)

    @property
    def candidates(self) -> list[ScopeCandidate]:
        return sorted(self._candidates.values(), key=lambda c: (-c.score, c.host, c.url))

    def export_json(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {"count": len(self._candidates), "candidates": [asdict(c) for c in self.candidates]}
        p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
