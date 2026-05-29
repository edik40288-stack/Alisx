from __future__ import annotations

import re
from typing import Any

from .runtime_schema import RuntimeSignal, make_signal

_GUARD_PATTERNS = [
    ("admin", re.compile(r"\b(?:isAdmin|adminOnly|requireAdmin|role\s*[=!]==?\s*['\"]admin|roles?\.includes\(['\"]admin)", re.I)),
    ("owner", re.compile(r"\b(?:isOwner|ownerOnly|requireOwner|role\s*[=!]==?\s*['\"]owner|roles?\.includes\(['\"]owner)", re.I)),
    ("auth", re.compile(r"\b(?:isAuthenticated|requireAuth|authGuard|beforeEach\s*\(|canActivate|authenticated)", re.I)),
    ("billing", re.compile(r"\b(?:billing|subscription|plan|premium|trialExpired|paymentFailed)", re.I)),
    ("permission", re.compile(r"\b(?:permissions?|can[A-Z][A-Za-z]+|allowedScopes?|entitlements?)", re.I)),
]


def detect_client_guards(scripts: list[str], runtime_events: list[dict[str, Any]] | None = None, top: int = 100) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for script in scripts[:300]:
        for guard_type, pattern in _GUARD_PATTERNS:
            for m in pattern.finditer(script[:1_000_000]):
                snippet = script[max(0, m.start() - 80): m.end() + 120].replace("\n", " ")[:260]
                key = f"{guard_type}:{snippet}"
                if key in seen:
                    continue
                seen.add(key)
                out.append(make_signal(
                    "client_side_guard",
                    "browser_runtime.client_guard_detector",
                    f"Client-side {guard_type} guard expression observed.",
                    confidence=0.66 if guard_type in {"admin", "owner", "permission"} else 0.55,
                    severity_hint="medium" if guard_type in {"admin", "owner", "billing"} else "info",
                    evidence={"guard_type": guard_type, "snippet": snippet},
                    related_role=guard_type if guard_type in {"admin", "owner"} else None,
                    next_action="Compare this client-side guard with backend Workflow role matrix and Object Tracker visibility.",
                ))
                if len(out) >= top:
                    return out
    for event in runtime_events or []:
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        text = " ".join(str(v) for v in data.values())[:1000]
        if any(word in text.lower() for word in ("guard", "permission", "admin", "owner", "billing")):
            key = f"runtime:{event.get('type')}:{text[:120]}"
            if key in seen:
                continue
            seen.add(key)
            out.append(make_signal(
                "client_side_guard_runtime",
                "browser_runtime.client_guard_detector",
                "Runtime event references client-side authorization or permission guard.",
                confidence=0.52,
                severity_hint="info",
                evidence={"event_type": event.get("type"), "preview": text[:300]},
                next_action="Correlate guard runtime event with backend access checks before proof.",
            ))
            if len(out) >= top:
                return out
    return out
