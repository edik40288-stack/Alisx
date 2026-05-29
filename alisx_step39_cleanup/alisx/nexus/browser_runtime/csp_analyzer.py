from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal, stable_hash

WEAK_CSP_RE = re.compile(r"('unsafe-inline'|'unsafe-eval'|\*|data:|blob:)", re.I)


def analyze_csp(headers: list[dict[str, Any]], html_meta: list[str] | None = None) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    values: list[tuple[str, str]] = []
    for h in headers:
        for k, v in (h or {}).items():
            if str(k).lower() == "content-security-policy":
                values.append(("header", str(v)))
    for meta in html_meta or []:
        if "content-security-policy" in meta.lower():
            values.append(("meta", meta))
    if not values:
        out.append(make_signal(
            "missing_csp",
            "csp_analyzer",
            "No Content-Security-Policy observed in available runtime/capture material.",
            confidence=0.42,
            severity_hint="info",
            evidence={},
            next_action="Confirm on real browser response headers before treating as security weakness.",
        ))
        return out
    for source, value in values:
        weak = bool(WEAK_CSP_RE.search(value))
        missing_object = "object-src" not in value.lower()
        if weak or missing_object:
            sid = stable_hash({"source": source, "value": value})
            if sid in seen:
                continue
            seen.add(sid)
            out.append(make_signal(
                "weak_csp",
                "csp_analyzer",
                "CSP contains weak source expression or lacks object-src hardening.",
                confidence=0.62,
                severity_hint="low",
                evidence={"source": source, "csp": value[:1000], "weak_expression": weak, "missing_object_src": missing_object},
                next_action="Use as supporting evidence only; exploitability requires DOM/source correlation and Proof Core contract.",
            ))
    return out
