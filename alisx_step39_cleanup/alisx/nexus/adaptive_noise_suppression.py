from __future__ import annotations

"""Adaptive pre-run noise suppression for ALIS X.

This module does not delete the original capture. It builds a curated input copy
for heavy model/hunter stages and writes an explicit filter report. The original
raw capture remains the evidence source of truth.
"""

import json
import os
import re
import shutil
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir

NOISE_RE = re.compile(r"(_next/static|/static/|\.js($|\?)|\.css($|\?)|\.png($|\?)|\.jpg($|\?)|\.jpeg($|\?)|\.svg($|\?)|\.ico($|\?)|cdn-cgi/rum|analytics|sentry|rum|telemetry|hotjar|segment|gtag|favicon|manifest\.json|charting_library|cointelegraph|countries|currencies|locales|translations)", re.I)
VALUE_RE = re.compile(r"(graphql|kyc|session|security|settings|profile|wallet|account|transaction|affiliate|referral|billing|api.?key|developer|withdraw|deposit|beneficiar|customer|user|oauth|idpresponse|2fa|mfa|payout|order|trade|balance)", re.I)
PRIVATE_RE = re.compile(r"(email|phone|mfa|kyc|balance|wallet|account|session|token|api[_-]?key|beneficiary|transaction|userId|user_id|customerId|customer_id|owner|role|status)", re.I)


@dataclass
class NoiseSuppressionResult:
    generated_at: float
    raw_request_count: int
    kept_request_count: int
    suppressed_request_count: int
    noise_ratio_raw: float
    noise_ratio_filtered: float
    filtered_input_dir: str
    mode: str = "curated_copy"
    reasons: dict[str, int] = field(default_factory=dict)
    top_domains: dict[str, int] = field(default_factory=dict)
    paired_endpoint_count: int = 0
    high_value_count: int = 0
    notes: list[str] = field(default_factory=list)


def _endpoint_key(url: str) -> str:
    try:
        p = urlparse(url)
        path = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}", "/{uuid}", p.path)
        path = re.sub(r"/\d{5,}", "/{num}", path)
        return f"{p.netloc}{path}"
    except Exception:
        return url


def _safe_name(source: str, i: int) -> str:
    p = Path(source)
    name = p.name if p.name.endswith(".json") else f"request_{i:05d}.json"
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def _classify(env: Any, paired_keys: set[str]) -> tuple[bool, str, int]:
    url = str(getattr(env, "url", ""))
    method = str(getattr(env, "method", "GET")).upper()
    role = getattr(getattr(env, "role", None), "value", str(getattr(env, "role", "unknown")))
    key = _endpoint_key(url)
    blob = json.dumps({"url": url, "method": method, "body": getattr(env, "body", None), "response": getattr(env, "response_body", None)}, default=str, ensure_ascii=False)[:60000]
    score = 0
    reasons: list[str] = []
    if VALUE_RE.search(url) or VALUE_RE.search(blob):
        score += 40; reasons.append("high_value")
    if PRIVATE_RE.search(blob):
        score += 25; reasons.append("private_marker")
    if method not in {"GET", "HEAD", "OPTIONS"}:
        score += 12; reasons.append("non_get")
    if key in paired_keys and role in {"attacker", "victim"}:
        score += 25; reasons.append("paired")
    if "graphql" in url.lower() or "query" in blob[:3000].lower() or "operationname" in blob[:3000].lower():
        score += 45; reasons.append("graphql")
    if NOISE_RE.search(url):
        score -= 55; reasons.append("static_or_telemetry")
    # Keep a bounded amount of route/navigation context even if it looks generic.
    if method == "GET" and not NOISE_RE.search(url) and len(url) < 240:
        score += 8; reasons.append("route_context")
    keep = score >= int(os.getenv("ALISX_NOISE_PREFILTER_THRESHOLD", "18"))
    return keep, "+".join(reasons) or "low_signal", score


def run_adaptive_noise_suppression(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    output_dir: str | Path | None = None,
    *,
    max_noise_sample: int | None = None,
) -> NoiseSuppressionResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    if output_dir is None:
        output_dir = reports_dir.parent / "runtime" / "filtered_input"
    output_dir = Path(output_dir)
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    reqs = load_dir(input_dir)
    paired: dict[str, set[str]] = defaultdict(set)
    domains = Counter()
    for r in reqs:
        role = getattr(getattr(r, "role", None), "value", str(getattr(r, "role", "unknown")))
        paired[_endpoint_key(r.url)].add(role)
        try:
            domains[urlparse(r.url).netloc] += 1
        except Exception:
            pass
    paired_keys = {k for k, roles in paired.items() if {"attacker", "victim"} <= roles}

    reasons = Counter()
    kept = 0; suppressed = 0; raw_noise = 0; filtered_noise = 0; high_value = 0; noise_sample = 0
    max_noise_sample = max_noise_sample if max_noise_sample is not None else int(os.getenv("ALISX_NOISE_CONTEXT_SAMPLE", "25"))
    for i, r in enumerate(reqs, 1):
        is_noise = bool(NOISE_RE.search(r.url))
        raw_noise += int(is_noise)
        keep, reason, score = _classify(r, paired_keys)
        if VALUE_RE.search(r.url) or "graphql" in r.url.lower():
            high_value += 1
        # Keep a tiny sample of noise as side-channel context, never enough to dominate.
        if not keep and is_noise and noise_sample < max_noise_sample:
            keep = True; reason = f"noise_context_sample:{reason}"; noise_sample += 1
        reasons[reason] += 1
        if keep:
            kept += 1
            filtered_noise += int(is_noise)
            src = Path(r.source)
            dst = output_dir / _safe_name(r.source, i)
            try:
                shutil.copy2(src, dst)
            except Exception:
                payload = {
                    "capture_role": getattr(getattr(r, "role", None), "value", str(getattr(r, "role", "unknown"))),
                    "request": {"url": r.url, "method": r.method, "headers": r.headers, "body": r.body},
                    "response": {"status": r.status, "body": r.response_body},
                    "source": r.source,
                    "noise_filter_score": score,
                }
                dst.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        else:
            suppressed += 1

    result = NoiseSuppressionResult(
        generated_at=time.time(),
        raw_request_count=len(reqs),
        kept_request_count=kept,
        suppressed_request_count=suppressed,
        noise_ratio_raw=(raw_noise / len(reqs)) if reqs else 0.0,
        noise_ratio_filtered=(filtered_noise / kept) if kept else 0.0,
        filtered_input_dir=str(output_dir),
        reasons=dict(reasons.most_common(30)),
        top_domains=dict(domains.most_common(12)),
        paired_endpoint_count=len(paired_keys),
        high_value_count=high_value,
        notes=[
            "Original capture is preserved; heavy stages may use filtered_input for speed and lower false-positive pressure.",
            "GraphQL, paired endpoints, private markers and high-value authenticated surfaces are retained aggressively.",
        ],
    )
    _write(result, reports_dir)
    return result


def _write(result: NoiseSuppressionResult, reports_dir: Path) -> None:
    data = asdict(result)
    (reports_dir / "ADAPTIVE_NOISE_SUPPRESSION.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — Adaptive Noise Suppression",
        "",
        "Pre-run capture curator. It never deletes raw evidence; it creates a filtered copy for expensive reasoning/hunter stages.",
        "",
        f"- raw requests: **{result.raw_request_count}**",
        f"- kept for heavy stages: **{result.kept_request_count}**",
        f"- suppressed: **{result.suppressed_request_count}**",
        f"- raw noise ratio: **{result.noise_ratio_raw:.2%}**",
        f"- filtered noise ratio: **{result.noise_ratio_filtered:.2%}**",
        f"- paired endpoints retained: **{result.paired_endpoint_count}**",
        f"- high-value requests: **{result.high_value_count}**",
        f"- filtered input dir: `{result.filtered_input_dir}`",
        "",
        "## Reasons",
    ]
    for k, v in result.reasons.items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Notes"] + [f"- {x}" for x in result.notes]
    (reports_dir / "ADAPTIVE_NOISE_SUPPRESSION.md").write_text("\n".join(lines), encoding="utf-8")
