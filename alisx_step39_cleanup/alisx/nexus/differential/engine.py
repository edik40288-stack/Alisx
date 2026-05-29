from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.loader import load_dir

from .anomaly_ranker import rank_anomalies
from .body_similarity import body_delta
from .cache_signal_analyzer import cache_delta
from .cache_anomaly_detector import cache_anomaly_delta
from .header_diff import cookie_delta, header_delta
from .latency_distribution import latency_percentile_delta
from .models import DifferentialFinding, DifferentialRunResult
from .response_fingerprint import fingerprint_response
from .object_leak_detector import object_leak_delta
from .permission_language_detector import permission_language_delta
from .side_effect_detector import side_effect_delta
from .semantic_delta import semantic_body_delta
from .side_effect_v2 import side_effect_v2_delta
from .timing_analyzer import timing_delta


def _role(env: Any) -> str:
    r = getattr(env, "role", "unknown")
    return getattr(r, "value", str(r)) or "unknown"


def _method(env: Any) -> str:
    return str(getattr(env, "method", "GET") or "GET").upper()


def _url(env: Any) -> str:
    return str(getattr(env, "url", "") or "")


def _endpoint(env: Any) -> str:
    return f"{_method(env)} {normalize_endpoint(_url(env))}"


def _bodyish(env: Any) -> str:
    parts = []
    for name in ("body", "request_body", "post_data", "payload"):
        val = getattr(env, name, None)
        if val is not None:
            try:
                parts.append(json.dumps(val, sort_keys=True, default=str))
            except Exception:
                parts.append(str(val))
    return " ".join(parts)[:5000]


def _request_signature(env: Any) -> str:
    # Stable enough to pair repeated same route, loose enough to catch mutations.
    return f"{_endpoint(env)}::{hash(_bodyish(env)) % 1000000}"


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _write_md(path: Path, result: DifferentialRunResult) -> None:
    lines = [
        "# Differential Engine",
        "",
        "Canonical response differential layer. It fingerprints baseline/mutated responses and promotes only ranked micro-differences.",
        "",
        f"- Compared pairs: **{result.compared_pairs}**",
        f"- Fingerprinted responses: **{result.fingerprinted_responses}**",
        f"- Findings: **{result.total_findings}**",
        "",
        "## Top signal types",
    ]
    for k, v in result.top_signal_types.items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Top findings"]
    for f in result.findings[:50]:
        lines += [
            f"### {f.signal_type} — {f.severity_hint}",
            f"- Confidence: `{f.confidence}`",
            f"- Endpoint: `{f.baseline_endpoint}` → `{f.mutated_endpoint}`",
            f"- Replay required: `{f.replay_required}`",
            f"- Evidence keys: `{', '.join(sorted(f.evidence.keys()))}`",
            "",
        ]
    if result.notes:
        lines += ["## Notes"] + [f"- {n}" for n in result.notes]
    path.write_text("\n".join(lines), encoding="utf-8")


class DifferentialEngine:
    """Single owner for response diffing and anomaly promotion."""

    def __init__(self, *, max_pairs_per_endpoint: int = 12) -> None:
        self.max_pairs_per_endpoint = max_pairs_per_endpoint

    def compare_pair(self, baseline: Any, mutated: Any, account_context: dict[str, Any] | None = None) -> list[DifferentialFinding]:
        bf = fingerprint_response(baseline)
        mf = fingerprint_response(mutated)
        bdelta = body_delta(bf, mf)
        hdelta = header_delta(bf, mf)
        cdelta = cookie_delta(bf, mf)
        tdelta = timing_delta(bf, mf)
        cadelta = cache_delta(bf, mf)
        sdelta = side_effect_delta(bf, mf)
        semantic = semantic_body_delta(baseline, mutated)
        object_leak = object_leak_delta(bf, mf, account_context or {})
        permission_language = permission_language_delta(bf, mf, baseline, mutated)
        cache_anomaly = cache_anomaly_delta(cadelta, hdelta)
        latency_distribution = latency_percentile_delta(bf, mf)
        side_effects_v2 = side_effect_v2_delta(
            semantic=semantic,
            object_leak=object_leak,
            permission_language=permission_language,
            cache_anomaly=cache_anomaly,
            latency_distribution=latency_distribution,
        )
        return rank_anomalies(
            endpoint=_endpoint(baseline),
            mutated_endpoint=_endpoint(mutated),
            account_context=account_context or {},
            body=bdelta,
            headers=hdelta,
            cookies=cdelta,
            timing=tdelta,
            cache=cadelta,
            side_effects=sdelta,
            semantic=semantic,
            object_leak=object_leak,
            permission_language=permission_language,
            cache_anomaly=cache_anomaly,
            latency_distribution=latency_distribution,
            side_effects_v2=side_effects_v2,
        )

    def run(self, envs: list[Any]) -> DifferentialRunResult:
        by_endpoint: dict[str, list[Any]] = defaultdict(list)
        for env in envs:
            by_endpoint[_endpoint(env)].append(env)

        findings: list[DifferentialFinding] = []
        compared = 0
        fingerprinted = 0
        notes: list[str] = []

        for endpoint, rows in by_endpoint.items():
            if len(rows) < 2:
                continue
            # Prefer cross-role pairs, then same-route repeated observations.
            rows = rows[: self.max_pairs_per_endpoint * 2]
            pairs: list[tuple[Any, Any]] = []
            for i, a in enumerate(rows):
                for b in rows[i + 1 :]:
                    if _role(a) != _role(b):
                        pairs.append((a, b))
            if not pairs:
                pairs = [(rows[i], rows[i + 1]) for i in range(min(len(rows) - 1, self.max_pairs_per_endpoint))]
            for a, b in pairs[: self.max_pairs_per_endpoint]:
                ctx = {
                    "baseline_role": _role(a),
                    "mutated_role": _role(b),
                    "baseline_url": _url(a),
                    "mutated_url": _url(b),
                    "pairing": "cross_role" if _role(a) != _role(b) else "same_role_repeat",
                }
                try:
                    fs = self.compare_pair(a, b, ctx)
                    compared += 1
                    fingerprinted += 2
                    findings.extend(fs)
                except Exception as exc:
                    notes.append(f"Pair skipped for {endpoint}: {type(exc).__name__}: {exc}")

        # Deduplicate by signal + endpoint + compact evidence hash.
        dedup: dict[str, DifferentialFinding] = {}
        for f in findings:
            key = f"{f.signal_type}|{f.baseline_endpoint}|{json.dumps(f.evidence, sort_keys=True, default=str)[:500]}"
            if key not in dedup or f.confidence > dedup[key].confidence:
                dedup[key] = f
        final = sorted(dedup.values(), key=lambda f: f.confidence, reverse=True)
        counts = Counter(f.signal_type for f in final)
        return DifferentialRunResult(
            generated_at=time.time(),
            compared_pairs=compared,
            fingerprinted_responses=fingerprinted,
            total_findings=len(final),
            findings=final[:500],
            top_signal_types=dict(counts.most_common(20)),
            notes=notes[:50],
        )


def _load_memory_feedback(reports_dir: Path) -> dict[str, Any]:
    for name in ("MEMORY_FEEDBACK.json", "MEMORY_V3.json"):
        path = reports_dir / name
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if name == "MEMORY_V3.json":
                return ((data.get("feedback_loop") or {}).get("adaptive_budget") or {})
            return data.get("adaptive_budget") or data
        except Exception:
            return {}
    return {}


def _finding_aliases(f: DifferentialFinding) -> set[str]:
    aliases = {str(f.baseline_endpoint or ""), str(f.mutated_endpoint or "")}
    return {a for a in aliases if a}


def _apply_memory_noise_suppression(result: DifferentialRunResult, feedback: dict[str, Any]) -> DifferentialRunResult:
    directives = {str(d.get("endpoint_key")): d for d in (feedback.get("directives") or []) if isinstance(d, dict) and d.get("endpoint_key")} if isinstance(feedback, dict) else {}
    if not directives:
        return result
    kept: list[DifferentialFinding] = []
    suppressed = 0
    for f in result.findings:
        directive = None
        for alias in _finding_aliases(f):
            directive = directives.get(alias)
            if directive:
                break
        if directive and directive.get("noise_suppression") == "strict" and f.confidence < 0.45:
            suppressed += 1
            continue
        if directive:
            f.evidence.setdefault("memory_feedback", directive)
        kept.append(f)
    if suppressed:
        result.notes.append(f"Learning Loop V2 suppressed {suppressed} low-confidence noisy differential findings.")
    result.findings = kept
    result.total_findings = len(kept)
    result.top_signal_types = dict(Counter(f.signal_type for f in kept).most_common(20))
    return result


def run_differential_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 500) -> DifferentialRunResult:
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    engine = DifferentialEngine()
    result = engine.run(envs)
    result = _apply_memory_noise_suppression(result, _load_memory_feedback(reports_dir))
    result.findings = result.findings[:top]
    result.total_findings = len(result.findings)
    _write_json(reports_dir / "DIFFERENTIAL_ENGINE.json", asdict(result))
    _write_md(reports_dir / "DIFFERENTIAL_ENGINE.md", result)
    return result
