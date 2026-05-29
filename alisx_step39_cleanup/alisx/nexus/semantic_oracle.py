from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import sensitive_paths
from alisx.analyzers.noise import is_public_reference_only

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{7,}\d)(?!\d)")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
MONEY_RE = re.compile(r"(?i)\b(balance|amount|pnl|profit|loss|commission|fee|available|locked|equity|wallet|deposit|withdraw|transaction)\b")
SECRET_RE = re.compile(r"(?i)\b(token|secret|api[_-]?key|mfa|otp|session|authorization|cookie|private|jwt|bearer)\b")
PII_RE = re.compile(r"(?i)\b(kyc|passport|address|dob|birth|tax|iban|swift|card|document|identity|verification)\b")
ROLE_RE = re.compile(r"(?i)\b(role|admin|permission|verified|status|tier|group|owner|scope)\b")
OWNER_RE = re.compile(r"(?i)\b(owner[_-]?id|user[_-]?id|account[_-]?id|wallet[_-]?id|created[_-]?by|member[_-]?id|team[_-]?id)\b")
STATE_RE = re.compile(r"(?i)\b(unverified|verified|pending|submitted|approved|rejected|active|disabled|paid|free|invited|accepted|removed|locked)\b")
PUBLIC_MARKERS = ("country", "currency", "locale", "news", "captcha", "static", "public")


@dataclass
class SemanticSignal:
    source: str
    role: str
    url: str
    method: str
    severity: str
    category: str
    reason: str
    score: int
    markers: list[str]
    owner_hint: str = "unknown"
    leak_type: str = "unknown"


class DeepSemanticOracle:
    """Deep deterministic verdict layer.

    It understands PII, financial/account markers, secrets, role/status gates and
    public-reference false positives. It can score arbitrary response bodies and
    captured traffic. Optional LLM is intentionally not required; regex + structure
    analysis keeps the verdict reproducible.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports"):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)

    def analyze_body(self, body: Any) -> tuple[int, list[str]]:
        if body is None:
            return 0, []
        text = json.dumps(body, ensure_ascii=False, default=str)[:350_000]
        low = text.lower()
        markers: list[str] = []
        score = 0
        if any(x in low for x in PUBLIC_MARKERS) and len(text) < 5000:
            score -= 12
        emails = set(EMAIL_RE.findall(text))
        if emails:
            markers.append(f"emails:{len(emails)}"); score += min(38, len(emails) * 9)
        phones = set(PHONE_RE.findall(text))
        if phones:
            markers.append(f"phones:{len(phones)}"); score += min(22, len(phones) * 6)
        uuids = set(UUID_RE.findall(text))
        if uuids:
            markers.append(f"uuid:{len(uuids)}"); score += min(24, len(uuids) * 3)
        if MONEY_RE.search(text):
            markers.append("financial_terms"); score += 28
        if SECRET_RE.search(text):
            markers.append("secret/session_terms"); score += 34
        if PII_RE.search(text):
            markers.append("pii/kyc_terms"); score += 34
        if ROLE_RE.search(text):
            markers.append("role/state_terms"); score += 18
        if OWNER_RE.search(text):
            markers.append("owner_relation_terms"); score += 20
        if STATE_RE.search(text):
            markers.append("business_state_terms"); score += 16
        paths = sensitive_paths(body)
        if paths and not is_public_reference_only(paths):
            markers.append(f"sensitive_paths:{len(paths)}"); score += min(50, len(paths) * 7)
        if isinstance(body, dict):
            score += self._struct_score(body, markers)
        return max(0, min(score, 100)), sorted(set(markers))

    def _struct_score(self, obj: dict[str, Any], markers: list[str]) -> int:
        score = 0
        flat = json.dumps(obj, default=str).lower()[:200000]
        for key in ("user_id", "userid", "accountid", "walletid", "kycdata", "mfa_status", "fee_group", "commission", "balance", "available", "locked"):
            if key in flat:
                markers.append(key); score += 8
        if any(k in obj for k in ("data", "user", "account", "wallet", "profile", "session")):
            markers.append("business_object_shape"); score += 10
        return score

    def classify(self, body: Any) -> dict[str, Any]:
        score, markers = self.analyze_body(body)
        if score >= 80: severity = "critical"
        elif score >= 65: severity = "high"
        elif score >= 40: severity = "medium"
        elif score >= 20: severity = "low"
        else: severity = "info"
        leak_type = "private_data" if any(x.startswith("emails") or x in {"pii/kyc_terms", "secret/session_terms"} for x in markers) else "business_data" if score >= 30 else "none"
        return {"score": score, "severity": severity, "markers": markers, "leak_type": leak_type}

    def compare(self, control: Any, candidate: Any) -> dict[str, Any]:
        a = self.classify(control)
        b = self.classify(candidate)
        new_markers = sorted(set(b["markers"]) - set(a["markers"]))
        owner_or_state = any(m in new_markers for m in {"owner_relation_terms", "business_state_terms", "role/state_terms"})
        return {"control": a, "candidate": b, "score_delta": b["score"] - a["score"], "new_markers": new_markers, "owner_or_state_delta": owner_or_state, "signal": (b["score"] >= int(os.getenv("ALISX_ORACLE_COMPARE_SIGNAL", "45")) and b["score"] > a["score"]) or owner_or_state}

    def run(self) -> list[SemanticSignal]:
        signals: list[SemanticSignal] = []
        for e in load_dir(self.input_dir):
            cls = self.classify(e.response_body)
            if cls["score"] < int(os.getenv("ALISX_ORACLE_MIN_SCORE", "25")):
                continue
            category = cls["leak_type"] if cls["leak_type"] != "none" else "business_data"
            owner_hint = "role_bound" if e.role.value in {"attacker", "victim"} else "unknown"
            signals.append(SemanticSignal(e.source, e.role.value, e.url, e.method, cls["severity"], category, "response contains non-public semantic markers", cls["score"], cls["markers"], owner_hint, cls["leak_type"]))
        signals.sort(key=lambda s: s.score, reverse=True)
        return signals

    def write(self) -> dict[str, Any]:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        signals = self.run()
        data = {"total": len(signals), "signals": [asdict(x) for x in signals[:1500]]}
        (self.reports_dir / "DEEP_SEMANTIC_ORACLE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        by_sev: dict[str, int] = {}
        for s in signals:
            by_sev[s.severity] = by_sev.get(s.severity, 0) + 1
        lines = ["# Deep Semantic Oracle 9.2", "", f"Signals: **{len(signals)}**", "", "## By severity"]
        for k, v in sorted(by_sev.items()): lines.append(f"- {k}: {v}")
        lines += ["", "## Top semantic findings"]
        for s in signals[:200]:
            lines.append(f"- **{s.severity}** score={s.score} type=`{s.leak_type}` `{s.method} {s.url}` role=`{s.role}` markers={', '.join(s.markers[:8])}")
        (self.reports_dir / "DEEP_SEMANTIC_ORACLE.md").write_text("\n".join(lines), encoding="utf-8")
        return data


def run_semantic_oracle(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> dict[str, Any]:
    return DeepSemanticOracle(input_dir, reports_dir).write()
