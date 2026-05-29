from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.env_policy import lab_max_power_enabled
try:
    from alisx.analyzers.capabilities import normalize_endpoint
except Exception:  # pragma: no cover
    def normalize_endpoint(url: str) -> str:
        try:
            p = urlparse(url)
            return p.path or url
        except Exception:
            return url


TERMINAL_VERDICTS = ("CONFIRMED", "PROTECTED", "FALSE_POSITIVE", "DEAD")
NORMAL_BOUNDARY_TERMINAL_VERDICTS = ("SAFE_BOUNDARY_READY",)
MAX_POWER_EXECUTION_VERDICTS = ("MAX_POWER_EXECUTION_READY", "MAX_POWER_EXECUTE_TO_IMPACT")
RETRY_VERDICTS = ("SUSPECT", "REPLAY_FAILED", "TIMEOUT", "NEEDS_MORE_EVIDENCE", "BOUNDARY_PRESSURE_NEEDED")
HIGH_VALUE = ("graphql", "wallet", "kyc", "account", "settings", "security", "session", "transaction", "withdraw", "deposit", "affiliate", "profile", "api")


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _endpoint_key(method: str, url: str) -> str:
    method = (method or "GET").upper()
    try:
        p = urlparse(url)
        path = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}", "/{uuid}", p.path)
        path = re.sub(r"/\d{4,}", "/{num}", path)
        return f"{method} {p.netloc}{path}"
    except Exception:
        return f"{method} {url}"


def _hash(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)[:16000]
    return hashlib.sha1(blob.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _iter_report_rows(reports_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(reports_dir.glob("*.json")):
        if path.name in {"UNIFIED_MEMORY.json", "CONTROL_BRAIN.json"}:
            continue
        data = _read_json(path, None)
        candidates: list[Any]
        if isinstance(data, list):
            candidates = data
        elif isinstance(data, dict):
            candidates = []
            for key in ("results", "tasks", "findings", "chains", "threads", "proofs", "items", "directives", "signals"):
                val = data.get(key)
                if isinstance(val, list):
                    candidates.extend(val)
            if not candidates and any(k in data for k in ("request_count", "blockers", "next_actions", "stages", "platform_type")):
                candidates = [data]
        else:
            candidates = []
        for item in candidates[:1000]:
            if isinstance(item, dict):
                row = dict(item)
                row["_source_report"] = path.name
                row["_row_hash"] = _hash(row)
                rows.append(row)
    return rows


def _extract_endpoint(row: dict[str, Any]) -> tuple[str, str]:
    raw = str(row.get("endpoint") or row.get("target") or row.get("target_endpoint") or row.get("url") or row.get("route") or "")
    method = str(row.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+)$", raw.strip(), re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2).strip()
    return method, raw


def _family(text: str) -> str:
    t = text.lower()
    for x in HIGH_VALUE:
        if x in t:
            return x
    return "business"


@dataclass
class MemoryItem:
    key: str
    family: str
    roles: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    verdicts: dict[str, int] = field(default_factory=dict)
    status: str = "not_checked"
    last_seen: float = 0.0
    evidence_count: int = 0
    next_policy: str = "inspect"


@dataclass
class UnifiedMemoryResult:
    generated_at: float
    request_count: int
    report_rows: int
    endpoint_count: int
    checked_count: int
    not_checked_count: int
    duplicate_rows: int
    stale_reports: list[str] = field(default_factory=list)
    next_best_actions: list[str] = field(default_factory=list)
    coverage: list[MemoryItem] = field(default_factory=list)


class UnifiedMemory:
    """Persistent-ish run memory built from capture and every report.

    It answers four questions for the control brain:
    what exists, what was checked, what is duplicated, and what deserves the next run.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> UnifiedMemoryResult:
        now = time.time()
        reqs = load_dir(self.input_dir) if self.input_dir.exists() else []
        memory: dict[str, MemoryItem] = {}
        for req in reqs:
            role = req.role.value if hasattr(req.role, "value") else str(req.role)
            key = _endpoint_key(req.method, req.url)
            item = memory.setdefault(key, MemoryItem(key=key, family=_family(req.url), last_seen=now))
            if role not in item.roles:
                item.roles.append(role)
            src = "capture"
            if src not in item.sources:
                item.sources.append(src)
            item.evidence_count += 1

        rows = _iter_report_rows(self.reports_dir)
        seen_hashes: Counter[str] = Counter()
        for row in rows:
            seen_hashes[row.get("_row_hash", "")] += 1
            method, endpoint = _extract_endpoint(row)
            if not endpoint:
                continue
            key = _endpoint_key(method, endpoint)
            blob = json.dumps(row, ensure_ascii=False, default=str).lower()[:12000]
            item = memory.setdefault(key, MemoryItem(key=key, family=_family(blob), last_seen=now))
            src = str(row.get("_source_report") or "report")
            if src not in item.sources:
                item.sources.append(src)
            role = str(row.get("role") or row.get("actor") or "")
            if role and role not in item.roles:
                item.roles.append(role)
            verdict = str(row.get("verdict") or row.get("source_verdict") or row.get("status") or row.get("confidence") or "OBSERVED").upper()
            item.verdicts[verdict] = item.verdicts.get(verdict, 0) + 1
            item.evidence_count += 1

        max_power = lab_max_power_enabled()
        for item in memory.values():
            vtext = " ".join(item.verdicts.keys()).upper()
            if max_power and any(v in vtext for v in MAX_POWER_EXECUTION_VERDICTS):
                item.status = "needs_execution"
                item.next_policy = "execute_to_impact_then_readback"
            elif any(v in vtext for v in TERMINAL_VERDICTS) or ((not max_power) and any(v in vtext for v in NORMAL_BOUNDARY_TERMINAL_VERDICTS)):
                item.status = "checked"
                item.next_policy = "do_not_repeat_unless_new_evidence"
            elif any(v in vtext for v in RETRY_VERDICTS):
                item.status = "needs_followup"
                item.next_policy = "route_to_boundary_or_state_replay"
            elif item.verdicts:
                item.status = "observed"
                item.next_policy = "rank_and_verify_once"
            else:
                item.status = "not_checked"
                item.next_policy = "needs_pairing_or_first_hypothesis"
            item.roles = sorted(set(item.roles))
            item.sources = sorted(set(item.sources))

        coverage = sorted(memory.values(), key=lambda x: (x.status != "needs_followup", -(x.evidence_count), x.key))[:400]
        checked = sum(1 for x in memory.values() if x.status == "checked")
        not_checked = sum(1 for x in memory.values() if x.status in {"not_checked", "observed"})
        duplicate_rows = sum(c - 1 for c in seen_hashes.values() if c > 1)
        stale: list[str] = []
        for path in self.reports_dir.glob("*.json"):
            try:
                if now - path.stat().st_mtime > 86400 * 7:
                    stale.append(path.name)
            except Exception:
                pass
        actions: list[str] = []
        if not reqs:
            actions.append("Capture attacker+victim traffic before spending cycles on hunters.")
        if not_checked:
            actions.append("Prioritize unchecked high-value paired endpoints from UNIFIED_MEMORY.json.")
        if duplicate_rows:
            actions.append("Deduplicate repeated report rows before task execution.")
        if any(x.status == "needs_execution" for x in memory.values()):
            actions.append("MAX_POWER: send execution-ready items to materialization/executor/readback, not boundary closure.")
        if any(x.status == "needs_followup" for x in memory.values()):
            actions.append("Send needs_followup items to state replay or canonical policy closure, not wide discovery.")
        if not actions:
            actions.append("Memory is clean enough. Continue with proof quality and final confirmation boundary.")
        result = UnifiedMemoryResult(now, len(reqs), len(rows), len(memory), checked, not_checked, duplicate_rows, stale[:50], actions, coverage)
        self.write(result)
        return result

    def write(self, result: UnifiedMemoryResult) -> None:
        _write_json(self.reports_dir / "UNIFIED_MEMORY.json", asdict(result))
        lines = ["# ALIS X — Unified Memory", "", "One run memory: checked / unchecked / follow-up / duplicate state.", "",
                 f"- requests: **{result.request_count}**", f"- report_rows: **{result.report_rows}**", f"- endpoints: **{result.endpoint_count}**", f"- checked: **{result.checked_count}**", f"- not_checked_or_observed: **{result.not_checked_count}**", f"- duplicate_rows: **{result.duplicate_rows}**", "", "## Next best actions"]
        lines += [f"- {a}" for a in result.next_best_actions]
        lines += ["", "## Coverage map"]
        for item in result.coverage[:120]:
            lines.append(f"- `{item.status}` `{item.family}` roles={','.join(item.roles) or '-'} evidence={item.evidence_count} `{item.key}` policy={item.next_policy}")
        (self.reports_dir / "UNIFIED_MEMORY.md").write_text("\n".join(lines), encoding="utf-8")


def run_unified_memory(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> UnifiedMemoryResult:
    return UnifiedMemory(input_dir, reports_dir).run()
