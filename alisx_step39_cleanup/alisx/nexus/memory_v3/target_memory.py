from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

try:
    from alisx.analyzers.capabilities import normalize_endpoint
except Exception:  # pragma: no cover
    def normalize_endpoint(url: str) -> str:
        try:
            p = urlparse(url)
            return p.path or url
        except Exception:
            return str(url or "")


@dataclass(frozen=True)
class EndpointFingerprint:
    key: str
    method: str
    endpoint: str
    host: str = ""
    object_family: str = "unknown"
    auth_hint: str = "unknown"
    roles: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    evidence_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ResponsePattern:
    key: str
    endpoint_key: str
    status_code: int = 0
    body_hash: str = ""
    semantic_body_hash: str = ""
    header_hash: str = ""
    error_signature: str = ""
    source: str = "unknown"
    seen_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TimingProfile:
    endpoint_key: str
    samples: list[float] = field(default_factory=list)
    median_ms: float = 0.0
    p95_ms: float = 0.0
    bucket: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CacheProfile:
    endpoint_key: str
    cache_control: str = ""
    etag_seen: bool = False
    vary: str = ""
    age_seen: bool = False
    cache_headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnownObject:
    object_id: str
    object_type: str
    endpoint_key: str
    source: str = "unknown"
    seen_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnownRole:
    role: str
    endpoint_key: str
    account_hint: str = ""
    source: str = "unknown"
    seen_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LearningSignal:
    signal_id: str
    endpoint_key: str
    signal_type: str
    confidence: float
    reason: str
    recommended_action: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MemoryV3Result:
    generated_at: float
    layer: str
    endpoint_count: int
    response_pattern_count: int
    known_object_count: int
    known_role_count: int
    working_mutation_count: int
    rejected_finding_count: int
    confirmed_finding_count: int
    regression_count: int
    learning_signal_count: int
    endpoints: list[EndpointFingerprint]
    response_patterns: list[ResponsePattern]
    known_objects: list[KnownObject]
    known_roles: list[KnownRole]
    timing_profiles: list[TimingProfile]
    cache_profiles: list[CacheProfile]
    working_mutations: list[dict[str, Any]]
    rejected_findings: list[dict[str, Any]]
    confirmed_findings: list[dict[str, Any]]
    regressions: list[dict[str, Any]]
    learning_signals: list[LearningSignal]
    feedback_loop: dict[str, Any] = field(default_factory=dict)
    next_best_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["endpoints"] = [x.to_dict() for x in self.endpoints]
        data["response_patterns"] = [x.to_dict() for x in self.response_patterns]
        data["known_objects"] = [x.to_dict() for x in self.known_objects]
        data["known_roles"] = [x.to_dict() for x in self.known_roles]
        data["timing_profiles"] = [x.to_dict() for x in self.timing_profiles]
        data["cache_profiles"] = [x.to_dict() for x in self.cache_profiles]
        data["learning_signals"] = [x.to_dict() for x in self.learning_signals]
        data["feedback_loop"] = self.feedback_loop
        return data


_HIGH_VALUE_FAMILIES = {
    "admin", "billing", "invite", "oauth", "graphql", "upload", "export", "members", "roles", "internal", "webhook",
    "workspace", "organization", "account", "session", "security", "settings", "kyc", "wallet",
}
_OBJECT_RE = re.compile(r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{27,36}|[A-Z0-9]{16,}|[0-9]{6,})\b", re.I)
_ROLE_RE = re.compile(r"\b(admin|owner|member|guest|viewer|editor|staff|support|billing|manager|operator|user)\b", re.I)


def stable_id(*parts: Any) -> str:
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:20]


def endpoint_key(method: str, url_or_endpoint: str) -> tuple[str, str, str, str]:
    method = str(method or "GET").upper()
    raw = str(url_or_endpoint or "")
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+)$", raw.strip(), re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2).strip()
    host = ""
    endpoint = raw
    try:
        parsed = urlparse(raw)
        if parsed.netloc:
            host = parsed.netloc
            endpoint = normalize_endpoint(raw)
            # Some legacy normalize_endpoint implementations in this project
            # return the full URL. Memory V3 owns canonical endpoint keys, so
            # force full URLs back to their path here and avoid host+URL keys
            # such as "GET api.example.comhttps://...".
            if str(endpoint).startswith(("http://", "https://")):
                endpoint = parsed.path or "/"
    except Exception:
        endpoint = raw
    endpoint = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}", "/{uuid}", endpoint)
    endpoint = re.sub(r"/\d{4,}", "/{num}", endpoint)
    return f"{method} {host}{endpoint}", method, endpoint, host


def infer_family(text: str) -> str:
    t = str(text or "").lower()
    for fam in _HIGH_VALUE_FAMILIES:
        if fam in t:
            return fam
    return "business"


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def dedupe(items: Iterable[Any]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item or "").strip()
        if s and s not in seen:
            seen.add(s); out.append(s)
    return out


class TargetMemoryStore:
    """Canonical persistent store for target learning memory.

    This layer owns long-lived endpoint/fingerprint/history facts. Existing
    strategic_memory/unified_memory are consumers/summaries; they must not
    re-implement endpoint learning state.
    """

    def __init__(self, reports_dir: str | Path = "data/reports") -> None:
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.sqlite_path = self.reports_dir / "TARGET_MEMORY.sqlite"
        self.conn = sqlite3.connect(self.sqlite_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS endpoints(
                key TEXT PRIMARY KEY,
                method TEXT,
                endpoint TEXT,
                host TEXT,
                object_family TEXT,
                auth_hint TEXT,
                roles_json TEXT,
                sources_json TEXT,
                first_seen REAL,
                last_seen REAL,
                evidence_count INTEGER
            );
            CREATE TABLE IF NOT EXISTS response_patterns(
                key TEXT PRIMARY KEY,
                endpoint_key TEXT,
                status_code INTEGER,
                body_hash TEXT,
                semantic_body_hash TEXT,
                header_hash TEXT,
                error_signature TEXT,
                source TEXT,
                seen_at REAL
            );
            CREATE TABLE IF NOT EXISTS known_objects(
                object_id TEXT,
                object_type TEXT,
                endpoint_key TEXT,
                source TEXT,
                seen_at REAL,
                PRIMARY KEY(object_id, endpoint_key)
            );
            CREATE TABLE IF NOT EXISTS known_roles(
                role TEXT,
                endpoint_key TEXT,
                account_hint TEXT,
                source TEXT,
                seen_at REAL,
                PRIMARY KEY(role, endpoint_key, account_hint)
            );
            CREATE TABLE IF NOT EXISTS histories(
                item_id TEXT PRIMARY KEY,
                kind TEXT,
                endpoint_key TEXT,
                status TEXT,
                source TEXT,
                payload_json TEXT,
                seen_at REAL
            );
            """
        )
        self.conn.commit()

    def upsert_endpoint(self, key: str, method: str, endpoint: str, host: str = "", *, object_family: str = "unknown", auth_hint: str = "unknown", roles: list[str] | None = None, sources: list[str] | None = None, seen_at: float | None = None, evidence_inc: int = 1) -> None:
        now = seen_at or time.time()
        roles = dedupe(roles or [])
        sources = dedupe(sources or [])
        old = self.conn.execute("SELECT * FROM endpoints WHERE key=?", (key,)).fetchone()
        if old:
            merged_roles = dedupe(json.loads(old["roles_json"] or "[]") + roles)
            merged_sources = dedupe(json.loads(old["sources_json"] or "[]") + sources)
            self.conn.execute(
                "UPDATE endpoints SET method=?, endpoint=?, host=?, object_family=?, auth_hint=?, roles_json=?, sources_json=?, last_seen=?, evidence_count=? WHERE key=?",
                (method, endpoint, host, object_family or old["object_family"], auth_hint or old["auth_hint"], json.dumps(merged_roles), json.dumps(merged_sources), now, int(old["evidence_count"] or 0) + evidence_inc, key),
            )
        else:
            self.conn.execute(
                "INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (key, method, endpoint, host, object_family, auth_hint, json.dumps(roles), json.dumps(sources), now, now, evidence_inc),
            )
        self.conn.commit()

    def add_response_pattern(self, pattern: ResponsePattern) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO response_patterns VALUES(?,?,?,?,?,?,?,?,?)",
            (pattern.key, pattern.endpoint_key, pattern.status_code, pattern.body_hash, pattern.semantic_body_hash, pattern.header_hash, pattern.error_signature, pattern.source, pattern.seen_at),
        )
        self.conn.commit()

    def add_object(self, item: KnownObject) -> None:
        self.conn.execute("INSERT OR REPLACE INTO known_objects VALUES(?,?,?,?,?)", (item.object_id, item.object_type, item.endpoint_key, item.source, item.seen_at))
        self.conn.commit()

    def add_role(self, item: KnownRole) -> None:
        self.conn.execute("INSERT OR REPLACE INTO known_roles VALUES(?,?,?,?,?)", (item.role, item.endpoint_key, item.account_hint, item.source, item.seen_at))
        self.conn.commit()

    def add_history(self, kind: str, endpoint_key_: str, status: str, source: str, payload: dict[str, Any]) -> None:
        hid = stable_id(kind, endpoint_key_, status, source, payload)
        self.conn.execute(
            "INSERT OR REPLACE INTO histories VALUES(?,?,?,?,?,?,?)",
            (hid, kind, endpoint_key_, status, source, json.dumps(payload, ensure_ascii=False, default=str)[:50000], time.time()),
        )
        self.conn.commit()

    def endpoints(self, limit: int = 1000) -> list[EndpointFingerprint]:
        rows = self.conn.execute("SELECT * FROM endpoints ORDER BY last_seen DESC, evidence_count DESC LIMIT ?", (limit,)).fetchall()
        return [EndpointFingerprint(
            key=r["key"], method=r["method"], endpoint=r["endpoint"], host=r["host"] or "", object_family=r["object_family"] or "unknown", auth_hint=r["auth_hint"] or "unknown",
            roles=json.loads(r["roles_json"] or "[]"), sources=json.loads(r["sources_json"] or "[]"), first_seen=float(r["first_seen"] or 0), last_seen=float(r["last_seen"] or 0), evidence_count=int(r["evidence_count"] or 0),
        ) for r in rows]

    def response_patterns(self, limit: int = 2000) -> list[ResponsePattern]:
        rows = self.conn.execute("SELECT * FROM response_patterns ORDER BY seen_at DESC LIMIT ?", (limit,)).fetchall()
        return [ResponsePattern(r["key"], r["endpoint_key"], int(r["status_code"] or 0), r["body_hash"] or "", r["semantic_body_hash"] or "", r["header_hash"] or "", r["error_signature"] or "", r["source"] or "unknown", float(r["seen_at"] or 0)) for r in rows]

    def objects(self, limit: int = 1000) -> list[KnownObject]:
        rows = self.conn.execute("SELECT * FROM known_objects ORDER BY seen_at DESC LIMIT ?", (limit,)).fetchall()
        return [KnownObject(r["object_id"], r["object_type"], r["endpoint_key"], r["source"] or "unknown", float(r["seen_at"] or 0)) for r in rows]

    def roles(self, limit: int = 1000) -> list[KnownRole]:
        rows = self.conn.execute("SELECT * FROM known_roles ORDER BY seen_at DESC LIMIT ?", (limit,)).fetchall()
        return [KnownRole(r["role"], r["endpoint_key"], r["account_hint"] or "", r["source"] or "unknown", float(r["seen_at"] or 0)) for r in rows]

    def histories(self, kind: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
        if kind:
            rows = self.conn.execute("SELECT * FROM histories WHERE kind=? ORDER BY seen_at DESC LIMIT ?", (kind, limit)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM histories ORDER BY seen_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            try:
                payload = json.loads(r["payload_json"] or "{}")
            except Exception:
                payload = {}
            out.append({"item_id": r["item_id"], "kind": r["kind"], "endpoint_key": r["endpoint_key"], "status": r["status"], "source": r["source"], "payload": payload, "seen_at": r["seen_at"]})
        return out

    def close(self) -> None:
        self.conn.close()
