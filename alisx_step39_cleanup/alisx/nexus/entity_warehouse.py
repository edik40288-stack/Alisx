from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse, parse_qsl

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
LONG_ID_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_-]{12,}(?![A-Za-z0-9])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
NUMERIC_ID_RE = re.compile(r"(?<!\d)\d{5,}(?!\d)")
ENTITY_KEYS = ("user", "account", "wallet", "transaction", "kyc", "session", "affiliate", "referral", "order", "profile", "api_key", "mfa", "balance", "pnl")
FLOW_KEYS = ("auth", "kyc", "wallet", "deposit", "withdraw", "affiliate", "referral", "session", "security", "profile", "account", "transaction", "graphql", "settings", "api_keys", "pnl")


def _now() -> float:
    return time.time()


def _short(v: Any, limit: int = 500) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    return s[:limit]


@dataclass
class EntityRecord:
    value: str
    kind: str
    owner_role: str
    context: str
    flow: str
    endpoint: str
    source: str
    confidence: float
    first_seen: float
    last_seen: float
    seen_count: int = 1
    roles_seen: str = ""
    contexts_seen: str = ""
    origin: str = "capture"


class EntityWarehouse:
    """Persistent global memory for all discovered entities.

    High-level goals:
    - persist every useful UUID/ID/email-ish marker across runs;
    - bind it to role, endpoint, flow and context;
    - expose attacker/victim substitution candidates for chain execution;
    - avoid storing raw secrets unless they already exist in captured files.

    SQLite is the default because it is portable on Windows. If Redis or another
    DB is added later, this class is the single place to swap the backend.
    """

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path or os.getenv("ALISX_ENTITY_DB", "data/state/entity_warehouse.sqlite"))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.init_db()

    def init_db(self) -> None:
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS entities (
                value TEXT PRIMARY KEY,
                kind TEXT,
                owner_role TEXT,
                context TEXT,
                flow TEXT,
                endpoint TEXT,
                source TEXT,
                confidence REAL,
                first_seen REAL,
                last_seen REAL,
                seen_count INTEGER DEFAULT 1,
                roles_seen TEXT DEFAULT '',
                contexts_seen TEXT DEFAULT '',
                origin TEXT DEFAULT 'capture'
            )
        """)
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_role ON entities(owner_role)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_kind ON entities(kind)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_flow ON entities(flow)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_endpoint ON entities(endpoint)")
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS relations (
                src TEXT,
                dst TEXT,
                relation TEXT,
                endpoint TEXT,
                role TEXT,
                flow TEXT,
                source TEXT,
                confidence REAL,
                seen_at REAL,
                PRIMARY KEY(src,dst,relation,endpoint,role)
            )
        """)
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_relations_src ON relations(src)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_relations_dst ON relations(dst)")
        self.conn.commit()
        self._migrate_columns()

    def _migrate_columns(self) -> None:
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(entities)").fetchall()}
        for name, ddl in {
            "seen_count": "ALTER TABLE entities ADD COLUMN seen_count INTEGER DEFAULT 1",
            "roles_seen": "ALTER TABLE entities ADD COLUMN roles_seen TEXT DEFAULT ''",
            "contexts_seen": "ALTER TABLE entities ADD COLUMN contexts_seen TEXT DEFAULT ''",
            "origin": "ALTER TABLE entities ADD COLUMN origin TEXT DEFAULT 'capture'",
        }.items():
            if name not in cols:
                self.conn.execute(ddl)
        self.conn.commit()

    def _merge(self, a: str | None, b: str | None, limit: int = 40) -> str:
        items: list[str] = []
        for src in (a, b):
            for x in str(src or "").split(" | "):
                x = x.strip()
                if x and x not in items:
                    items.append(x)
        return " | ".join(items[:limit])

    def upsert(self, rec: EntityRecord) -> None:
        existing = self.conn.execute("SELECT * FROM entities WHERE value=?", (rec.value,)).fetchone()
        if existing:
            confidence = max(float(existing["confidence"] or 0), rec.confidence)
            owner = existing["owner_role"] if existing["owner_role"] != "unknown" else rec.owner_role
            roles_seen = self._merge(existing["roles_seen"], rec.owner_role)
            contexts_seen = self._merge(existing["contexts_seen"], rec.context, limit=20)
            self.conn.execute(
                """UPDATE entities SET kind=?, owner_role=?, context=?, flow=?, endpoint=?, source=?, confidence=?, last_seen=?, seen_count=?, roles_seen=?, contexts_seen=?, origin=? WHERE value=?""",
                (
                    rec.kind or existing["kind"],
                    owner,
                    self._merge(existing["context"], rec.context, limit=20),
                    self._merge(existing["flow"], rec.flow, limit=20),
                    self._merge(existing["endpoint"], rec.endpoint, limit=30),
                    self._merge(existing["source"], rec.source, limit=30),
                    confidence,
                    rec.last_seen,
                    int(existing["seen_count"] or 1) + 1,
                    roles_seen,
                    contexts_seen,
                    existing["origin"] or rec.origin,
                    rec.value,
                ),
            )
        else:
            self.conn.execute(
                """INSERT INTO entities(value,kind,owner_role,context,flow,endpoint,source,confidence,first_seen,last_seen,seen_count,roles_seen,contexts_seen,origin)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (rec.value, rec.kind, rec.owner_role, rec.context, rec.flow, rec.endpoint, rec.source, rec.confidence, rec.first_seen, rec.last_seen, rec.seen_count, rec.roles_seen or rec.owner_role, rec.contexts_seen or rec.context, rec.origin),
            )
        if not getattr(self, "_bulk_mode", False):
            self.conn.commit()

    def add_relation(self, src: str, dst: str, relation: str, endpoint: str, role: str, flow: str, source: str, confidence: float = 0.5) -> None:
        if not src or not dst or src == dst:
            return
        self.conn.execute(
            """INSERT OR REPLACE INTO relations(src,dst,relation,endpoint,role,flow,source,confidence,seen_at) VALUES(?,?,?,?,?,?,?,?,?)""",
            (src, dst, relation, endpoint, role, flow, source, confidence, _now()),
        )
        if not getattr(self, "_bulk_mode", False):
            self.conn.commit()

    def by_role(self, role: Role | str) -> list[EntityRecord]:
        r = role.value if isinstance(role, Role) else str(role)
        rows = self.conn.execute("SELECT * FROM entities WHERE owner_role=? OR roles_seen LIKE ? ORDER BY confidence DESC,last_seen DESC", (r, f"%{r}%")).fetchall()
        return [self._row(row) for row in rows]

    def by_kind(self, kind: str) -> list[EntityRecord]:
        rows = self.conn.execute("SELECT * FROM entities WHERE kind=? ORDER BY confidence DESC,last_seen DESC", (kind,)).fetchall()
        return [self._row(row) for row in rows]

    def by_flow(self, flow: str) -> list[EntityRecord]:
        rows = self.conn.execute("SELECT * FROM entities WHERE flow LIKE ? ORDER BY confidence DESC,last_seen DESC", (f"%{flow}%",)).fetchall()
        return [self._row(row) for row in rows]

    def all(self, limit: int = 10000) -> list[EntityRecord]:
        rows = self.conn.execute("SELECT * FROM entities ORDER BY confidence DESC,last_seen DESC LIMIT ?", (limit,)).fetchall()
        return [self._row(row) for row in rows]

    def substitution_pairs(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return attacker/victim entities that look interchangeable for safe IDOR checks."""
        atk = self.by_role(Role.ATTACKER)
        vic = self.by_role(Role.VICTIM)
        pairs: list[dict[str, Any]] = []
        for a in atk:
            for v in vic:
                if a.value == v.value:
                    continue
                same_kind = a.kind == v.kind or {a.kind, v.kind} & {"uuid", "opaque_id", "numeric_id"}
                same_flow = bool(set(a.flow.split(" | ")) & set(v.flow.split(" | ")))
                if not (same_kind or same_flow):
                    continue
                score = 0.4 + (0.25 if same_kind else 0) + (0.25 if same_flow else 0) + min(a.confidence, v.confidence) * 0.1
                pairs.append({"attacker": asdict(a), "victim": asdict(v), "score": round(score, 3), "reason": "same_kind_or_flow"})
        pairs.sort(key=lambda x: x["score"], reverse=True)
        return pairs[:limit]

    def relation_rows(self, limit: int = 2000) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM relations ORDER BY confidence DESC,seen_at DESC LIMIT ?", (limit,)).fetchall()
        return [{k: row[k] for k in row.keys()} for row in rows]

    def _row(self, row: sqlite3.Row) -> EntityRecord:
        data = {k: row[k] for k in row.keys()}
        return EntityRecord(**data)

    def export(self, reports_dir: str | Path = "data/reports") -> dict[str, Any]:
        reports = Path(reports_dir)
        reports.mkdir(parents=True, exist_ok=True)
        rows = [asdict(x) for x in self.all()]
        relations = self.relation_rows()
        pairs = self.substitution_pairs()
        by_kind: dict[str, int] = {}
        by_role: dict[str, int] = {}
        by_flow: dict[str, int] = {}
        for r in rows:
            by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
            by_role[r["owner_role"]] = by_role.get(r["owner_role"], 0) + 1
            for f in str(r["flow"]).split(" | "):
                if f:
                    by_flow[f] = by_flow.get(f, 0) + 1
        data = {"db_path": str(self.db_path), "total": len(rows), "by_kind": by_kind, "by_role": by_role, "by_flow": by_flow, "entities": rows[:1000], "relations": relations[:1000], "substitution_pairs": pairs[:200]}
        (reports / "ENTITY_WAREHOUSE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = ["# Global Entity Warehouse 8.5", "", f"DB: `{self.db_path}`", f"Total entities: **{len(rows)}**", f"Relations: **{len(relations)}**", f"Substitution pairs: **{len(pairs)}**", "", "## By role"]
        for k, v in sorted(by_role.items()):
            lines.append(f"- {k}: {v}")
        lines += ["", "## By kind"]
        for k, v in sorted(by_kind.items()):
            lines.append(f"- {k}: {v}")
        lines += ["", "## By flow"]
        for k, v in sorted(by_flow.items(), key=lambda x: x[1], reverse=True)[:40]:
            lines.append(f"- {k}: {v}")
        lines += ["", "## Top substitution pairs"]
        for p in pairs[:50]:
            lines.append(f"- `{p['attacker']['kind']}` A=`{p['attacker']['value']}` ⇄ V=`{p['victim']['value']}` score={p['score']} flowA=`{p['attacker']['flow']}` flowV=`{p['victim']['flow']}`")
        lines += ["", "## Top entities"]
        for r in rows[:120]:
            lines.append(f"- `{r['kind']}` `{r['value']}` owner=`{r['owner_role']}` roles=`{r.get('roles_seen','')}` flow=`{r['flow']}` endpoint=`{r['endpoint']}` conf={r['confidence']} seen={r.get('seen_count',1)}")
        (reports / "ENTITY_WAREHOUSE.md").write_text("\n".join(lines), encoding="utf-8")
        return data


def infer_kind(value: str, blob: str) -> str:
    low = blob.lower()
    for key in ENTITY_KEYS:
        if key in low:
            return key
    if EMAIL_RE.fullmatch(value):
        return "email"
    if UUID_RE.fullmatch(value):
        return "uuid"
    if value.isdigit():
        return "numeric_id"
    return "opaque_id"


def flow_hint(e: RequestEnvelope) -> str:
    blob = (e.url + " " + json.dumps(e.body, default=str)[:1000] + " " + json.dumps(e.response_body, default=str)[:1000]).lower()
    flows = [key for key in FLOW_KEYS if key in blob]
    return " | ".join(flows[:8]) or "general"


def _context_path(blob: Any, value: str) -> str:
    text = json.dumps(blob, ensure_ascii=False, default=str)
    pos = text.find(value)
    if pos < 0:
        return ""
    return text[max(0, pos - 120): pos + len(value) + 120]


def extract_entity_values(e: RequestEnvelope) -> list[tuple[str, str]]:
    blobs = [("url", e.url), ("body", e.body), ("response", e.response_body)]
    out: list[tuple[str, str]] = []
    for origin, blob in blobs:
        text = blob if isinstance(blob, str) else json.dumps(blob, ensure_ascii=False, default=str)
        if not text:
            continue
        for pattern in (UUID_RE, EMAIL_RE, NUMERIC_ID_RE, LONG_ID_RE):
            for v in pattern.findall(text):
                if isinstance(v, tuple):
                    v = v[0]
                val = str(v)
                low = val.lower()
                if len(val) > 120 or low.startswith(("http", "bearer", "mozilla")):
                    continue
                if any(x in low for x in ("javascript", "stylesheet", "webpack", "chunk", "sha256")):
                    continue
                out.append((val, f"{origin}:{_context_path(blob, val)[:420]}"))
    seen: set[str] = set()
    uniq: list[tuple[str, str]] = []
    for v, ctx in out:
        if v not in seen:
            seen.add(v); uniq.append((v, ctx))
    return uniq[:200]


def _confidence(e: RequestEnvelope, value: str, kind: str, ctx: str) -> float:
    conf = 0.45
    if e.role in {Role.ATTACKER, Role.VICTIM}: conf += 0.18
    if e.status and 200 <= int(e.status) < 300: conf += 0.12
    if kind in {"uuid", "user", "account", "wallet", "kyc", "session", "email"}: conf += 0.12
    if any(x in ctx.lower() for x in ("id", "owner", "user", "account", "wallet", "kyc", "session")): conf += 0.08
    if value in e.url: conf += 0.06
    return min(conf, 0.98)


def build_entity_warehouse(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", db_path: str | Path | None = None) -> dict[str, Any]:
    wh = EntityWarehouse(db_path)
    now = _now()
    started = time.time()
    timeout_s = float(os.getenv("ALISX_ENTITY_TIMEOUT", "300"))
    max_requests = int(os.getenv("ALISX_ENTITY_MAX_REQUESTS", "800"))
    max_values_per_request = int(os.getenv("ALISX_ENTITY_MAX_VALUES_PER_REQUEST", "80"))
    processed = 0
    # Keep this stage bounded. Old builds could spend tens of minutes doing
    # per-row commits and O(n^2) relation expansion on noisy captures.
    wh._bulk_mode = True
    wh.conn.execute("BEGIN")
    for e in load_dir(input_dir):
        if processed >= max_requests or (time.time() - started) > timeout_s:
            break
        processed += 1
        endpoint = f"{e.method.upper()} {normalize_endpoint(e.url)}"
        flow = flow_hint(e)
        values = extract_entity_values(e)[:max_values_per_request]
        for value, ctx in values:
            kind = infer_kind(value, e.url + " " + ctx)
            rec = EntityRecord(value=value, kind=kind, owner_role=e.role.value, context=ctx[:500], flow=flow, endpoint=endpoint, source=e.source, confidence=_confidence(e, value, kind, ctx), first_seen=now, last_seen=now, seen_count=1, roles_seen=e.role.value, contexts_seen=ctx[:300], origin="capture")
            wh.upsert(rec)
        # Build local co-occurrence graph. This is key for chain execution.
        compact_values = [v for v, _ in values[:30]]
        for i, src in enumerate(compact_values):
            for dst in compact_values[i+1:i+8]:
                wh.add_relation(src, dst, "co_occurs", endpoint, e.role.value, flow, e.source, confidence=0.55)
        # Add query param relations for path/query context.
        try:
            parsed = urlparse(e.url)
            for k, v in parse_qsl(parsed.query, keep_blank_values=True):
                if v and (UUID_RE.search(v) or NUMERIC_ID_RE.search(v) or len(v) >= 12):
                    wh.add_relation(k, v, "query_param", endpoint, e.role.value, flow, e.source, confidence=0.7)
        except Exception:
            pass
    wh.conn.commit()
    wh._bulk_mode = False
    return wh.export(reports_dir)


def run_entity_warehouse(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", db_path: str | Path | None = None) -> dict[str, Any]:
    """Canonical registry entrypoint for the entity warehouse compatibility layer."""
    return build_entity_warehouse(input_dir=input_dir, reports_dir=reports_dir, db_path=db_path)


if __name__ == "__main__":
    print(json.dumps(build_entity_warehouse(), indent=2, ensure_ascii=False))
