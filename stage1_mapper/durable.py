from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path
from threading import Lock
from typing import Any


class SQLiteFrontier:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.lock = Lock()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""
        CREATE TABLE IF NOT EXISTS tasks (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          url TEXT NOT NULL,
          visit_key TEXT NOT NULL,
          depth INTEGER NOT NULL,
          parent_id TEXT,
          reason TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          priority INTEGER NOT NULL DEFAULT 100,
          created_at REAL NOT NULL,
          updated_at REAL NOT NULL,
          error TEXT,
          UNIQUE(visit_key)
        )
        """)
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_tasks_status_priority ON tasks(status, priority, id)")
        self.db.execute("CREATE TABLE IF NOT EXISTS visited (visit_key TEXT PRIMARY KEY, first_seen REAL, last_seen REAL)")
        self.db.commit()

    def recover(self) -> None:
        with self.lock:
            now = time.time()
            self.db.execute("UPDATE tasks SET status='pending', updated_at=? WHERE status='in_progress'", (now,))
            self.db.commit()

    def add(self, url: str, visit_key: str, depth: int, parent_id: str | None, reason: str, priority: int = 100) -> bool:
        with self.lock:
            now = time.time()
            try:
                self.db.execute(
                    "INSERT INTO tasks(url,visit_key,depth,parent_id,reason,status,priority,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?,?)",
                    (url, visit_key, int(depth), parent_id, reason, int(priority), now, now),
                )
                self.db.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def next(self) -> dict[str, Any] | None:
        with self.lock:
            row = self.db.execute(
                "SELECT id,url,visit_key,depth,parent_id,reason FROM tasks WHERE status='pending' ORDER BY priority ASC, id ASC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            now = time.time()
            self.db.execute("UPDATE tasks SET status='in_progress', updated_at=? WHERE id=?", (now, row[0]))
            self.db.commit()
            return {"id": row[0], "url": row[1], "visit_key": row[2], "depth": row[3], "parent_id": row[4], "reason": row[5]}

    def complete(self, task_id: int, visit_key: str) -> None:
        with self.lock:
            now = time.time()
            self.db.execute("UPDATE tasks SET status='done', updated_at=? WHERE id=?", (now, task_id))
            self.db.execute("INSERT OR REPLACE INTO visited(visit_key,first_seen,last_seen) VALUES(?,COALESCE((SELECT first_seen FROM visited WHERE visit_key=?),?),?)", (visit_key, visit_key, now, now))
            self.db.commit()

    def fail(self, task_id: int, error: str) -> None:
        with self.lock:
            now = time.time()
            self.db.execute("UPDATE tasks SET status='failed', error=?, updated_at=? WHERE id=?", (error[:1000], now, task_id))
            self.db.commit()

    def is_visited(self, visit_key: str) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM visited WHERE visit_key=?", (visit_key,)).fetchone() is not None

    def has_pending(self) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM tasks WHERE status='pending' LIMIT 1").fetchone() is not None

    def stats(self) -> dict[str, int]:
        with self.lock:
            rows = self.db.execute("SELECT status, COUNT(*) FROM tasks GROUP BY status").fetchall()
            return {str(k): int(v) for k, v in rows}


class SQLiteGraphCheckpoint:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.lock = Lock()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at REAL NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS edges(id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at REAL NOT NULL)")
        self.db.commit()

    def upsert_node(self, node: Any) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO nodes(id,payload,updated_at) VALUES(?,?,?)", (node.id, json.dumps(asdict(node), ensure_ascii=False), time.time()))
            self.db.commit()

    def upsert_edge(self, edge: Any) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO edges(id,payload,updated_at) VALUES(?,?,?)", (edge.id, json.dumps(asdict(edge), ensure_ascii=False), time.time()))
            self.db.commit()

    def load(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        with self.lock:
            nodes = [json.loads(r[0]) for r in self.db.execute("SELECT payload FROM nodes").fetchall()]
            edges = [json.loads(r[0]) for r in self.db.execute("SELECT payload FROM edges").fetchall()]
        return nodes, edges
