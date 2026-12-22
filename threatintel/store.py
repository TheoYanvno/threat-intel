"""Everything ThreatIntel knows, in one SQLite file: indicators (one row per normalized value), every sighting of
each one (who reported it, when, how sure, and where it was seen), the relations between them, the sources and
how far each is trusted, and the allowlist."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS indicators (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, first_seen TEXT NOT NULL,
       last_seen TEXT NOT NULL, sightings INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active',
       tags TEXT NOT NULL DEFAULT '[]', context TEXT NOT NULL DEFAULT '{}', note TEXT, UNIQUE (kind, value))""",
    """CREATE TABLE IF NOT EXISTS sightings (id INTEGER PRIMARY KEY, indicator_id INTEGER NOT NULL REFERENCES indicators(id), at TEXT NOT NULL,
       source TEXT NOT NULL, confidence INTEGER NOT NULL, asset TEXT, report TEXT, note TEXT)""",
    "CREATE INDEX IF NOT EXISTS sightings_by_indicator ON sightings (indicator_id, at)",
    """CREATE TABLE IF NOT EXISTS relations (a INTEGER NOT NULL, b INTEGER NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL, at TEXT NOT NULL,
       PRIMARY KEY (a, b, kind))""",
    "CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, reliability INTEGER NOT NULL, note TEXT)",
    "CREATE TABLE IF NOT EXISTS allowlist (kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT, at TEXT NOT NULL, PRIMARY KEY (kind, value))",
    "CREATE TABLE IF NOT EXISTS checks (id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, verdict TEXT NOT NULL, score INTEGER NOT NULL)",
]


def iso(t: datetime | None = None) -> str:
    return (t or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_time(s: str) -> datetime:
    t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock, self.db:
            for s in SCHEMA:
                self.db.execute(s)

    def q(self, sql: str, *args) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def one(self, sql: str, *args) -> dict | None:
        rows = self.q(sql, *args)
        return rows[0] if rows else None

    def run(self, sql: str, *args) -> int:
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def close(self) -> None:
        self.db.close()

    @staticmethod
    def row(r: dict | None) -> dict | None:
        if r is None:
            return None
        r = dict(r)
        for k in ("tags", "context"):
            if isinstance(r.get(k), str):
                r[k] = json.loads(r[k])
        return r
