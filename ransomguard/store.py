"""SQLite storage: incidents, event log, vault index (standard library)."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, ended_at TEXT, peak_score INTEGER, status TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, kind TEXT, path TEXT, flags TEXT);
CREATE TABLE IF NOT EXISTS vault(path TEXT PRIMARY KEY, vpath TEXT, size INTEGER, mtime_ns INTEGER, magic TEXT, entropy REAL, saved_at TEXT);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._mem = sqlite3.connect(":memory:", check_same_thread=False) if self.path == ":memory:" else None
        self._x(lambda c: c.executescript(SCHEMA))

    def _x(self, fn):
        with self._lock:
            c = self._mem or sqlite3.connect(self.path, timeout=30)
            c.row_factory = sqlite3.Row
            try:
                r = fn(c)
                c.commit()
                return r
            finally:
                if not self._mem:
                    c.close()

    # incidents
    def save_incident(self, inc: dict) -> int:
        blob = json.dumps({k: v for k, v in inc.items() if k not in ("id",)}, default=list)
        def f(c):
            if inc.get("id"):
                c.execute("UPDATE incidents SET ended_at=?, peak_score=?, status=?, data=? WHERE id=?", (inc.get("ended_at"), inc["peak"], inc["status"], blob, inc["id"]))
                return inc["id"]
            return c.execute("INSERT INTO incidents(started_at,ended_at,peak_score,status,data) VALUES(?,?,?,?,?)", (inc["started_at"], inc.get("ended_at"), inc["peak"], inc["status"], blob)).lastrowid
        return self._x(f)

    def incidents(self, limit: int = 30) -> list[dict]:
        rows = self._x(lambda c: c.execute("SELECT id,data FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall())
        return [{**json.loads(r["data"]), "id": r["id"]} for r in rows]

    def get_incident(self, iid: int) -> Optional[dict]:
        r = self._x(lambda c: c.execute("SELECT id,data FROM incidents WHERE id=?", (iid,)).fetchone())
        return {**json.loads(r["data"]), "id": r["id"]} if r else None

    # events
    def add_events(self, events: list[dict]) -> None:
        if not events:
            return
        ts = now_iso()
        def f(c):
            c.executemany("INSERT INTO events(ts,kind,path,flags) VALUES(?,?,?,?)", [(ts, e["kind"], e["path"], ",".join(e["flags"])) for e in events])
            c.execute("DELETE FROM events WHERE id < (SELECT MAX(id) FROM events) - 20000")
        self._x(f)

    def event_count(self) -> int:
        return self._x(lambda c: c.execute("SELECT COUNT(*) n FROM events").fetchone()["n"])

    # vault index
    def vault_get(self, path: str) -> Optional[dict]:
        r = self._x(lambda c: c.execute("SELECT * FROM vault WHERE path=?", (path,)).fetchone())
        return dict(r) if r else None

    def vault_put(self, path, vpath, size, mtime_ns, magic, entropy) -> None:
        self._x(lambda c: c.execute("INSERT OR REPLACE INTO vault VALUES(?,?,?,?,?,?,?)", (path, vpath, size, mtime_ns, magic, entropy, now_iso())))

    def vault_stats(self) -> dict:
        r = self._x(lambda c: c.execute("SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM vault").fetchone())
        return {"files": r["n"], "bytes": r["s"]}
