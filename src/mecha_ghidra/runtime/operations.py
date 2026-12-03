"""Durable acknowledgements for MCP operations. Never store Python or analysis output.

Every edit made through ``db`` is one committed row, so that a server that
dies keeps what it had observed.  The journal runs in SQLite's write-ahead
mode with ``synchronous=NORMAL``: a commit is handed to the operating system
without waiting for the disk, which survives the end of this process (what a
receipt is for) and costs microseconds instead of a disk flush per edit.  A
power failure can lose the last commits, never the file.  Receipts older than
``RETENTION_DAYS`` are dropped when the journal is opened.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

from mecha_ghidra.errors import MechaError

logger = logging.getLogger(__name__)

# How long a receipt is kept: it answers a retry or a look after a lost reply or a restart.
RETENTION_DAYS = 30


class OperationLog:
    def __init__(self, path: Path | None):
        self.path = path
        self._db: sqlite3.Connection | None = None
        self._lock = threading.Lock()

    def _connection(self) -> sqlite3.Connection:
        if self._db is None:
            if self.path:
                self.path.parent.mkdir(exist_ok=True, parents=True)
                fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
                os.close(fd)
            db = sqlite3.connect(self.path or ":memory:", check_same_thread=False)
            try:
                # A filesystem without write-ahead logging answers with the mode it keeps.
                if str(db.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower() == "wal":
                    db.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.Error:
                logger.warning("the operation journal keeps SQLite's default journal mode", exc_info=True)
            db.executescript("""
                CREATE TABLE IF NOT EXISTS operations (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, fingerprint TEXT NOT NULL,
                    target TEXT, outcome TEXT, accepted_at TEXT DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY, operation TEXT NOT NULL, target TEXT NOT NULL,
                    effect TEXT NOT NULL, description TEXT NOT NULL, observed_at TEXT DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS operation_events ON events(operation, seq);
            """)
            with db:  # an operation's events go with it, so a receipt is whole or gone
                expired = (f"-{RETENTION_DAYS} days",)
                db.execute(
                    "DELETE FROM events WHERE operation IN "
                    "(SELECT id FROM operations WHERE accepted_at < datetime('now', ?))",
                    expired,
                )
                db.execute("DELETE FROM operations WHERE accepted_at < datetime('now', ?)", expired)
            self._db = db
        return self._db

    def reserve(self, key: str, kind: str, fingerprint: str, target: str | None) -> bool:
        with self._lock, self._connection() as db:
            added = db.execute(
                "INSERT OR IGNORE INTO operations(id,kind,fingerprint,target) VALUES(?,?,?,?)",
                (key, kind, fingerprint, target),
            ).rowcount
            if not added:
                previous = db.execute("SELECT kind,fingerprint FROM operations WHERE id=?", (key,)).fetchone()
                if previous != (kind, fingerprint):
                    raise MechaError("OPERATION_ID_CONFLICT", "This operation ID belongs to a different request.")
            return bool(added)

    def target(self, key: str, program: str) -> None:
        with self._lock, self._connection() as db:
            db.execute("UPDATE operations SET target=? WHERE id=?", (program, key))

    def effect(self, key: str, target: str, effect: str, description: str = "") -> None:
        with self._lock, self._connection() as db:
            db.execute(
                "INSERT INTO events(operation,target,effect,description) VALUES(?,?,?,?)",
                (key, target, effect, description[:160]),
            )

    def finish(self, key: str, result: dict[str, Any]) -> None:
        summary = {
            k: result[k]
            for k in ("status", "program", "closed", "released", "saved", "modified", "unsaved", "analysis", "imported")
            if k in result
        }
        if error := result.get("error"):
            summary["error"] = {"type": error["type"], "message": "See the original response for diagnostics."}
        with self._lock, self._connection() as db:
            db.execute("UPDATE operations SET outcome=? WHERE id=?", (json.dumps(summary), key))

    def receipt(self, key: str, *, offset: int | None = None) -> dict[str, Any] | None:
        with self._lock:
            db = self._connection()
            row = db.execute("SELECT kind,target,outcome,accepted_at FROM operations WHERE id=?", (key,)).fetchone()
            if row is None:
                return None
            effects = [
                {"program": target, "kind": kind, "count": count}
                for target, kind, count in db.execute(
                    "SELECT target,effect,COUNT(*) FROM events WHERE operation=? GROUP BY target,effect ORDER BY target,effect",
                    (key,),
                )
            ]
            if offset is not None:
                events = [
                    {"program": target, "kind": effect, "description": description, "observed_at": observed}
                    for target, effect, description, observed in db.execute(
                        "SELECT target,effect,description,observed_at FROM events WHERE operation=? ORDER BY seq LIMIT 51 OFFSET ?",
                        (key, offset),
                    )
                ]
        kind, target, outcome, accepted = row
        result = (
            json.loads(outcome)
            if outcome
            else {
                "status": "error",
                "error": {
                    "type": "OPERATION_OUTCOME_UNKNOWN",
                    "message": "Accepted; no final outcome is recorded. Inspect the program before retrying.",
                },
            }
        )
        result.update(job_id=key, operation_id=key, kind=kind, receipt=True, accepted_at=accepted, effects=effects)
        if target:
            result.setdefault("program", target)
        if offset is not None:
            result["events"] = events[:50]
            if len(events) > 50:
                result["next_offset"] = offset + 50
        return result

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None


__all__ = ["RETENTION_DAYS", "OperationLog"]
