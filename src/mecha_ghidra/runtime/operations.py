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
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.serialize import utf8_text

logger = logging.getLogger(__name__)

# How long a receipt is kept: it answers a retry or a look after a lost reply or a restart.
RETENTION_DAYS = 30
_PAGE_SIZE = 50
_MAX_CONTINUATIONS = 16


@dataclass(frozen=True)
class _Continuation:
    """One next-page position per completed operation. No event descriptions are retained."""

    offset: int
    seq: int
    version: int
    totals: list[tuple[str, str, int]]


class OperationLog:
    def __init__(self, path: Path | None):
        self.path = path
        self._db: sqlite3.Connection | None = None
        self._lock = threading.Lock()
        # Only metadata survives an unavailable writer. A cancelled registration
        # must outlive its HTTP request and the cache of finished jobs.
        self._cancelled: dict[str, tuple[float, str, str, str | None]] = {}
        self._continuations: dict[str, _Continuation] = {}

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
            # An existing journal with nothing to expire can open during another writer's transaction.
            expired = (f"-{RETENTION_DAYS} days",)
            if db.execute(
                "SELECT 1 FROM operations WHERE accepted_at < datetime('now', ?) LIMIT 1", expired
            ).fetchone():
                with db:  # an operation's events go with it, so a receipt is whole or gone
                    db.execute(
                        "DELETE FROM events WHERE operation IN "
                        "(SELECT id FROM operations WHERE accepted_at < datetime('now', ?))",
                        expired,
                    )
                    db.execute("DELETE FROM operations WHERE accepted_at < datetime('now', ?)", expired)
            self._db = db
        return self._db

    def cancel_registration(self, key: str, kind: str, fingerprint: str, target: str | None) -> None:
        """Reserve an explicitly cancelled ID even if the original INSERT failed."""
        with self._lock:
            self._cancelled.setdefault(key, (time.time(), kind, fingerprint, target))
            self._try_persist_cancellations()

    def _persist_cancellations(self) -> None:
        """Caller holds the journal lock. Never overwrite an existing operation."""
        if not self._cancelled:
            return
        cutoff = time.time() - RETENTION_DAYS * 86400
        while self._cancelled:
            first = next(iter(self._cancelled))
            if self._cancelled[first][0] >= cutoff:
                break
            del self._cancelled[first]
        with self._connection() as db:
            db.executemany(
                "INSERT OR IGNORE INTO operations(id,accepted_at,kind,fingerprint,target,outcome) "
                "VALUES(?,datetime(?, 'unixepoch'),?,?,?,?)",
                ((key, *fields, '{"status":"cancelled"}') for key, fields in self._cancelled.items()),
            )
        self._cancelled.clear()

    def _try_persist_cancellations(self) -> None:
        try:
            self._persist_cancellations()
        except (sqlite3.Error, OSError):
            logger.warning("Could not persist cancelled registrations", exc_info=True)

    def reserve(self, key: str, kind: str, fingerprint: str, target: str | None) -> bool:
        with self._lock, self._connection() as db:
            # A retry needs only a reader, even after the live job has been evicted.
            lookup = "SELECT kind,fingerprint FROM operations WHERE id=?"
            previous = db.execute(lookup, (key,)).fetchone()
            if previous is None:
                # Commit cancellation separately so a conflicting retry cannot roll it back.
                self._persist_cancellations()
                if db.execute(
                    "INSERT OR IGNORE INTO operations(id,kind,fingerprint,target) VALUES(?,?,?,?)",
                    (key, kind, fingerprint, target),
                ).rowcount:
                    return True
                # A cancelled registration or a concurrent writer won the ID.
                previous = db.execute(lookup, (key,)).fetchone()
            self._cancelled.pop(key, None)
            if previous != (kind, fingerprint):
                raise MechaError("OPERATION_ID_CONFLICT", "This operation ID belongs to a different request.")
            return False

    def target(self, key: str, program: str) -> None:
        with self._lock, self._connection() as db:
            db.execute("UPDATE operations SET target=? WHERE id=?", (program, key))

    def effect(self, key: str, target: str, effect: str, description: str = "") -> None:
        with self._lock, self._connection() as db:
            self._continuations.pop(key, None)
            db.execute(
                "INSERT INTO events(operation,target,effect,description) VALUES(?,?,?,?)",
                (key, target, effect, utf8_text(description[:160])[:160]),
            )

    def finish(self, key: str, result: dict[str, Any]) -> None:
        summary = {
            k: result[k]
            for k in ("status", "program", "closed", "released", "saved", "modified", "unsaved", "analysis", "imported")
            if k in result
        }
        if error := result.get("error"):
            summary["error"] = {"type": error["type"], "message": "See the original response for diagnostics."}
        if "journal_error" in result:
            summary["journal_error"] = result["journal_error"]
            summary["effects"] = result["effects"]
        with self._lock, self._connection() as db:
            db.execute("UPDATE operations SET outcome=? WHERE id=?", (json.dumps(summary), key))

    def receipt(self, key: str, *, offset: int | None = None) -> dict[str, Any] | None:
        with self._lock:
            db = self._connection()
            lookup = "SELECT kind,target,outcome,accepted_at FROM operations WHERE id=?"
            row = db.execute(lookup, (key,)).fetchone()
            if row is None and key in self._cancelled:
                self._persist_cancellations()
                row = db.execute(lookup, (key,)).fetchone()
            if row is None:
                return None
            kind, target, outcome, accepted = row
            # Completed operations are immutable. Invalidate on external changes too,
            # including expiry and reuse of an ID by another server.
            version = db.execute("PRAGMA data_version").fetchone()[0] if outcome and offset is not None else None
            cursor = self._continuations.pop(key, None) if offset is not None else None
            if cursor and cursor.offset == offset and cursor.version == version:
                totals, start, skip = cursor.totals, cursor.seq, 0
            else:
                totals = db.execute(
                    "SELECT target,effect,COUNT(*) FROM events WHERE operation=? GROUP BY target,effect ORDER BY target,effect",
                    (key,),
                ).fetchall()
                start, skip = 0, offset
            if offset is not None:
                # Seek by the next row's actual sequence number, even with interleaved operations.
                events = db.execute(
                    "SELECT seq,target,effect,description,observed_at FROM events "
                    "WHERE operation=? AND seq>=? ORDER BY seq LIMIT ? OFFSET ?",
                    (key, start, _PAGE_SIZE + 1, skip),
                ).fetchall()
                if version is not None and len(events) > _PAGE_SIZE:
                    if len(self._continuations) >= _MAX_CONTINUATIONS:
                        del self._continuations[next(iter(self._continuations))]
                    self._continuations[key] = _Continuation(offset + _PAGE_SIZE, events[-1][0], version, totals)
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
        result.update(job_id=key, operation_id=key, kind=kind, receipt=True, accepted_at=accepted)
        result.setdefault("effects", [{"program": p, "kind": k, "count": n} for p, k, n in totals])
        if target:
            result.setdefault("program", target)
        if offset is not None:
            result["events"] = [
                {"program": program, "kind": effect, "description": description, "observed_at": observed}
                for _, program, effect, description, observed in events[:_PAGE_SIZE]
            ]
            if len(events) > _PAGE_SIZE:
                result["next_offset"] = offset + _PAGE_SIZE
        return result

    def close(self) -> None:
        with self._lock:
            self._continuations.clear()
            self._try_persist_cancellations()
            if self._db is not None:
                self._db.close()
                self._db = None


__all__ = ["RETENTION_DAYS", "OperationLog"]
