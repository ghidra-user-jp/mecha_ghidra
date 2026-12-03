"""The durable operation journal: what it keeps, for how long, and at what cost per edit."""

from __future__ import annotations

import sqlite3

from mecha_ghidra.runtime.operations import RETENTION_DAYS, OperationLog


def test_a_commit_per_edit_does_not_wait_for_the_disk(tmp_path):
    """A rename loop makes thousands of effects: each is a commit, and none may cost a disk flush."""
    log = OperationLog(tmp_path / ".p.mecha-operations.sqlite3")
    assert log.reserve("op-1", "execute", "fingerprint", "/a.exe")
    db = log._connection()
    assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert db.execute("PRAGMA synchronous").fetchone()[0] == 1, "NORMAL: handed to the OS, not flushed per commit"
    log.close()


def test_what_was_committed_is_there_for_a_process_that_opens_the_journal_later(tmp_path):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log = OperationLog(path)
    log.reserve("op-1", "execute", "fingerprint", "/a.exe")
    log.effect("op-1", "/a.exe", "rename", "rename FUN_1 to parse")
    # No close: as a server that died.  Another connection reads what the first one committed.
    later = OperationLog(path)
    receipt = later.receipt("op-1", offset=0)
    assert receipt["error"]["type"] == "OPERATION_OUTCOME_UNKNOWN"
    assert [(event["kind"], event["description"]) for event in receipt["events"]] == [
        ("rename", "rename FUN_1 to parse")
    ]
    later.close()
    log.close()


def test_receipts_past_the_retention_are_dropped_with_their_events_when_the_journal_opens(tmp_path):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log = OperationLog(path)
    for key in ("old", "recent"):
        log.reserve(key, "execute", "fingerprint", "/a.exe")
        log.effect(key, "/a.exe", "comment", key)
    log.close()
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE operations SET accepted_at = datetime('now', ?) WHERE id = 'old'", (f"-{RETENTION_DAYS + 1} days",)
        )
    reopened = OperationLog(path)
    assert reopened.receipt("old") is None
    assert reopened.receipt("recent")["effects"] == [{"program": "/a.exe", "kind": "comment", "count": 1}]
    assert reopened._connection().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    assert reopened.reserve("old", "execute", "another", None), "an id that old is free again"
    reopened.close()
