"""The durable operation journal: what it keeps, for how long, and at what cost per edit."""

from __future__ import annotations

import sqlite3
import weakref

import pytest

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.operations import RETENTION_DAYS, OperationLog


def test_finished_jobs_drop_and_do_not_retain_cancel_callbacks():
    registry = JobRegistry()
    job = registry.create("execute", "/a.exe")

    def listener(_reason):
        raise AssertionError("no cancellation expected")

    tracked = weakref.ref(listener)
    job.on_cancel(listener)
    job.finish({"status": "ok"})
    job.on_cancel(listener)
    del listener
    assert tracked() is None
    assert registry.get(job.id).result == {"status": "ok"}


def test_retry_while_running_uses_the_lease_of_the_first_request():
    log = OperationLog(None)
    registry = JobRegistry(log)
    arguments = {"operation_id": "first-operation-01", "code": "x = 41"}
    job, _ = registry.accept("execute", arguments.copy(), "first", lease_note="keep this")
    duplicate, previous = registry.accept("execute", arguments.copy(), "second")
    assert duplicate is None and previous["status"] == "running"
    assert previous["lease_id"] == "first" and previous["lease_note"] == "keep this"
    assert previous["job_id"] == job.id
    log.close()


def test_a_commit_per_edit_does_not_wait_for_the_disk(tmp_path):
    """A rename loop makes thousands of effects: each is a commit, and none may cost a disk flush."""
    log = OperationLog(tmp_path / ".p.mecha-operations.sqlite3")
    assert log.reserve("op-1", "execute", "fingerprint", "/a.exe")
    db = log._connection()
    assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert db.execute("PRAGMA synchronous").fetchone()[0] == 1, "NORMAL: handed to the OS, not flushed per commit"
    log.close()


@pytest.mark.parametrize("fingerprint", ["first", "different"])
def test_a_concurrent_reservation_can_win_between_lookup_and_insert(tmp_path, fingerprint):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log, other = OperationLog(path), OperationLog(path)
    db = log._connection()
    other._connection()
    wins = []

    def race(statement):
        if statement.startswith("INSERT"):
            wins.append(other.reserve("op", "execute", "first", "/a.exe"))

    db.set_trace_callback(race)
    if fingerprint == "first":
        assert not log.reserve("op", "execute", fingerprint, "/a.exe")
    else:
        with pytest.raises(MechaError) as conflict:
            log.reserve("op", "execute", fingerprint, "/a.exe")
        assert conflict.value.code == "OPERATION_ID_CONFLICT"
    assert wins == [True]
    other.close()
    log.close()


def test_reopen_and_retry_a_durable_id_while_another_connection_is_writing(tmp_path):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log = OperationLog(path)
    assert log.reserve("op", "execute", "first", "/a.exe")
    log.finish("op", {"status": "ok"})
    log.close()
    writer = sqlite3.connect(path)
    try:
        writer.execute("BEGIN IMMEDIATE")
        reopened = OperationLog(path)
        assert not reopened.reserve("op", "execute", "first", "/a.exe")
        assert reopened.receipt("op")["status"] == "ok"
        reopened.close()
    finally:
        writer.close()


def test_history_pages_reuse_totals_and_seek_across_interleaved_events(tmp_path):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log = OperationLog(path)
    for key in ("one", "two"):
        log.reserve(key, "execute", "fingerprint", "/a.exe")
    for i in range(125):
        for key in ("one", "two"):
            log.effect(key, "/a.exe", "rename", f"{key}-{i}")
    for key in ("one", "two"):
        log.finish(key, {"status": "ok"})
    log.close()

    reopened = OperationLog(path)
    queries = []
    reopened._connection().set_trace_callback(queries.append)
    for offset in (0, 50, 100):
        for key in ("one", "two"):
            receipt = reopened.receipt(key, offset=offset)
            assert receipt["effects"] == [{"program": "/a.exe", "kind": "rename", "count": 125}]
            assert [e["description"] for e in receipt["events"]] == [
                f"{key}-{i}" for i in range(offset, min(offset + 50, 125))
            ]
            assert receipt.get("next_offset") == (offset + 50 if offset < 100 else None)
            receipt["effects"][0]["count"] = -1  # A caller cannot mutate the next page.
    assert sum("GROUP BY" in q for q in queries) == 2
    assert not any("OFFSET 50" in q or "OFFSET 100" in q for q in queries)
    assert reopened.receipt("one", offset=63)["events"][0]["description"] == "one-63"
    assert reopened.receipt("one", offset=125)["events"] == []
    reopened.close()


def test_history_pages_track_new_events_while_running_and_after_external_changes(tmp_path):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log = OperationLog(path)
    log.reserve("op", "execute", "fingerprint", "/a.exe")
    for i in range(51):
        log.effect("op", "/a.exe", "rename", str(i))
    first = log.receipt("op", offset=0)
    log.effect("op", "/a.exe", "rename", "51")
    assert log.receipt("op", offset=first["next_offset"])["effects"][0]["count"] == 52
    log.finish("op", {"status": "ok"})
    first = log.receipt("op", offset=0)
    other = OperationLog(path)
    other.effect("op", "/a.exe", "rename", "52")
    other.close()
    last = log.receipt("op", offset=first["next_offset"])
    assert last["effects"][0]["count"] == 53
    assert [e["description"] for e in last["events"]] == ["50", "51", "52"]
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


def test_cancelling_a_registration_cannot_replace_an_existing_receipt():
    log = OperationLog(None)
    log.reserve("op", "execute", "first", "/a.exe")
    log.finish("op", {"status": "ok"})
    log.cancel_registration("op", "close_program", "second", "/b.exe")
    receipt = log.receipt("op")
    assert (receipt["kind"], receipt["program"], receipt["status"]) == ("execute", "/a.exe", "ok")
    assert not log.reserve("op", "execute", "first", "/a.exe")
    log.close()


def test_history_persists_a_cancelled_registration_after_the_writer_recovers(tmp_path):
    path = tmp_path / ".p.mecha-operations.sqlite3"
    log = OperationLog(path)
    log._connection().execute("PRAGMA busy_timeout=0")
    with sqlite3.connect(path) as writer:
        writer.execute("BEGIN IMMEDIATE")
        log.cancel_registration("op", "close_program", "first", "/a.exe")
        assert not writer.execute("SELECT id FROM operations WHERE id='op'").fetchone()
    writer.close()
    receipt = log.receipt("op", offset=0)
    assert receipt["status"] == "cancelled" and receipt["events"] == []
    later = OperationLog(path)
    assert later.receipt("op", offset=0) == receipt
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
