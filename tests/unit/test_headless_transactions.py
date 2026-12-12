"""Recovery must not report an incomplete rollback or abort a replacement transaction."""

from __future__ import annotations

import threading

import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import OPEN_TRANSACTION, ExecutionInterrupted, MechaError
from mecha_ghidra.gui.backend import GuiBackend
from mecha_ghidra.gui.write import WriteBoundary
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.headless import HeadlessBackend, rollback_open_transaction, undo_mecha_steps
from mecha_ghidra.runtime.jobs import Job
from mecha_ghidra.runtime.operations import OperationLog
from tests.unit.gui_fakes import FakeEdt, FakeProgram


class Program(FakeProgram):
    def getSynchronizedDomainObjects(self):  # noqa: N802
        return None


def test_rollback_cannot_end_the_calling_write(run, backend):
    result = run("db.write('parent', db.rollback_open_transaction)")
    assert result["status"] == "error" and result["error"]["type"] == "WRITE_SECTION"
    assert backend.transactions == [("rolled_back", "Mecha: parent")]


def test_rollback_rejects_an_entry_that_remains_open(backend, run, monkeypatch):
    program = Program()
    leaked = program.startTransaction("lost")
    end = program.endTransaction

    def ignore_leaked_entry(entry, commit):
        return False if entry == leaked else end(entry, commit)

    monkeypatch.setattr(program, "endTransaction", ignore_leaked_entry)
    monkeypatch.setattr(backend, "rollback_open_transaction", lambda handle: rollback_open_transaction(program))
    result = run("db.rollback_open_transaction()")
    assert result["status"] == "error" and result["error"]["type"] == OPEN_TRANSACTION
    assert "changes" not in result
    assert program.current.entries == {leaked: "lost"}


def test_rollback_does_not_abort_a_replacement_transaction(monkeypatch):
    program = Program()
    original = program.startTransaction("original")
    start = program.startTransaction

    def replace_before_recovery(description):
        program.endTransaction(original, True)
        start("replacement")
        return start(description)

    monkeypatch.setattr(program, "startTransaction", replace_before_recovery)
    with pytest.raises(MechaError, match=OPEN_TRANSACTION):
        rollback_open_transaction(program)
    assert program.current.getOpenSubTransactions() == ["replacement"]
    assert not program.current.aborted


@pytest.mark.parametrize("reason", ["timeout", "cancelled"])
def test_undo_checks_cancellation_immediately_before_each_step(reason):
    program = Program()
    program.undo_names = ["Mecha: older", "Mecha: latest"]
    with pytest.raises(ExecutionInterrupted, match=reason):
        undo_mecha_steps(program, 2, cancel=lambda: reason)
    assert program.undo_names == ["Mecha: older", "Mecha: latest"]
    assert undo_mecha_steps(program, 2, cancel=lambda: reason if len(program.undo_names) == 1 else None) == ["latest"]
    assert program.undo_names == ["Mecha: older"]


@pytest.mark.parametrize("gui", [False, True])
def test_partial_peer_undo_keeps_the_failure_and_committed_steps(session, backend, monkeypatch, tmp_path, gui):
    workspace = session.workspace
    assert workspace.start_open(OpenSpec("/peer", analyze=False)).done.wait(5)
    peer = workspace.resolve("/peer")
    program = Program()
    program.closed = program.changed = False
    program.undo_names = ["Mecha: first", "Mecha: second", "Mecha: third"]
    peer.handle.program = program

    def undo():
        if len(program.undo_names) == 1:
            raise OSError("last undo failed")
        FakeProgram.undo(program)
        program.changed = True

    monkeypatch.setattr(program, "undo", undo)
    log = OperationLog(None)
    logged_by = []
    effect = log.effect

    def observe(*args):
        logged_by.append(threading.current_thread())
        effect(*args)

    monkeypatch.setattr(log, "effect", observe)
    edt = FakeEdt() if gui else None
    try:
        if gui:
            adapter = GuiBackend(Settings(backend="gui", project_location=tmp_path / "project.gpr"))
            adapter.boundary = WriteBoundary(edt=edt)
            monkeypatch.setattr(adapter, "_validate_write", lambda _: lambda: None)
        else:
            adapter = HeadlessBackend(Settings())
        monkeypatch.setattr(backend, "undo", adapter.undo)
        job = Job("execute", session.key, journal=log)
        assert log.reserve(job.id, job.kind, "fingerprint", session.key)
        run = session.execute("programs['/peer'].undo(3)", timeout=5, max_output_chars=1000)
        assert session.submit(job, run, wait=2) and job.done.wait(5)
        result = job.result
        assert result["status"] == "error" and result["error"]["type"] == "OSError", result
        assert result["error"]["message"] == "last undo failed"
        assert program.undo_names == ["Mecha: first"]
        assert result["modified"] and result["unsaved"] and result["peer_unsaved"] == {peer.key: True}
        assert result["changes"] == [{"kind": "undo", "count": 2, "example": "/peer: third"}]
        receipt = log.receipt(job.id, offset=0)
        assert receipt["effects"] == [{"program": peer.key, "kind": "undo", "count": 2}]
        assert [event["description"] for event in receipt["events"]] == ["third", "second"]
        assert logged_by == [session._thread, session._thread]
    finally:
        if edt:
            edt.close()
        log.close()
        workspace.close(peer.key, False)
