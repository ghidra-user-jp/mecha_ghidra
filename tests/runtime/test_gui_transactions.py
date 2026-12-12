"""Exercise the GUI write boundary on real ProgramDBs with an isolated dispatch thread."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from mecha_ghidra.errors import MechaError
from mecha_ghidra.gui.write import WriteBoundary
from tests.runtime.test_session_integrity import open_session
from tests.unit.gui_fakes import FakeEdt


@pytest.fixture
def gui_program(ghidra, tmp_path):
    binary = tmp_path / "gui-transactions.bin"
    binary.write_bytes(bytes(32))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    edt = FakeEdt()
    try:
        yield session.program, edt, WriteBoundary(edt=edt, idle_timeout=1)
    finally:
        edt.close()
        ghidra.workspace.close(session.key, False)


def test_joined_entry_leaves_the_previous_edit_intact(gui_program):
    """Simulate a reentrant command after the last idle check, before startTransaction."""
    program, edt, boundary = gui_program
    memory, address = program.getMemory(), program.getMinAddress()
    parent = []

    def start_before_mecha():
        if edt.is_edt() and not parent:
            parent.append(program.startTransaction("User edit"))
            memory.setByte(address, 37)

    def failing_edit():
        memory.setByte(address, 99)
        raise AssertionError("the callback must never enter a foreign transaction")

    try:
        with pytest.raises(MechaError, match="PROGRAM_BUSY"):
            boundary.transact(program, "Mecha: edit", failing_edit, cancel=start_before_mecha)
        assert list(program.getCurrentTransactionInfo().getOpenSubTransactions()) == ["User edit"]
    finally:
        if parent:
            program.endTransaction(parent[0], True)
    assert memory.getByte(address) == 37
    assert str(program.getUndoName()) == "User edit"


def test_background_commit_cannot_overtake_the_undo_name_check(gui_program):
    program, edt, boundary = gui_program
    memory, address = program.getMemory(), program.getMinAddress()
    boundary.transact(program, "Mecha: edit", lambda: memory.setByte(address, 37))
    started, committed = threading.Event(), threading.Event()

    def competing_edit():
        started.set()
        entry = program.startTransaction("User edit")
        try:
            memory.setByte(address, 99)
        finally:
            program.endTransaction(entry, True)
        committed.set()

    with ThreadPoolExecutor() as pool:
        checks = 0
        edits = []

        def after_name_check():
            nonlocal checks
            if edt.is_edt():
                checks += 1
                if checks == 2:  # the second cancellation probe follows getUndoName()
                    edits.append(pool.submit(competing_edit))
                    assert started.wait(2)
                    assert not committed.wait(0.2)

        assert boundary.undo(program, 1, cancel=after_name_check) == ["edit"]
        edits[0].result(timeout=5)
    assert memory.getByte(address) == 99
    assert str(program.getUndoName()) == "User edit"
    program.undo()
    assert memory.getByte(address) == 0


def test_shared_transaction_manager_refuses_the_write_and_undo(gui_program, ghidra, tmp_path):
    program, _edt, boundary = gui_program
    binary = tmp_path / "synchronized.bin"
    binary.write_bytes(bytes(64))
    other = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        program.addSynchronizedDomainObject(other.program)
        with pytest.raises(MechaError, match="GUI_UNSUPPORTED"):
            boundary.transact(program, "Mecha: refused", lambda: pytest.fail("must not run"))
        with pytest.raises(MechaError, match="GUI_UNSUPPORTED"):
            boundary.undo(program, 1)
        assert program.getCurrentTransactionInfo() is None and other.program.getCurrentTransactionInfo() is None
    finally:
        program.releaseSynchronizedDomainObject()
        ghidra.workspace.close(other.key, False)
