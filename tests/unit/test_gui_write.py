"""The GUI write boundary's control flow, with a fake program and a fake Swing thread (no JVM)."""

from __future__ import annotations

import threading
import time

import pytest

from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.gui.write import WriteBoundary
from mecha_ghidra.runtime.interrupt import USER_FILENAME_PREFIX
from mecha_ghidra.runtime.streams import CapturedOutput
from tests.unit.gui_fakes import FakeEdt, FakeProgram


@pytest.fixture
def edt():
    swing = FakeEdt()
    yield swing
    swing.close()


@pytest.fixture
def program():
    return FakeProgram()


@pytest.fixture
def boundary(edt):
    return WriteBoundary(idle_timeout=2.0, settle_timeout=0.3, edt=edt)


def human_edit(program: FakeProgram, name: str = "Rename Function") -> int:
    """What a GUI command does: a transaction of the user's, opened on some other thread."""
    entry = program.startTransaction(name)
    program.touch()
    return entry


def test_a_write_is_one_named_transaction_on_the_swing_thread(boundary, program):
    result, outcome = boundary.transact(program, "Mecha: rename", lambda: (program.touch(), "done")[1])
    assert result == "done"
    assert (outcome.committed, outcome.changed) == (True, True)
    assert program.undo_names == ["Mecha: rename"]
    assert program.threads == ["fake-edt"], "the section must run on the Swing thread, not on the caller's"
    assert program.current is None


def test_a_write_that_changes_nothing_is_committed_but_not_a_change(boundary, program):
    _result, outcome = boundary.transact(program, "Mecha: nothing", lambda: None)
    assert (outcome.committed, outcome.changed) == (True, False)
    assert program.undo_names == []


def test_a_write_waits_until_the_users_transaction_has_ended(boundary, program):
    entry = human_edit(program)
    threading.Timer(0.3, program.endTransaction, (entry, True)).start()
    started = time.monotonic()
    boundary.transact(program, "Mecha: after the user", program.touch)
    assert time.monotonic() - started >= 0.25
    # Two separate undo steps: the user's edit was never part of Mecha's transaction.
    assert program.undo_names == ["Rename Function", "Mecha: after the user"]
    assert [item.status for item in program.finished] == ["COMMITTED", "COMMITTED"]


def test_a_write_gives_up_naming_the_open_transaction_and_changes_nothing(edt, program):
    boundary = WriteBoundary(idle_timeout=0.2, edt=edt)
    entry = human_edit(program, "Auto Analysis")
    called = []
    with pytest.raises(MechaError) as raised:
        boundary.transact(program, "Mecha: never", lambda: called.append(1))
    assert raised.value.code == "PROGRAM_BUSY"
    assert "Auto Analysis" in raised.value.message and raised.value.details["transaction"] == "Auto Analysis"
    assert called == [] and edt.runs == 0
    assert program.current.getOpenSubTransactions() == ["Auto Analysis"], "Mecha must not have joined it"
    program.endTransaction(entry, True)


def test_the_swing_thread_checks_for_idle_again_and_the_write_retries(boundary, edt, program):
    """A GUI command leaves a short background transaction behind: found on the Swing thread, never joined."""
    entries = []

    def a_command_slips_in():
        entries.append(human_edit(program, "Background Command"))
        threading.Timer(0.2, program.endTransaction, (entries[0], True)).start()

    edt.before_run = a_command_slips_in
    boundary.transact(program, "Mecha: second try", program.touch)
    assert edt.runs == 2, "the first attempt found the program busy and must not have started a transaction"
    assert program.undo_names == ["Background Command", "Mecha: second try"]
    assert all(len(item.entries) == 0 and item.status == "COMMITTED" for item in program.finished)


def test_a_write_waits_for_ghidras_lock_and_never_starts_a_transaction_under_it(boundary, program):
    """Ghidra holds the lock while a save prompt is up; a transaction started then would freeze the GUI."""
    program.locked = True
    threading.Timer(0.3, setattr, (program, "locked", False)).start()
    started = time.monotonic()
    boundary.transact(program, "Mecha: after the prompt", program.touch)
    assert time.monotonic() - started >= 0.25
    assert program.undo_names == ["Mecha: after the prompt"] and program.threads == ["fake-edt"]


def test_a_write_gives_up_on_a_program_that_stays_locked_and_changes_nothing(edt, program):
    boundary = WriteBoundary(idle_timeout=0.2, edt=edt)
    program.locked = True
    called = []
    with pytest.raises(MechaError) as raised:
        boundary.transact(program, "Mecha: never", lambda: called.append(1))
    assert raised.value.code == "PROGRAM_BUSY" and raised.value.details["locked"] is True
    assert "locked by Ghidra" in raised.value.message and "nothing was changed" in raised.value.message
    assert called == [] and edt.runs == 0 and program.threads == [], "no transaction may be started under the lock"


def test_the_swing_thread_finds_the_lock_a_prompt_took_meanwhile_and_the_write_retries(boundary, edt, program):
    """The user closes the tab between the wait and the section: the prompt's lock is found on the Swing thread."""

    def a_save_prompt_opens():
        program.locked = True
        threading.Timer(0.2, setattr, (program, "locked", False)).start()

    edt.before_run = a_save_prompt_opens
    boundary.transact(program, "Mecha: second try", program.touch)
    assert edt.runs == 2, "the first attempt found the lock and must not have started a transaction"
    assert program.undo_names == ["Mecha: second try"]


def test_undo_is_refused_under_the_lock(edt, program):
    boundary = WriteBoundary(idle_timeout=0.2, edt=edt)
    boundary.transact(program, "Mecha: step", program.touch)
    program.locked = True
    with pytest.raises(MechaError) as raised:
        boundary.undo(program, 1)
    assert raised.value.code == "PROGRAM_BUSY" and raised.value.details["locked"] is True
    assert program.undo_names == ["Mecha: step"]


def test_a_python_exception_is_rolled_back_and_raised_on_the_calling_thread(boundary, edt, program):
    caller = threading.current_thread().name

    def fails():
        program.touch()
        raise ValueError(f"raised on {threading.current_thread().name}")

    with pytest.raises(ValueError, match="raised on fake-edt") as raised:
        boundary.transact(program, "Mecha: fails", fails)
    assert threading.current_thread().name == caller
    assert raised.value.__traceback__ is not None
    assert program.finished[-1].status == "ABORTED" and program.undo_names == []
    assert program.current is None, "the transaction must be ended on the Swing thread before the error travels"
    assert edt.escaped == []


def test_base_exceptions_travel_too(boundary, program):
    def interrupted():
        raise ExecutionInterrupted("cancelled")

    with pytest.raises(ExecutionInterrupted):
        boundary.transact(program, "Mecha: interrupted", interrupted)
    assert program.finished[-1].status == "ABORTED"


def test_success_is_not_reported_when_a_joined_entry_aborted_the_transaction(boundary, program):
    """Auto-analysis joined Mecha's transaction from another thread and rolled it back."""

    def joined_and_aborted():
        program.touch()
        other = program.startTransaction("Auto Analysis")
        program.endTransaction(other, False)

    with pytest.raises(MechaError) as raised:
        boundary.transact(program, "Mecha: joined", joined_and_aborted)
    assert raised.value.code == "TRANSACTION_NOT_COMMITTED"
    assert raised.value.details["status"] == "ABORTED" and "rolled it back" in raised.value.message
    assert program.undo_names == []


def test_a_joined_entry_that_is_still_open_is_given_a_moment(edt, program):
    slow = WriteBoundary(idle_timeout=2.0, settle_timeout=2.0, edt=edt)
    joined = []

    def joined_by_analysis():
        program.touch()
        joined.append(program.startTransaction("Auto Analysis"))
        threading.Timer(0.2, program.endTransaction, (joined[0], True)).start()

    _result, outcome = slow.transact(program, "Mecha: joined, then committed", joined_by_analysis)
    assert (outcome.committed, outcome.changed) == (True, True)


def test_a_joined_entry_that_stays_open_is_an_error_not_a_success(boundary, program):
    joined = []

    def joined_by_analysis():
        program.touch()
        joined.append(program.startTransaction("Auto Analysis"))

    with pytest.raises(MechaError) as raised:
        boundary.transact(program, "Mecha: joined, still open", joined_by_analysis)
    assert raised.value.code == "TRANSACTION_NOT_COMMITTED"
    assert raised.value.details["status"] == "NOT_DONE" and "still running" in raised.value.message
    program.endTransaction(joined[0], True)


def test_undo_takes_back_only_mecha_steps(boundary, program):
    boundary.transact(program, "Mecha: first", program.touch)
    entry = human_edit(program, "Set Comment")
    program.endTransaction(entry, True)
    boundary.transact(program, "Mecha: second", program.touch)
    program.threads.clear()

    assert boundary.undo(program, 5) == ["second"], "it must stop at the user's step"
    assert program.undo_names == ["Mecha: first", "Set Comment"]
    assert program.threads == ["fake-edt"]
    with pytest.raises(MechaError) as raised:
        boundary.undo(program, 1)
    assert raised.value.code == "UNDO_REFUSED" and "Set Comment" in raised.value.message
    assert program.undo_names == ["Mecha: first", "Set Comment"]


def test_undo_waits_for_idle_first(edt, program):
    boundary = WriteBoundary(idle_timeout=0.2, edt=edt)
    boundary.transact(program, "Mecha: step", program.touch)
    entry = human_edit(program)
    with pytest.raises(MechaError) as raised:
        boundary.undo(program, 1)
    assert raised.value.code == "PROGRAM_BUSY"
    assert program.undo_names == ["Mecha: step"]
    program.endTransaction(entry, True)


def _model_code(source: str) -> dict:
    """Compile ``source`` the way ``execute`` does: its frames are the ones a cancel may stop."""
    namespace: dict = {}
    exec(compile(source, f"{USER_FILENAME_PREFIX}1>", "exec"), namespace)
    return namespace


def test_a_cancelled_call_stops_model_code_that_runs_on_the_swing_thread(boundary, program):
    """Without this a ``while True`` inside db.write() would freeze Ghidra for good."""
    namespace = _model_code("def spin(program):\n    program.touch()\n    while True:\n        pass\n")
    deadline = time.monotonic() + 0.3
    started = time.monotonic()
    with pytest.raises(ExecutionInterrupted) as raised:
        boundary.transact(
            program,
            "Mecha: endless",
            lambda: namespace["spin"](program),
            cancel=lambda: "timeout" if time.monotonic() >= deadline else None,
        )
    assert raised.value.reason == "timeout"
    assert time.monotonic() - started < 5
    assert program.finished[-1].status == "ABORTED" and program.current is None


def test_a_cancel_ends_the_wait_for_idle(boundary, program):
    entry = human_edit(program)
    with pytest.raises(ExecutionInterrupted):
        boundary.transact(program, "Mecha: never", program.touch, cancel=lambda: "cancelled")
    assert program.current.getOpenSubTransactions() == ["Rename Function"]
    program.endTransaction(entry, True)


def test_output_printed_on_the_swing_thread_reaches_the_callers_capture(boundary, program):
    def chatty():
        print(f"from {threading.current_thread().name}")

    with CapturedOutput(1000) as captured:
        boundary.transact(program, "Mecha: chatty", chatty)
        print("after")
    assert captured.stdout.getvalue() == "from fake-edt\nafter\n"


def test_a_section_that_writes_to_a_second_program_runs_in_place_and_never_waits(boundary, edt, program):
    other = FakeProgram("other.exe")
    busy = FakeProgram("busy.exe")
    locked = FakeProgram("locked.exe")
    locked.locked = True
    entry = human_edit(busy)
    seen = {}

    def outer():
        program.touch()
        seen["inner"] = boundary.transact(other, "Mecha: inner", other.touch)[1]
        for name, target in (("busy", busy), ("locked", locked)):
            started = time.monotonic()
            try:
                boundary.transact(target, "Mecha: cannot wait here", target.touch)
            except MechaError as exc:
                seen[name] = (exc.code, time.monotonic() - started, exc.message)

    boundary.transact(program, "Mecha: outer", outer)
    assert seen["inner"].committed and other.undo_names == ["Mecha: inner"]
    for name in ("busy", "locked"):
        assert seen[name][0] == "PROGRAM_BUSY" and seen[name][1] < 0.5, "the Swing thread must not wait"
        assert "cannot wait" in seen[name][2]
    assert locked.threads == [], "a section must not start a transaction under the lock either"
    assert edt.runs == 1
    busy.endTransaction(entry, True)
