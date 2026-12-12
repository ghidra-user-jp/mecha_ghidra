"""A session over the GUI's write boundary: how a stop inside a write section and a transaction left open
are reported.  The program and the Swing thread are fakes, the boundary and the probe are the real ones."""

from __future__ import annotations

import math
import threading

import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.gui.backend import GuiBackend
from mecha_ghidra.gui.write import WriteBoundary
from mecha_ghidra.runtime.backend import OpenSpec, ProgramHandle
from mecha_ghidra.runtime.headless import open_transaction_info
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.session import Workspace
from tests.fakes import FakeBackend, wait_until
from tests.unit.gui_fakes import GUI, FakeEdt, FakeProgram

SPIN_IN_A_SECTION = "def spin():\n    while True:\n        pass\ndb.write('spin', spin)\n"


class TimeoutMonitor:
    """Ghidra's ``TimeoutTaskMonitor``, as ``jvm.new_monitor`` makes it: its own timer runs for whole
    seconds, and an outside ``cancel()`` stops that timer, so ``didTimeout()`` then stays false."""

    def __init__(self, timeout: float):
        self._cancelled = threading.Event()
        self._timed_out = False
        self._timer = threading.Timer(max(1, math.ceil(timeout)), self._on_timeout)
        self._timer.daemon = True
        self._timer.start()

    def _on_timeout(self) -> None:
        self._timed_out = True
        self._cancelled.set()

    def cancel(self) -> None:
        self._timer.cancel()
        self._cancelled.set()

    def isCancelled(self) -> bool:  # noqa: N802 - mirrors the Java name
        return self._cancelled.is_set()

    def didTimeout(self) -> bool:  # noqa: N802
        return self._timed_out


class Program(FakeProgram):
    """The write boundary's program, with what ``FakeBackend`` reads of one."""

    def __init__(self, name: str):
        super().__init__(name)
        self.closed = self.changed = self.analyzed = False
        self.saved = 0


class GuiLikeBackend(FakeBackend):
    """``FakeBackend`` with the GUI backend's monitor, probe, transactions and view of what is open."""

    _cancel_probe = GuiBackend._cancel_probe

    def __init__(self, edt: FakeEdt):
        super().__init__(capabilities=GUI)
        self._local = threading.local()
        self.boundary = WriteBoundary(idle_timeout=1.0, settle_timeout=0.3, edt=edt)

    def open_program(self, spec, monitor, phase):
        key = "/" + spec.path.rsplit("/", 1)[-1]
        return ProgramHandle(key=key, name=key[1:], program=self.files.setdefault(key, Program(key[1:])))

    def new_monitor(self, timeout):  # as GuiBackend.new_monitor
        monitor = TimeoutMonitor(timeout)
        self._local.monitor = monitor
        return monitor

    def transact(self, handle, description, fn):  # as GuiBackend.transact
        return self.boundary.transact(handle.program, description, fn, cancel=self._cancel_probe())

    def open_transaction(self, handle):  # as GuiBackend.open_transaction
        return open_transaction_info(handle.program)


@pytest.fixture
def session():
    edt = FakeEdt()
    workspace = Workspace(GuiLikeBackend(edt), Settings(default_timeout=10.0, reply_deadline=5.0), JobRegistry())
    opened = workspace.start_open(OpenSpec(path="/bin/sample.exe"))
    assert opened.done.wait(5) and opened.result["status"] == "ok", opened.result
    yield workspace.resolve("/sample.exe")
    workspace.shutdown()
    edt.close()


def start(session, code: str, *, timeout: float = 10.0):
    job = session.workspace.jobs.create("execute", session.key)
    assert session.submit(job, session.execute(code, timeout=timeout, max_output_chars=2_000), wait=5)
    return job


def run(session, code: str, *, timeout: float = 10.0) -> dict:
    job = start(session, code, timeout=timeout)
    assert job.done.wait(timeout + 20), "the snippet did not finish"
    return job.result


def test_a_timeout_inside_a_write_section_is_reported_as_a_timeout(session):
    """The session's timer cancels the monitor before the monitor's own (whole seconds) fires: the monitor
    then says only 'cancelled', and the result must still say why the session stopped the code."""
    result = run(session, SPIN_IN_A_SECTION, timeout=0.4)
    assert (result["status"], result["error"]["type"]) == ("timeout", "TIMEOUT"), result
    program = session.handle.program
    assert program.current is None and program.finished[-1].status == "ABORTED", "the section was rolled back"


def test_a_cancel_inside_a_write_section_is_reported_as_cancelled(session):
    job = start(session, SPIN_IN_A_SECTION, timeout=10.0)
    assert wait_until(lambda: session.handle.program.current is not None)
    job.cancel("cancelled")
    assert job.done.wait(20)
    assert (job.result["status"], job.result["error"]["type"]) == ("cancelled", "CANCELLED"), job.result


def test_a_write_cannot_start_the_other_programs_decompiler_on_swing(session, monkeypatch):
    other = session.workspace.start_open(OpenSpec(path="/other.exe"))
    assert other.done.wait(5) and other.result["status"] == "ok"
    # No JVM needed. A write must stop before the decompiler touches the function or its cache.
    monkeypatch.setattr("mecha_ghidra.api.database.to_function", lambda *_: object())
    result = run(session, """db.write("one", lambda: programs["/other.exe"].decompile("main"))""")
    assert result["status"] == "error" and result["error"]["type"] == "WRITE_SECTION", result
    assert session.handle.program.finished[-1].status == "ABORTED"


def test_a_transaction_left_open_by_the_code_is_reported_with_what_to_do(session):
    leaked = run(session, "tx = program.startTransaction('left open by the model')\n1")
    reported = leaked["open_transaction"]
    assert reported["open_subtransactions"] == ["left open by the model"]
    assert "endTransaction" in reported["hint"] and "leave it" in reported["hint"], "whose it is cannot be told"
    # Still open at the next call, but no longer news: it was there when that call began.
    assert "open_transaction" not in run(session, "2")
    ended = run(session, "program.endTransaction(tx, True)")
    assert ended["status"] == "ok" and "open_transaction" not in ended


def test_a_transaction_the_user_had_open_before_the_call_is_not_reported(session):
    program = session.handle.program
    entry = program.startTransaction("Auto Analysis")
    assert "open_transaction" not in run(session, "len('read only')")
    program.endTransaction(entry, True)
