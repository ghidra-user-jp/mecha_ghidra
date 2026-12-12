"""The GUI backend's write boundary.

The program is shared with the human.  Ghidra lets any thread's
``startTransaction`` join the transaction that is open, and one entry ending
with ``commit=false`` rolls back every joined change.  So a Mecha write must
not join a transaction the human (or auto-analysis) has open, and nothing of
the human's may join Mecha's:

* **wait for idle**: before a write starts, wait (bounded) until the program
  has no open transaction; otherwise fail with nothing done;
* **never start under Ghidra's lock**: the GUI holds the program's
  modification lock while it saves and while its save prompts wait for the
  user (closing a changed tab, Save As, exit).  No transaction is open then,
  so the program looks idle, but ``startTransaction`` does not return until
  the lock is released, and the thread that releases it is the Swing thread
  the section would be blocking.  A locked program therefore counts as busy.
  The GUI takes and releases that lock on the Swing thread, so the check
  made there cannot be overtaken by it;
* **the whole section runs on the Swing thread**, where the human's GUI edits
  also run. The last idle check and transaction start share Ghidra's transaction
  manager monitor. Undo holds that same monitor from checking the name through
  undoing the step. Neither operation can be overtaken by a background commit;
* **Python exceptions never cross JPype**: what the section's code raises is
  caught on the Swing thread, the transaction is rolled back there, and the
  exception is raised again on the calling thread;
* **no false success**: if the code succeeded but the transaction did not
  commit, work of another thread (auto-analysis, a tool's background command)
  joined it and aborted or is still running.  That is an error, not a result;
* **undo** takes back only steps named ``Mecha: ...``, never the human's.

Rules that follow from running on the Swing thread: the section takes no
Python lock another thread could hold while it waits for the GUI, it never
decompiles (the API refuses that inside a write section), and it should be
short, because the GUI does not respond while it runs.  Model-written code in
a section is still stopped by a timeout or cancel: a trace function on the
Swing thread raises in it once the call's monitor is cancelled.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Callable, TypeVar, cast

from mecha_ghidra.config import STREAM_CAPTURE_CHARS
from mecha_ghidra.errors import GUI_UNSUPPORTED, WRITE_SECTION, ExecutionInterrupted, MechaError
from mecha_ghidra.gui.edt import modal_dialog_titles
from mecha_ghidra.runtime.backend import CancelProbe, TransactionOutcome, undo_steps
from mecha_ghidra.runtime.interrupt import USER_FILENAME_PREFIX
from mecha_ghidra.runtime.streams import BoundedText, install_routing

T = TypeVar("T")
# Validate the tab before taking the manager monitor. The returned callback
# checks for invalidation without acquiring Ghidra's file system lock.
_ValidateTarget = Callable[[], Callable[[], None]]

PROGRAM_BUSY = "PROGRAM_BUSY"
TRANSACTION_NOT_COMMITTED = "TRANSACTION_NOT_COMMITTED"
# How long a write waits for the user's command or auto-analysis to end its transaction.
IDLE_TIMEOUT_SECONDS = 30.0
POLL_SECONDS = 0.05
# How long a write whose transaction was joined by another thread waits to learn how that one ended.
JOINED_SETTLE_SECONDS = 10.0
_CANCEL_CHECK_SECONDS = 0.05

# What ``blocked_by`` answers for a program under Ghidra's modification lock (compared by identity).
LOCK = "Ghidra's lock"


def check_cancelled(cancel: CancelProbe | None) -> None:
    reason = cancel() if cancel is not None else None
    if reason is not None:
        raise ExecutionInterrupted(reason)


def open_transaction(program: Any) -> str | None:
    """What is open on ``program`` right now (the names of the open entries), or None."""
    info = program.getCurrentTransactionInfo()
    if info is None:
        return None
    names = [str(name) for name in info.getOpenSubTransactions()]
    return ", ".join(names) or str(info.getDescription())


def blocked_by(program: Any) -> str | None:
    """What keeps a write from starting on ``program`` right now: the open transaction's entries, ``LOCK``, or None."""
    transaction = open_transaction(program)
    if transaction is None and bool(program.isLocked()):
        return LOCK
    return transaction


def busy_error(program: Any, blocker: str, *, nothing: str = "changed", cannot_wait: bool = False) -> MechaError:
    """PROGRAM_BUSY for what ``blocked_by`` found; ``cannot_wait`` when the caller is the Swing thread itself."""
    name = program.getName()
    if blocker is LOCK:
        dialogs = modal_dialog_titles()
        shown = f" (Ghidra shows: {', '.join(repr(title) for title in dialogs)})" if dialogs else ""
        message = f"{name} is locked by Ghidra: it is being saved, or a save prompt waits for the user{shown}"
        hint = "Ask the user to answer Ghidra's dialog, or wait for the save to end, then retry. Reads work meanwhile."
        details: dict[str, Any] = {"locked": True, "modal_dialogs": dialogs}
    else:
        message = f"{name} has another transaction open ({blocker})"
        hint = (
            "Ghidra's auto-analysis or a command of the user is still running on this program. "
            "Reads work meanwhile; retry when it has ended. If the name is a transaction your own code "
            "started with program.startTransaction(), end it: program.endTransaction(id, True)."
        )
        details = {"transaction": blocker}
    if cannot_wait:
        return MechaError(
            PROGRAM_BUSY,
            f"{message}, and a write section cannot wait for it: it runs on Ghidra's GUI thread",
            hint="Do this before or after db.write(), not inside the function passed to it.",
            details=details,
        )
    return MechaError(PROGRAM_BUSY, f"{message}; nothing was {nothing}", hint=hint, details=details)


class _SwingEdt:
    """The real Swing thread and the monitor Ghidra uses for transaction changes."""

    @staticmethod
    def is_edt() -> bool:
        from mecha_ghidra.gui import edt

        return edt.is_edt()

    @staticmethod
    def run(function: Callable[[], T]) -> T:
        from mecha_ghidra.gui import edt

        return edt.run_on_edt(function)

    @staticmethod
    def lock_for_save(program: Any) -> bool:
        # PyGhidra exposes DomainObjectAdapter.getLock() as a property named
        # "lock". Use the interface that only declares the modification lock.
        import jpype
        from ghidra.framework.model import DomainObject

        return bool(jpype.JObject(program, DomainObject).lock("Mecha: save"))

    @staticmethod
    @contextmanager
    def transaction_guard(program: Any) -> Iterator[None]:
        """Exclude other threads' transaction starts, commits, locks and undo operations.

        In Ghidra 12.2 these synchronize on the transaction manager. DomainObject.undoLock
        is unused and program.lock() itself prevents undo. The manager accessor is package
        private. Refuse the operation if the same monitor cannot be established.
        """
        import jpype
        from ghidra.framework.data import DomainObjectAdapterDB

        try:
            accessor = DomainObjectAdapterDB.class_.getDeclaredMethod("getTransactionManager")
            accessor.setAccessible(True)
            manager = accessor.invoke(program)
            guard = jpype.synchronized(manager)
        except Exception as exc:
            raise unsupported(
                "Cannot obtain Ghidra's transaction manager for this program.",
                "Use Ghidra to edit or undo. The server could not guard this operation.",
            ) from exc
        with guard:
            if accessor.invoke(program) != manager or program.getSynchronizedDomainObjects() is not None:
                raise unsupported(
                    "The program's transaction manager changed or is shared with another domain object.",
                    "Use Ghidra to edit or undo while transactions are synchronized.",
                )
            yield


class _CancelTrace:
    """Stop model-written code that runs on the Swing thread once its call was cancelled or timed out.

    The session's own interrupter watches the executor thread, which only
    waits while the section runs.  As in ``runtime.interrupt``, the interrupt
    is raised only at a line of code that came from an ``execute`` call, never
    inside JPype's frames.  The probe (a Java call) is asked at most every
    ``_CANCEL_CHECK_SECONDS``.
    """

    def __init__(self, probe: CancelProbe | None) -> None:
        self._probe = probe
        self._previous: Any = None
        self._next_check = 0.0

    def __enter__(self) -> _CancelTrace:
        if self._probe is not None:
            self._previous = sys.gettrace()
            sys.settrace(self._on_call)
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._probe is not None:
            sys.settrace(self._previous)

    def _on_call(self, frame: Any, _event: str, _arg: Any) -> Any:
        return self._on_line if frame.f_code.co_filename.startswith(USER_FILENAME_PREFIX) else None

    def _on_line(self, _frame: Any, event: str, _arg: Any) -> Any:
        if event == "line":
            now = time.monotonic()
            if now >= self._next_check:
                self._next_check = now + _CANCEL_CHECK_SECONDS
                reason = self._probe() if self._probe is not None else None
                if reason is not None:
                    self._probe = None  # raise once: the code's ``finally`` blocks must be able to run
                    raise ExecutionInterrupted(reason)
        return self._on_line


class _Section:
    """What one transaction section did, carried from the Swing thread back to the caller."""

    def __init__(self, caller: int, streams: tuple[Any, Any] | None) -> None:
        self.caller = caller
        self.streams = streams
        self.value: Any = None
        self.error: BaseException | None = None
        self.info: Any = None
        self.transaction: int
        self.stdout = BoundedText(STREAM_CAPTURE_CHARS)
        self.stderr = BoundedText(STREAM_CAPTURE_CHARS)
        self._captured = False

    def begin(self, program: Any, description: str) -> None:
        """Check ownership before the guard is released and before any user code runs."""
        self.transaction = program.startTransaction(description)
        try:
            self.info = program.getCurrentTransactionInfo()
            if (
                self.info is None
                or str(self.info.getDescription()) != description
                or [str(name) for name in self.info.getOpenSubTransactions()] != [description]
            ):
                raise MechaError(
                    PROGRAM_BUSY,
                    "Could not start an independent transaction. Nothing was changed.",
                    hint="Wait for the other transaction to finish and retry.",
                )
        except BaseException:
            # Ending a joined entry with False would abort the other thread's changes.
            program.endTransaction(self.transaction, True)
            raise

    def capture(self) -> None:
        """Collect ``print`` output of the section's code: on the Swing thread it has no capture of its own."""
        if self.streams is not None and threading.get_ident() != self.caller:
            self.streams[0].attach(self.stdout)
            self.streams[1].attach(self.stderr)
            self._captured = True

    def release(self) -> None:
        if self._captured and self.streams is not None:
            self.streams[0].detach()
            self.streams[1].detach()

    def replay(self) -> None:
        """Back on the calling thread: hand the collected output to that thread's capture."""
        if self.stdout.total:
            sys.stdout.write(self.stdout.getvalue())
        if self.stderr.total:
            sys.stderr.write(self.stderr.getvalue())


class WriteBoundary:
    """Every Mecha write to a program the GUI owns goes through here."""

    def __init__(
        self,
        *,
        idle_timeout: float = IDLE_TIMEOUT_SECONDS,
        settle_timeout: float = JOINED_SETTLE_SECONDS,
        edt: Any = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.idle_timeout = float(idle_timeout)
        self.settle_timeout = float(settle_timeout)
        self._edt = edt or _SwingEdt()
        self._sleep = sleep

    # ------------------------------------------------------------------ waiting for the program

    def wait_until_idle(self, program: Any, deadline: float | None = None, cancel: CancelProbe | None = None) -> None:
        """Return once ``program`` has no open transaction and no lock; PROGRAM_BUSY at the deadline, nothing done."""
        if deadline is None:
            deadline = time.monotonic() + self.idle_timeout
        while True:
            check_cancelled(cancel)
            blocker = blocked_by(program)
            if blocker is None:
                return
            if time.monotonic() >= deadline:
                raise busy_error(program, blocker)
            self._sleep(POLL_SECONDS)

    @contextmanager
    def save_lock(self, program: Any) -> Iterator[str | None]:
        """Reserve an idle program on Swing, or yield the reason saving must wait."""
        with self._edt.transaction_guard(program):
            blocker = blocked_by(program)
            if blocker is None and not self._edt.lock_for_save(program):
                blocker = blocked_by(program) or LOCK
        # Ghidra's save task runs on another thread and takes its own nested
        # modification lock. Never hold the transaction manager monitor across it.
        try:
            yield blocker
        finally:
            if blocker is None:
                program.unlock()

    def when_idle(
        self,
        program: Any,
        body: Callable[[], T],
        cancel: CancelProbe | None = None,
        *,
        validate: _ValidateTarget | None = None,
        begin: Callable[[], None] | None = None,
    ) -> T:
        """Run the guarded undo or transaction start on Swing. Release the guard before user code."""

        def attempt() -> tuple[str | None, T | None]:
            # A tab can disappear, change files or outlive the call while this work waits for Swing.
            recheck = validate() if validate is not None else None
            with self._edt.transaction_guard(program):
                blocker = blocked_by(program)
                check_cancelled(cancel)
                if blocker is not None:
                    return blocker, None
                if recheck is not None:
                    recheck()
                if begin is None:
                    return None, body()
                begin()
            return None, body()

        if self._edt.is_edt():
            # The Swing thread cannot wait for another thread's transaction or for the lock.
            blocker, value = attempt()
            if blocker is not None:
                raise busy_error(program, blocker, cannot_wait=True)
            return cast(T, value)
        deadline = time.monotonic() + self.idle_timeout
        while True:
            self.wait_until_idle(program, deadline, cancel)
            blocker, value = self._edt.run(attempt)
            if blocker is None:
                return cast(T, value)
            # A GUI command's background transaction was open, or a save prompt had taken the lock,
            # by the time the Swing thread got to us: wait again, up to the same deadline.
            if time.monotonic() >= deadline:
                raise busy_error(program, blocker)
            self._sleep(POLL_SECONDS)

    # ------------------------------------------------------------------ writes

    def transact(
        self,
        program: Any,
        description: str,
        fn: Callable[[], T],
        *,
        cancel: CancelProbe | None = None,
        validate: _ValidateTarget | None = None,
    ) -> tuple[T, TransactionOutcome]:
        """Run ``fn`` in one transaction on the Swing thread; roll it back if ``fn`` raises."""
        on_edt = self._edt.is_edt()
        section = _Section(threading.get_ident(), None if on_edt else install_routing())

        def run() -> _Section:
            succeeded = False
            try:
                section.capture()
                with _CancelTrace(cancel):
                    section.value = fn()
                succeeded = True
            except BaseException as exc:  # raised again on the calling thread, never through JPype
                section.error = exc
            finally:
                section.release()
                try:
                    program.endTransaction(section.transaction, succeeded)
                except BaseException as exc:
                    if section.error is None:
                        section.error = exc
            return section

        self.when_idle(program, run, cancel, validate=validate, begin=lambda: section.begin(program, description))
        section.replay()
        if section.error is not None:
            raise section.error
        status, changed = self._settled_status(program, section.info, wait=not on_edt)
        if status != "COMMITTED":
            raise MechaError(
                TRANSACTION_NOT_COMMITTED,
                f"the code ran, but its transaction {description!r} did not commit (status {status}): "
                "work of another thread joined it and "
                + ("is still running" if status.startswith("NOT_DONE") else "rolled it back"),
                hint=(
                    "Ghidra's auto-analysis or a background command of the user's tool started inside the "
                    "write. Read the program again to see what is there before repeating the change."
                ),
                details={"transaction": description, "status": status},
            )
        return section.value, TransactionOutcome(committed=True, changed=changed)

    def _settled_status(self, program: Any, info: Any, *, wait: bool) -> tuple[str, bool]:
        """The transaction's final status; a joined entry that is still open gets a moment to end."""
        if info is None:
            return "UNKNOWN", False
        deadline = time.monotonic() + self.settle_timeout
        while True:
            # The last participant sets COMMITTED before flushing the database
            # and marking the checkpoint, all under the manager's monitor.
            with self._edt.transaction_guard(program):
                status = str(info.getStatus())
                if status == "COMMITTED":
                    return status, bool(info.hasCommittedDBTransaction())
            if not wait or not status.startswith("NOT_DONE") or time.monotonic() >= deadline:
                return status, False
            self._sleep(POLL_SECONDS)

    def undo(
        self,
        program: Any,
        steps: int,
        *,
        cancel: CancelProbe | None = None,
        validate: _ValidateTarget | None = None,
        completed: list[str] | None = None,
    ) -> list[str]:
        """Undo up to ``steps`` of Mecha's own steps, newest first; stop at the first that is not Mecha's."""

        def refusal(name: str) -> MechaError:
            return MechaError(
                "UNDO_REFUSED",
                f"the next undo step is {name!r}, which this server did not make",
                hint=(
                    "It is the user's edit or Ghidra's own work: only the user undoes it, in Ghidra "
                    "(Edit > Undo). db.undo() takes back 'Mecha: ...' steps only."
                ),
                details={"next_undo": name},
            )

        def run() -> list[str]:
            return undo_steps(program, steps, cancel=cancel, completed=completed, refusal=refusal)

        return self.when_idle(program, run, cancel, validate=validate)


def refuse_in_section(what: str) -> MechaError:
    """The error for work that would have to wait on the GUI from inside a write section."""
    return MechaError(
        WRITE_SECTION,
        f"{what} is not available inside db.write(): the section runs on Ghidra's GUI thread and cannot wait for it",
        hint="Do it before or after db.write(), not inside the function passed to it.",
    )


def unsupported(what: str, hint: str) -> MechaError:
    return MechaError(GUI_UNSUPPORTED, what, hint=hint)


__all__ = [
    "IDLE_TIMEOUT_SECONDS",
    "PROGRAM_BUSY",
    "TRANSACTION_NOT_COMMITTED",
    "LOCK",
    "WriteBoundary",
    "blocked_by",
    "busy_error",
    "check_cancelled",
    "open_transaction",
    "refuse_in_section",
    "unsupported",
]
