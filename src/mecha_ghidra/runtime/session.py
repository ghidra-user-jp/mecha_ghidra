"""Per-program sessions and the workspace that owns them.

Each open program gets one ``ProgramSession``: a persistent namespace and one
thread on which everything for that program runs, one job at a time.  Programs
are independent of each other.  A second call for a busy program waits up to
its reply deadline and is then told ``busy``; nothing is queued silently.
"""

from __future__ import annotations

import linecache
import logging
import queue
import re
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable
from weakref import WeakKeyDictionary, WeakValueDictionary

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import (
    BUSY,
    GUI_UNSUPPORTED,
    OPEN_TRANSACTION,
    PROGRAM_NOT_OPEN,
    READ_ONLY,
    STARTUP_PENDING,
    WRITE_SECTION,
    ExecutionInterrupted,
    MechaError,
)
from mecha_ghidra.runtime.backend import (
    TRANSACTION_PREFIX,
    Backend,
    LocatedProgram,
    OpenSpec,
    OpenTarget,
    ProgramHandle,
    cancel_probe,
    monitor_check,
)
from mecha_ghidra.runtime.executor import describe_exception, run_snippet
from mecha_ghidra.runtime.interrupt import make_interrupter
from mecha_ghidra.runtime.jobs import ClientLease, Job, JobRegistry
from mecha_ghidra.runtime.serialize import is_formatting_error, unmanaged_generator_exit

logger = logging.getLogger(__name__)
_execution_thread = threading.local()
Owner = str | ClientLease

JAVA_INTERRUPT_GRACE_SECONDS = 2.0
ABANDON_GRACE_SECONDS = 6.0
MAX_TRANSACTION_NAME_CHARS = 160
_OPEN_TRANSACTION_HINT = (
    "End it with program.endTransaction(<the id startTransaction returned>, True), or discard it with "
    "db.rollback_open_transaction(). Until then db write methods are refused. "
    "Prefer db.write('description', fn) and avoid starting raw transactions inside it."
)
_GUI_OPEN_TRANSACTION_HINT = (
    "This transaction was not open when the call began and still is. If this code started it with "
    "program.startTransaction(), end it now: program.endTransaction(<the id it returned>, True). "
    "If it is the user's or Ghidra's own (auto-analysis, a command), leave it: it ends by itself. "
    "While it is open, db writes wait and the user's edits join it. Avoid raw transactions inside db.write."
)


@contextmanager
def _executing_as(session: ProgramSession, *, writing: ProgramSession | None = None) -> Iterator[None]:
    previous = getattr(_execution_thread, "session", None)
    previous_write = getattr(_execution_thread, "writing", None)
    _execution_thread.session = session
    _execution_thread.writing = writing
    try:
        yield
    finally:
        _execution_thread.session = previous
        _execution_thread.writing = previous_write


def _thread_name(name: str) -> str:
    return "mecha-exec-" + re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:40]


def _timer(delay: float, target: Callable[..., None], *args: Any) -> threading.Timer:
    timer = threading.Timer(delay, target, args)
    timer.name = "mecha-timer"
    timer.daemon = True
    timer.start()
    return timer


def _check_close_cancelled(job: Job | None) -> None:
    if job is not None and job.cancel_requested:
        raise ExecutionInterrupted(job.cancel_requested)


def _job_failure(job: Job, exc: BaseException) -> dict[str, Any]:
    if isinstance(exc, ExecutionInterrupted):
        return {
            "status": exc.reason if exc.reason in ("timeout", "cancelled") else "cancelled",
            "error": {"type": exc.reason.upper(), "message": f"{job.kind} was {exc.reason}", "traceback": ""},
        }
    return {"status": "error", "error": describe_exception(exc)}


class ProgramSession:
    """One open program: namespace, executor thread, write bookkeeping.

    This object is also the context the ``db`` API works against (``program``,
    ``monitor``, ``check_cancelled``, ``write``, ``undo``, ``save``, ``analyze``).
    """

    def __init__(self, handle: ProgramHandle, backend: Backend, settings: Settings, workspace: Workspace):
        self.handle = handle
        self.key = handle.key
        self.name = handle.name
        self.backend = backend
        self.settings = settings
        self.workspace = workspace
        self.namespaces: dict[Owner | None, dict[str, Any]] = {}
        self.kept_sources: list[str] = []
        self.interrupter = make_interrupter()
        self.capture: Any = None
        self.monitor: Any = None
        self.cancel_reason: str | None = None
        self.current_job: Job | None = None
        self.stuck = False
        self.closed = False
        self.closing = False  # protected by workspace._lock, prevents new leases during last close
        self._changes: list[tuple[str, str]] = []
        self._executing = False
        self._execution_deadline = float("inf")
        self._changed_peers: set[ProgramSession] = set()
        self._undo_marker: Any = None
        self._transaction_before: dict[str, Any] | None = None
        self._timeout_timer: threading.Timer | None = None
        self._java_thread: Any = None
        # Optional parts of the API; the workspace sets them when the backend offers them.
        self.gui: Any = None
        self.shared: Any = None
        self.bsim: Any = None
        self._queue: queue.SimpleQueue[tuple[Job, Callable[[Job], dict[str, Any]]] | None] = queue.SimpleQueue()
        self._busy = threading.Lock()
        # An interrupt and the end of the job it is for exclude each other: cancelling the monitor
        # runs its listeners (the decompiler's ends its process) and can outlast the job, and what
        # the interrupt arms after that would stop the next job on this program instead.
        self._interrupt_lock = threading.Lock()
        self._ended: Job | None = None  # the job whose code has ended: an interrupt for it comes too late
        self._borrowed: set[ProgramSession] = set()
        self._borrower: ProgramSession | None = None
        from mecha_ghidra.api.database import Database

        self.db = Database(self)
        for name, part in backend.extras(self).items():
            if name in ("gui", "shared", "bsim"):
                setattr(self, name, part)
        self._thread = threading.Thread(target=self._loop, name=_thread_name(handle.name), daemon=True)
        self._thread.start()

    # ------------------------------------------------------------------ API context

    @property
    def namespace(self) -> dict[str, Any]:
        owner = self.current_job.owner if self.current_job else None
        return self.namespaces.setdefault(owner, {"__name__": "__mecha__"})

    def acquire_for_execution(self) -> None:
        """Hold a foreign program for the rest of this snippet, including retained db references."""
        caller = getattr(_execution_thread, "session", None)
        if caller is None or caller is self:
            return
        if self.closed:
            raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
        if self in caller._borrowed:
            return
        with self.workspace._lock:
            owner = caller.current_job.owner if caller.current_job else None
            if owner is not None and self.key not in self.workspace.visible_keys(owner):
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
            if self.closing or not self._busy.acquire(blocking=False):
                raise MechaError(
                    BUSY,
                    f"{self.name} is in use by another call",
                    hint="Retry the cross-program operation after the other call finishes.",
                )
            if self.closed or self.workspace.sessions.get(self.key) is not self:
                self._busy.release()
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
            caller._borrowed.add(self)
            self._borrower = caller
            self.monitor = caller.monitor
        if not self.handle.is_open(self.backend):
            self.workspace._forget(self)
            raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} is no longer open in Ghidra")

    def _record_change(self, kind: str, description: str) -> None:
        if self._borrower is None:
            self._changes.append((kind, description))
        else:
            self._borrower._changes.append((kind, f"{self.key}: {description}"))
            self._borrower._changed_peers.add(self)
        job = (self._borrower or self).current_job
        if job:
            job.effect(self.key, kind, description)

    @property
    def program(self) -> Any:
        self.acquire_for_execution()
        return self.handle.program

    @property
    def in_write_section(self) -> bool:
        # A write may be executing on Swing's thread or through a borrowed db.
        # The restriction on decompilation applies to the entire callback.
        return getattr(_execution_thread, "writing", None) is not None

    def check_cancelled(self) -> None:
        self.acquire_for_execution()
        owner = self._borrower or self
        if self.closed or owner.closed:
            raise MechaError(PROGRAM_NOT_OPEN, "The program closed during execution.")
        reason = owner.cancel_reason or (owner.current_job and owner.current_job.cancel_requested)
        if reason is not None:
            raise ExecutionInterrupted(reason)
        # A Python loop can hold the GIL past the timeout timer's wake-up.
        if owner._executing and time.monotonic() >= owner._execution_deadline:
            raise ExecutionInterrupted("timeout")

    def check_commit_allowed(self) -> None:
        """Last cancellation point before releasing a possibly dirty program."""
        owner = self._borrower or self
        with owner._interrupt_lock:
            if owner.cancel_reason:
                raise ExecutionInterrupted(owner.cancel_reason)
            if owner.current_job:
                owner.current_job.check_commit_allowed()

    def check_mutation_access(self) -> None:
        if is_formatting_error():
            raise MechaError(WRITE_SECTION, "formatting an exception cannot edit a program")
        if unmanaged_generator_exit():
            raise MechaError(
                WRITE_SECTION,
                "a generator finalized outside its result cannot edit a program",
                hint="Finish edits synchronously before yielding or returning from db.write.",
            )
        caller = getattr(_execution_thread, "session", None)
        if caller is None or not caller._executing:
            raise MechaError(
                BUSY,
                "this thread does not own a program execution",
                hint="Return the work to the execute thread and apply the db change there.",
            )
        if self.in_write_section and _execution_thread.writing is not self:
            raise MechaError(
                WRITE_SECTION,
                "a db.write transaction can change only one program",
                hint="Perform each program's edits in a separate db.write call.",
            )
        self.check_cancelled()
        self.handle.require_domain_file()

    def write(self, description: str, fn: Callable[[], Any], *, kind: str = "write") -> Any:
        """Run ``fn`` in one named transaction (joining the enclosing one inside ``db.write``)."""
        self.check_mutation_access()
        if self.settings.read_only:
            raise MechaError(
                READ_ONLY,
                "this server runs with --read-only: programs cannot be modified",
                hint="Report the change you would make instead of applying it.",
            )
        if self.in_write_section:
            return fn()
        leaked = None if self.backend.capabilities.gui else self.backend.open_transaction(self.handle)
        if leaked is not None:
            raise MechaError(
                OPEN_TRANSACTION,
                f"a transaction is already open on {self.name}: {leaked.get('description')!r}",
                hint=_OPEN_TRANSACTION_HINT,
                details=leaked,
            )

        caller = _execution_thread.session

        def apply() -> Any:
            # GUI transactions run this callback on Swing's thread. Give it the
            # caller's reservations for exactly the duration of that callback.
            with _executing_as(caller, writing=self):
                result = fn()
                self.check_cancelled()
                return result

        name = TRANSACTION_PREFIX + description[:MAX_TRANSACTION_NAME_CHARS]
        result, outcome = self.backend.transact(self.handle, name, apply)
        if outcome.committed and outcome.changed:
            self._record_change(kind, description)
        return result

    def rollback_open_transaction(self) -> list[str]:
        self.check_mutation_access()
        if self.in_write_section:
            raise MechaError(WRITE_SECTION, "cannot discard a transaction managed by db.write")
        if self.backend.capabilities.gui:
            raise MechaError(
                GUI_UNSUPPORTED,
                "in the GUI backend an open transaction may belong to the user or to Ghidra itself",
                hint="End your own with program.endTransaction(id, False); otherwise wait for it to finish.",
            )
        rolled_back = self.backend.rollback_open_transaction(self.handle)
        for name in rolled_back:
            self._record_change("rollback", name)
        return rolled_back

    def undo(self, steps: int = 1) -> list[str]:
        self.check_mutation_access()
        if self.settings.read_only:
            raise MechaError(READ_ONLY, "this server runs with --read-only: undo is not available")
        cancel = cancel_probe(self, self.monitor)
        undone: list[str] = []
        try:
            self.backend.undo(self.handle, steps, cancel=cancel, completed=undone)
        finally:
            # Each step commits independently. Journal on the caller's thread
            # after Swing releases the transaction guard, including on failure.
            for name in undone:
                self._record_change("undo", name)
        if cancel is not None and (reason := cancel()) is not None:
            raise ExecutionInterrupted(reason)
        return undone

    def save(self) -> None:
        self.check_mutation_access()
        if self.settings.read_only:
            raise MechaError(READ_ONLY, "this server runs with --read-only: programs are not saved")
        self.backend.save(self.handle, self.monitor)
        job = (self._borrower or self).current_job
        if job:
            job.effect(self.key, "save")

    def analyze(self, *, force: bool = False) -> None:
        self.check_mutation_access()
        if not self.backend.capabilities.analyze:
            raise MechaError(
                GUI_UNSUPPORTED,
                "auto-analysis is not started from the AI side in the GUI backend",
                hint="Ask the user to run Analysis > Auto Analyze in Ghidra; its changes appear here at once.",
            )
        if self.settings.read_only:
            raise MechaError(READ_ONLY, "this server runs with --read-only: explicit analysis is not available")
        if self.in_write_section:
            raise MechaError(WRITE_SECTION, "Run analysis after db.write has returned.")
        self.check_analysis_transaction()
        if self.backend.analyze(self.handle, self.monitor, force=force):
            self._record_change("analyze", "auto analysis")

    def check_analysis_transaction(self) -> None:
        """A cancelled nested analysis would abort the caller's entire outer transaction."""
        transaction = self.backend.open_transaction(self.handle)
        if transaction is not None:
            raise MechaError(
                OPEN_TRANSACTION,
                "Cannot analyze during a transaction.",
                hint="Wait for the owner to end the transaction, then retry analysis.",
                details=transaction,
            )

    # ------------------------------------------------------------------ execution bookkeeping

    def begin_execution(self, timeout: float) -> None:
        job = self.current_job
        self.monitor = self.backend.new_monitor(timeout)
        self._changes = []
        self._undo_marker = self.backend.undo_marker(self.handle)
        # In the GUI an open transaction may be the user's: only one that appears during the call is reported.
        self._transaction_before = self.backend.open_transaction(self.handle) if self.backend.capabilities.gui else None
        namespace = self.namespace
        namespace["db"] = self.db
        namespace["program"] = namespace["currentProgram"] = self.handle.program
        namespace["flat"] = self.backend.flat_api(self.handle, self.monitor)
        namespace["monitor"] = self.monitor
        namespace["programs"] = ProgramsView(self.workspace, job.owner if job else None)
        namespace["search"] = self.workspace.search
        self._execution_deadline = time.monotonic() + timeout
        self._timeout_timer = _timer(timeout, self.interrupt, "timeout", job)
        self._executing = True
        if job is not None and job.cancel_requested:
            self.interrupt(job.cancel_requested, job)

    def end_execution(self) -> dict[str, Any]:
        self._executing = False
        if self._timeout_timer is not None:
            self._timeout_timer.cancel()
            self._timeout_timer = None
        state: dict[str, Any] = {}
        changes = self.summarize_changes()
        if changes:
            state["changes"] = changes
        try:
            if self.closed:
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} closed during execution")
            self.handle.require_domain_file()
            raw_change = self.backend.undo_marker(self.handle) != self._undo_marker
            state["modified"] = bool(changes) or raw_change
            state["unsaved"] = bool(self.backend.unsaved(self.handle))
            if self._changed_peers:
                peers = {
                    peer.key: bool(peer.handle.unsaved(self.backend)) for peer in self._changed_peers if not peer.closed
                }
                state["peer_unsaved"] = peers
                state["unsaved"] |= any(peers.values())
            leaked = self.backend.open_transaction(self.handle)
            if leaked is not None and not self.backend.capabilities.gui:
                leaked["hint"] = _OPEN_TRANSACTION_HINT
                state["open_transaction"] = leaked
            elif leaked is not None and leaked != self._transaction_before:
                # Whose it is cannot be told (the user's command, auto-analysis, or this code's own
                # startTransaction): say that it is there, and what to do in each case.
                leaked["hint"] = _GUI_OPEN_TRANSACTION_HINT
                state["open_transaction"] = leaked
        except Exception as exc:  # a closed or broken program must not hide the result
            state["modified"] = bool(changes)
            state["state_error"] = f"{type(exc).__name__}: {exc}"
        return state

    def summarize_changes(self) -> list[dict[str, Any]]:
        grouped: dict[str, dict[str, Any]] = {}
        for kind, description in self._changes:
            entry = grouped.setdefault(kind, {"kind": kind, "count": 0, "example": description})
            entry["count"] += 1
        return list(grouped.values())

    # ------------------------------------------------------------------ interruption

    def interrupt(self, reason: str = "cancelled", job: Job | None = None) -> None:
        """Stop the running job: cancel its monitor, then raise in its Python code."""
        with self._interrupt_lock:
            current = self.current_job
            if current is None or current is self._ended or current.done.is_set():
                return
            if job is not None and job is not current:
                return
            if self.cancel_reason is None:
                self.cancel_reason = reason
            monitor = self.monitor
            if monitor is not None:
                try:
                    monitor.cancel()
                except Exception:
                    pass
            if self._thread.ident is not None:
                self.interrupter.arm(self._thread.ident, self.cancel_reason)
        _timer(JAVA_INTERRUPT_GRACE_SECONDS, self._escalate, current)

    def _escalate(self, job: Job) -> None:
        with self._interrupt_lock:
            if job.done.is_set() or self.current_job is not job or job is self._ended:
                return
            if self._java_thread is not None:
                try:
                    self.backend.interrupt_thread(self._java_thread)
                except Exception:
                    pass
        _timer(ABANDON_GRACE_SECONDS, self._abandon, job)

    def _abandon(self, job: Job) -> None:
        if job.done.is_set() or self.current_job is not job:
            return
        self.stuck = True
        reason = self.cancel_reason or "cancelled"
        job.stopping(
            {
                "status": reason if reason in ("timeout", "cancelled") else "cancelled",
                "program": self.key,
                "still_running": True,
                "error": {
                    "type": "STILL_RUNNING",
                    "message": (
                        "the code did not stop after the interrupt (it is inside a native or Java call, "
                        "or it swallowed the interrupt)"
                    ),
                    "traceback": "",
                    "hints": [
                        "Calls for this program answer 'busy' until it returns. Other programs are unaffected; "
                        "close_program does not help while it runs. Restart the server if it never returns."
                    ],
                },
            }
        )

    # ------------------------------------------------------------------ thread

    def submit(
        self, job: Job, fn: Callable[[Job], dict[str, Any]], *, wait: float, deadline: float | None = None
    ) -> bool:
        """Hand ``fn`` to the session thread if we obtain the slot in time."""
        if self.closed:
            raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
        if not self._busy.acquire(timeout=max(0.0, wait)):
            return False
        if self.closed:
            self._busy.release()
            raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
        # Even a nonblocking acquire can succeed late if this thread was
        # suspended while the previous call was releasing the worker.
        if deadline is not None and time.monotonic() >= deadline:
            self._busy.release()
            return False
        self.current_job = job
        job.dispatched.set()
        job.on_cancel(lambda reason: self.interrupt(reason, job))
        self._queue.put((job, fn))
        return True

    def execute(self, code: str, *, timeout: float, max_output_chars: int) -> Callable[[Job], dict[str, Any]]:
        def run(_job: Job) -> dict[str, Any]:
            # Save As or a failed shared reopen can invalidate the handle while
            # this call waits for the worker. Check before exposing raw program.
            if self.closed or not self.handle.is_open(self.backend):
                self.workspace._forget(self)
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} is no longer open. Call open_program again.")
            return run_snippet(self, code, timeout=timeout, max_output_chars=max_output_chars)

        return run

    def busy_with(self, viewer: Owner | None = None) -> dict[str, Any] | None:
        owner = self._borrower or self
        job = owner.current_job
        if job is None:
            return None
        summary = job.summary()
        if viewer is not None and job.owner != viewer:
            summary.pop("job_id", None)
        if self.stuck:
            summary["stuck"] = True
        return summary

    def _loop(self) -> None:
        try:
            self._java_thread = self.backend.attach_thread(self._thread.name)
        except Exception:
            self._java_thread = None
        while True:
            item = self._queue.get()
            if item is None:
                # An expired GUI tab may still be borrowed by a different worker.
                # Wait here, never on Swing or while holding the workspace lock.
                with self._busy:
                    pass
                break
            job, fn = item
            try:
                if job.cancel_requested:
                    raise ExecutionInterrupted(job.cancel_requested)
                with _executing_as(self):
                    result = fn(job)
            except BaseException as exc:
                result = {"program": self.key, **_job_failure(job, exc)}
            finally:
                self._executing = False
                self._changed_peers.clear()
                for borrowed in self._borrowed:
                    borrowed.monitor = None
                    borrowed._borrower = None
                    borrowed._busy.release()
                self._borrowed.clear()
                if self._timeout_timer is not None:
                    self._timeout_timer.cancel()
                    self._timeout_timer = None
                with self._interrupt_lock:  # after an interrupt that is under way, and before any later one
                    self._ended = job
                    self.interrupter.disarm()
                    try:
                        self.backend.clear_interrupt()
                    except Exception:
                        pass
            if job.kind == "open_program":
                self.workspace._complete_open(self, job, result)
            result.setdefault("elapsed_ms", job.elapsed_ms())
            job.finish(result)
            self.cancel_reason = None
            self.monitor = None
            self.current_job = None
            self.stuck = False
            self._busy.release()
        for filename in self.kept_sources:
            linecache.cache.pop(filename, None)
        self.kept_sources.clear()
        self.namespaces.clear()
        # Also after a program closed behind our back (a GUI tab): nothing else ends its decompiler
        # process.  Not once the GUI's JVM is exiting: no call may enter it then.
        if not getattr(self.backend, "gone", False):
            try:
                self.db.dispose()
            except Exception:
                logger.debug("disposing the decompiler of %s failed", self.key, exc_info=True)
            # A headless Save As invalidates the old path without closing the
            # Program. Release only our consumer once its last call has drained.
            try:
                if not self.handle.matches_domain_file():
                    self.backend.close(self.handle, save=False)
            except Exception:
                logger.warning("releasing the former binding of %s failed", self.key, exc_info=True)
        try:
            self.backend.detach_thread()
        except Exception:
            pass

    def close(self, *, save: bool, wait: float, job: Job | None = None) -> bool:
        """Return whether edits existed. Keep the executor and handle usable if saving fails."""
        if not self._busy.acquire(timeout=wait):
            _check_close_cancelled(job)
            raise MechaError(
                BUSY,
                f"{self.name} is busy",
                hint="Wait for the running job, then close again.",
                details={"busy_with": self.busy_with(job.owner if job else None)},
            )
        try:
            _check_close_cancelled(job)
            if self.closed:
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed")
            if not self.handle.matches_domain_file():
                self.workspace._forget(self)
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} changed during close")
            unsaved = self.backend.unsaved(self.handle)
            _check_close_cancelled(job)
            if save and unsaved:
                self.backend.save(self.handle, None)
                if job:
                    job.effect(self.key, "save")
            self.db.dispose()
            if not (save and unsaved):
                _check_close_cancelled(job)
            self.backend.close(self.handle, save=False)
            self.closed = True
            self._queue.put(None)
        finally:
            self._busy.release()
        self._thread.join(wait)
        return unsaved


class ProgramsView(Mapping):
    """``programs`` in the namespace: the ``db`` of every open program, by key or name."""

    def __init__(self, workspace: Workspace, owner: Owner | None = None):
        self._workspace = workspace
        self._owner = owner

    def __getitem__(self, key: str) -> Any:
        target = self._workspace.resolve(key, self._owner)
        target.acquire_for_execution()
        return target.db

    def __iter__(self) -> Iterator[str]:
        return iter(self._workspace.visible_keys(self._owner))

    def __len__(self) -> int:
        return len(self._workspace.visible_keys(self._owner))

    def __repr__(self) -> str:
        return f"programs({', '.join(self)})"


@dataclass(frozen=True, slots=True)
class ProgramBinding:
    """One acquisition of a program, including when another client keeps the session alive."""

    session: ProgramSession
    owner: Owner | None
    token: object | None


@dataclass(frozen=True, slots=True)
class _PendingGrant:
    job: Job
    token: object = field(default_factory=object)


@dataclass(eq=False, slots=True)
class _Lease:
    """Stable binding identity, with the last successful explicit open on this lease."""

    grant: object | None = None
    requested: float = -1.0
    startup_default: bool = False


@dataclass(slots=True)
class _StartupProgram:
    requested: float
    declined: set[Owner] = field(default_factory=set)


class Workspace:
    """The open programs, which one is current, and how they are opened and closed."""

    def __init__(self, backend: Backend, settings: Settings, jobs: JobRegistry):
        self.backend = backend
        self.settings = settings
        self.jobs = jobs
        self.sessions: dict[str, ProgramSession] = {}
        self.current: str | None = None
        self._clients: WeakValueDictionary[str, ClientLease] = WeakValueDictionary()
        self._leases: dict[Owner, dict[str, _Lease]] = {}
        self._preopened: dict[str, _StartupProgram] = {}
        # An already waiting implicit execution must not follow the next
        # startup default after a close, even if list_programs noticed it first.
        self._startup_closed_at: WeakKeyDictionary[ClientLease, float] = WeakKeyDictionary()
        self.search: Callable[..., Any] = _search_unavailable
        self._lock = threading.RLock()
        self._opening: dict[OpenSpec, Job] = {}
        # Admission precedes dispatch, JVM attachment and analysis. Each can
        # reorder the calls. Newer successes can go straight to the end of the
        # lease order, but older ones also matter when the current lease closes.
        self._selected_at: dict[Owner | None, float] = {}
        # New acquisitions are visible by name during analysis. Their token
        # identifies just the grants to revoke if the open doesn't finish.
        self._provisional: dict[str, _PendingGrant] = {}
        # Serialize project binding changes; analysis runs independently on each program worker.
        self._binding_lock = threading.RLock()
        self._stopping = False

    # ------------------------------------------------------------------ lookup

    def client(self, lease_id: str) -> ClientLease:
        """Keep reconnects in the same namespace until an explicit release."""
        with self._lock:
            client = self._clients.get(lease_id)
            if client is None:
                client = self._clients[lease_id] = ClientLease(lease_id)
            return client

    def visible_keys(self, owner: Owner | None) -> list[str]:
        with self._lock:
            if owner is None:
                return list(self.sessions)
            if owner in self._leases:
                return list(self._leases[owner])
            return [key for key, startup in self._preopened.items() if owner not in startup.declined]

    def _initial_leases(self, owner: Owner) -> dict[str, _Lease]:
        """Snapshot --open programs, including any still awaiting analysis. Caller holds _lock."""
        held = {}
        for key, startup in self._preopened.items():
            if owner not in startup.declined and not self.sessions[key].closing:
                pending = self._provisional.get(key)
                held[key] = _Lease(pending.token if pending and pending.job.owner is None else None)
        return held

    def _offer_startup(self, key: str, grant: object | None = None) -> None:
        """Make an arriving or restored --open visible without changing an existing default."""
        startup = self._preopened[key]
        for owner, held in self._leases.items():
            if isinstance(owner, ClientLease) and owner.retired:
                continue
            if key not in held and owner not in startup.declined:
                held[key] = _Lease(grant)

    def _drop_owner(self, owner: Owner) -> None:
        self._leases.pop(owner, None)
        self._selected_at.pop(owner, None)

    def _remove_lease(self, owner: Owner, key: str) -> None:
        lease = self._leases[owner].pop(key, None)
        if isinstance(owner, ClientLease) and lease and lease.startup_default:
            self._startup_closed_at[owner] = time.monotonic()

    def _current_for(self, owner: Owner | None, *, remember: bool = False) -> str | None:
        with self._lock:
            if owner is None:
                return self.current
            # Explicit requests take precedence once they have succeeded.
            for key, lease in reversed(self._leases.get(owner, {}).items()):
                if lease.requested >= 0:
                    return key
            return self._startup_default(owner, remember=remember)

    def _startup_default(self, owner: Owner | None = None, *, remember: bool = False) -> str | None:
        """Keep an established choice on its lease. Rank unused programs by request, not completion."""
        held = self._leases.get(owner)
        if held:
            for key, lease in held.items():
                if lease.startup_default:
                    return key
        for key, startup in reversed(self._preopened.items()):
            if owner in startup.declined or (held is not None and key not in held):
                continue
            pending = self._provisional.get(key)
            if not pending or pending.job.owner is not None:
                if remember and held is not None:
                    held[key].startup_default = True
                return key
        return None

    def _reselect(self) -> None:
        """Choose a successful acquisition, never a failed open or an unclaimed recovery session."""
        self.current = self._startup_default()
        latest = self._preopened[self.current].requested if self.current is not None else -1.0
        for owner, held in self._leases.items():
            key = self._current_for(owner)
            if key is not None and held[key].requested > latest:
                self.current, latest = key, held[key].requested
        # A pending open can be newer than this fallback but older than the
        # program just closed. Compare it with the remaining successes only.
        if self.current is None:
            self._selected_at.pop(None, None)
        else:
            self._selected_at[None] = latest

    @staticmethod
    def _require_active(owner: Owner | None) -> None:
        if isinstance(owner, ClientLease) and owner.retired:
            raise MechaError(PROGRAM_NOT_OPEN, "This client has released its programs. Open the program again.")

    def _check_binding(self, binding: ProgramBinding) -> None:
        """Caller holds _lock. A release and re-open must invalidate pending calls."""
        session = binding.session
        if self.sessions.get(session.key) is not session or (
            binding.owner is not None and self._leases.get(binding.owner, {}).get(session.key) is not binding.token
        ):
            raise MechaError(PROGRAM_NOT_OPEN, "The program lease was closed while waiting.")
        if session.closing:
            raise MechaError(BUSY, f"{session.name} is closing")

    def submit_owned(
        self,
        binding: ProgramBinding,
        job: Job,
        run: Callable[[Job], dict[str, Any]],
        *,
        deadline: float | None = None,
    ) -> bool:
        with self._lock:
            self._check_binding(binding)
            return binding.session.submit(job, run, wait=0, deadline=deadline)

    def release_client(self, owner: str) -> None:
        """Release a departed client's bindings once its admitted work has settled.

        What the client opened is closed as its own ``close_program`` would.
        A program the server opened itself (``--open``) only loses this
        client's binding and variables: it stays for the next client.
        """
        with self._lock:
            # Disconnect *before* waiting for outstanding work. A subsequent
            # request naming the same ID gets a distinct namespace and tokens.
            client = self._clients.pop(owner, None)
            if client is not None:
                client.retired = True
                self._startup_closed_at.pop(client, None)
            departed: Owner = client or owner
            for startup in self._preopened.values():
                startup.declined.discard(departed)
        pending = [job for job in self.jobs.running() if job.owner == departed]

        def release() -> None:
            for job in pending:
                job.done.wait()
            # Dropping a namespace can run arbitrary Python finalizers. Keep the
            # references until both workspace locks have been released.
            retired = []
            with self._lock:
                bindings = []
                for key, token in list(self._leases.get(departed, {}).items()):
                    session = self.sessions[key]
                    if key in self._preopened:
                        self._leases[departed].pop(key)
                        retired.append(session.namespaces.pop(departed, None))
                    else:
                        bindings.append(ProgramBinding(session, departed, token))
                if not self._leases.get(departed):
                    self._drop_owner(departed)
            for binding in bindings:
                with self._binding_lock:
                    key = binding.session.key
                    try:
                        with self._lock:
                            # While a co-owner is acquiring the Program, leave
                            # the final release to the worker settling that grant.
                            if key in self._provisional:
                                self._drop_disconnected_binding(binding, retired)
                                continue
                        self._close_binding(binding, None, None, retired)
                    except Exception:
                        # Keep the dirty Program available for an explicit reopen. A
                        # disconnected holder must never block the next owner's discard.
                        with self._lock:
                            self._drop_disconnected_binding(binding, retired)
                        logger.warning("Could not close %s on disconnect", key, exc_info=True)
            retired.clear()

        if pending:
            threading.Thread(target=release, name="mecha-release", daemon=True).start()
        else:
            release()

    def _drop_disconnected_binding(self, binding: ProgramBinding, retired: list) -> None:
        """Caller holds _lock. Keep namespace finalizers out of the critical section."""
        key, owner = binding.session.key, binding.owner
        held = self._leases.get(owner)
        if held and held.get(key) is binding.token:
            del held[key]
            if not held:
                self._drop_owner(owner)
            retired.append(binding.session.namespaces.pop(owner, None))
            if self.current == key:
                self._reselect()

    def select(
        self,
        program: str | None,
        owner: Owner | None = None,
        *,
        startup_only: bool = False,
        startup_requested_at: float | None = None,
    ) -> ProgramBinding:
        """Pin the requested binding before a call can wait for an import or another close.

        No Java calls or project-wide binding lock here. The last close marks its
        session under this same lock before it can start saving or discarding.
        """
        with self._lock:
            self._require_active(owner)
            if (
                startup_only
                and program is None
                and isinstance(owner, ClientLease)
                and startup_requested_at is not None
                and self._startup_closed_at.get(owner, -1) >= startup_requested_at
            ):
                raise MechaError(
                    PROGRAM_NOT_OPEN,
                    "The startup program selected while waiting was closed.",
                    hint="Check list_programs and specify the intended program explicitly.",
                )
            sessions = {key: self.sessions[key] for key in self.visible_keys(owner)}
            if not sessions:
                raise MechaError(
                    PROGRAM_NOT_OPEN,
                    "no program is open",
                    hint="Call open_program(path) first; list_programs shows the project's files.",
                )
            if program is None:
                current = self._startup_default(owner) if startup_only else self._current_for(owner)
                if current not in sessions:
                    raise MechaError(
                        PROGRAM_NOT_OPEN,
                        "no program has finished opening",
                        hint="Wait for open_program to succeed, or open the desired program again.",
                    )
                session = sessions[current]
            else:
                # Resolve against all visible programs first. Filtering by startup
                # before matching could redirect an ambiguous name to just one file.
                session = sessions.get(program) or self._match(program, sessions)
                # A second --open may still be resolving a path or an import
                # alias. Full paths and known ambiguities need no further lookup.
                if (
                    "/" not in program
                    and "\\" not in program
                    and any(not job.done.is_set() for job in self._opening.values())
                ):
                    raise MechaError(
                        STARTUP_PENDING,
                        "Startup program names are still being resolved.",
                        hint="Specify the full project path or wait for startup to finish.",
                    )
                if startup_only:
                    startup = self._preopened.get(session.key)
                    if startup is None or owner in startup.declined:
                        raise MechaError(PROGRAM_NOT_OPEN, f"{session.key} was not opened at startup")
            if session.closing:
                raise MechaError(BUSY, f"{session.name} is closing")
            if owner is not None and owner not in self._leases:
                self._leases[owner] = self._initial_leases(owner)
            token = self._leases[owner][session.key] if owner is not None else None
            if token is not None:
                if program is None and (startup_only or token.requested < 0):
                    # Other calls waiting for startup must use this same lease,
                    # even when a manual open has since selected a different file.
                    token.startup_default = True
                elif program is not None:
                    self._current_for(owner, remember=True)
            return ProgramBinding(session, owner, token)

    def validate(self, binding: ProgramBinding) -> None:
        """Confirm that the selected object and lease still exist, even if its path was reused."""
        session = binding.session
        with self._lock:
            self._check_binding(binding)
        if not session.handle.is_open(self.backend):
            self._forget(session)
            raise MechaError(
                PROGRAM_NOT_OPEN,
                f"{session.name} is no longer open (it was closed in Ghidra)",
                hint="Call open_program to open it again.",
            )
        with self._lock:
            self._check_binding(binding)

    def resolve(self, program: str | None, owner: Owner | None = None) -> ProgramSession:
        binding = self.select(program, owner)
        self.validate(binding)
        return binding.session

    @staticmethod
    def _match(program: str, sessions: dict[str, ProgramSession]) -> ProgramSession:
        wanted = program.strip()
        if "/" in wanted or "\\" in wanted:
            exact = sessions.get("/" + wanted.replace("\\", "/").lstrip("/"))
            if exact is not None:
                return exact
        else:
            matches = [s for s in sessions.values() if s.name == wanted]
            if not matches:
                matches = [s for s in sessions.values() if s.name.casefold() == wanted.casefold()]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise MechaError(
                    "AMBIGUOUS_PROGRAM",
                    f"Multiple open programs match {program!r}.",
                    hint="Specify the full project path.",
                    details={"candidates": sorted(session.key for session in matches)},
                )
        raise MechaError(
            PROGRAM_NOT_OPEN,
            f"no open program matches {program!r}",
            hint="Open programs: " + ", ".join(sessions) + ". Use open_program for anything else.",
        )

    def _forget(self, session: ProgramSession) -> None:
        with self._lock:
            if self.sessions.get(session.key) is session:
                del self.sessions[session.key]
                self._preopened.pop(session.key, None)
                self._provisional.pop(session.key, None)
                for owner, held in list(self._leases.items()):
                    self._remove_lease(owner, session.key)
                    if not held:
                        self._drop_owner(owner)
                if self.current == session.key:
                    self._reselect()
            if not session.closed:
                session.closed = True
                session._queue.put(None)

    # ------------------------------------------------------------------ open

    def start_open(self, spec: OpenSpec, job: Job | None = None) -> Job:
        """Begin opening ``spec`` on a thread of its own; the returned job ends with the program card."""
        with self._lock:
            running = self._opening.get(spec)
            if job is None and running is not None and not running.done.is_set():
                return running
            if job is None:
                job = self.jobs.create("open_program", None, spec.path)
                self._opening[spec] = job
        thread = threading.Thread(target=self._open, args=(spec, job), name="mecha-open", daemon=True)
        job.dispatched.set()
        try:
            thread.start()
        except BaseException as exc:
            with self._lock:
                if self._opening.get(spec) is job:
                    del self._opening[spec]
            job.finish(_job_failure(job, exc))
        return job

    def _open(self, spec: OpenSpec, job: Job) -> None:
        try:
            self.backend.attach_thread("mecha-open")
        except Exception:
            pass
        try:
            self._open_attached(spec, job)
        except BaseException as exc:
            job.finish(_job_failure(job, exc))
        finally:
            with self._lock:
                if self._opening.get(spec) is job:
                    del self._opening[spec]
            try:
                self.backend.detach_thread()
            except Exception:
                pass

    def _open_attached(self, spec: OpenSpec, job: Job) -> None:
        monitor = self.backend.new_monitor(self.settings.max_timeout)
        job.on_cancel(lambda _reason: monitor.cancel())
        check_monitor = monitor_check(monitor)

        def check_cancelled() -> None:
            if self._stopping or job.cancel_requested:
                raise ExecutionInterrupted(job.cancel_requested or "cancelled")
            check_monitor()

        def phase(name: str) -> None:
            job.phase = name

        while True:
            with self._binding_lock:
                check_cancelled()
                phase("locating")
                target = self.backend.locate(spec, check_cancelled=check_cancelled)
                key = target.key if isinstance(target, LocatedProgram) else None
                check_cancelled()
                with self._lock:
                    pending = self._provisional.get(key) if key else None
                if pending is None:
                    self._bind(spec, target, job, monitor, phase)
                    return
            if job.owner is not None:
                job.finish(
                    {
                        "status": "busy",
                        "program": key,
                        "error": {"type": BUSY, "message": f"{key} is still opening. Retry open_program later."},
                    }
                )
                return
            # Two --open paths can name one program. Keep the project free
            # while its first analysis completes, then resolve the alias again.
            phase("waiting")
            while not pending.job.done.wait(0.05):
                check_cancelled()

    def _bind(self, spec: OpenSpec, target: OpenTarget, job: Job, monitor: Any, phase: Callable[[str], None]) -> None:
        key = target.key if isinstance(target, LocatedProgram) else None
        with self._lock:
            session = self.sessions.get(key) if key else None
        if session is not None and not session.handle.is_open(self.backend):
            # Closed behind our back (a GUI tab was closed): bind it anew instead of reusing it.
            self._forget(session)
            session = None
        already_open = session is not None
        if session is not None and isinstance(target, LocatedProgram):
            session.handle.check_lookup(target)
        job.check_commit_allowed()
        if session is None:
            phase("opening")
            handle = self.backend.open_located(spec, target, monitor, phase)
            try:
                job.check_commit_allowed()
                if monitor.isCancelled():
                    raise ExecutionInterrupted("cancelled")
                session = ProgramSession(handle, self.backend, self.settings, self)
            except BaseException:
                self.backend.close(handle, save=False)
                raise

        try:
            # Potentially slow I/O precedes publication. Until it succeeds no
            # implicit call can target the new session or preempt its analysis.
            job.set_program(session.key)
            if monitor.isCancelled():
                raise ExecutionInterrupted("cancelled")
            with self._lock:
                registered = self.sessions.get(session.key)
                if session.closed or (already_open and registered is not session):
                    raise MechaError(PROGRAM_NOT_OPEN, f"{session.name} closed while opening")
                if not already_open and registered is not None:
                    raise MechaError(BUSY, f"{session.name} was opened concurrently. Retry open_program.")
                self._require_active(job.owner)
                job.check_commit_allowed()
                submitted = session.submit(
                    job, lambda active: self._finish_open(session, spec, already_open, active), wait=0
                )
                self.sessions[session.key] = session
                if job.owner is not None:
                    held = self._leases.get(job.owner)
                    if held is None:
                        held = self._initial_leases(job.owner)
                    if session.key not in held:
                        grant = self._provisional[session.key] = _PendingGrant(job)
                        held = {session.key: _Lease(grant.token), **held}
                    self._leases[job.owner] = held
                elif session.key not in self._preopened:
                    grant = self._provisional[session.key] = _PendingGrant(job)
                    self._preopened[session.key] = _StartupProgram(job.created)
                    self._offer_startup(session.key, grant.token)
        except BaseException:
            if not already_open and not session.closed:
                session.close(save=False, wait=2.0)
            raise
        if not submitted:
            try:
                card = self.card(session, job.owner)
                job.check_commit_allowed()
                card.update(status="ok", already_open=True)
                if busy := session.busy_with(job.owner):
                    card["busy_with"] = busy
                if not card.get("analyzed") and self.backend.capabilities.analyze:
                    if spec.analyze is True:
                        card.update(
                            status="busy",
                            error={
                                "type": BUSY,
                                "message": f"{session.name} is busy. Retry open_program to analyze it.",
                            },
                        )
                    elif spec.analyze is None:
                        card.update(analysis="skipped", hint="Busy. Retry open_program with analyze=true for analysis.")
            except BaseException:
                self._complete_open(session, job, {})
                raise
            self._complete_open(session, job, card)
            job.finish(card)

    def _revoke_grant(self, key: str, pending: _PendingGrant) -> None:
        """Caller holds _lock. Only remove leases issued for this failed attempt."""
        if self._provisional.get(key) is not pending:
            return
        del self._provisional[key]
        if pending.job.owner is None:
            self._preopened.pop(key, None)
        for owner, held in list(self._leases.items()):
            if key in held and held[key].grant is pending.token:
                del held[key]
                if not held:
                    self._drop_owner(owner)

    def _retire_failed_open(self, session: ProgramSession, job: Job) -> None:
        """A previously held Program can also lose its last owner during analysis."""
        key = session.key
        with self._lock:
            pending = self._provisional.get(key)
            if not pending or pending.job is not job:
                return
            if (
                session.current_job is not job
                or (job.owner is not None and key in self._preopened)
                or any(key in held and held[key].grant is not pending.token for held in self._leases.values())
            ):
                self._revoke_grant(key, pending)
                return
        # Keep the provisional grant during I/O so no one can take the
        # unclaimed session before the worker releases it.
        try:
            if self.backend.unsaved(session.handle) or self.backend.open_transaction(session.handle) is not None:
                return  # preserve edits for recovery, including after an autosave failure
            self.backend.close(session.handle, save=False)
            self._forget(session)
        except Exception:
            logger.warning("Could not release %s after a failed open", session.key, exc_info=True)
        finally:
            with self._lock:
                self._revoke_grant(key, pending)

    def _complete_open(self, session: ProgramSession, job: Job, result: dict[str, Any]) -> None:
        """The most recently requested successful open determines the next implicit target."""
        if result.get("status") != "ok":
            self._retire_failed_open(session, job)
            return
        with self._lock:
            key = session.key
            if self.sessions.get(key) is not session:
                result.clear()
                result.update(
                    status="error",
                    program=key,
                    error={"type": PROGRAM_NOT_OPEN, "message": f"{key} closed while opening"},
                )
                return
            pending = self._provisional.get(key)
            if pending and pending.job is job:
                del self._provisional[key]
                if job.owner is not None and key in self._preopened:
                    self._preopened[key].declined.discard(job.owner)
            if job.owner is None:
                # A full project path and a short name can resolve to one program.
                # Rank by the latest successful request, even for a late first thread.
                startup = self._preopened[key]
                startup.requested = max(startup.requested, job.created)
                self._preopened = dict(sorted(self._preopened.items(), key=lambda item: item[1].requested))
            if self.current is None or job.created >= self._selected_at.get(None, -1):
                self.current = key
                self._selected_at[None] = job.created
            if job.owner is not None:
                held = self._leases.get(job.owner)
                if held and key in held and job.created >= held[key].requested:
                    held[key].requested = job.created
                    if job.created >= self._selected_at.get(job.owner, -1):
                        held[key] = held.pop(key)
                        self._selected_at[job.owner] = job.created
                    else:
                        self._leases[job.owner] = dict(sorted(held.items(), key=lambda item: item[1].requested))
            result["current"] = self._current_for(job.owner) == key

    def _finish_open(self, session: ProgramSession, spec: OpenSpec, already_open: bool, job: Job) -> dict[str, Any]:
        """Runs on the session thread, so calls for the program wait for the analysis."""
        backend = self.backend
        wants_analysis = spec.analyze is not False
        described = backend.describe(session.handle)
        job.check_commit_allowed()
        analysis = "already_analyzed" if described.get("analyzed") else "skipped"
        analysis_hint = None
        modified = False
        if wants_analysis and not described.get("analyzed") and backend.capabilities.analyze:
            session.check_analysis_transaction()
            job.phase = "analyzing"
            session.monitor = backend.new_monitor(self.settings.max_timeout)
            if job.cancel_requested:
                session.monitor.cancel()
            try:
                modified = backend.analyze(session.handle, session.monitor)
            except MechaError as exc:
                if exc.code != READ_ONLY or spec.analyze is True:
                    raise
                analysis_hint = f"{exc.message} {exc.hint}" if exc.hint else exc.message
            else:
                analysis = "completed"
                if modified:
                    job.effect(session.key, "analyze", "auto analysis")
            if analysis == "completed" and backend.capabilities.save_on_close and self.settings.autosave:
                job.phase = "saving"
                try:
                    job.check_commit_allowed()
                    backend.save(session.handle, session.monitor)
                except BaseException as exc:
                    result = _job_failure(job, exc)
                    result.update(program=session.key, analysis=analysis, modified=modified)
                    try:
                        result["unsaved"] = bool(backend.unsaved(session.handle))
                    except Exception:
                        logger.warning("Could not check unsaved changes on %s", session.key, exc_info=True)
                    if result.get("unsaved"):
                        result["hint"] = "Open this project path with analyze=false to inspect and save the changes."
                    return result
                job.effect(session.key, "save")
        elif not described.get("analyzed") and not backend.capabilities.analyze:
            analysis = "not_analyzed"
        card = self.card(session, job.owner, None if analysis == "completed" else described)
        card.update(status="ok", analysis=analysis)
        if analysis == "completed":
            card["modified"] = modified
        if already_open:
            card["already_open"] = True
        elif session.handle.imported:
            card["imported"] = True  # this call brought the file into the project
        if analysis_hint:
            card["hint"] = analysis_hint
        elif analysis == "not_analyzed":
            card["hint"] = (
                "The program is not analysed. In the GUI backend the user starts analysis "
                "(Analysis > Auto Analyze); results appear here as soon as it runs."
            )
        return card

    # ------------------------------------------------------------------ list / close

    def card(
        self, session: ProgramSession, owner: Owner | None = None, described: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        card: dict[str, Any] = {"program": session.key, "name": session.name}
        card.update(session.handle.describe(self.backend) if described is None else described)
        card["current"] = session.key == self._current_for(owner)
        card.update(session.handle.notes)
        return card

    def list(self, owner: Owner | None = None) -> dict[str, Any]:
        with self._lock:
            keys = self.visible_keys(owner)
            sessions = [self.sessions[key] for key in keys]
        programs = []
        for session in sessions:
            if not session.handle.is_open(self.backend):
                self._forget(session)
                continue
            entry: dict[str, Any] = {"program": session.key, "name": session.name}
            try:
                described = session.handle.describe(self.backend)
                for field in ("format", "language", "function_count", "analyzed", "unsaved", "shared"):
                    if field in described:
                        entry[field] = described[field]
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
            busy = session.busy_with(owner)
            if busy is not None:
                entry["busy_with"] = busy
            programs.append(entry)
        current = self._current_for(owner, remember=True)
        for entry in programs:
            entry["current"] = entry["program"] == current
        open_keys = {entry["program"] for entry in programs}
        files = self.backend.project_files()
        for item in files:
            item["open"] = item.get("path") in open_keys
        listing: dict[str, Any] = {"status": "ok", "current": current if current in open_keys else None}
        listing["programs"] = programs
        listing["project_files"] = files
        listing.update(self.backend.status())
        opening = [
            job.summary()
            for job in self.jobs.running()
            if job.kind == "open_program"
            and job.phase in (None, "locating", "opening", "importing")
            and (owner is None or job.owner == owner)
        ]
        if opening:
            listing["opening"] = opening
        return listing

    def close(
        self, program: str | None, save: bool | None, owner: Owner | None = None, job: Job | None = None
    ) -> dict[str, Any]:
        return self.close_session(self.select(program, owner), save, job)

    def close_session(self, binding: ProgramBinding, save: bool | None, job: Job | None) -> dict[str, Any]:
        if job:
            job.set_program(binding.session.key)
        retired = []
        with self._binding_lock:
            result = self._close_binding(binding, save, job, retired)
        retired.clear()
        return result

    def _close_binding(
        self, binding: ProgramBinding, save: bool | None, job: Job | None, retired: list
    ) -> dict[str, Any]:
        _check_close_cancelled(job)
        self.validate(binding)
        try:
            return self._close(binding.session, save, binding.owner, job, retired)
        finally:
            with self._lock:
                session = binding.session
                if session.closing and self.sessions.get(session.key) is session and session.key in self._preopened:
                    # A failed last close left this program open. Clients that
                    # joined during the save had to skip it in _initial_leases.
                    self._offer_startup(session.key)
                session.closing = False

    def _close(
        self, session: ProgramSession, save: bool | None, owner: Owner | None, job: Job | None, retired: list
    ) -> dict[str, Any]:
        _check_close_cancelled(job)
        capabilities = self.backend.capabilities
        if save and not capabilities.save_on_close:
            raise MechaError(
                GUI_UNSUPPORTED,
                "closing never saves in the GUI backend: the program stays open in Ghidra with the user's changes",
                hint="Save explicitly with db.save() in execute if the user wants that, then close with save omitted.",
            )
        if save and self.settings.read_only:
            raise MechaError(READ_ONLY, "this server runs with --read-only: programs are not saved")
        do_save = capabilities.save_on_close and (
            save if save is not None else (self.settings.autosave and not self.settings.read_only)
        )
        with self._lock:
            if session.key in self._provisional:
                # A provisional co-owner can disappear on cancellation. Never
                # claim a release or discard until the actual holders are known.
                raise MechaError(BUSY, f"{session.name} is still opening. Retry close_program after it finishes.")
            shared = owner is not None and any(
                session.key in held for other, held in self._leases.items() if other != owner
            )
            session.closing = not shared
        if shared:
            # Another lease holds the program too, so it stays open; this one is released.  The other
            # holder may be a client that left without closing (over HTTP nothing tells), so the
            # changes are saved here as a close saves them, not left for a last close that may never
            # come.  A call of the other client that is running is not waited for beyond a moment:
            # only an explicit save insists.
            with self._lock:
                running = (session._borrower or session).current_job
                if running and running.owner == owner and not running.done.is_set():
                    raise MechaError(BUSY, f"{session.name} still has work on this lease")
            holding = bool(do_save) and session._busy.acquire(timeout=2)
            try:
                _check_close_cancelled(job)
                if save and not holding:
                    raise MechaError(BUSY, f"{session.name} is busy")
                unsaved = bool(session.handle.unsaved(self.backend))
                _check_close_cancelled(job)
                saved = holding and unsaved
                if saved:
                    self.backend.save(session.handle, None)
                    if job:
                        job.effect(session.key, "save")
                with self._lock:
                    if not saved:
                        _check_close_cancelled(job)
                    running = (session._borrower or session).current_job
                    if running and running.owner == owner and not running.done.is_set():
                        raise MechaError(BUSY, f"{session.name} still has work on this lease")
                    held = self._leases.get(owner)
                    if not held or session.key not in held or self.sessions.get(session.key) is not session:
                        raise MechaError(PROGRAM_NOT_OPEN, f"{session.name} was closed")
                    self._remove_lease(owner, session.key)
                    if session.key in self._preopened and not (isinstance(owner, ClientLease) and owner.retired):
                        self._preopened[session.key].declined.add(owner)
                    retired.append(session.namespaces.pop(owner, None))
                    current = self._current_for(owner, remember=True)
                    if not held:
                        self._drop_owner(owner)
                released: dict[str, Any] = {
                    "status": "ok",
                    "closed": session.key,
                    "saved": saved,
                    "current": current,
                    "released": True,
                }
                if unsaved and not saved:
                    released["note"] = (
                        "The program stays open in Ghidra; nothing was saved or discarded."
                        if capabilities.gui
                        else "Another client still has this program open: its unsaved changes were kept, "
                        "not saved. db.save() or close_program(save=true) saves them."
                    )
                return released
            finally:
                if holding:
                    session._busy.release()
        unsaved = session.close(save=bool(do_save), wait=2.0, job=job)
        self._forget(session)
        result: dict[str, Any] = {"status": "ok", "closed": session.key, "saved": bool(do_save and unsaved)}
        if unsaved and not do_save:
            if capabilities.gui:
                result["note"] = "The program stays open in Ghidra; nothing was saved or discarded."
            elif self.backend.is_open(session.handle):
                result["unsaved"] = bool(self.backend.unsaved(session.handle))
                result["note"] = "Another Ghidra consumer kept the program open. This close did not discard changes."
            else:
                result["note"] = "Unsaved changes were discarded."
        result["current"] = self._current_for(owner, remember=True)
        return result

    def shutdown(self) -> None:
        """Close every program at server exit, saving when the settings say so."""
        with self._binding_lock:
            self._stopping = True
            with self._lock:
                sessions = list(self.sessions.values())
            save = self.backend.capabilities.save_on_close and self.settings.autosave and not self.settings.read_only
            for session in sessions:
                session.interrupt("cancelled")
            for session in sessions:
                try:
                    session.close(save=save, wait=10.0)
                except Exception:
                    logger.exception("could not close %s during shutdown", session.key)
            with self._lock:
                self.sessions.clear()
                self._leases.clear()
                self._clients.clear()
                self._preopened.clear()
                self._startup_closed_at.clear()
                self._provisional.clear()
                self._selected_at.clear()
                self.current = None


def _search_unavailable(*_args: Any, **_kwargs: Any) -> Any:
    raise MechaError("SEARCH_UNAVAILABLE", "the search index is not ready yet", hint="Try again in a moment.")


__all__ = ["ProgramSession", "ProgramsView", "Workspace"]
