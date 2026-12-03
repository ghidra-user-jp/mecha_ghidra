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
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Callable

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import (
    BUSY,
    GUI_UNSUPPORTED,
    OPEN_TRANSACTION,
    PROGRAM_NOT_OPEN,
    READ_ONLY,
    ExecutionInterrupted,
    MechaError,
)
from mecha_ghidra.runtime.backend import TRANSACTION_PREFIX, Backend, OpenSpec, ProgramHandle
from mecha_ghidra.runtime.executor import describe_exception, run_snippet
from mecha_ghidra.runtime.interrupt import make_interrupter
from mecha_ghidra.runtime.jobs import Job, JobRegistry

logger = logging.getLogger(__name__)
_execution_thread = threading.local()

JAVA_INTERRUPT_GRACE_SECONDS = 2.0
ABANDON_GRACE_SECONDS = 6.0
MAX_TRANSACTION_NAME_CHARS = 160
_OPEN_TRANSACTION_HINT = (
    "End it with program.endTransaction(<the id startTransaction returned>, True), or discard it with "
    "db.rollback_open_transaction(). Until then db write methods are refused. "
    "Prefer db.write('description', fn), which cannot leak."
)
_GUI_OPEN_TRANSACTION_HINT = (
    "This transaction was not open when the call began and still is. If this code started it with "
    "program.startTransaction(), end it now: program.endTransaction(<the id it returned>, True). "
    "If it is the user's or Ghidra's own (auto-analysis, a command), leave it: it ends by itself. "
    "While it is open, db writes wait and the user's edits join it. db.write('description', fn) cannot leak."
)


@contextmanager
def _executing_as(session: ProgramSession) -> Iterator[None]:
    previous = getattr(_execution_thread, "session", None)
    _execution_thread.session = session
    try:
        yield
    finally:
        _execution_thread.session = previous


def _thread_name(name: str) -> str:
    return "mecha-exec-" + re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:40]


def _timer(delay: float, target: Callable[..., None], *args: Any) -> threading.Timer:
    timer = threading.Timer(delay, target, args)
    timer.name = "mecha-timer"
    timer.daemon = True
    timer.start()
    return timer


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
        self.namespaces: dict[str | None, dict[str, Any]] = {}
        self.kept_sources: list[str] = []
        self.interrupter = make_interrupter()
        self.capture: Any = None
        self.monitor: Any = None
        self.cancel_reason: str | None = None
        self.current_job: Job | None = None
        self.stuck = False
        self.closed = False
        self._changes: list[tuple[str, str]] = []
        self._write_depth = 0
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
        if caller is None or caller is self or self in caller._borrowed:
            return
        with self.workspace._lock:
            owner = caller.current_job.owner if caller.current_job else None
            if owner is not None and self.key not in self.workspace.visible_keys(owner):
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
            if not self._busy.acquire(blocking=False):
                raise MechaError(
                    BUSY,
                    f"{self.name} is in use by another call",
                    hint="Retry the cross-program operation after the other call finishes.",
                )
            if self.closed:
                self._busy.release()
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
            caller._borrowed.add(self)
            self._borrower = caller
            self.monitor = caller.monitor

    def _record_change(self, kind: str, description: str) -> None:
        job = (self._borrower or self).current_job
        if job:
            job.effect(self.key, kind, description)
        if self._borrower is None:
            self._changes.append((kind, description))
        else:
            self._borrower._changes.append((kind, f"{self.key}: {description}"))

    @property
    def program(self) -> Any:
        self.acquire_for_execution()
        return self.handle.program

    @property
    def in_write_section(self) -> bool:
        return self._write_depth > 0

    def check_cancelled(self) -> None:
        self.acquire_for_execution()
        reason = (self._borrower or self).cancel_reason
        if reason is not None:
            raise ExecutionInterrupted(reason)

    def check_mutation_access(self) -> None:
        if getattr(_execution_thread, "session", None) is None:
            raise MechaError(
                BUSY,
                "this thread does not own a program execution",
                hint="Return the work to the execute thread and apply the db change there.",
            )
        self.check_cancelled()

    def write(self, description: str, fn: Callable[[], Any], *, kind: str = "write") -> Any:
        """Run ``fn`` in one named transaction (joining the enclosing one inside ``db.write``)."""
        self.check_mutation_access()
        if self.settings.read_only:
            raise MechaError(
                READ_ONLY,
                "this server runs with --read-only: programs cannot be modified",
                hint="Report the change you would make instead of applying it.",
            )
        if self._write_depth:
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
            with _executing_as(caller):
                result = fn()
                self.check_cancelled()
                return result

        self._write_depth += 1
        try:
            name = TRANSACTION_PREFIX + description[:MAX_TRANSACTION_NAME_CHARS]
            result, outcome = self.backend.transact(self.handle, name, apply)
        finally:
            self._write_depth -= 1
        if outcome.committed and outcome.changed:
            self._record_change(kind, description)
        return result

    def rollback_open_transaction(self) -> list[str]:
        self.check_mutation_access()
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
        undone = self.backend.undo(self.handle, steps)
        for name in undone:
            self._record_change("undo", name)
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
        self.backend.analyze(self.handle, self.monitor, force=force)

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
        self._timeout_timer = _timer(timeout, self.interrupt, "timeout", job)
        if job is not None and job.cancel_requested:
            self.interrupt(job.cancel_requested, job)

    def end_execution(self) -> dict[str, Any]:
        if self._timeout_timer is not None:
            self._timeout_timer.cancel()
            self._timeout_timer = None
        state: dict[str, Any] = {}
        changes = self.summarize_changes()
        if changes:
            state["changes"] = changes
        try:
            raw_change = self.backend.undo_marker(self.handle) != self._undo_marker
            state["modified"] = bool(changes) or raw_change
            state["unsaved"] = bool(self.backend.unsaved(self.handle))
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

    def submit(self, job: Job, fn: Callable[[Job], dict[str, Any]], *, wait: float) -> bool:
        """Hand ``fn`` to the session thread.  False when the program stayed busy for ``wait`` seconds."""
        if self.closed:
            raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
        if not self._busy.acquire(timeout=max(0.0, wait)):
            return False
        if self.closed:
            self._busy.release()
            raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed", hint="Call open_program again.")
        self.current_job = job
        job.dispatched.set()
        job.on_cancel(lambda reason: self.interrupt(reason, job))
        self._queue.put((job, fn))
        return True

    def execute(self, code: str, *, timeout: float, max_output_chars: int) -> Callable[[Job], dict[str, Any]]:
        return lambda _job: run_snippet(self, code, timeout=timeout, max_output_chars=max_output_chars)

    def busy_with(self, viewer: str | None = None) -> dict[str, Any] | None:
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
                break
            job, fn = item
            try:
                if job.cancel_requested:
                    raise ExecutionInterrupted(job.cancel_requested)
                with _executing_as(self):
                    result = fn(job)
            except ExecutionInterrupted as exc:
                result = {
                    "status": exc.reason if exc.reason in ("timeout", "cancelled") else "cancelled",
                    "program": self.key,
                    "error": {"type": exc.reason.upper(), "message": f"{job.kind} was {exc.reason}", "traceback": ""},
                }
            except BaseException as exc:
                result = {"status": "error", "program": self.key, "error": describe_exception(exc)}
            finally:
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
        # Also after a program closed behind our back (a GUI tab): nothing else ends its decompiler
        # process.  Not once the GUI's JVM is exiting: no call may enter it then.
        if not getattr(self.backend, "gone", False):
            try:
                self.db.dispose()
            except Exception:
                logger.debug("disposing the decompiler of %s failed", self.key, exc_info=True)
        try:
            self.backend.detach_thread()
        except Exception:
            pass

    def close(self, *, save: bool, wait: float, job: Job | None = None) -> bool:
        """Return whether edits existed. Keep the executor and handle usable if saving fails."""
        if not self._busy.acquire(timeout=wait):
            raise MechaError(
                BUSY,
                f"{self.name} is busy",
                hint="Wait for the running job, then close again.",
                details={"busy_with": self.busy_with(job.owner if job else None)},
            )
        try:
            if self.closed:
                raise MechaError(PROGRAM_NOT_OPEN, f"{self.name} was closed")
            unsaved = self.backend.unsaved(self.handle)
            if save and unsaved:
                self.backend.save(self.handle, None)
                if job:
                    job.effect(self.key, "save")
            self.db.dispose()
            self.backend.close(self.handle, save=False)
            self.closed = True
            self._queue.put(None)
        finally:
            self._busy.release()
        self._thread.join(wait)
        return unsaved


class ProgramsView(Mapping):
    """``programs`` in the namespace: the ``db`` of every open program, by key or name."""

    def __init__(self, workspace: Workspace, owner: str | None = None):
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


class Workspace:
    """The open programs, which one is current, and how they are opened and closed."""

    def __init__(self, backend: Backend, settings: Settings, jobs: JobRegistry):
        self.backend = backend
        self.settings = settings
        self.jobs = jobs
        self.sessions: dict[str, ProgramSession] = {}
        self.current: str | None = None
        self._leases: dict[str, dict[str, None]] = {}
        self._preopened: dict[str, None] = {}
        self.search: Callable[..., Any] = _search_unavailable
        self._lock = threading.RLock()
        self._opening: dict[OpenSpec, Job] = {}
        # Serialize project binding changes; analysis runs independently on each program worker.
        self._binding_lock = threading.RLock()
        self._stopping = False

    # ------------------------------------------------------------------ lookup

    def visible_keys(self, owner: str | None) -> list[str]:
        with self._lock:
            if owner is None:
                return list(self.sessions)
            return list(self._leases.get(owner, self._preopened))

    def submit_owned(self, session: ProgramSession, job: Job, run: Callable[[Job], dict[str, Any]]) -> bool:
        with self._lock:
            if self.sessions.get(session.key) is not session or session.key not in self.visible_keys(job.owner):
                raise MechaError(PROGRAM_NOT_OPEN, "The program lease was closed while waiting.")
            return session.submit(job, run, wait=0)

    def release_client(self, owner: str) -> None:
        """Release a departed client's bindings once its admitted work has settled.

        What the client opened is closed as its own ``close_program`` would.
        A program the server opened itself (``--open``) only loses this
        client's binding and variables: it stays for the next client.
        """
        pending = [job for job in self.jobs.running() if job.owner == owner]

        def release() -> None:
            for job in pending:
                job.done.wait()
            with self._lock:
                keys = list(self._leases.get(owner, ()))
            for key in keys:
                with self._lock:
                    if key in self._preopened:
                        self._leases[owner].pop(key, None)
                        if key in self.sessions:
                            self.sessions[key].namespaces.pop(owner, None)
                        continue
                try:
                    self.close(key, None, owner)
                except MechaError:
                    logger.warning("Could not release client binding for %s", key, exc_info=True)
            with self._lock:
                if not self._leases.get(owner):
                    self._leases.pop(owner, None)

        if pending:
            threading.Thread(target=release, name="mecha-release", daemon=True).start()
        else:
            release()

    def resolve(self, program: str | None, owner: str | None = None) -> ProgramSession:
        with self._lock:
            first_access = owner is not None and owner not in self._leases and bool(self._preopened)
        if first_access:
            # Claim --open programs under the same lock as last-close. An existing
            # client's execute must not wait for a different program's import.
            with self._binding_lock, self._lock:
                if self._preopened:
                    self._leases.setdefault(owner, self._preopened.copy())
        with self._lock:
            keys = list(self.sessions) if owner is None else list(self._leases.get(owner, ()))
            sessions = {key: self.sessions[key] for key in keys}
            current = self.current if owner is None else next(reversed(keys), None)
        if not sessions:
            raise MechaError(
                PROGRAM_NOT_OPEN,
                "no program is open",
                hint="Call open_program(path) first; list_programs shows the project's files.",
            )
        if program is None:
            session = sessions.get(current or "") or next(iter(sessions.values()))
        else:
            session = sessions.get(program) or self._match(program, sessions)
        if not self.backend.is_open(session.handle):
            self._forget(session)
            raise MechaError(
                PROGRAM_NOT_OPEN,
                f"{session.name} is no longer open (it was closed in Ghidra)",
                hint="Call open_program to open it again.",
            )
        if owner is not None:
            with self._lock:
                if session.key not in self.visible_keys(owner):
                    raise MechaError(PROGRAM_NOT_OPEN, "The program lease has been closed.")
        return session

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
                for held in self._leases.values():
                    held.pop(session.key, None)
                if self.current == session.key:
                    self.current = next(iter(self.sessions), None)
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
        thread.start()
        return job

    def _open(self, spec: OpenSpec, job: Job) -> None:
        try:
            self.backend.attach_thread("mecha-open")
        except Exception:
            pass
        try:
            self._open_attached(spec, job)
        except ExecutionInterrupted as exc:
            job.finish({"status": "cancelled", "error": {"type": "CANCELLED", "message": str(exc), "traceback": ""}})
        except BaseException as exc:
            job.finish({"status": "error", "error": describe_exception(exc)})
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

        def phase(name: str) -> None:
            job.phase = name

        with self._binding_lock:
            if self._stopping or job.cancel_requested:
                raise ExecutionInterrupted("cancelled")
            self._bind(spec, job, monitor, phase)

    def _bind(self, spec: OpenSpec, job: Job, monitor: Any, phase: Callable[[str], None]) -> None:
        phase("locating")
        key = self.backend.locate(spec)
        with self._lock:
            session = self.sessions.get(key) if key else None
        if session is not None and not self.backend.is_open(session.handle):
            # Closed behind our back (a GUI tab was closed): bind it anew instead of reusing it.
            self._forget(session)
            session = None
        already_open = session is not None
        if session is None:
            phase("opening")
            handle = self.backend.open_program(spec, monitor, phase)
            if monitor.isCancelled():
                self.backend.close(handle, save=False)
                raise ExecutionInterrupted("cancelled")
            try:
                session = ProgramSession(handle, self.backend, self.settings, self)
            except BaseException:
                self.backend.close(handle, save=False)
                raise
            with self._lock:
                self.sessions[handle.key] = session
        with self._lock:
            self.current = session.key
            if job.owner is not None:
                held = self._leases.setdefault(job.owner, self._preopened.copy())
                held.pop(session.key, None)
                held[session.key] = None
            else:
                self._preopened[session.key] = None
        job.set_program(session.key)
        if not session.submit(job, lambda _job: self._finish_open(session, spec, already_open), wait=0.0):
            card = self.card(session, job.owner)
            card.update(status="ok", already_open=True, busy_with=session.busy_with(job.owner))
            job.finish(card)

    def _finish_open(self, session: ProgramSession, spec: OpenSpec, already_open: bool) -> dict[str, Any]:
        """Runs on the session thread, so calls for the program wait for the analysis."""
        backend = self.backend
        job = session.current_job
        wants_analysis = spec.analyze is not False
        described = backend.describe(session.handle)
        analysis = "already_analyzed" if described.get("analyzed") else "skipped"
        if wants_analysis and not described.get("analyzed") and backend.capabilities.analyze:
            if job is not None:
                job.phase = "analyzing"
            session.monitor = backend.new_monitor(self.settings.max_timeout)
            if job is not None and job.cancel_requested:
                session.monitor.cancel()
            backend.analyze(session.handle, session.monitor)
            analysis = "completed"
            if backend.capabilities.save_on_close and self.settings.autosave:
                if job is not None:
                    job.phase = "saving"
                backend.save(session.handle, session.monitor)
                if job:
                    job.effect(session.key, "save")
        elif not described.get("analyzed") and not backend.capabilities.analyze:
            analysis = "not_analyzed"
        card = self.card(session, job.owner if job else None)
        card.update(status="ok", analysis=analysis)
        if already_open:
            card["already_open"] = True
        elif session.handle.imported:
            card["imported"] = True  # this call brought the file into the project
        if analysis == "not_analyzed":
            card["hint"] = (
                "The program is not analysed. In the GUI backend the user starts analysis "
                "(Analysis > Auto Analyze); results appear here as soon as it runs."
            )
        return card

    # ------------------------------------------------------------------ list / close

    def card(self, session: ProgramSession, owner: str | None = None) -> dict[str, Any]:
        card: dict[str, Any] = {"program": session.key, "name": session.name}
        card.update(self.backend.describe(session.handle))
        current = self.current if owner is None else next(reversed(self.visible_keys(owner)), None)
        card["current"] = session.key == current
        card.update(session.handle.notes)
        return card

    def list(self, owner: str | None = None) -> dict[str, Any]:
        with self._lock:
            keys = self.visible_keys(owner)
            sessions = [self.sessions[key] for key in keys]
            current = self.current if owner is None else next(reversed(keys), None)
        programs = []
        for session in sessions:
            if not self.backend.is_open(session.handle):
                self._forget(session)
                continue
            entry: dict[str, Any] = {"program": session.key, "name": session.name, "current": session.key == current}
            try:
                described = self.backend.describe(session.handle)
                for field in ("format", "language", "function_count", "analyzed", "unsaved", "shared"):
                    if field in described:
                        entry[field] = described[field]
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
            busy = session.busy_with(owner)
            if busy is not None:
                entry["busy_with"] = busy
            programs.append(entry)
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
        self, program: str | None, save: bool | None, owner: str | None = None, job: Job | None = None
    ) -> dict[str, Any]:
        with self._binding_lock:
            if job is not None and job.cancel_requested:
                raise ExecutionInterrupted("cancelled")  # cancelled while another program's open held the lock
            return self._close(program, save, owner, job)

    def _close(self, program: str | None, save: bool | None, owner: str | None, job: Job | None) -> dict[str, Any]:
        session = self.resolve(program, owner)
        if job:
            job.set_program(session.key)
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
            shared = owner is not None and any(
                session.key in held for other, held in self._leases.items() if other != owner
            )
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
            if save and not holding:
                raise MechaError(BUSY, f"{session.name} is busy")
            try:
                unsaved = bool(self.backend.unsaved(session.handle))
                saved = holding and unsaved
                if saved:
                    self.backend.save(session.handle, None)
                    if job:
                        job.effect(session.key, "save")
                with self._lock:
                    running = (session._borrower or session).current_job
                    if running and running.owner == owner and not running.done.is_set():
                        raise MechaError(BUSY, f"{session.name} still has work on this lease")
                    self._leases[owner].pop(session.key)
                    session.namespaces.pop(owner, None)
                    current = next(reversed(self._leases[owner]), None)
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
        with self._lock:
            self.sessions.pop(session.key, None)
            self._preopened.pop(session.key, None)
            for held in self._leases.values():
                held.pop(session.key, None)
            if self.current == session.key:
                self.current = next(iter(self.sessions), None)
        result: dict[str, Any] = {"status": "ok", "closed": session.key, "saved": bool(do_save and unsaved)}
        if unsaved and not do_save:
            result["note"] = (
                "The program stays open in Ghidra; nothing was saved or discarded."
                if capabilities.gui
                else "Unsaved changes were discarded."
            )
        result["current"] = self.current if owner is None else next(reversed(self.visible_keys(owner)), None)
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
                self._preopened.clear()
                self.current = None


def _search_unavailable(*_args: Any, **_kwargs: Any) -> Any:
    raise MechaError("SEARCH_UNAVAILABLE", "the search index is not ready yet", hint="Try again in a moment.")


__all__ = ["ProgramSession", "ProgramsView", "Workspace"]
