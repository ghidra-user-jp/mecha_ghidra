"""The seam between the executor / ``db`` API and whatever owns the programs.

Two backends implement it: ``HeadlessBackend`` (one Ghidra project in this
process) and ``GuiBackend`` (the project and programs of a running Ghidra GUI).
The executor and the API see only a ``ProgramHandle`` and the methods below,
never the backend's type.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Protocol, TypeVar

from mecha_ghidra.errors import PROGRAM_NOT_OPEN, ExecutionInterrupted, MechaError

T = TypeVar("T")

TRANSACTION_PREFIX = "Mecha: "
GZF_SHA256 = "Mecha GZF SHA256"
CancelProbe = Callable[[], str | None]


def cancel_probe(session: Any, monitor: Any) -> CancelProbe | None:
    """Capture the calling job, including when the operation targets a borrowed program."""
    caller = (session._borrower or session) if session is not None else None
    job = caller.current_job if caller is not None else None
    if monitor is None and job is None:
        return None

    def probe() -> str | None:
        # A background cancel records the request before it cancels the monitor.
        if job is not None and (reason := caller.cancel_reason or job.cancel_requested) is not None:
            return reason
        if monitor is None or not monitor.isCancelled():
            return None
        timed_out = getattr(monitor, "didTimeout", None)
        return "timeout" if timed_out is not None and timed_out() else "cancelled"

    return probe


def monitor_check(monitor: Any) -> Callable[[], None]:
    """Stop a long project search between files or chunks of the import."""
    probe = cancel_probe(None, monitor)

    def check() -> None:
        if probe is not None and (reason := probe()):
            raise ExecutionInterrupted(reason)

    return check


@dataclass(frozen=True)
class Capabilities:
    """What the backend lets the AI do; the API digest and the tools adapt to it."""

    import_files: bool = True
    analyze: bool = True
    save_on_close: bool = True
    gui: bool = False


@dataclass(frozen=True)
class OpenSpec:
    path: str
    analyze: bool | None = None
    language: str | None = None
    compiler: str | None = None
    loader: str | None = None
    image_base: int | None = None
    entry_point: int | None = None


def file_id(domain_file: Any) -> str | None:
    """Snapshot the ID. A GhidraFile may resolve its path to a different file later."""
    value = domain_file.getFileID()
    return None if value is None else str(value)


@dataclass(frozen=True, slots=True)
class RawLayout:
    """The requested raw placement. Saved import options survive subsequent rebases."""

    image_base: int
    entry_point: int | None
    # A packed database may have an intentional gap before its first block.
    sparse_start: str | None = None

    def current_entry(self, program: Any) -> Any:
        if self.entry_point is None:
            return None
        # Raw import options and Address.addWrap both take byte offsets.
        address = program.getImageBase().addWrap(self.entry_point - self.image_base)
        return address if program.getSymbolTable().isExternalEntryPoint(address) else None

    def matches(self, program: Any) -> bool:
        base = program.getImageBase()
        offset = int(base.getOffset()) & ((1 << 64) - 1)
        # Moving just the first block leaves the image base unchanged.
        if offset != self.image_base:
            return False
        memory = program.getMemory()
        if self.sparse_start is not None:
            if str(memory.getMinAddress()) != self.sparse_start:
                return False
        elif not memory.contains(base):
            return False
        return self.entry_point is None or self.current_entry(program) is not None


@dataclass(frozen=True, slots=True)
class LocatedProgram:
    """The project file selected during lookup, including any import hash we matched."""

    key: str
    file_id: str | None = None
    sha256: str | None = None
    layout: RawLayout | None = None
    archive_sha256: str | None = None

    @classmethod
    def capture(cls, domain_file: Any, *, sha256: str | None = None) -> LocatedProgram:
        return cls(str(domain_file.getPathname()), file_id(domain_file), sha256)

    def match_source(self, metadata: Any, digest: str) -> LocatedProgram | None:
        """A restored program belongs to its archive, even if the original binary is also present."""
        archive = metadata.get(GZF_SHA256)
        executable = metadata.get("Executable SHA256")
        if archive is not None:
            if str(archive) != digest:
                return None
            return replace(self, archive_sha256=digest, sha256=str(executable) if executable is not None else None)
        return replace(self, sha256=digest) if str(executable) == digest else None

    def _changed(self) -> MechaError:
        return MechaError(
            "PROGRAM_CHANGED",
            f"{self.key} changed between lookup and open.",
            hint="Check the project files and retry open_program with the intended path.",
        )

    def require_identity(self, domain_file: Any) -> None:
        if domain_file is None or str(domain_file.getPathname()) != self.key or file_id(domain_file) != self.file_id:
            raise self._changed()

    def require_file(self, domain_file: Any) -> None:
        self.require_identity(domain_file)
        if self.sha256 is None and self.archive_sha256 is None:
            return
        metadata = domain_file.getMetadata()
        if self.sha256 is not None and str(metadata.get("Executable SHA256")) != self.sha256:
            raise self._changed()
        if metadata.get(GZF_SHA256) != self.archive_sha256:
            raise self._changed()

    def require_program(self, program: Any) -> None:
        if self.sha256 is not None and str(program.getExecutableSHA256()) != self.sha256:
            raise self._changed()
        if self.archive_sha256 is not None:
            options = program.getOptions(program.PROGRAM_INFO)
            if str(options.getString(GZF_SHA256, "")) != self.archive_sha256:
                raise self._changed()
        if self.layout is not None and not self.layout.matches(program):
            raise MechaError(
                "IMPORT_OPTIONS_MISMATCH",
                f"The current image base or entry point of {self.key} differs from the requested layout.",
                hint="Open the exact project path without layout options to inspect the current mapping.",
            )


@dataclass(frozen=True, slots=True)
class ImportSource:
    """The source bytes for which no matching project file was found."""

    path: Path
    sha256: str
    packed: bool = False


OpenTarget = LocatedProgram | ImportSource


@dataclass
class ProgramHandle:
    """One open program.  ``key`` is its project path and identifies it in every tool."""

    key: str
    name: str
    program: Any
    consumer: Any = None
    domain_file: Any = None
    imported: bool = False
    notes: dict[str, Any] = field(default_factory=dict)
    # A read-only copy stays at the version opened, even when the repository advances.
    view_version: int | None = field(default=None, init=False, compare=False)
    # None while attached. During a reopen, a departing co-owner can still release
    # its lease using the last known dirty flag, without reading the old Program.
    _unsaved_before_release: bool | None = field(default=None, init=False, repr=False, compare=False)
    _view_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False, compare=False)
    _domain_identity: Any = field(default=None, init=False, repr=False, compare=False)

    def pin_domain_file(self) -> None:
        """Headless Save As replaces the DomainFile on the very same Program.

        Compare Java references. Path equality would revive an old binding on a
        round trip, and a read-only repository view uses a DomainFileProxy.
        """
        from java.util import IdentityHashMap

        identity = IdentityHashMap(1)
        identity.put(self.program.getDomainFile(), None)
        self._domain_identity = identity

    def matches_domain_file(self) -> bool:
        return self._domain_identity is None or bool(self._domain_identity.containsKey(self.program.getDomainFile()))

    def require_domain_file(self) -> None:
        if not self.matches_domain_file():
            raise MechaError(
                PROGRAM_NOT_OPEN,
                f"{self.key} was saved as a different project file.",
                hint="Call open_program with the intended project path.",
            )

    @contextmanager
    def reopening(self, backend: Backend) -> Iterator[LocatedProgram]:
        """Keep the session bound during the temporary release required by version control.

        The executor already has exclusive access for edits. Concurrent workspace queries
        may inspect the binding, but must not touch the released Program or wait for the
        repository. Synchronize their reads with the two transitions only.
        """
        # A read-only proxy retains the file ID, but the project DomainFile
        # resolves its path again. Snapshot the ID before releasing the view.
        target = LocatedProgram.capture(self.program.getDomainFile())
        target.require_identity(self.domain_file)
        with self._view_lock:
            self._unsaved_before_release = bool(backend.unsaved(self))
            previous = self.program
        try:
            yield target
        finally:
            with self._view_lock:
                self._unsaved_before_release = None
                if self._domain_identity is not None and previous is not self.program:
                    self.pin_domain_file()

    def is_open(self, backend: Backend) -> bool:
        # GUI handles never reopen in place. In particular, Swing must not
        # wait for a concurrent list_programs to finish building a card.
        if backend.capabilities.gui:
            return backend.is_open(self)
        with self._view_lock:
            return self._unsaved_before_release is not None or backend.is_open(self)

    def describe(self, backend: Backend, *, summary: bool = False) -> dict[str, Any]:
        if backend.capabilities.gui:
            return backend.describe(self, summary=summary)
        with self._view_lock:
            return {} if self._unsaved_before_release is not None else backend.describe(self, summary=summary)

    def unsaved(self, backend: Backend) -> bool:
        if backend.capabilities.gui:
            return backend.unsaved(self)
        with self._view_lock:
            if self._unsaved_before_release is not None:
                return self._unsaved_before_release
            return backend.unsaved(self)

    def check_lookup(self, target: LocatedProgram) -> None:
        """A path can also resolve to an existing session. Check it before granting another lease."""
        # During shared operations the project file can still be queried, but
        # the released Program cannot. Never load its metadata under the lock.
        if self.domain_file is not None:
            target.require_identity(self.domain_file)
        with self._view_lock:
            if self._unsaved_before_release is not None:
                if target.sha256 is not None or target.archive_sha256 is not None or target.layout is not None:
                    raise MechaError("BUSY", f"{self.key} is reopening. Retry open_program after it finishes.")
                return
            if self.view_version is not None and self._domain_identity is not None:
                # The proxy carries the ID at checkout, even if the path now
                # resolves to a different repository file with the same digest.
                target.require_identity(self.program.getDomainFile())
            target.require_program(self.program)
            self.require_domain_file()


@dataclass(frozen=True)
class TransactionOutcome:
    committed: bool
    changed: bool


def undo_steps(
    program: Any,
    steps: int,
    *,
    cancel: CancelProbe | None,
    completed: list[str] | None,
    refusal: Callable[[str], MechaError],
) -> list[str]:
    """Accumulate successful steps in the caller's list even if a later step raises."""
    undone = [] if completed is None else completed
    for _ in range(max(0, steps)):
        if not program.canUndo():
            break
        name = str(program.getUndoName())
        if not name.startswith(TRANSACTION_PREFIX):
            if undone:
                break
            raise refusal(name)
        if cancel is not None and (reason := cancel()) is not None:
            if undone:
                break
            raise ExecutionInterrupted(reason)
        program.undo()
        undone.append(name[len(TRANSACTION_PREFIX) :])
    return undone


class Backend(Protocol):
    capabilities: Capabilities

    def start(self) -> None:
        """Bring the JVM and the project up.  Runs once, on the start-up thread."""

    def shutdown(self) -> None: ...

    # ---- threads
    def attach_thread(self, name: str) -> Any:
        """Attach the calling thread to the JVM; returns a token for ``interrupt_thread``."""

    def detach_thread(self) -> None: ...

    def interrupt_thread(self, token: Any) -> None:
        """Java-level interrupt of an attached thread (wakes blocking Java calls)."""

    def clear_interrupt(self) -> None:
        """Drop a pending Java interrupt on the calling thread."""

    def new_monitor(self, timeout: float) -> Any:
        """A cancellable TaskMonitor that also cancels itself after ``timeout`` seconds."""

    def flat_api(self, handle: ProgramHandle, monitor: Any) -> Any:
        """A ``FlatProgramAPI`` bound to the program and to ``monitor``."""

    # ---- programs
    def project_files(self) -> list[dict[str, Any]]: ...

    def locate(self, spec: OpenSpec, *, check_cancelled: Callable[[], None] | None = None) -> OpenTarget:
        """Identify the project file or capture the source of a new import."""

    def open_located(
        self, spec: OpenSpec, target: OpenTarget, monitor: Any, phase: Callable[[str], None]
    ) -> ProgramHandle:
        """Open the result of locate, importing only an ImportSource."""

    def is_open(self, handle: ProgramHandle) -> bool:
        """False once the program was closed behind our back (a GUI tab was closed)."""

    def analyze(self, handle: ProgramHandle, monitor: Any, *, force: bool = False) -> bool:
        """Return whether analysis committed a change."""

    def save(self, handle: ProgramHandle, monitor: Any) -> None: ...

    def close(self, handle: ProgramHandle, *, save: bool) -> None: ...

    def unsaved(self, handle: ProgramHandle) -> bool: ...

    def describe(self, handle: ProgramHandle, *, summary: bool = False) -> dict[str, Any]:
        """Return the program card or just the fields used by list_programs."""

    def status(self) -> dict[str, Any]:
        """Backend-wide facts for ``list_programs``: project, shared-project and BSim state."""

    def extras(self, session: Any) -> dict[str, Any]:
        """Optional API parts for a session: any of ``gui``, ``shared``, ``bsim`` (see ``Database``)."""

    # ---- writes
    def transact(self, handle: ProgramHandle, description: str, fn: Callable[[], T]) -> tuple[T, TransactionOutcome]:
        """Run ``fn`` in one transaction; roll it back if ``fn`` raises."""

    def open_transaction(self, handle: ProgramHandle) -> dict[str, Any] | None:
        """Description of a transaction that is open right now, or None."""

    def rollback_open_transaction(self, handle: ProgramHandle) -> list[str]:
        """Roll back a transaction left open on the program; returns the descriptions of what was open."""

    def undo(
        self,
        handle: ProgramHandle,
        steps: int,
        *,
        cancel: CancelProbe | None = None,
        completed: list[str] | None = None,
    ) -> list[str]:
        """Append each successful step to the supplied empty list. Stop between steps on cancellation."""

    def undo_marker(self, handle: ProgramHandle) -> Any:
        """Opaque value that changes when a transaction this backend can attribute to us commits."""


__all__ = [
    "TRANSACTION_PREFIX",
    "Backend",
    "CancelProbe",
    "cancel_probe",
    "monitor_check",
    "Capabilities",
    "ImportSource",
    "LocatedProgram",
    "file_id",
    "OpenSpec",
    "OpenTarget",
    "ProgramHandle",
    "RawLayout",
    "TransactionOutcome",
    "undo_steps",
]
