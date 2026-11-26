"""The seam between the executor / ``db`` API and whatever owns the programs.

Two backends implement it: ``HeadlessBackend`` (one Ghidra project in this
process) and ``GuiBackend`` (the project and programs of a running Ghidra GUI).
The executor and the API see only a ``ProgramHandle`` and the methods below,
never the backend's type.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, TypeVar

T = TypeVar("T")

TRANSACTION_PREFIX = "Mecha: "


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


@dataclass(frozen=True)
class TransactionOutcome:
    committed: bool
    changed: bool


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

    def locate(self, spec: OpenSpec) -> str | None:
        """Project path of the program ``spec`` names if the project already has it, else None."""

    def open_program(self, spec: OpenSpec, monitor: Any, phase: Callable[[str], None]) -> ProgramHandle: ...

    def is_open(self, handle: ProgramHandle) -> bool:
        """False once the program was closed behind our back (a GUI tab was closed)."""

    def analyze(self, handle: ProgramHandle, monitor: Any, *, force: bool = False) -> None: ...

    def save(self, handle: ProgramHandle, monitor: Any) -> None: ...

    def close(self, handle: ProgramHandle, *, save: bool) -> None: ...

    def unsaved(self, handle: ProgramHandle) -> bool: ...

    def describe(self, handle: ProgramHandle) -> dict[str, Any]:
        """The program card: format, language, counts, analysed flag."""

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

    def undo(self, handle: ProgramHandle, steps: int) -> list[str]: ...

    def undo_marker(self, handle: ProgramHandle) -> Any:
        """Opaque value that changes when a transaction this backend can attribute to us commits."""


__all__ = [
    "TRANSACTION_PREFIX",
    "Backend",
    "Capabilities",
    "OpenSpec",
    "ProgramHandle",
    "TransactionOutcome",
]
