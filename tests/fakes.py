"""A backend without a JVM, for the executor, workspace and wire tests."""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime.backend import (
    CancelProbe,
    Capabilities,
    LocatedProgram,
    OpenSpec,
    OpenTarget,
    ProgramHandle,
    TransactionOutcome,
)


class FakeMonitor:
    def __init__(self, timeout: float = 0.0):
        self.timeout = timeout
        self._cancelled = threading.Event()

    def cancel(self) -> None:
        self._cancelled.set()

    def isCancelled(self) -> bool:  # noqa: N802 - mirrors the Java name
        return self._cancelled.is_set()

    def wait(self, seconds: float) -> bool:
        return self._cancelled.wait(seconds)


class FakeProgram:
    def __init__(self, name: str):
        self.name = name
        self.closed = False
        self.changed = False
        self.analyzed = False
        self.saved = 0

    def getName(self) -> str:  # noqa: N802
        return self.name


class FakeBackend:
    """Implements the ``Backend`` protocol with plain Python objects."""

    def __init__(self, *, analysis_seconds: float = 0.0, capabilities: Capabilities | None = None):
        self.capabilities = capabilities or Capabilities()
        self.analysis_seconds = analysis_seconds
        self.files: dict[str, FakeProgram] = {}
        self.transactions: list[tuple[str, str]] = []
        self.undo_stack: list[str] = []
        self.leaked: dict[str, Any] | None = None
        self.started = False
        self.shut_down = False
        self.open_error: Exception | None = None

    def start(self) -> None:
        self.started = True

    def shutdown(self) -> None:
        self.shut_down = True

    def attach_thread(self, name: str) -> Any:
        return None

    def detach_thread(self) -> None:
        return None

    def interrupt_thread(self, token: Any) -> None:
        return None

    def clear_interrupt(self) -> None:
        return None

    def new_monitor(self, timeout: float) -> FakeMonitor:
        return FakeMonitor(timeout)

    def flat_api(self, handle: ProgramHandle, monitor: Any) -> Any:
        return object()

    def project_files(self) -> list[dict[str, Any]]:
        return [{"path": key, "type": "Program"} for key in self.files]

    def locate(self, spec: OpenSpec, *, check_cancelled: Callable[[], None] | None = None) -> LocatedProgram:
        key = "/" + spec.path.rsplit("/", 1)[-1]
        return LocatedProgram(key)

    def open_located(
        self, spec: OpenSpec, target: OpenTarget, monitor: Any, phase: Callable[[str], None]
    ) -> ProgramHandle:
        return self.open_program(spec, monitor, phase)

    def open_program(self, spec: OpenSpec, monitor: Any, phase: Callable[[str], None]) -> ProgramHandle:
        if self.open_error is not None:
            raise self.open_error
        if "missing" in spec.path:
            raise MechaError("PROGRAM_NOT_FOUND", f"{spec.path!r} does not exist", hint="list_programs shows files.")
        key = "/" + spec.path.rsplit("/", 1)[-1]
        imported = key not in self.files
        program = self.files.setdefault(key, FakeProgram(key[1:]))
        program.closed = False
        return ProgramHandle(key=key, name=key[1:], program=program, imported=imported)

    def is_open(self, handle: ProgramHandle) -> bool:
        return not handle.program.closed

    def analyze(self, handle: ProgramHandle, monitor: Any, *, force: bool = False) -> bool:
        if handle.program.analyzed and not force:
            return False
        if self.analysis_seconds and monitor.wait(self.analysis_seconds):
            raise ExecutionInterrupted("cancelled")
        handle.program.analyzed = True
        handle.program.changed = True
        return True

    def save(self, handle: ProgramHandle, monitor: Any) -> None:
        handle.program.saved += 1
        handle.program.changed = False

    def close(self, handle: ProgramHandle, *, save: bool) -> None:
        if save and handle.program.changed:
            self.save(handle, None)
        handle.program.closed = True

    def unsaved(self, handle: ProgramHandle) -> bool:
        return handle.program.changed

    def describe(self, handle: ProgramHandle, *, summary: bool = False) -> dict[str, Any]:
        return {
            "format": "Fake",
            "language": "fake:LE:32:default",
            "function_count": 3,
            "analyzed": handle.program.analyzed,
            "unsaved": handle.program.changed,
        }

    def status(self) -> dict[str, Any]:
        return {"backend": "fake", "project": "/fake/project"}

    def extras(self, session: Any) -> dict[str, Any]:
        return {}

    def transact(
        self, handle: ProgramHandle, description: str, fn: Callable[[], Any]
    ) -> tuple[Any, TransactionOutcome]:
        try:
            result = fn()
        except BaseException:
            self.transactions.append(("rolled_back", description))
            raise
        self.transactions.append(("committed", description))
        self.undo_stack.append(description)
        handle.program.changed = True
        return result, TransactionOutcome(committed=True, changed=True)

    def open_transaction(self, handle: ProgramHandle) -> dict[str, Any] | None:
        return None if self.leaked is None else dict(self.leaked)

    def rollback_open_transaction(self, handle: ProgramHandle) -> list[str]:
        names = [] if self.leaked is None else list(self.leaked["open_subtransactions"])
        self.leaked = None
        return names

    def undo(
        self,
        handle: ProgramHandle,
        steps: int,
        *,
        cancel: CancelProbe | None = None,
        completed: list[str] | None = None,
    ) -> list[str]:
        undone = [] if completed is None else completed
        for _ in range(steps):
            if not self.undo_stack or (cancel is not None and cancel() is not None):
                break
            undone.append(self.undo_stack.pop().removeprefix("Mecha: "))
        return undone

    def undo_marker(self, handle: ProgramHandle) -> Any:
        return len(self.undo_stack)


def wait_until(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()
