"""JVM-free stand-ins for the GUI backend's tests: a program with Ghidra's transaction rules, a Swing
thread, and a runtime (the real MCP server over a fake backend) for relays to talk to."""

from __future__ import annotations

import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from mecha_ghidra.config import Settings
from mecha_ghidra.gui.registry import ProjectRegistry, RuntimeRecord
from mecha_ghidra.runtime.backend import Capabilities
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server.app import MechaServer
from mecha_ghidra.server.transports import serve_http
from tests.fakes import FakeBackend

GUI = Capabilities(import_files=False, analyze=False, save_on_close=False, gui=True)


class FakeTransaction:
    """A ``TransactionInfo``: entries join it, one aborted entry aborts all, it ends when the last entry ends."""

    def __init__(self, description: str):
        self.description = description
        self.entries: dict[int, str] = {}
        self.aborted = False
        self.status = "NOT_DONE"
        self.changed = False
        self.committed_db = False

    def getDescription(self) -> str:  # noqa: N802 - mirrors the Java name
        return self.description

    def getID(self) -> int:  # noqa: N802
        return id(self)

    def getOpenSubTransactions(self) -> list[str]:  # noqa: N802
        return list(self.entries.values())

    def getStatus(self) -> str:  # noqa: N802
        return self.status

    def hasCommittedDBTransaction(self) -> bool:  # noqa: N802
        return self.committed_db


class FakeProgram:
    """Just enough of a Ghidra ``Program`` for the write boundary: transactions and the undo stack."""

    def __init__(self, name: str = "fake.exe"):
        self.name = name
        self.current: FakeTransaction | None = None
        self.undo_names: list[str] = []
        self.finished: list[FakeTransaction] = []
        self.threads: list[str] = []  # the thread of every startTransaction / undo
        self.locked = False  # Ghidra's modification lock: held while it saves or a save prompt is up
        self._next = 0
        self._lock = threading.RLock()

    def getName(self) -> str:  # noqa: N802
        return self.name

    def getCurrentTransactionInfo(self) -> FakeTransaction | None:  # noqa: N802
        return self.current

    def isLocked(self) -> bool:  # noqa: N802
        return self.locked

    def startTransaction(self, description: str) -> int:  # noqa: N802
        # The real call retries for as long as the lock is held; on the Swing thread that never ends.
        assert not self.locked, "DomainObjectLockedException: startTransaction would not return"
        with self._lock:
            self.threads.append(threading.current_thread().name)
            if self.current is None:
                self.current = FakeTransaction(description)
            entry, self._next = self._next, self._next + 1
            self.current.entries[entry] = description
            return entry

    def touch(self) -> None:
        """A change made inside the open transaction."""
        assert self.current is not None, "db.NoTransactionException"
        self.current.changed = True

    def endTransaction(self, entry: int, commit: bool) -> bool:  # noqa: N802
        with self._lock:
            transaction = self.current
            assert transaction is not None, "No transaction is open"
            del transaction.entries[entry]
            transaction.aborted = transaction.aborted or not commit
            if transaction.entries:
                transaction.status = "NOT_DONE_BUT_ABORTED" if transaction.aborted else "NOT_DONE"
                return False
            self.current = None
            self.finished.append(transaction)
            if transaction.aborted:
                transaction.status = "ABORTED"
                return False
            transaction.status = "COMMITTED"
            transaction.committed_db = transaction.changed
            if transaction.changed:
                self.undo_names.append(transaction.description)
            return True

    def canUndo(self) -> bool:  # noqa: N802
        return bool(self.undo_names)

    def getUndoName(self) -> str:  # noqa: N802
        return self.undo_names[-1] if self.undo_names else ""

    def undo(self) -> None:
        assert self.current is None, "IllegalStateException: transaction open"
        self.threads.append(threading.current_thread().name)
        self.undo_names.pop()


class FakeEdt:
    """One worker thread that runs what it is handed, like Swing's; ``before_run`` lets a test slip in first."""

    def __init__(self) -> None:
        self._work: queue.SimpleQueue[Callable[[], None] | None] = queue.SimpleQueue()
        self.thread = threading.Thread(target=self._loop, name="fake-edt", daemon=True)
        self.thread.start()
        self.before_run: Callable[[], None] | None = None
        self.runs = 0
        self.escaped: list[BaseException] = []  # exceptions that left a runnable: they would cross JPype

    def _loop(self) -> None:
        while (work := self._work.get()) is not None:
            work()

    @staticmethod
    def lock_for_save(program: Any) -> bool:
        if isinstance(program, FakeProgram):
            return program.lock("Mecha: save")
        from mecha_ghidra.gui.write import _SwingEdt

        return _SwingEdt.lock_for_save(program)

    def is_edt(self) -> bool:
        return threading.current_thread() is self.thread

    @staticmethod
    def transaction_guard(program):
        if isinstance(program, FakeProgram):
            return program._lock
        # Runtime tests use a real ProgramDB with only Swing's dispatch replaced.
        from mecha_ghidra.gui.write import _SwingEdt

        return _SwingEdt.transaction_guard(program)

    def run(self, function: Callable[[], Any]) -> Any:
        if self.is_edt():
            return function()
        done = threading.Event()
        box: dict[str, Any] = {}

        def work() -> None:
            hook, self.before_run = self.before_run, None
            if hook is not None:
                hook()
            self.runs += 1
            try:
                box["value"] = function()
            except BaseException as exc:
                # run_on_edt hands these back too, but a section must not rely on it for its code's
                # errors: its transaction has to be ended first.
                self.escaped.append(exc)
                box["error"] = exc
            finally:
                done.set()

        self._work.put(work)
        assert done.wait(30), "the fake Swing thread did not run the work"
        if "error" in box:
            raise box["error"]
        return box.get("value")

    def close(self) -> None:
        self._work.put(None)
        self.thread.join(5)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class StandInRuntime:
    """The real MCP server over a fake GUI backend on a loopback port: what a relay sees of a runtime."""

    def __init__(self, token: str | None = "relay-token", **settings: Any):
        options = {"backend": "gui", "default_timeout": 20.0, "reply_deadline": 5.0}
        options.update(settings)
        self.settings = Settings(**options)
        self.token = token
        self.backend = FakeBackend(capabilities=GUI)
        gate = StartupGate()
        gate.mark_ready()
        self.app = MechaServer(self.settings, self.backend, gate)
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self._stop: list[Callable[[], None]] = []
        self._thread = threading.Thread(
            target=serve_http,
            kwargs={
                "server": self.app.server,
                "host": "127.0.0.1",
                "port": self.port,
                "path": "/mcp",
                "token": token,
                "log_level": "warning",
                "on_serving": self._stop.append,
                "on_release": self.app.release_lease,
            },
            daemon=True,
        )
        self._thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.02)
        raise AssertionError("the stand-in runtime did not start listening")

    def record(self, registry: ProjectRegistry, **changes: Any) -> RuntimeRecord:
        fields: dict[str, Any] = {
            "runtime_id": "stand-in",
            "pid": os.getpid(),
            "endpoint": self.url,
            "token": self.token,
            "project_file": registry.project_file,
        }
        fields.update(changes)
        return RuntimeRecord(**fields)

    def stop(self) -> None:
        if self._thread.is_alive() and self._stop:
            self._stop[0]()
            self._thread.join(10)

    def close(self) -> None:
        self.stop()
        self.app.shutdown()


def make_project(directory: Path, name: str = "P") -> Path:
    """An empty stand-in for a Ghidra project: the relay and the registry only look at the .gpr file."""
    directory.mkdir(parents=True, exist_ok=True)
    gpr = directory / f"{name}.gpr"
    gpr.write_text("")
    (directory / f"{name}.rep").mkdir(exist_ok=True)
    return gpr


def home_environment(home: Path) -> dict[str, str]:
    """Environment that puts a subprocess's registry under ``home`` on every OS."""
    home.mkdir(parents=True, exist_ok=True)
    return {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_STATE_HOME": str(home / "state"),
        "LOCALAPPDATA": str(home / "localappdata"),
    }


def registry_directory(home: Path) -> Path:
    """Where a process started with ``home_environment(home)`` keeps its registry."""
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    elif os.name == "nt":
        base = home / "localappdata"
    else:
        base = home / "state"
    return base / "mecha_ghidra" / "gui-runtimes"
