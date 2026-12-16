"""What the real-GUI tests share: a runtime process on a throwaway project, and a simulated user.

Nothing here touches the user's Ghidra: every run works on a copy of one
prepared project, with Ghidra's settings, cache and temporary directories and
the runtime registry inside the test's own directory.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anyio
from mcp.client.stdio import StdioServerParameters

from mecha_ghidra.gui.registry import ProjectRegistry
from mecha_ghidra.gui.relay import _runtime_python

ROOT = Path(__file__).resolve().parents[2]
# A slow machine (an emulated Windows VM needs minutes to bring the GUI up) stretches the waits.
TIME_SCALE = float(os.environ.get("GHIDRA_GUI_TEST_TIME_SCALE") or "1")
READY_SECONDS = 240 * TIME_SCALE
EXIT_SECONDS = 30 * TIME_SCALE
PROGRAM = "/WinHelloCPP.exe"
SECOND = "/Second.exe"
UNANALYZED = "/Unanalyzed.exe"

# Run once in a program's session: the simulated user.  Everything they do runs on the Swing thread
# through Ghidra's own API, in transactions of their own, as GUI commands do.
HUMAN = """
from ghidra.app.services import ProgramManager
from ghidra.framework.main import AppInfo
from ghidra.program.model.listing import CommentType
from java.awt import Dialog, Window
from mecha_ghidra.gui.edt import modal_dialog_titles, post_to_edt, run_on_edt

def gui_manager():
    for tool in AppInfo.getActiveProject().getToolManager().getRunningTools():
        if tool.getService(ProgramManager) is not None:
            return tool.getService(ProgramManager)

def gui_tabs():
    manager = gui_manager()
    return sorted(str(p.getDomainFile().getPathname()) for p in manager.getAllOpenPrograms() if manager.isVisible(p))

def gui_program(path):
    for candidate in gui_manager().getAllOpenPrograms():
        if str(candidate.getDomainFile().getPathname()) == path:
            return candidate

def human_comment(address, text):
    def edit():
        transaction = program.startTransaction("Set Comment")
        try:
            program.getListing().setComment(address, CommentType.PRE, text)
        finally:
            program.endTransaction(transaction, True)
    run_on_edt(edit)

def human_open(path):
    manager = gui_manager()
    domain_file = AppInfo.getActiveProject().getProjectData().getFile(path)
    post_to_edt(lambda: manager.openProgram(domain_file))  # as a double click in the project window

def human_select(path):
    manager, wanted = gui_manager(), gui_program(path)
    post_to_edt(lambda: manager.setCurrentProgram(wanted))

def human_close(path):
    manager, wanted = gui_manager(), gui_program(path)
    post_to_edt(lambda: manager.closeProgram(wanted, True))  # without the save prompt

def human_dismiss_dialogs():
    def dismiss():
        for window in Window.getWindows():
            if isinstance(window, Dialog) and window.isVisible() and window.isModal():
                window.dispose()
    post_to_edt(dismiss)
"""


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def structured(result: Any) -> dict[str, Any]:
    assert result.structured_content is not None, result
    return result.structured_content


async def call(client: Any, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """A tool's final result: a call that outlives the reply deadline is followed with the ``job`` tool."""
    result = structured(await client.call_tool(tool, arguments or {}))
    deadline = time.monotonic() + 600 * TIME_SCALE
    while result.get("status") == "running":
        assert time.monotonic() < deadline, f"{tool} did not finish: {result}"
        result = structured(await client.call_tool("job", {"job_id": result["job_id"], "wait_seconds": 20}))
    return result


async def wait_until_ready(
    client: Any,
    log: Callable[[], str],
    *,
    accept: Callable[[dict], bool] | None = None,
    seconds: float = READY_SECONDS,
) -> tuple[dict, list[str]]:
    """Wait for a usable listing, keeping one deadline across startup and busy replies."""
    stages: list[str] = []
    listing = None
    with anyio.move_on_after(seconds):
        while True:
            listing = await call(client, "list_programs")
            if listing["status"] == "ok":
                if accept is None or accept(listing):
                    return listing, stages
            elif listing["status"] == "error" and listing["error"]["type"] == "STARTUP_PENDING":
                stages.append(listing["error"]["details"]["stage"])
            else:
                # The gate can open just before the reply deadline, leaving no time to list tabs.
                assert listing["status"] == "busy" and listing["error"]["type"] == "BUSY", f"{listing}\n{log()}"
            await anyio.sleep(0.2)
    raise AssertionError(f"not ready after {seconds:g} s: {listing}\n{log()}")


async def run(client: Any, code: str, program: str = PROGRAM, **options: Any) -> dict[str, Any]:
    """Run ``code`` with ``execute`` and return the whole envelope."""
    return await call(client, "execute", {"code": code, "program": program, **options})


async def value(client: Any, code: str, program: str = PROGRAM, **options: Any) -> Any:
    """Run ``code``, which must succeed, and return its result."""
    envelope = await run(client, code, program, **options)
    assert envelope["status"] == "ok", envelope.get("error")
    return envelope.get("result")


async def until(client: Any, code: str, program: str = PROGRAM, seconds: float = 20.0) -> Any:
    """Poll ``code`` until its result is truthy (the GUI does what the simulated user asked asynchronously)."""
    deadline = time.monotonic() + seconds * TIME_SCALE
    while True:
        result = await value(client, code, program)
        if result or time.monotonic() >= deadline:
            return result
        await anyio.sleep(0.2)


class Workdir:
    """A copy of the prepared project with Ghidra's settings and the registry of its own."""

    def __init__(self, root: Path, prepared: tuple[Path, Path]) -> None:
        project_source, settings_source = prepared
        self.root = root
        self.project = root / "project"
        self.settings = root / "settings"
        self.home = root / "home"
        shutil.copytree(project_source, self.project)
        shutil.copytree(settings_source, self.settings)
        self.home.mkdir()
        self.gpr = self.project / "GUI.gpr"

    def environment(self, home: Path | None = None) -> dict[str, str]:
        """The environment of a runtime or relay of this work directory (``home``: another registry)."""
        home = home or self.home
        home.mkdir(parents=True, exist_ok=True)
        temp = self.root / "temp"
        temp.mkdir(exist_ok=True)
        environment = {
            **os.environ,
            # Ghidra's settings, cache and temporary files are this run's, apart from the user's Ghidra.
            "JAVA_TOOL_OPTIONS": (
                f"-Dapplication.settingsdir={self.settings} -Dapplication.cachedir={self.root / 'ghidra-cache'}"
                f" -Dapplication.tempdir={self.root / 'ghidra-temp'}"
            ),
            # The runtime registers for relays in this run's directory, not the user's.
            "HOME": str(home),
            "USERPROFILE": str(home),
            "XDG_STATE_HOME": str(home / "state"),
            "LOCALAPPDATA": str(home / "localappdata"),
        }
        if os.name == "nt":  # Ghidra's temporary files too
            environment.update(TEMP=str(temp), TMP=str(temp))
        return environment

    def registry(self, home: Path | None = None) -> ProjectRegistry:
        home = home or self.home
        if sys.platform == "darwin":
            base = home / "Library" / "Application Support"
        elif os.name == "nt":
            base = home / "localappdata"
        else:
            base = home / "state"
        return ProjectRegistry(self.gpr, directory=base / "mecha_ghidra" / "gui-runtimes")

    def relay(self, home: Path | None = None, *extra: str) -> StdioServerParameters:
        """How an MCP client starts this project's stdio server."""
        return StdioServerParameters(
            command=sys.executable,
            args=["-m", "mecha_ghidra", "--backend", "gui", "--project-location", str(self.gpr), *extra],
            env=self.environment(home),
            cwd=str(self.root),
        )


def stop_process(pid: int, *, popen: subprocess.Popen | None = None, grace: float = EXIT_SECONDS) -> int | None:
    """End a runtime: Ghidra's own exit first (SIGTERM), then by force.  The project copy is disposable,
    so a save prompt that waits for a user must not hold up the tests.  Returns the exit code if known."""
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if popen is not None:
            if popen.poll() is not None:
                return popen.returncode
        elif not alive(pid):
            return None
        time.sleep(0.1)
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
    if popen is not None:
        popen.wait(30)
        return popen.returncode
    return None


def alive(pid: int) -> bool:
    if os.name == "nt":
        listing = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"], capture_output=True, text=True).stdout
        return str(pid) in listing
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A child that has exited but was not waited for still answers the signal: ask ps for its state.
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(state) and not state.startswith("Z")


class Runtime:
    """One ``--backend gui --transport http`` process."""

    def __init__(self, workdir: Workdir, *extra: str) -> None:
        self.workdir = workdir
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self.log_path = workdir.root / "runtime.log"
        self._log = self.log_path.open("w")
        # Popen must track the interpreter hosting Ghidra, including in a Windows venv.
        python, python_env = _runtime_python()
        command = [
            python, "-m", "mecha_ghidra", "--backend", "gui", "--transport", "http",
            "--port", str(self.port), "--project-location", str(workdir.gpr), *extra,
        ]  # fmt: skip
        self.process = subprocess.Popen(
            command,
            cwd=ROOT,
            env={**(python_env or {}), **workdir.environment()},
            stdout=self._log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 60 * TIME_SCALE
        while True:  # the listener opens before the JVM starts
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                if self.process.poll() is not None or time.monotonic() > deadline:
                    self.stop()
                    raise AssertionError(f"the runtime did not start listening:\n{self.log()}") from None
                time.sleep(0.05)

    def log(self) -> str:
        return self.log_path.read_text(encoding="utf-8", errors="replace")[-8000:]

    def stop(self) -> int | None:
        code = self.process.returncode
        if self.process.poll() is None:
            code = stop_process(self.process.pid, popen=self.process)
        self._log.close()
        return code
