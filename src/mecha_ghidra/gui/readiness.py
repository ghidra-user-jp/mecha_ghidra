"""The start-up thread's waits while the Ghidra GUI comes up, and the waits for work posted to it.

Each wait is for one thing (the JVM, the checks, the FrontEnd, the requested
project, its workspace, a CodeBrowser).  The stage text a caller sees while
the server is still starting names that thing and the modal dialogs Ghidra
shows, such as the user agreement, so the caller can tell the user what is
waiting for them.  None of the waits has a time limit while a human may be
answering a dialog: the server is serving already, and calls get
``STARTUP_PENDING`` with the stage in the meantime.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from mecha_ghidra.errors import STARTUP_FAILED, MechaError
from mecha_ghidra.gui.edt import modal_dialog_titles, post_to_edt, run_on_edt
from mecha_ghidra.gui.launch import GuiLaunch

logger = logging.getLogger(__name__)

POLL_SECONDS = 0.05
_STARTUP_POLL_SECONDS = 0.1
# The JVM start and Ghidra's class search take seconds; a JVM that is not up after this long did not start.
JVM_START_TIMEOUT_SECONDS = 300.0
# How long the FrontEnd may be up with no project, no dialog and no progress before the GUI is taken
# to have failed to open the project.
PROJECT_OPEN_GRACE_SECONDS = 60.0
# How long the EDT may take to finish opening the project (restoring its tools), or to start a tool.
OPEN_STEP_TIMEOUT_SECONDS = 300.0
# How long GhidraRun may show neither its FrontEnd nor a dialog, once its own start-up thread has
# ended, before it is taken to have failed.
FRONT_END_GRACE_SECONDS = 180.0
# How long GhidraRun's start-up thread may run with no dialog up before it is taken to have hung.  A
# dialog it shows, such as the user agreement, waits for a human and does not count.
STARTUP_THREAD_LIMIT_SECONDS = 600.0
_STARTUP_THREAD_LOOK_SECONDS = 1.0
# How long a wait goes on, dialogs aside, while the work it posted keeps the EDT busy: a slow machine
# takes the EDT for tens of seconds to open a program or a tool, and posted work cannot be taken back.
POSTED_WORK_LIMIT_SECONDS = 300.0
TOOL_LAUNCH_TIMEOUT_SECONDS = 30.0


class PostedWork:
    """Work posted to the EDT that its caller waits for: begun, ended, or given up before it began.

    Once the work runs it cannot be taken back, so a caller that stops waiting
    gives it up only if it has not begun (``abandon``); it then does nothing
    when its turn comes, and no program or tool opens after the caller's error.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()  # held for a flag update only, never across a wait
        self._abandoned = False
        self.started = False
        self.done = False

    def begin(self) -> bool:
        """The work's first step, on the EDT: False if the caller gave it up (do nothing then)."""
        with self._lock:
            if self._abandoned:
                return False
            self.started = True
            return True

    def end(self) -> None:
        self.done = True

    def abandon(self) -> bool:
        """Give up the work if it has not begun; False if it runs or ran."""
        with self._lock:
            if not self.started:
                self._abandoned = True
            return self._abandoned

    @property
    def running(self) -> bool:
        return self.started and not self.done


class DialogAwareDeadline:
    """A deadline that stops counting while a human answers a modal dialog, or while the caller's work runs.

    Opening a program or a tool can ask first (a checkout, crash recovery, an
    upgrade, new plugins); the wait resumes counting once no dialog is up.
    While ``work`` keeps the EDT busy with no dialog up, the wait goes on for
    up to POSTED_WORK_LIMIT_SECONDS instead: ending it then would leave the
    work to finish unobserved.
    """

    def __init__(self, seconds: float, *, work: PostedWork | None = None) -> None:
        self._left = float(seconds)
        self._busy_left = POSTED_WORK_LIMIT_SECONDS
        self._last = time.monotonic()
        self._work = work

    def expired(self) -> bool:
        now = time.monotonic()
        elapsed, self._last = now - self._last, now
        if not modal_dialog_titles():
            if self._work is not None and self._work.running:
                self._busy_left -= elapsed
            else:
                self._left -= elapsed
        return self._left <= 0 or self._busy_left <= 0


class Stages:
    """The stage text of the start-up gate: what is pending, and which dialogs wait for the user."""

    def __init__(self, report: Callable[[str], None], launch: GuiLaunch) -> None:
        self._report = report
        self._launch = launch
        self._base = ""
        self._shown: str | None = None

    def enter(self, name: str) -> None:
        self._base = name
        self.refresh()

    def refresh(self) -> list[str]:
        """Report the stage again if the dialogs changed; the dialogs count as progress to the waits."""
        dialogs = modal_dialog_titles() if self._launch.jvm_ready.is_set() else []
        text = self._base
        if dialogs:
            text += "; Ghidra shows a dialog: " + ", ".join(repr(title) for title in dialogs)
        if text != self._shown:
            self._shown = text
            self._report(text)
        return dialogs


def _failed(message: str, **details: Any) -> MechaError:
    return MechaError(STARTUP_FAILED, message, details=details)


def _check_stop(stop: threading.Event) -> None:
    if stop.is_set():
        raise _failed("the server is shutting down")


# --------------------------------------------------------------------------- tools


def running_program_tools(project: Any) -> list[Any]:
    """The running tools that manage programs (CodeBrowser-like), CodeBrowsers first."""
    from ghidra.app.services import ProgramManager

    tools = [tool for tool in project.getToolManager().getRunningTools() if tool.getService(ProgramManager) is not None]
    # The tool's kind, not its instance name ("CodeBrowser(2)" for a second one).
    tools.sort(key=lambda tool: 0 if str(tool.getToolName()) == "CodeBrowser" else 1)
    return tools


def ensure_code_browser(
    project: Any, *, timeout: float = TOOL_LAUNCH_TIMEOUT_SECONDS, failure_code: str = "PROGRAM_OPEN_FAILED"
) -> Any:
    """The first running CodeBrowser-like tool, launching the default one if none runs.

    The launch is posted, not waited for: a new tool can show a modal dialog
    while it comes up ("New Plugins Found!", "Error Restoring Plugins").  The
    tool counts once the project lists it as running; a dialog it shows then
    waits for the human, not for us.
    """
    tools = running_program_tools(project)
    if tools:
        return tools[0]
    from java.util import List as JList

    launched: dict[str, Any] = {}
    work = PostedWork()

    def launch() -> None:
        if not work.begin():
            return
        try:
            launched["tool"] = project.getToolServices().launchTool("CodeBrowser", JList.of())
        finally:
            launched.setdefault("tool", None)
            work.end()

    post_to_edt(launch, label="starting a CodeBrowser in the Ghidra GUI")
    deadline = DialogAwareDeadline(timeout, work=work)
    while not deadline.expired():
        tools = running_program_tools(project)
        if tools:
            return tools[0]
        if work.done and launched.get("tool") is None:
            break  # the launch ended without a tool
        time.sleep(POLL_SECONDS)
    work.abandon()  # a launch that has not begun never will
    dialogs = modal_dialog_titles()
    raise MechaError(
        failure_code,
        "the Ghidra GUI did not start a CodeBrowser" + (f" (dialogs: {', '.join(dialogs)})" if dialogs else ""),
        hint="Ask the user to open a CodeBrowser in Ghidra (Tools > Run Tool > CodeBrowser), then retry.",
        details={"modal_dialogs": dialogs},
    )


# --------------------------------------------------------------------------- the project


def active_project() -> Any:
    """The project the Ghidra GUI has open, or None."""
    from ghidra.framework.main import AppInfo

    return AppInfo.getActiveProject()


def native_project_location(location: str, *, windows: bool = os.name == "nt") -> str:
    """``ProjectLocator.getLocation()`` as a path of this OS.

    Ghidra always writes the location with ``/``, and a Windows drive path as
    ``/C:/a/b``; pathlib would read that leading slash as the current drive's root.
    """
    if windows and len(location) >= 3 and location[0] == "/" and location[1].isalpha() and location[2] == ":":
        return location[1:]
    return location


def is_same_project(java_project: Any, project_dir: Path, project_name: str) -> bool:
    locator = java_project.getProjectLocator()
    location = Path(native_project_location(str(locator.getLocation()))).expanduser().resolve()
    return str(locator.getName()) == project_name and location == project_dir.expanduser().resolve()


# --------------------------------------------------------------------------- start-up waits


def wait_for_jvm(launch: GuiLaunch, stop: threading.Event) -> None:
    """The main thread started the JVM and PyGhidra's class loader is in place."""
    deadline = time.monotonic() + JVM_START_TIMEOUT_SECONDS
    while not launch.jvm_ready.wait(_STARTUP_POLL_SECONDS):
        if launch.finished.is_set():
            break
        _check_stop(stop)
        if time.monotonic() > deadline:
            raise _failed(f"the JVM did not start within {JVM_START_TIMEOUT_SECONDS:g} s")
    failure = launch.failure
    if failure is not None and failure.stage == "gui":
        raise failure.error()
    if not launch.jvm_ready.is_set():
        raise _failed("the Ghidra GUI launcher ended before the JVM started")


def wait_for_checks(launch: GuiLaunch, stop: threading.Event) -> None:
    """The main thread's display and project-lock checks passed."""
    while not launch.checks_passed.wait(_STARTUP_POLL_SECONDS):
        failure = launch.failure  # the launcher's own outcome first: it may end the server right after failing
        if failure is not None:
            raise failure.error()
        if launch.finished.is_set():
            raise _failed("the Ghidra GUI launcher ended before GhidraRun")
        _check_stop(stop)


class _GhidraStartupThread:
    """GhidraRun's own "Ghidra" thread, which initializes the application before it posts the FrontEnd.

    ``GhidraRun.launch`` starts it in a ``GhidraThreadGroup``; while it runs,
    Ghidra is still starting (the class search alone takes seconds, minutes on
    a slow machine), so the FrontEnd wait counts it as progress.
    """

    def __init__(self) -> None:
        self._thread: Any = None
        self._looked = 0.0

    def running(self) -> bool:
        if self._thread is None and time.monotonic() - self._looked >= _STARTUP_THREAD_LOOK_SECONDS:
            self._looked = time.monotonic()
            self._thread = _find_ghidra_startup_thread()
        return self._thread is not None and bool(self._thread.isAlive())

    def stack(self, frames: int = 25) -> str:
        """Where the thread is now, for the log of a start-up taken to have hung."""
        try:
            return "\n".join(f"    at {element}" for element in list(self._thread.getStackTrace())[:frames])
        except Exception:  # gone, or never found
            return "    (not available)"


def _find_ghidra_startup_thread() -> Any:
    from java.lang import Thread

    for thread in Thread.getAllStackTraces().keySet():
        group = thread.getThreadGroup()
        if str(thread.getName()) == "Ghidra" and group is not None and "GhidraThreadGroup" in str(group.getClass()):
            return thread
    return None


def wait_for_front_end(launch: GuiLaunch, stop: threading.Event, stages: Stages) -> Any:
    """Ghidra's FrontEnd (the project window) exists; dialogs before it, such as the user agreement, may wait.

    GhidraRun runs on a Java thread whose failure never reaches the launcher,
    so a long stretch with neither the FrontEnd, a dialog, nor GhidraRun's
    start-up thread at work is a failure too.  So is a start-up thread that
    runs on with no dialog up for STARTUP_THREAD_LIMIT_SECONDS: it has hung,
    and calls get STARTUP_FAILED instead of retrying a start-up that never ends.
    """
    from ghidra.framework.main import AppInfo

    startup_thread = _GhidraStartupThread()
    quiet_since = last = time.monotonic()
    thread_busy = 0.0  # how long the start-up thread has run with no dialog up
    while True:
        _check_stop(stop)
        failure = launch.failure
        if failure is not None:
            raise failure.error()
        if launch.finished.is_set():
            raise _failed("the Ghidra GUI launcher ended before the project window appeared")
        try:
            front_end = AppInfo.getFrontEndTool()
        except Exception:  # AppInfo asserts there is one
            front_end = None
        if front_end is not None:
            return front_end
        now = time.monotonic()
        elapsed, last = now - last, now
        if stages.refresh():
            quiet_since = now
        elif startup_thread.running():
            quiet_since = now
            thread_busy += elapsed
            if thread_busy > STARTUP_THREAD_LIMIT_SECONDS:
                logger.error(
                    "GhidraRun's start-up thread ran for %g s with no project window and no dialog; it waits at:\n%s",
                    STARTUP_THREAD_LIMIT_SECONDS,
                    startup_thread.stack(),
                )
                raise _failed(
                    f"GhidraRun's start-up thread ran for {STARTUP_THREAD_LIMIT_SECONDS:g} s without showing "
                    "the project window; the server log shows where it waits"
                )
        elif now - quiet_since > FRONT_END_GRACE_SECONDS:
            raise _failed(
                f"the Ghidra GUI showed no project window within {FRONT_END_GRACE_SECONDS:g} s after its "
                "start-up thread ended; the server log has GhidraRun's error"
            )
        time.sleep(_STARTUP_POLL_SECONDS)


def wait_for_project(launch: GuiLaunch, stop: threading.Event, stages: Stages) -> Any:
    """The GUI's active project is the requested one, and its restore has finished."""
    name = launch.project_name
    quiet_since = time.monotonic()
    while True:
        _check_stop(stop)
        project = active_project()
        if project is not None:
            if not is_same_project(project, launch.project_dir, name):
                raise _failed(
                    f"the Ghidra GUI opened the project {project.getProjectLocator().getName()} instead of {name}"
                )
            # GhidraRun opens the project on the EDT and restores the tools that were running at the
            # last exit in the same step; the project can be seen before that step ends.  Waiting
            # for the EDT once more lets the restore finish, so no second CodeBrowser is started.
            run_on_edt(lambda: None, start_timeout=OPEN_STEP_TIMEOUT_SECONDS)
            stages.enter(f"waiting for Ghidra to restore the workspace of the project {name}")
            _wait_for_workspace(stop, stages, project)
            return project
        if stages.refresh():
            quiet_since = time.monotonic()
        elif time.monotonic() - quiet_since > PROJECT_OPEN_GRACE_SECONDS:
            raise _failed(f"the Ghidra GUI did not open the project {name} within {PROJECT_OPEN_GRACE_SECONDS:g} s")
        time.sleep(_STARTUP_POLL_SECONDS)


def _wait_for_workspace(stop: threading.Event, stages: Stages, project: Any) -> None:
    """The project's restore has set its active workspace, which launching a tool needs.

    The round trip through the EDT is not enough when opening takes long:
    Ghidra's "Opening Project" dialog then runs a modal event loop, which
    serves the round trip before the restore ends.  The restore sets the
    active workspace last, after the tools it brings back
    (``ToolManagerImpl.restoreFromXml``).
    """
    # The restore can ask first (crash recovery, an upgrade, the analysis prompt): no limit while it does.
    deadline = DialogAwareDeadline(OPEN_STEP_TIMEOUT_SECONDS)
    while True:
        tool_manager = project.getToolManager()
        if tool_manager is None or tool_manager.getActiveWorkspace() is not None:
            return
        _check_stop(stop)
        if deadline.expired():
            raise _failed(
                f"the Ghidra GUI did not finish opening the project {project.getName()} "
                f"within {OPEN_STEP_TIMEOUT_SECONDS:g} s"
            )
        stages.refresh()
        time.sleep(_STARTUP_POLL_SECONDS)


def await_gui(launch: GuiLaunch, stop: threading.Event, report: Callable[[str], None]) -> Any:
    """Wait on the start-up thread until the GUI is usable; returns the Java project it opened."""
    from mecha_ghidra.runtime import jvm

    stages = Stages(report, launch)
    stages.enter("starting the JVM for the Ghidra GUI")
    wait_for_jvm(launch, stop)
    jvm.attach_current_thread("mecha-startup")
    stages.enter("checking the display and the project lock")
    wait_for_checks(launch, stop)
    # stdout is not the MCP wire in the runtime (it serves HTTP), so Java's System.out stays as it is.
    jvm.prepare_jvm(redirect_stdout=False)
    stages.enter("waiting for Ghidra's project window (front end)")
    wait_for_front_end(launch, stop, stages)
    stages.enter(f"waiting for Ghidra to open the project {launch.project_name}")
    project = wait_for_project(launch, stop, stages)
    stages.enter("waiting for a CodeBrowser")
    _check_stop(stop)
    tool = ensure_code_browser(project, timeout=OPEN_STEP_TIMEOUT_SECONDS, failure_code=STARTUP_FAILED)
    logger.info("Ghidra GUI ready: project %s, tool %s", project.getName(), tool.getName())
    return project


__all__ = [
    "POLL_SECONDS",
    "DialogAwareDeadline",
    "PostedWork",
    "Stages",
    "active_project",
    "await_gui",
    "ensure_code_browser",
    "is_same_project",
    "native_project_location",
    "running_program_tools",
    "wait_for_checks",
    "wait_for_front_end",
    "wait_for_jvm",
    "wait_for_project",
]
