"""GUI backend: the project and the programs of the Ghidra GUI running in this process.

Ownership is the difference from the headless backend:

* the project is the one GhidraRun opened; the backend never creates, saves
  or closes it, and stops working for good once the user closes it;
* programs belong to the running tool's ``ProgramManager``.  ``open_program``
  binds a program that is already open or opens it as a visible tab, the way
  the user would (never hidden: an invisible program with unsaved changes is
  a trap).  Ghidra's own prompts — analyse?, check out?, upgrade? — are left
  to the user;
* each bound program gets a consumer of its own, so a running call keeps the
  program alive when the user closes its tab.  The consumer is released as
  soon as the tab is gone and the call has ended, so the program then really
  closes instead of lingering with the user's discarded changes;
* closing a program here only unbinds it: nothing is saved, the tab stays;
* importing, analysing and version control are the user's, in Ghidra.

``ProgramManager``'s reads used here (``getAllOpenPrograms``, ``isVisible``,
``getCurrentProgram``) are safe from any thread in Ghidra 12.2 (a concurrent
map behind them), so they do not queue behind a busy Swing thread.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Any, Callable, TypeVar

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import (
    GUI_UNSUPPORTED,
    PROGRAM_NOT_FOUND,
    PROGRAM_NOT_OPEN,
    RUNTIME_UNAVAILABLE,
    STARTUP_FAILED,
    ExecutionInterrupted,
    MechaError,
)
from mecha_ghidra.gui import readiness
from mecha_ghidra.gui.edt import modal_dialog_titles, post_to_edt
from mecha_ghidra.gui.launch import GuiLaunch
from mecha_ghidra.gui.write import WriteBoundary, blocked_by, busy_error, refuse_in_section, unsupported
from mecha_ghidra.runtime import jvm
from mecha_ghidra.runtime.backend import Capabilities, OpenSpec, ProgramHandle, TransactionOutcome
from mecha_ghidra.runtime.headless import (
    MAX_PROJECT_FILES,
    PROGRAM_CONTENT_TYPE,
    describe_program,
    open_transaction_info,
    shared_state,
    split_project_location,
    undo_marker,
)
from mecha_ghidra.runtime.paths import file_sha256, project_files_in, resolve_import_path

T = TypeVar("T")
logger = logging.getLogger(__name__)

GUI_CAPABILITIES = Capabilities(import_files=False, analyze=False, save_on_close=False, gui=True)
PROJECT_CLOSED = "PROJECT_CLOSED"
# How long an open waits for the GUI to register a program it was asked to open.
OPEN_REGISTRATION_TIMEOUT_SECONDS = 30.0
# How long an open that registered its program waits for the open to end or for its prompt.
PROMPT_SETTLE_SECONDS = 2.0
# How long a save waits for the program to show no unsaved changes.
SAVE_TIMEOUT_SECONDS = 120.0
# How often bound programs are checked for a tab the user closed.
TAB_WATCH_SECONDS = 1.0
_IMPORT_HINT = (
    "Ask the user to import it in Ghidra (File > Import File) and to let Ghidra analyse it; "
    "then open it by its project path (list_programs shows the project's files)."
)


# --------------------------------------------------------------------------- programs in the GUI's tools


def _manager(tool: Any) -> Any:
    from ghidra.app.services import ProgramManager

    return tool.getService(ProgramManager)


def open_programs(tool: Any) -> list[Any]:
    manager = _manager(tool)
    return [] if manager is None else list(manager.getAllOpenPrograms())


def _same_file(program: Any, domain_file: Any) -> bool:
    """The project's own file, not a past version (a proxy) or another project's file at the same path."""
    try:
        program_file = program.getDomainFile()
    except Exception:
        return False
    return program_file is not None and bool(program_file.equals(domain_file))


def find_open_program(project: Any, domain_file: Any) -> tuple[Any, Any]:
    """The Program for ``domain_file`` that a GUI tool has open, and that tool; ``(None, None)`` if none."""
    for tool in readiness.running_program_tools(project):
        for program in open_programs(tool):
            if _same_file(program, domain_file) and not program.isClosed():
                return program, tool
    return None, None


def tool_showing(project: Any, program: Any) -> Any:
    """The tool that shows ``program`` in a tab, or None once the user closed it everywhere."""
    for tool in readiness.running_program_tools(project):
        manager = _manager(tool)
        if manager is not None and bool(manager.isVisible(program)):
            return tool
    return None


def _open_failure(path: str, why: str) -> MechaError:
    dialogs = modal_dialog_titles()
    return MechaError(
        "PROGRAM_OPEN_FAILED",
        f"the Ghidra GUI did not open {path}{why}" + (f" (dialogs: {', '.join(dialogs)})" if dialogs else ""),
        hint="Ghidra may be waiting for the user at a dialog. Ask them to look at Ghidra, then open the program again.",
        details={"modal_dialogs": dialogs},
    )


def open_in_gui(
    project: Any, domain_file: Any, monitor: Any = None, *, timeout: float = OPEN_REGISTRATION_TIMEOUT_SECONDS
) -> Any:
    """The GUI's Program for ``domain_file``, opening it as a CodeBrowser tab if no tool has it.

    The tab opens with ``OPEN_VISIBLE``, so the user's current tab stays (a
    tool's first program becomes current anyway).  The open is posted to the
    Swing thread and not waited for: opening can ask first (a checkout, an
    upgrade), and an unanalysed program that becomes current shows the
    analysis prompt inside the open call.  The open counts once the
    ProgramManager has registered the program.
    """
    from ghidra.app.services import ProgramManager
    from ghidra.framework.model import DomainFile

    path = str(domain_file.getPathname())
    program, tool = find_open_program(project, domain_file)
    work = readiness.PostedWork()
    if program is not None:
        manager = _manager(tool)
        if bool(manager.isVisible(program)):
            return program
        present = program  # open but hidden (kept by another plugin): give it a tab

        def open_tab() -> None:
            if work.begin():
                try:
                    manager.openProgram(present, ProgramManager.OPEN_VISIBLE)
                finally:
                    work.end()
    else:
        tool = readiness.ensure_code_browser(project)
        manager = _manager(tool)

        def open_tab() -> None:
            if work.begin():
                try:
                    manager.openProgram(domain_file, DomainFile.DEFAULT_VERSION, ProgramManager.OPEN_VISIBLE)
                finally:
                    work.end()

    post_to_edt(open_tab, label=f"opening {path} in the Ghidra GUI")
    deadline = readiness.DialogAwareDeadline(timeout, work=work)
    while not deadline.expired():
        if monitor is not None and monitor.isCancelled():
            work.abandon()
            raise ExecutionInterrupted("cancelled")
        done = work.done  # read before looking, so a registration just before it is not missed
        for candidate in open_programs(tool):
            if _same_file(candidate, domain_file) and bool(manager.isVisible(candidate)):
                if not done:
                    _await_prompt_or_end(work)
                return candidate
        if done:
            break  # the open ended without registering the program (failed, or the user cancelled)
        time.sleep(readiness.POLL_SECONDS)
    if work.done:
        why = " (the open ended without it)"
    elif work.abandon():
        why = f" within {timeout:g} s"  # it had not begun, and now never will
    else:
        why = f" while the GUI stayed busy opening it for {readiness.POSTED_WORK_LIMIT_SECONDS:g} s (it may still open)"
    raise _open_failure(path, why)


def _await_prompt_or_end(work: readiness.PostedWork, seconds: float = PROMPT_SETTLE_SECONDS) -> None:
    """Registered, but the open is still running: a tool's first program becomes current and Ghidra may be
    about to ask whether to analyse it.  Wait a moment for that dialog or the end, so the result can name it."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not work.done and not modal_dialog_titles():
        time.sleep(readiness.POLL_SECONDS)


def save_in_gui(
    project: Any, program: Any, boundary: WriteBoundary, cancel: Any = None, *, timeout: float = SAVE_TIMEOUT_SECONDS
) -> None:
    """Save ``program`` the way File > Save does, and confirm it has no unsaved changes left.

    A save while another transaction is open makes Ghidra offer to force it
    ("Save Program (Busy)"), and forcing rolls that transaction back: so the
    save waits for idle first, and the Swing thread checks again right before
    saving.  A program Ghidra has locked is being saved already, or a save
    prompt of the user's is up: that counts as busy too, and nothing is saved
    behind the prompt.  A program that cannot be saved in place would make
    Ghidra ask for Save As; that is an error here instead of a dialog.
    """
    domain_file = program.getDomainFile()
    if not bool(program.canSave()) or domain_file is None or bool(domain_file.isReadOnly()):
        raise MechaError(
            "SAVE_REFUSED",
            f"{program.getName()} cannot be saved in place (read-only, or a versioned file that is not checked out)",
            hint="The user saves it under another name, or checks it out, in Ghidra.",
        )
    tool = tool_showing(project, program)
    if tool is None:
        raise MechaError(PROGRAM_NOT_OPEN, f"{program.getName()} is no longer open in Ghidra")
    manager = _manager(tool)
    deadline = time.monotonic() + timeout
    seen: list[str] = []
    while True:
        boundary.wait_until_idle(program, cancel=cancel)  # PROGRAM_BUSY, nothing saved
        outcome: dict[str, Any] = {}
        work = readiness.PostedWork()

        def save(outcome: dict[str, Any] = outcome, work: readiness.PostedWork = work) -> None:
            if not work.begin():
                return  # the caller gave up waiting: saving now would contradict its error
            blocker = blocked_by(program)
            if blocker is not None:
                outcome["busy"] = blocker
                return
            try:
                manager.saveProgram(program)  # on the Swing thread this saves before it returns
            finally:
                outcome["done"] = True

        post_to_edt(save, label=f"saving {domain_file.getPathname()}")
        while not outcome and time.monotonic() < deadline:
            seen.extend(title for title in modal_dialog_titles() if title not in seen)
            time.sleep(readiness.POLL_SECONDS)
        if "busy" not in outcome or time.monotonic() >= deadline:
            work.abandon()
            break
    dialogs = f" (dialogs seen: {', '.join(seen)})" if seen else ""
    if "busy" in outcome:
        raise busy_error(program, outcome["busy"], nothing="saved")
    if "done" not in outcome:
        raise MechaError(
            "SAVE_FAILED",
            f"the Ghidra GUI did not finish saving within {timeout:g} s{dialogs}",
            details={"modal_dialogs": modal_dialog_titles()},
        )
    if bool(program.isChanged()):
        raise MechaError(
            "SAVE_FAILED",
            f"Ghidra's save ended with {program.getName()} still changed (cancelled or failed){dialogs}",
            hint="The user can see the reason in Ghidra; the server log has it too.",
            details={"modal_dialogs": modal_dialog_titles()},
        )


@dataclass
class _Binding:
    """One bound program: the handle, who uses it, and whether its tab is gone."""

    handle: ProgramHandle
    session: Any = None
    expired: bool = False  # the tab was seen closed: the binding never comes back
    released: bool = False


class GuiBackend:
    capabilities = GUI_CAPABILITIES

    def __init__(self, settings: Settings):
        self.settings = settings
        if settings.project_location is None:
            raise MechaError(STARTUP_FAILED, "the GUI backend needs --project-location: the project Ghidra opens")
        self.project_dir, self.project_name = split_project_location(
            settings.project_location.expanduser(), settings.project_name
        )
        self.launch = GuiLaunch(settings.ghidra_path, project_dir=self.project_dir, project_name=self.project_name)
        self.stop = threading.Event()
        self.project: Any = None
        self.boundary = WriteBoundary()
        self._local = threading.local()
        self._bindings: dict[int, _Binding] = {}
        self._bindings_lock = threading.Lock()

    # ------------------------------------------------------------------ lifecycle

    def start(self, report: Callable[[str], None] | None = None) -> None:
        """Wait, on the start-up thread, for the GUI the main thread is bringing up."""
        try:
            self.project = readiness.await_gui(
                self.launch, self.stop, report or (lambda stage: logger.info("start-up: %s", stage))
            )
            threading.Thread(target=self._watch_tabs, name="mecha-gui-tabs", daemon=True).start()
        finally:
            if not self.launch.exiting.is_set():
                jvm.detach_current_thread()

    def shutdown(self) -> None:
        """Stop this backend's own threads.  The project and the programs stay with Ghidra."""
        self.stop.set()

    @property
    def gone(self) -> bool:
        """The JVM is exiting or the server stopped: nothing may call into the JVM any more."""
        return self.stop.is_set() or self.launch.exiting.is_set()

    def project_is_open(self) -> bool:
        """Whether the GUI still has this runtime's project open.

        A reopened project does not count: Ghidra makes a new project object,
        and a ``DefaultProject`` equals only itself.
        """
        project = self.project
        active = readiness.active_project()
        return project is not None and active is not None and bool(active.equals(project))

    def _active(self) -> Any:
        if self.project is None:
            raise MechaError(STARTUP_FAILED, "the Ghidra project is not open yet")
        if self.launch.exiting.is_set():
            raise MechaError(RUNTIME_UNAVAILABLE, "Ghidra is exiting")
        if not self.project_is_open():
            raise MechaError(
                PROJECT_CLOSED,
                f"the user closed the project {self.project_name} in Ghidra (or opened another one)",
                hint="This server is bound to that project. The user exits Ghidra and starts the server again.",
            )
        return self.project

    # ------------------------------------------------------------------ threads and monitors

    def attach_thread(self, name: str) -> Any:
        return jvm.attach_current_thread(name)

    def detach_thread(self) -> None:
        if not self.launch.exiting.is_set():
            jvm.detach_current_thread()

    def interrupt_thread(self, token: Any) -> None:
        if token is not None:
            token.interrupt()

    def clear_interrupt(self) -> None:
        jvm.clear_interrupt()

    def new_monitor(self, timeout: float) -> Any:
        monitor = jvm.new_monitor(timeout)
        # Remembered per thread: a write section that runs on the Swing thread for this call is
        # stopped through the call's monitor (see ``_cancel_probe``).
        self._local.monitor = monitor
        return monitor

    def flat_api(self, handle: ProgramHandle, monitor: Any) -> Any:
        from ghidra.program.flatapi import FlatProgramAPI

        return FlatProgramAPI(handle.program, monitor)

    def _cancel_probe(self) -> Callable[[], str | None] | None:
        """Why the calling thread's current call was stopped, asked while it waits or runs a section."""
        monitor = getattr(self._local, "monitor", None)
        if monitor is None:
            return None

        def probe() -> str | None:
            if not monitor.isCancelled():
                return None
            timed_out = getattr(monitor, "didTimeout", None)
            return "timeout" if timed_out is not None and timed_out() else "cancelled"

        return probe

    # ------------------------------------------------------------------ project

    def _tabs(self) -> set[str]:
        paths: set[str] = set()
        for tool in readiness.running_program_tools(self._active()):
            for program in open_programs(tool):
                domain_file = program.getDomainFile()
                if domain_file is not None:
                    paths.add(str(domain_file.getPathname()))
        return paths

    def project_files(self) -> list[dict[str, Any]]:
        tabs = self._tabs()
        files = []
        for domain_file in islice(project_files_in(self._active().getProjectData().getRootFolder()), MAX_PROJECT_FILES):
            path = str(domain_file.getPathname())
            entry: dict[str, Any] = {"path": path, "type": str(domain_file.getContentType())}
            if path in tabs:
                entry["open_in_ghidra"] = True
            shared = shared_state(domain_file)
            if shared is not None:
                entry["shared"] = shared
            files.append(entry)
        return files

    def locate(self, spec: OpenSpec) -> str:
        """The project path ``spec`` names.  Unlike the headless backend this never returns None: a
        file that is not in the project is refused, because the GUI backend does not import."""
        path = spec.path.strip()
        data = self._active().getProjectData()
        local = Path(path).expanduser()
        project_name = path.replace("\\", "/")
        if path.startswith("/") or ("/" in project_name and not local.exists()):
            existing = data.getFile("/" + project_name.lstrip("/"))
            if existing is not None:
                return str(existing.getPathname())
        candidates = project_files_in(data.getRootFolder())
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        if local.is_file():
            # A file on disk: the project may hold it already (the same bytes), under any name.
            try:
                digest = file_sha256(resolve_import_path(path, self.settings.import_roots))
            except MechaError:
                digest = None
            programs = [item for item in candidates if str(item.getContentType()) == PROGRAM_CONTENT_TYPE]
            same = [item for item in programs if str(item.getMetadata().get("Executable SHA256")) == digest]
            if same:
                return str(next((item for item in same if str(item.getName()) == name), same[0]).getPathname())
            raise unsupported(
                f"{path} is a file on disk that is not in the Ghidra project; the GUI backend does not import files",
                _IMPORT_HINT,
            )
        named = [item for item in candidates if str(item.getName()) == path] if path == name else []
        if len(named) == 1:
            return str(named[0].getPathname())
        if named:
            raise MechaError(
                PROGRAM_NOT_FOUND,
                f"{len(named)} project files are named {name!r}",
                hint="Pass the full project path: " + ", ".join(str(item.getPathname()) for item in named) + ".",
            )
        raise MechaError(
            PROGRAM_NOT_FOUND,
            f"{path!r} is not a program of the Ghidra project {self.project_name}",
            hint="list_programs shows the project's files. A new binary is imported by the user in Ghidra "
            "(File > Import File).",
        )

    def open_program(self, spec: OpenSpec, monitor: Any, phase: Callable[[str], None]) -> ProgramHandle:
        from java.lang import Object

        project = self._active()
        key = self.locate(spec)
        domain_file = project.getProjectData().getFile(key)
        if domain_file is None:
            raise MechaError(PROGRAM_NOT_FOUND, f"{key} is no longer in the project")
        if str(domain_file.getContentType()) != PROGRAM_CONTENT_TYPE:
            raise MechaError(PROGRAM_NOT_FOUND, f"{key} is a {domain_file.getContentType()}, not a program")
        phase("opening in Ghidra")
        program = open_in_gui(project, domain_file, monitor)
        # The tab first, then the consumer: checked the other way round, a tab closed in between
        # would leave a consumer on a program nobody shows.
        consumer = Object()
        if tool_showing(project, program) is None or not bool(program.addConsumer(consumer)):
            raise MechaError(
                PROGRAM_NOT_OPEN,
                f"{key} was closed in Ghidra while it was being opened",
                hint="Call open_program again.",
            )
        notes: dict[str, Any] = {}
        dialogs = modal_dialog_titles()
        if dialogs:
            notes["gui_dialogs"] = dialogs
            notes["gui_note"] = "Ghidra shows a dialog that waits for the user (the titles are in gui_dialogs)."
        handle = ProgramHandle(
            key=key,
            name=str(domain_file.getName()),
            program=program,
            consumer=consumer,
            domain_file=domain_file,
            imported=False,
            notes=notes,
        )
        with self._bindings_lock:
            self._bindings[id(handle)] = _Binding(handle)
        return handle

    # ------------------------------------------------------------------ bound programs

    def _binding(self, handle: ProgramHandle) -> _Binding | None:
        with self._bindings_lock:
            return self._bindings.get(id(handle))

    def is_open(self, handle: ProgramHandle) -> bool:
        binding = self._binding(handle)
        if binding is None or binding.expired or self.gone:
            return False
        try:
            shown = (
                not handle.program.isClosed()
                and self.project_is_open()
                and tool_showing(self.project, handle.program) is not None
            )
        except Exception:
            shown = False
        if not shown:
            binding.expired = True
        return shown

    def _release(self, binding: _Binding) -> None:
        with self._bindings_lock:
            if binding.released:
                return
            binding.released = binding.expired = True
            self._bindings.pop(id(binding.handle), None)
        try:
            binding.handle.program.release(binding.handle.consumer)
        except Exception:
            logger.debug("releasing %s failed", binding.handle.key, exc_info=True)

    def _watch_tabs(self) -> None:
        """Release the consumer of a program whose tab the user closed, once no call uses it.

        Held any longer, the program would stay open behind the user's back,
        with the changes they chose not to save, and Ghidra would offer it for
        saving again at exit.
        """
        jvm.attach_current_thread("mecha-gui-tabs")
        while not self.stop.wait(TAB_WATCH_SECONDS):
            if self.launch.exiting.is_set():
                return
            with self._bindings_lock:
                bindings = list(self._bindings.values())
            for binding in bindings:
                try:
                    if not binding.expired:
                        self.is_open(binding.handle)
                    session = binding.session
                    if binding.expired and (session is None or session.busy_with() is None):
                        self._release(binding)
                except Exception:  # the JVM is going down
                    logger.debug("tab watch failed", exc_info=True)

    def analyze(self, handle: ProgramHandle, monitor: Any, *, force: bool = False) -> None:
        raise unsupported(
            "auto-analysis is not started from the AI side in the GUI backend",
            "Ask the user to run Analysis > Auto Analyze in Ghidra; its results appear here at once.",
        )

    def save(self, handle: ProgramHandle, monitor: Any) -> None:
        from mecha_ghidra.gui import edt

        if edt.is_edt():
            raise refuse_in_section("db.save()")
        if not handle.program.isChanged():
            return
        save_in_gui(self._active(), handle.program, self.boundary, self._cancel_probe())

    def close(self, handle: ProgramHandle, *, save: bool) -> None:
        """Unbind ``handle``.  ``save`` is ignored: the program and its changes stay with the user."""
        binding = self._binding(handle)
        if binding is not None and not self.launch.exiting.is_set():
            self._release(binding)

    def unsaved(self, handle: ProgramHandle) -> bool:
        return bool(handle.program.isChanged())

    def describe(self, handle: ProgramHandle) -> dict[str, Any]:
        return describe_program(handle)

    def status(self) -> dict[str, Any]:
        status: dict[str, Any] = {"backend": "gui", "project": str(self.project_dir / self.project_name)}
        if self.settings.read_only:
            status["read_only"] = True
        status["gui"] = self._gui_status()
        return status

    def _gui_status(self) -> dict[str, Any]:
        if self.project is None or self.gone:
            return {"ready": False}
        if not self.project_is_open():
            return {"ready": False, "project_closed": True}
        tools = []
        for tool in readiness.running_program_tools(self.project):
            manager = _manager(tool)
            current = manager.getCurrentProgram()
            files = [program.getDomainFile() for program in open_programs(tool) if manager.isVisible(program)]
            tools.append(
                {
                    "tool": str(tool.getName()),
                    "current_program": None if current is None else str(current.getDomainFile().getPathname()),
                    "tabs": [str(item.getPathname()) for item in files if item is not None],
                }
            )
        return {"ready": True, "tools": tools, "modal_dialogs": modal_dialog_titles()}

    def extras(self, session: Any) -> dict[str, Any]:
        from mecha_ghidra.api.gui import Gui

        binding = self._binding(session.handle)
        if binding is not None:
            binding.session = session
        return {"gui": Gui(session)}

    # ------------------------------------------------------------------ what db.gui uses

    def gui_context(self, session: Any) -> dict[str, Any]:
        from mecha_ghidra.gui import context

        return context.gui_context(self._active(), session.program)

    def gui_show(self, session: Any, address: Any) -> dict[str, Any]:
        from mecha_ghidra.gui import context, edt

        if edt.is_edt():
            raise refuse_in_section("db.gui.show()")
        return context.show_program(self._active(), session.program, address)

    # ------------------------------------------------------------------ writes

    def transact(self, handle: ProgramHandle, description: str, fn: Callable[[], T]) -> tuple[T, TransactionOutcome]:
        return self.boundary.transact(handle.program, description, fn, cancel=self._cancel_probe())

    def open_transaction(self, handle: ProgramHandle) -> dict[str, Any] | None:
        """What is open right now.  It may be the user's or Ghidra's, not a leak of ours: the session
        reports only one that appeared during a call, and never refuses a write for it."""
        return open_transaction_info(handle.program)

    def rollback_open_transaction(self, handle: ProgramHandle) -> list[str]:
        raise MechaError(
            GUI_UNSUPPORTED,
            "in the GUI backend an open transaction may belong to the user or to Ghidra itself",
            hint="End your own with program.endTransaction(id, False); otherwise wait for it to finish.",
        )

    def undo(self, handle: ProgramHandle, steps: int) -> list[str]:
        return self.boundary.undo(handle.program, steps, cancel=self._cancel_probe())

    def undo_marker(self, handle: ProgramHandle) -> Any:
        return undo_marker(handle.program)


__all__ = [
    "GUI_CAPABILITIES",
    "PROJECT_CLOSED",
    "GuiBackend",
    "find_open_program",
    "open_in_gui",
    "open_programs",
    "save_in_gui",
    "tool_showing",
]
