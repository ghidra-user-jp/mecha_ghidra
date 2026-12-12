"""GUI backend: the project and the programs of the Ghidra GUI running in this process.

Ownership is the difference from the headless backend:

* the project is the one GhidraRun opened; the backend never creates, saves
  or closes it, and stops working for good once the user closes it;
* programs belong to the running tool's ``ProgramManager``.  ``open_program``
  binds a program that is already open or opens it as a visible tab, the way
  the user would (never hidden: an invisible program with unsaved changes is
  a trap).  Ghidra's own prompts — analyse?, check out?, upgrade? — are left
  to the user;
* each binding owns a consumer only while the program has a tab. The last
  tab's close event releases it synchronously, so reopening a discarded file
  cannot recover the old in-memory edits, even within the same Swing event;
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
from mecha_ghidra.gui.edt import is_edt_busy, modal_dialog_titles, post_to_edt, run_on_edt
from mecha_ghidra.gui.launch import GuiLaunch
from mecha_ghidra.gui.write import (
    WriteBoundary,
    busy_error,
    check_cancelled,
    refuse_in_section,
    unsupported,
)
from mecha_ghidra.runtime import jvm
from mecha_ghidra.runtime.backend import (
    CancelProbe,
    Capabilities,
    LocatedProgram,
    OpenSpec,
    OpenTarget,
    ProgramHandle,
    TransactionOutcome,
    cancel_probe,
    monitor_check,
)
from mecha_ghidra.runtime.backend import (
    file_id as _file_id,
)
from mecha_ghidra.runtime.headless import (
    MAX_IMPORT_MATCHES,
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
# How long a save can wait to start on Swing.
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


def _same_file(program: Any, domain_file: Any, file_id: str | None = None) -> bool:
    """GhidraFile.equals checks only the project and path. Check a captured file ID too."""
    try:
        program_file = program.getDomainFile()
        return (
            program_file is not None
            and bool(program_file.equals(domain_file))
            and (file_id is None or _file_id(program_file) == file_id)
        )
    except Exception:
        return False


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


def _open_file_tab(manager: Any, domain_file: Any, version: int, state: int, monitor: Any, file_id: str | None) -> None:
    """Open by project path on Swing, allowing a pending Save As notification to settle."""

    def still_requested() -> bool:
        return (file_id is None or _file_id(domain_file) == file_id) and (monitor is None or not monitor.isCancelled())

    existing = list(manager.getAllOpenPrograms())
    if not still_requested():
        return
    opened = manager.openProgram(domain_file, version, state)
    if opened is None or _same_file(opened, domain_file, file_id) or opened not in existing:
        return
    # MultiProgramManager updates its locator on FILE_CHANGED, after the Program
    # itself has switched files. Only retry a stale lookup of an existing tab.
    # A dismissed open dialog returns None and must never be presented again.
    if still_requested():
        opened.flushEvents()
        if still_requested():
            manager.openProgram(domain_file, version, state)


def open_in_gui(
    project: Any,
    domain_file: Any,
    monitor: Any = None,
    *,
    file_id: str | None = None,
    timeout: float = OPEN_REGISTRATION_TIMEOUT_SECONDS,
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

    check = monitor_check(monitor)
    path = str(domain_file.getPathname())
    if file_id is None:
        file_id = _file_id(domain_file)
    program, tool = find_open_program(project, domain_file)
    check()
    if program is None:
        tool = readiness.ensure_code_browser(project)
    manager = _manager(tool)
    if program is not None and bool(manager.isVisible(program)):
        return program
    work = readiness.PostedWork()

    def open_tab() -> None:
        if not work.begin():
            return
        try:
            if program is None:
                _open_file_tab(
                    manager, domain_file, DomainFile.DEFAULT_VERSION, ProgramManager.OPEN_VISIBLE, monitor, file_id
                )
            elif (
                not program.isClosed()
                and _same_file(program, domain_file, file_id)
                and (monitor is None or not monitor.isCancelled())
            ):
                # Another plugin can keep a hidden Program alive across Save As.
                # Revalidate it on Swing before giving it a visible tab.
                manager.openProgram(program, ProgramManager.OPEN_VISIBLE)
        finally:
            work.end()

    check()
    post_to_edt(open_tab, label=f"opening {path} in the Ghidra GUI")
    deadline = readiness.DialogAwareDeadline(timeout, work=work)
    while not deadline.expired():
        try:
            check()
        except ExecutionInterrupted:
            work.abandon()
            raise
        done = work.done  # read before looking, so a registration just before it is not missed
        for candidate in open_programs(tool):
            if _same_file(candidate, domain_file, file_id) and bool(manager.isVisible(candidate)):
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


def _require_savable(program: Any) -> None:
    domain_file = program.getDomainFile()
    if not bool(program.canSave()) or domain_file is None or bool(domain_file.isReadOnly()):
        raise MechaError(
            "SAVE_REFUSED",
            f"{program.getName()} cannot be saved in place (read-only, or a versioned file that is not checked out)",
            hint="The user saves it under another name, or checks it out, in Ghidra.",
        )


def save_in_gui(
    project: Any,
    program: Any,
    boundary: WriteBoundary,
    cancel: CancelProbe | None = None,
    *,
    timeout: float = SAVE_TIMEOUT_SECONDS,
    require_tool: Callable[[], Any] | None = None,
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
    _require_savable(program)
    domain_file = program.getDomainFile()
    file_id = _file_id(domain_file)
    path = domain_file.getPathname()
    deadline = time.monotonic() + timeout
    seen: list[str] = []
    while True:
        boundary.wait_until_idle(program, cancel=cancel)  # PROGRAM_BUSY, nothing saved
        outcome: dict[str, Any] = {}
        work = readiness.PostedWork()

        def save(outcome: dict[str, Any] = outcome, work: readiness.PostedWork = work) -> None:
            if not work.begin():
                return  # the caller gave up waiting: saving now would contradict its error
            try:
                # A consumer keeps even a discarded Program alive. Only a tool still showing
                # the original file may save it after the user has answered a close prompt.
                if require_tool is not None:
                    require_tool()
                check_cancelled(cancel)
                if time.monotonic() >= deadline:
                    return
                with boundary.save_lock(program) as blocker:
                    if blocker is not None:
                        outcome["busy"] = blocker
                        return
                    tool = require_tool() if require_tool is not None else tool_showing(project, program)
                    if tool is None or not _same_file(program, domain_file, file_id):
                        raise MechaError(PROGRAM_NOT_OPEN, f"{path} is no longer open in Ghidra")
                    manager = _manager(tool)
                    _require_savable(program)
                    check_cancelled(cancel)
                    if time.monotonic() >= deadline:
                        return
                    manager.saveProgram(program)  # on Swing this saves before it returns
                    # Confirm before the next edit can dirty the file again.
                    outcome["saved"] = not program.isChanged()
            except BaseException as exc:
                outcome["error"] = exc
            finally:
                work.end()

        post_to_edt(save, label=f"saving {path}")
        while not work.done:
            reason = cancel() if cancel is not None else None
            if reason is not None and work.abandon():
                raise ExecutionInterrupted(reason)
            # The deadline bounds admission. Once Swing is saving, keep the session
            # reserved until the outcome is known, even if the client stopped waiting.
            if time.monotonic() >= deadline and work.abandon():
                break
            seen.extend(title for title in modal_dialog_titles() if title not in seen)
            time.sleep(readiness.POLL_SECONDS)
        if "error" in outcome:
            raise outcome["error"]
        if "busy" not in outcome or time.monotonic() >= deadline:
            break
    dialogs = f" (dialogs seen: {', '.join(seen)})" if seen else ""
    if "busy" in outcome:
        raise busy_error(program, outcome["busy"], nothing="saved")
    if "saved" not in outcome:
        raise MechaError(
            "SAVE_FAILED",
            f"the Ghidra GUI did not start saving within {timeout:g} s{dialogs}",
            details={"modal_dialogs": modal_dialog_titles()},
        )
    if not outcome["saved"]:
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
    file_id: str | None
    file_listener: Any = None
    session: Any = None
    expired: bool = False  # the tab was seen closed: the binding never comes back
    released: bool = False


def _stale_target(handle: ProgramHandle) -> MechaError:
    return MechaError(
        PROGRAM_NOT_OPEN,
        f"{handle.key} is no longer open in Ghidra (the tab was closed or saved as another file)",
        hint="Call open_program with the path of the file you want.",
    )


def _file_listener(changed: Callable[[Any], None]) -> Any:
    import jpype
    from ghidra.framework.data import DomainObjectFileListener

    return jpype.JProxy(DomainObjectFileListener, dict={"domainFileChanged": changed})


class _TabEvents:
    """Observe tab removal on Swing, including in tools launched after startup."""

    def __init__(self, project: Any, closed: Callable[[Any, Any], None]):
        import jpype
        from ghidra.app.events import ProgramClosedPluginEvent, ProgramVisibilityChangePluginEvent
        from ghidra.framework.model import WorkspaceChangeListener
        from ghidra.framework.plugintool.util import PluginEventListener

        self.manager = project.getToolManager()
        self.listeners: dict[Any, Any] = {}
        self.events = (ProgramClosedPluginEvent, ProgramVisibilityChangePluginEvent)

        def add(_workspace: Any, tool: Any) -> None:
            if tool in self.listeners:
                return

            def event_sent(event: Any) -> None:
                try:
                    if isinstance(event, ProgramVisibilityChangePluginEvent) and event.isProgramVisible():
                        return
                    program = event.getProgram()
                    if program is not None:
                        closed(tool, program)
                except BaseException:
                    logger.exception("could not process a tab closing in Ghidra")

            listener = jpype.JProxy(PluginEventListener, dict={"eventSent": event_sent})
            for event in self.events:
                tool.addEventListener(event, listener)
            self.listeners[tool] = listener

        def removed(_workspace: Any, tool: Any) -> None:
            self.listeners.pop(tool, None)  # disposal clears the tool's event manager

        def ignore(_event: Any) -> None:
            pass

        self.workspace_listener = jpype.JProxy(
            WorkspaceChangeListener,
            dict={
                "toolAdded": add,
                "toolRemoved": removed,
                "workspaceAdded": ignore,
                "workspaceRemoved": ignore,
                "workspaceSetActive": ignore,
                "propertyChange": ignore,
            },
        )
        self.manager.addWorkspaceChangeListener(self.workspace_listener)
        for tool in self.manager.getRunningTools():
            add(None, tool)

    def dispose(self) -> None:
        self.manager.removeWorkspaceChangeListener(self.workspace_listener)
        for tool, listener in self.listeners.items():
            for event in self.events:
                tool.removeEventListener(event, listener)
        self.listeners.clear()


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
        self._tab_events: _TabEvents | None = None
        self._tabs_changed = threading.Event()

    # ------------------------------------------------------------------ lifecycle

    def start(self, report: Callable[[str], None] | None = None) -> None:
        """Wait, on the start-up thread, for the GUI the main thread is bringing up."""
        try:
            self.project = readiness.await_gui(
                self.launch, self.stop, report or (lambda stage: logger.info("start-up: %s", stage))
            )
            self._tab_events = run_on_edt(lambda: _TabEvents(self.project, self._tab_closed))
            threading.Thread(target=self._watch_tabs, name="mecha-gui-tabs", daemon=True).start()
        finally:
            if not self.launch.exiting.is_set():
                jvm.detach_current_thread()

    def shutdown(self) -> None:
        """Stop this backend's own threads.  The project and the programs stay with Ghidra."""
        self.stop.set()
        self._tabs_changed.set()
        if self._tab_events is not None and not self.launch.exiting.is_set():
            run_on_edt(self._tab_events.dispose)
            self._tab_events = None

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

    def _cancel_probe(self, handle: ProgramHandle | None = None, monitor: Any = None) -> CancelProbe | None:
        """Why the calling thread's current call was stopped, asked while it waits or runs a section."""
        if monitor is None:
            monitor = getattr(self._local, "monitor", None)
        binding = self._binding(handle) if handle is not None else None
        return cancel_probe(binding.session if binding is not None else None, monitor)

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

    def locate(self, spec: OpenSpec, *, check_cancelled: Callable[[], None] | None = None) -> LocatedProgram:
        """Identify an existing project file. The GUI backend cannot import files."""
        path = spec.path.strip()
        data = self._active().getProjectData()
        local = Path(path).expanduser()
        project_name = path.replace("\\", "/")
        if path.startswith("/") or ("/" in project_name and not local.exists()):
            existing = data.getFile("/" + project_name.lstrip("/"))
            if existing is not None:
                return LocatedProgram.capture(existing)
        candidates = project_files_in(data.getRootFolder(), check_cancelled=check_cancelled)
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        if local.is_file():
            # A file on disk: the project may hold it already (the same bytes), under any name.
            try:
                local = resolve_import_path(path, self.settings.import_roots)
            except MechaError as exc:
                raise unsupported(f"{path} cannot be looked up as a local file", _IMPORT_HINT) from exc
            digest = file_sha256(local, check_cancelled=check_cancelled)
            matches = []
            for item in candidates:
                if str(item.getContentType()) != PROGRAM_CONTENT_TYPE:
                    continue
                target = LocatedProgram.capture(item).match_source(item.getMetadata(), digest)
                if target is not None:
                    matches.append(target)
                    if len(matches) == MAX_IMPORT_MATCHES:
                        break
            if len(matches) > 1:
                raise MechaError(
                    "AMBIGUOUS_IMPORT",
                    "Multiple project programs match the file.",
                    hint="Use open_program with the exact project path of the copy you want.",
                    details={"candidates": sorted(match.key for match in matches)},
                )
            if matches:
                return matches[0]
            raise unsupported(
                f"{path} is a file on disk that is not in the Ghidra project; the GUI backend does not import files",
                _IMPORT_HINT,
            )
        named = [item for item in candidates if str(item.getName()) == path] if path == name else []
        if len(named) == 1:
            return LocatedProgram.capture(named[0])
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
        target = self.locate(spec, check_cancelled=monitor_check(monitor))
        return self.open_located(spec, target, monitor, phase)

    def open_located(
        self, spec: OpenSpec, target: OpenTarget, monitor: Any, phase: Callable[[str], None]
    ) -> ProgramHandle:
        from java.lang import Object

        project = self._active()
        if not isinstance(target, LocatedProgram):
            raise MechaError(PROGRAM_NOT_FOUND, f"{spec.path} is not in the project")
        key = target.key
        domain_file = project.getProjectData().getFile(key)
        if domain_file is None:
            raise MechaError(PROGRAM_NOT_FOUND, f"{key} is no longer in the project")
        if str(domain_file.getContentType()) != PROGRAM_CONTENT_TYPE:
            raise MechaError(PROGRAM_NOT_FOUND, f"{key} is a {domain_file.getContentType()}, not a program")
        phase("opening in Ghidra")
        target.require_file(domain_file)
        file_id = target.file_id
        program = open_in_gui(project, domain_file, monitor, file_id=file_id)
        target.require_program(program)
        consumer = Object()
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

        # Register in the same Swing turn as taking the consumer. Otherwise a close
        # event could see no binding even though we already keep the file alive.
        def bind() -> None:
            if (
                not _same_file(program, domain_file, file_id)
                or tool_showing(self._active(), program) is None
                or not bool(program.addConsumer(consumer))
            ):
                raise MechaError(
                    PROGRAM_NOT_OPEN,
                    f"{key} was closed in Ghidra while it was being opened",
                    hint="Call open_program again.",
                )
            self._register(handle, file_id)

        run_on_edt(bind)
        return handle

    # ------------------------------------------------------------------ bound programs

    def _register(self, handle: ProgramHandle, file_id: str | None) -> None:
        binding = _Binding(handle, file_id)

        def changed(_program: Any) -> None:
            # Immediate notification from setDomainFile, possibly under Ghidra's
            # own locks. Retire even if the program switches back before polling.
            binding.expired = True
            self._tabs_changed.set()

        try:
            binding.file_listener = _file_listener(changed)
            handle.program.addDomainFileListener(binding.file_listener)
            if binding.expired or not _same_file(handle.program, handle.domain_file, file_id):
                raise MechaError(PROGRAM_NOT_OPEN, f"{handle.key} changed while opening in Ghidra")
            with self._bindings_lock:
                self._bindings[id(handle)] = binding
        except BaseException:
            self._release_on_edt(binding)
            raise

    def _binding(self, handle: ProgramHandle) -> _Binding | None:
        with self._bindings_lock:
            return self._bindings.get(id(handle))

    def _require_tool(self, handle: ProgramHandle) -> Any:
        """A tab in the original project for the original file. Save As reuses the same Program."""
        binding = self._binding(handle)
        if binding is not None and not binding.expired and not self.gone:
            project = self._active()
            if not handle.program.isClosed() and _same_file(handle.program, handle.domain_file, binding.file_id):
                tool = tool_showing(project, handle.program)
                if tool is not None and not binding.expired:
                    return tool
            binding.expired = True
        raise _stale_target(handle)

    def _validate_write(self, handle: ProgramHandle) -> Callable[[], None]:
        """Check the tab now and return a lock-safe check for a concurrent Save As."""
        self._require_tool(handle)
        binding = self._binding(handle)

        def recheck() -> None:
            # createFile takes the file system lock before the transaction manager.
            # Under that manager, read only the immediate file listener's Python flag.
            if binding is None or binding.expired or self.gone:
                raise _stale_target(handle)

        return recheck

    def is_open(self, handle: ProgramHandle) -> bool:
        try:
            self._require_tool(handle)
        except Exception:
            binding = self._binding(handle)
            if binding is not None:
                binding.expired = True
            return False
        return True

    def _tab_closed(self, tool: Any, program: Any) -> None:
        """Run before the tool releases its consumer, even on an immediate reopen."""
        if self.gone:
            return
        with self._bindings_lock:
            bindings = list(self._bindings.values())
        matching = [b for b in bindings if not b.released and b.handle.program == program]
        if not matching:
            return
        # On tool disposal, its own manager still lists the tab during this event.
        for other in readiness.running_program_tools(self.project):
            if other != tool and _manager(other).isVisible(program):
                return
        for binding in matching:
            self._release_on_edt(binding)
        self._tabs_changed.set()

    def _release(self, binding: _Binding) -> None:
        """Keep the binding visible to a closing tab until Swing has released the consumer."""
        if not binding.released and not self.gone:
            try:
                run_on_edt(lambda: self._release_on_edt(binding))
            except MechaError as exc:
                if not is_edt_busy(exc):
                    raise
                # An interrupted open can leave a consumer without a session.
                # Retire it now and let the tab watcher retry on Swing.
                binding.expired = True
                self._tabs_changed.set()
        if binding.released:
            with self._bindings_lock:
                self._bindings.pop(id(binding.handle), None)

    def _release_on_edt(self, binding: _Binding) -> None:
        if binding.released or self.gone:
            return
        binding.released = binding.expired = True
        if binding.file_listener is not None:
            try:
                binding.handle.program.removeDomainFileListener(binding.file_listener)
            except Exception:
                logger.debug("removing file listener for %s failed", binding.handle.key, exc_info=True)
            binding.file_listener = None
        try:
            binding.handle.program.release(binding.handle.consumer)
        except Exception:
            logger.debug("releasing %s failed", binding.handle.key, exc_info=True)

    def _reap_tabs(self) -> None:
        """Invalidate leases off Swing. Polling also catches Save As and project closure."""
        with self._bindings_lock:
            bindings = list(self._bindings.values())
        for binding in bindings:
            try:
                if not binding.expired and self.is_open(binding.handle):
                    continue
                if binding.session is not None:
                    binding.session.workspace._forget(binding.session)
                self._release(binding)
            except Exception:
                logger.debug("tab watch failed", exc_info=True)

    def _watch_tabs(self) -> None:
        jvm.attach_current_thread("mecha-gui-tabs")
        try:
            while not self.gone:
                self._tabs_changed.wait(TAB_WATCH_SECONDS)
                self._tabs_changed.clear()
                if not self.gone:
                    self._reap_tabs()
        finally:
            self.detach_thread()

    def analyze(self, handle: ProgramHandle, monitor: Any, *, force: bool = False) -> bool:
        raise unsupported(
            "auto-analysis is not started from the AI side in the GUI backend",
            "Ask the user to run Analysis > Auto Analyze in Ghidra; its results appear here at once.",
        )

    def save(self, handle: ProgramHandle, monitor: Any) -> None:
        from mecha_ghidra.gui import edt

        if edt.is_edt():
            raise refuse_in_section("db.save()")
        self._require_tool(handle)
        if not handle.program.isChanged():
            return
        save_in_gui(
            self.project,
            handle.program,
            self.boundary,
            self._cancel_probe(handle, monitor),
            require_tool=lambda: self._require_tool(handle),
        )

    def close(self, handle: ProgramHandle, *, save: bool) -> None:
        """Unbind ``handle``.  ``save`` is ignored: the program and its changes stay with the user."""
        binding = self._binding(handle)
        if binding is not None:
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

        with self._bindings_lock:
            binding = self._bindings.get(id(session.handle))
            if binding is None or binding.expired:
                raise MechaError(PROGRAM_NOT_OPEN, f"{session.key} was closed in Ghidra while it was being opened")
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
        return context.show_program(
            session.program,
            address,
            require_tool=lambda: self._require_tool(session.handle),
            cancel=self._cancel_probe(session.handle, session.monitor),
        )

    # ------------------------------------------------------------------ writes

    def transact(self, handle: ProgramHandle, description: str, fn: Callable[[], T]) -> tuple[T, TransactionOutcome]:
        return self.boundary.transact(
            handle.program,
            description,
            fn,
            cancel=self._cancel_probe(handle),
            validate=lambda: self._validate_write(handle),
        )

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

    def undo(
        self,
        handle: ProgramHandle,
        steps: int,
        *,
        cancel: CancelProbe | None = None,
        completed: list[str] | None = None,
    ) -> list[str]:
        return self.boundary.undo(
            handle.program,
            steps,
            cancel=cancel or self._cancel_probe(handle),
            validate=lambda: self._validate_write(handle),
            completed=completed,
        )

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
