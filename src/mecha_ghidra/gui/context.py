"""What the user sees in Ghidra, and moving their listing (``db.gui.context`` / ``db.gui.show``).

Reading the view runs on the Swing thread with ``run_on_edt`` (short, no
dialogs).  Changing it is posted with ``post_to_edt`` and then confirmed with
a bounded poll, because selecting a program can open the analysis prompt.
Neither changes the program, saves, starts analysis or rebinds anything.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from mecha_ghidra.errors import PROGRAM_NOT_OPEN, MechaError
from mecha_ghidra.gui.edt import GUI_BUSY, is_edt_busy, modal_dialog_titles, post_to_edt, run_on_edt
from mecha_ghidra.gui.readiness import POLL_SECONDS, PostedWork, running_program_tools
from mecha_ghidra.gui.write import check_cancelled
from mecha_ghidra.runtime.backend import CancelProbe
from mecha_ghidra.runtime.serialize import format_address

# How long show waits for the GUI to show what it asked for.
SHOW_CONFIRM_SECONDS = 5.0
# The selection summary stays small: a selection can have thousands of ranges.
SELECTION_RANGE_LIMIT = 16


def _manager(tool: Any) -> Any:
    from ghidra.app.services import ProgramManager

    return tool.getService(ProgramManager)


def _code_viewer(tool: Any) -> Any:
    from ghidra.app.services import CodeViewerService

    return tool.getService(CodeViewerService)


def _path(program: Any) -> str | None:
    try:
        domain_file = program.getDomainFile()
    except Exception:
        return None
    return None if domain_file is None else str(domain_file.getPathname())


def _active_tool(tools: list[Any]) -> Any:
    """The tool with the active window, or else the visible one the user used last.

    The user usually talks to the AI in another application, and then no
    Ghidra window is active; Ghidra's docking managers still record the order
    in which their windows were last active.
    """
    from docking import DockingWindowManager
    from java.awt import KeyboardFocusManager

    active_window = KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow()
    if active_window is not None:
        for tool in tools:
            try:
                frame = tool.getToolFrame()
            except Exception:
                continue
            if frame is not None and (frame == active_window or active_window.getOwner() == frame):
                return tool
    # Ordered from least to most recently active.
    for manager in reversed(list(DockingWindowManager.getAllDockingWindowManagers())):
        for tool in tools:
            if tool.getWindowManager() == manager and bool(tool.isVisible()):
                return tool
    return tools[0] if tools else None


def _cursor(tool: Any, program: Any) -> Any:
    """The listing cursor's address in ``program``, or None when the listing shows something else."""
    viewer = _code_viewer(tool)
    location = None if viewer is None else viewer.getCurrentLocation()
    if location is None or location.getProgram() != program:
        return None
    return location.getAddress()


def _selection(tool: Any) -> dict[str, Any] | None:
    viewer = _code_viewer(tool)
    selection = None if viewer is None else viewer.getCurrentSelection()
    if selection is None or selection.isEmpty():
        return None
    ranges = []
    iterator = selection.getAddressRanges()
    while iterator.hasNext() and len(ranges) < SELECTION_RANGE_LIMIT:
        address_range = iterator.next()
        ranges.append([format_address(address_range.getMinAddress()), format_address(address_range.getMaxAddress())])
    count = int(selection.getNumAddressRanges())
    summary: dict[str, Any] = {"ranges": ranges, "range_count": count, "addresses": int(selection.getNumAddresses())}
    if count > len(ranges):
        summary["truncated"] = True
    return summary


def gui_context(project: Any, session_program: Any) -> dict[str, Any]:
    """The active tool, its current program, the cursor and the selection; nothing is changed."""

    def read() -> dict[str, Any]:
        tool = _active_tool(running_program_tools(project))
        manager = None if tool is None else _manager(tool)
        program = None if manager is None else manager.getCurrentProgram()
        context: dict[str, Any] = {
            "tool": None if tool is None else str(tool.getName()),
            "program": None if program is None else _path(program),
            "is_session_program": program is not None and program == session_program,
            "address": None,
            "function": None,
            "selection": None,
        }
        if program is not None:
            address = _cursor(tool, program)
            if address is not None:
                context["address"] = format_address(address)
                function = program.getFunctionManager().getFunctionContaining(address)
                context["function"] = None if function is None else str(function.getName(True))
            context["selection"] = _selection(tool)
        return context

    context = run_on_edt(read)
    context["modal_dialogs"] = modal_dialog_titles()
    if context["program"] is not None and not context["is_session_program"]:
        context["note"] = (
            "The user is looking at another program than the one this call runs against: "
            "address and function belong to that program (open it, or pass program=... to execute)."
        )
    return context


def _view(tool: Any, program: Any) -> dict[str, Any]:
    manager = _manager(tool)
    current = None if manager is None else manager.getCurrentProgram()
    shown = current is not None and current == program
    frame = tool.getToolFrame()
    return {
        "shown": shown,
        "address": _cursor(tool, program) if shown else None,
        "front": None if frame is None else bool(frame.isActive()),
    }


def show_program(
    program: Any, address: Any, *, require_tool: Callable[[], Any], cancel: CancelProbe | None
) -> dict[str, Any]:
    """Make ``program`` the current tab of the tool that shows it and move its listing to ``address``."""
    tool = require_tool()
    path = _path(program)
    if not bool(program.getMemory().contains(address)):
        raise MechaError(
            "BAD_ADDRESS",
            f"{address} is not in the memory of {path}: the listing cannot show it",
            hint="db.segments lists the address ranges the listing covers.",
        )
    work = PostedWork()
    errors: list[BaseException] = []

    def expired() -> MechaError:
        return MechaError(GUI_BUSY, "The GUI did not start navigation in time. Nothing was moved.")

    def check_target() -> None:
        if require_tool() != tool:
            raise MechaError(PROGRAM_NOT_OPEN, f"{path} is no longer open in this tool")
        check_cancelled(cancel)

    def select_and_move() -> None:
        if not work.begin():
            return
        try:
            check_target()
            if time.monotonic() >= deadline:
                raise expired()
            from ghidra.app.services import GoToService

            _manager(tool).setCurrentProgram(program)
            # Selecting the tab can wait at a modal auto-analysis prompt.
            check_target()
            go_to = tool.getService(GoToService)
            if go_to is not None:
                go_to.goTo(address, program)
            tool.toFront()
        except BaseException as exc:
            errors.append(exc)
        finally:
            work.end()

    # The listing puts the cursor on the start of the code unit that holds the address.
    unit = program.getListing().getCodeUnitContaining(address)
    wanted = {str(address), str(address if unit is None else unit.getMinAddress())}
    deadline = time.monotonic() + SHOW_CONFIRM_SECONDS
    post_to_edt(select_and_move, label=f"showing {path} in the Ghidra GUI")
    view: dict[str, Any] | None = None
    navigated = False
    finished = False
    try:
        while True:
            check_cancelled(cancel)
            if errors:
                raise errors[0]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if work.abandon():
                    raise expired()
                break
            if work.started:
                finished = work.done  # read before looking at the view
                try:
                    view = run_on_edt(lambda: _view(tool, program), start_timeout=min(0.25, remaining))
                except MechaError as exc:
                    if not is_edt_busy(exc):
                        raise
                    view = None
                navigated = view is not None and view["shown"] and str(view["address"]) in wanted
                if finished and navigated:
                    break
            time.sleep(min(POLL_SECONDS, remaining))
    finally:
        work.abandon()
    # Still pending: a dialog opened by selecting the program (the analysis prompt) waits for the
    # user and the move follows once it is answered.  That is unconfirmed (None), not failed.
    pending = not finished or view is None
    dialogs = modal_dialog_titles()
    result: dict[str, Any] = {
        "program": path,
        "tool": str(tool.getName()),
        "requested": format_address(address),
        "shown": True if view and view["shown"] else (None if pending else False),
        "navigated": True if navigated else (None if pending else False),
        "address": None if view is None or view["address"] is None else format_address(view["address"]),
        "window_in_front": None if view is None else view["front"],
        "modal_dialogs": dialogs,
    }
    if pending:
        result["note"] = "Not confirmed yet: Ghidra is busy or waits for the user at a dialog; the move follows."
    elif not navigated:
        raise MechaError(
            "GUI_NAVIGATION_FAILED",
            f"{path} is shown, but its listing did not move to {format_address(address)}",
            hint="The listing may be limited to a view (a selection or fragment) that does not contain it.",
            details={key: result[key] for key in ("program", "tool", "shown", "address")},
        )
    return result


__all__ = ["SELECTION_RANGE_LIMIT", "gui_context", "show_program"]
