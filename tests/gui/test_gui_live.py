"""The GUI backend against a real Ghidra GUI: one runtime, driven over MCP, with a simulated user.

Opt-in (``GHIDRA_GUI_VALIDATION=1`` and ``GHIDRA_INSTALL_DIR``): Ghidra windows
open while it runs.  pytest starts no JVM itself: the runtime and the relays
are processes of their own and the tests are their MCP clients.  What the user
would do in Ghidra is done through ``execute`` with Ghidra's own API on the
Swing thread (``tests.gui.support.HUMAN``).

The tests of the shared runtime run in file order and build on each other;
the last one ends the runtime.
"""

from __future__ import annotations

import errno
import os
import signal
import socket
import subprocess
import sys
import time

import anyio
import httpx2
import pytest
from mcp import Client

from mecha_ghidra.docs.index import recipe_sources, split_recipe
from tests.conftest import FIXTURE
from tests.gui.support import (
    HUMAN,
    PROGRAM,
    READY_SECONDS,
    ROOT,
    SECOND,
    TIME_SCALE,
    UNANALYZED,
    Runtime,
    Workdir,
    alive,
    call,
    run,
    stop_process,
    structured,
    until,
    value,
)

pytestmark = pytest.mark.anyio
STAGE_WORDS = ("JVM", "display", "project window", "open the project", "workspace", "CodeBrowser", "start-up programs")
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}
# On Windows the MCP Python SDK starts a stdio server in a job object that forbids breaking away and
# ends its processes with the client, so a relay it starts refuses to start a runtime there
# (gui/relay.py).  Starting one needs a client outside such a job, as clients built on libuv are.
SDK_JOB_OBJECT = "a relay started by the MCP Python SDK cannot detach a runtime on Windows"
JOINED_AND_ABORTED = """
import threading
def joined():
    listing.setComment(base.add(5), CommentType.EOL, 'joined')
    def analysis():
        transaction = program.startTransaction('Auto Analysis')
        program.endTransaction(transaction, False)
    worker = threading.Thread(target=analysis, name='mecha-test-analysis')
    worker.start()
    worker.join()
db.write('joined by another thread', joined)
"""
# What every session of PROGRAM defines again after it was (re)opened.
SETUP = HUMAN + "\nbase = db.entry_points[0].raw.getEntryPoint()\nlisting = program.getListing()\n"


class AnalysisClient(Client):
    """Resume the single analysis whose steps are split across the live GUI tests."""

    async def call_tool(self, name, arguments=None, **kwargs):
        if name in {"open_program", "execute", "list_programs", "close_program"}:
            arguments = {**(arguments or {}), "lease_id": "ab" * 16}
        return await super().call_tool(name, arguments, **kwargs)


@pytest.fixture(scope="module")
def live(prepared, tmp_path_factory):
    """The shared runtime.  A short reply deadline makes calls during start-up answer with the stage."""
    workdir = Workdir(tmp_path_factory.mktemp("live"), prepared)
    runtime = Runtime(workdir, "--reply-deadline-seconds", "2")
    try:
        yield runtime
    finally:
        runtime.stop()
        assert not alive(runtime.process.pid), "the runtime is still running"


async def wait_until_ready(client: Client, log) -> tuple[dict, list[str]]:
    stages: list[str] = []
    deadline = time.monotonic() + READY_SECONDS
    while True:
        listing = await call(client, "list_programs")
        if listing["status"] == "ok":
            return listing, stages
        error = listing["error"]
        assert error["type"] == "STARTUP_PENDING", f"{error}\n{log()}"
        stages.append(error["details"]["stage"])
        assert time.monotonic() < deadline, f"not ready after {READY_SECONDS:g} s: {stages[-1]}\n{log()}"
        await anyio.sleep(0.2)


async def test_the_server_answers_before_ghidra_is_up_and_names_what_is_pending(live):
    async with AnalysisClient(live.url) as client:
        assert len((await client.list_tools()).tools) == 6, "tools/list must not wait for the JVM"
        found = structured(await client.call_tool("search", {"query": "db.gui.show"}))
        assert found["detail"]["name"] == "db.gui.show"
        listing, stages = await wait_until_ready(client, live.log)
        # Ready means the CodeBrowser runs; its "Launching Tool" progress dialog may still be closing.
        deadline = time.monotonic() + 30
        while listing["gui"]["modal_dialogs"] and time.monotonic() < deadline:
            await anyio.sleep(0.2)
            listing = await call(client, "list_programs")
    assert stages, "the first call came before Ghidra was up and must have been told what is pending"
    assert all(any(word in stage for word in STAGE_WORDS) for stage in stages), stages
    assert "start-up: ready" in live.log()
    assert listing["backend"] == "gui" and listing["project"] == str(live.workdir.project / "GUI")
    assert listing["gui"]["ready"] is True and listing["gui"]["modal_dialogs"] == []
    assert [tool["tool"] for tool in listing["gui"]["tools"]] == ["CodeBrowser"]
    assert sorted(item["path"] for item in listing["project_files"]) == [SECOND, UNANALYZED, PROGRAM]
    assert listing["programs"] == [] and listing["current"] is None
    record = live.workdir.registry().read()
    assert (record.pid, record.state, record.endpoint) == (live.process.pid, "ready", live.url)


async def test_open_program_opens_a_tab_and_returns_the_card(live):
    async with AnalysisClient(live.url) as client:
        card = await call(client, "open_program", {"path": PROGRAM})
        assert card["status"] == "ok", card
        assert (card["program"], card["analysis"], card["analyzed"]) == (PROGRAM, "already_analyzed", True)
        assert card["function_count"] > 100 and card["format"].startswith("Portable Executable")
        assert card["unsaved"] is False and "imported" not in card and "already_open" not in card
        await value(client, SETUP)
        assert await value(client, "gui_tabs()") == [PROGRAM]
        consumers = await value(client, "[type(item).__name__ for item in program.getConsumerList()]")
        assert "java.lang.Object" in consumers and len(consumers) == 2, "the tool's consumer and this server's"

        listing = await call(client, "list_programs")
        assert listing["current"] == PROGRAM and [entry["program"] for entry in listing["programs"]] == [PROGRAM]
        assert listing["gui"]["tools"][0] == {"tool": "CodeBrowser", "current_program": PROGRAM, "tabs": [PROGRAM]}
        entry = next(item for item in listing["project_files"] if item["path"] == PROGRAM)
        assert entry["open"] is True and entry["open_in_ghidra"] is True

        again = await call(client, "open_program", {"path": "WinHelloCPP.exe"})
        assert again["already_open"] is True and again["program"] == PROGRAM
        assert await value(client, "gui_tabs()") == [PROGRAM], "no second tab"


async def test_reads_work(live):
    async with AnalysisClient(live.url) as client:
        name, count, code, analyzed = await value(
            client, "f = db.entry_points[0]\n(f.name, len(db.functions), f.decompile(), db.info.analyzed)"
        )
    assert name == "entry" and count > 100 and "void entry(void)" in code and analyzed is True


async def test_a_write_is_visible_at_once_and_is_one_undo_step(live):
    code = """
from javax.swing import SwingUtilities
f = db.entry_points[0]
f.rename('mecha_entry')
on_swing_thread = db.write('where am I', lambda: bool(SwingUtilities.isEventDispatchThread()))
(str(f.raw.getName()), [str(name) for name in program.getAllUndoNames()],
 program.getCurrentTransactionInfo() is None, on_swing_thread)
"""
    async with AnalysisClient(live.url) as client:
        envelope = await run(client, code)
        assert envelope["status"] == "ok", envelope.get("error")
        # Through the raw program, with no save or reload in between; the no-op write left no step.
        assert envelope["result"] == ["mecha_entry", ["Mecha: rename entry to mecha_entry"], True, True]
        assert envelope["modified"] is True and envelope["unsaved"] is True
        assert envelope["changes"] == [{"kind": "rename", "count": 1, "example": "rename entry to mecha_entry"}]
        assert "open_transaction" not in envelope
        # ... and in the user's listing: the cursor is still at the entry point.
        assert (await value(client, "db.gui.context()"))["function"] == "mecha_entry"


async def test_the_users_edit_between_two_mecha_steps_is_not_undone(live):
    code = """
db.set_comment(base, 'mecha A')
human_comment(base.add(1), 'human H')
db.set_comment(base.add(2), 'mecha B', kind='post')
undone = db.undo(5)
(undone, str(program.getUndoName()), listing.getComment(CommentType.EOL, base),
 listing.getComment(CommentType.PRE, base.add(1)), listing.getComment(CommentType.POST, base.add(2)))
"""
    async with AnalysisClient(live.url) as client:
        undone, top, mecha_a, human, mecha_b = await value(client, code)
        assert len(undone) == 1 and undone[0].startswith("post comment at"), "only the step after the user's"
        assert (top, mecha_a, human, mecha_b) == ("Set Comment", "mecha A", "human H", None)
        refused = await run(client, "db.undo()")
        assert refused["status"] == "error" and refused["error"]["type"] == "UNDO_REFUSED"
        assert (
            "Set Comment" in refused["error"]["message"] and refused["error"]["details"]["next_undo"] == "Set Comment"
        )
        assert await value(client, "listing.getComment(CommentType.PRE, base.add(1))") == "human H"


async def test_db_write_rolls_back_on_an_exception_without_touching_the_users_edit(live):
    code = """
def bad():
    listing.setComment(base.add(3), CommentType.EOL, 'half done')
    print('inside the section')
    raise ValueError('boom')
db.write('bad', bad)
"""
    async with AnalysisClient(live.url) as client:
        envelope = await run(client, code)
        assert envelope["status"] == "error" and envelope["error"]["type"] == "ValueError"
        assert "in bad" in envelope["error"]["traceback"], "the traceback shows the model's own frames"
        assert envelope["stdout"] == "inside the section\n", "print() on the Swing thread is still captured"
        assert envelope["modified"] is False
        after = await value(
            client,
            "(listing.getComment(CommentType.EOL, base.add(3)), listing.getComment(CommentType.PRE, base.add(1)),"
            " listing.getComment(CommentType.EOL, base), str(program.getUndoName()),"
            " program.getCurrentTransactionInfo() is None)",
        )
        assert after == [None, "human H", "mecha A", "Set Comment", True]
        # Another thread (auto-analysis, a background command) joins Mecha's transaction and aborts
        # it: Ghidra rolls both back, and the write must say so instead of reporting success.
        joined = await run(client, JOINED_AND_ABORTED)
        assert joined["status"] == "error" and joined["error"]["type"] == "TRANSACTION_NOT_COMMITTED", joined
        assert joined["error"]["details"]["status"] == "ABORTED" and joined["modified"] is False
        assert await value(client, "listing.getComment(CommentType.EOL, base.add(5))") is None
        # A raw write outside db.write() is refused by Ghidra itself: there is no implicit transaction.
        raw = await run(client, "listing.setComment(base.add(3), CommentType.EOL, 'no transaction')")
        assert raw["status"] == "error" and "NoTransactionException" in raw["error"]["type"]
        assert any("db.write" in hint for hint in raw["error"]["hints"])


async def test_imports_and_analysis_are_refused(live, tmp_path):
    outside = tmp_path / "not-in-the-project.bin"
    outside.write_bytes(b"MZ" + os.urandom(64))
    async with AnalysisClient(live.url) as client:
        refused = await call(client, "open_program", {"path": str(outside)})
        assert refused["status"] == "error" and refused["error"]["type"] == "GUI_UNSUPPORTED"
        assert "File > Import File" in refused["error"]["hints"][0]
        missing = await call(client, "open_program", {"path": "/NoSuchProgram.exe"})
        assert missing["error"]["type"] == "PROGRAM_NOT_FOUND"
        for extra in ({"analyze": True}, {"loader": "BinaryLoader"}, {"language": "x86:LE:32:default"}):
            assert (await call(client, "open_program", {"path": PROGRAM, **extra}))["error"][
                "type"
            ] == "GUI_UNSUPPORTED"
        # The file the project's program was imported from is that program: nothing to import.
        same = await call(client, "open_program", {"path": str(FIXTURE)})
        assert same["status"] == "ok" and same["program"] == PROGRAM and same["already_open"] is True
        for code in ("db.analyze()", "db.rollback_open_transaction()"):
            assert (await run(client, code))["error"]["type"] == "GUI_UNSUPPORTED"
        assert (await call(client, "close_program", {"program": PROGRAM, "save": True}))["error"]["type"] == (
            "GUI_UNSUPPORTED"
        )
        listing = await call(client, "list_programs")
        assert sorted(item["path"] for item in listing["project_files"]) == [SECOND, UNANALYZED, PROGRAM]
        assert listing["gui"]["tools"][0]["tabs"] == [PROGRAM]


async def test_gui_context_and_show(live):
    pick = """
target = [f for f in db.functions if not f.is_external and not f.is_thunk and f.address != db.entry_points[0].address][5]
(target.name, hex(target.address), db.gui.show(target), db.gui.context())
"""
    select = """
from ghidra.app.events import ProgramSelectionPluginEvent
from ghidra.program.util import ProgramSelection
tool = [t for t in AppInfo.getActiveProject().getToolManager().getRunningTools() if t.getService(ProgramManager)][0]
event = ProgramSelectionPluginEvent("test", ProgramSelection(base, base.add(7)), program)
run_on_edt(lambda: tool.firePluginEvent(event))
db.gui.context()["selection"]
"""
    async with AnalysisClient(live.url) as client:
        context = await value(client, "db.gui.context()")
        assert (context["tool"], context["program"], context["is_session_program"]) == ("CodeBrowser", PROGRAM, True)
        assert context["address"].startswith("0x") and context["modal_dialogs"] == [] and "note" not in context

        name, address, shown, after = await value(client, pick)
        assert shown["shown"] is True and shown["navigated"] is True, shown
        assert shown["requested"] == shown["address"] == address and shown["program"] == PROGRAM
        assert (after["address"], after["function"]) == (address, name), "the user's cursor moved there"

        selection = await value(client, select)
        entry = hex(int(await value(client, "db.entry_points[0].address")))
        # Ghidra widens a selection to whole instructions.
        assert selection["range_count"] == 1 and selection["ranges"][0][0] == entry and selection["addresses"] >= 8

        bad = await run(client, "db.gui.show(1)")
        assert bad["error"]["type"] == "BAD_ADDRESS"
        nested = await run(client, "db.write('show inside a write', lambda: db.gui.show(target))")
        assert nested["error"]["type"] == "WRITE_SECTION"

        # The recipes the search index serves for the GUI backend, as shipped.
        recipes = recipe_sources()
        moved = await value(client, split_recipe(recipes["gui_show"])[2])
        assert moved["navigated"] is True and moved["address"] == entry
        looked = await value(client, split_recipe(recipes["gui_current_location"])[2])
        assert looked["context"]["address"] == entry and looked["function"]["name"] == "mecha_entry"
        assert "mecha_entry" in looked["code"]


async def test_a_program_the_user_opened_is_bound_as_it_is(live):
    async with AnalysisClient(live.url) as client:
        await value(client, f"human_open({SECOND!r})")
        assert await until(client, f"{SECOND!r} in gui_tabs()"), "the simulated user's open did not happen"
        # The user's tab is the current one now; the AI's program does not follow it.
        context = await value(client, "db.gui.context()")
        assert (context["program"], context["is_session_program"]) == (SECOND, False) and "another program" in context[
            "note"
        ]

        card = await call(client, "open_program", {"path": SECOND})
        assert card["status"] == "ok" and card["analysis"] == "already_analyzed" and "already_open" not in card
        assert await value(client, "gui_tabs()") == [SECOND, PROGRAM], "bound, not opened a second time"
        assert (await value(client, "db.gui.context()['is_session_program']", SECOND)) is True
        listing = await call(client, "list_programs")
        assert [entry["program"] for entry in listing["programs"]] == [PROGRAM, SECOND] and listing["current"] == SECOND

        # Each program has its own session and thread: both run at the same time.
        results: dict[str, object] = {}

        async def ask(key: str, code: str, program: str) -> None:
            results[key] = await value(client, code, program)

        async with anyio.create_task_group() as group:
            group.start_soon(ask, "first", "import time\ntime.sleep(0.5)\ndb.info.name", PROGRAM)
            group.start_soon(ask, "second", "import time\ntime.sleep(0.5)\ndb.info.name", SECOND)
        assert results == {"first": "WinHelloCPP.exe", "second": "Second.exe"}

        shown = await value(client, "db.gui.show(db.entry_points[0])")
        assert shown["shown"] is True and (await value(client, "db.gui.context()['program']")) == PROGRAM


async def test_close_program_leaves_the_tab_open_and_saves_nothing(live):
    async with AnalysisClient(live.url) as client:
        assert await value(client, "bool(program.isChanged())") is True
        closed = await call(client, "close_program", {"program": PROGRAM})
        assert closed["status"] == "ok" and closed["closed"] == PROGRAM and closed["saved"] is False
        assert "stays open in Ghidra" in closed["note"]
        listing = await call(client, "list_programs")
        assert [entry["program"] for entry in listing["programs"]] == [SECOND]
        assert PROGRAM in listing["gui"]["tools"][0]["tabs"], "the tab is the user's"
        entry = next(item for item in listing["project_files"] if item["path"] == PROGRAM)
        assert entry["open"] is False and entry["open_in_ghidra"] is True
        assert (await run(client, "1"))["error"]["type"] == "PROGRAM_NOT_OPEN"

        card = await call(client, "open_program", {"path": PROGRAM})
        assert card["status"] == "ok" and card["unsaved"] is True, "nothing was saved and nothing was discarded"
        assert "already_open" not in card
        await value(client, SETUP)
        state = await value(
            client,
            "(db.entry_points[0].name, listing.getComment(CommentType.EOL, base),"
            " listing.getComment(CommentType.PRE, base.add(1)), len(list(program.getConsumerList())))",
        )
        assert state == ["mecha_entry", "mecha A", "human H", 2], "one consumer per binding: the old one was released"


async def test_closing_the_tab_in_ghidra_ends_the_binding_and_the_program_really_closes(live):
    async with AnalysisClient(live.url) as client:
        await value(client, f"second_raw = gui_program({SECOND!r})\nhuman_close({SECOND!r})")
        assert await until(client, f"{SECOND!r} not in gui_tabs()")
        gone = await run(client, "1", SECOND)
        assert gone["error"]["type"] == "PROGRAM_NOT_OPEN"
        # This server's consumer goes too, so the program is not kept open behind the user's back.
        assert await until(client, "bool(second_raw.isClosed())"), "the consumer of the closed tab was not released"
        listing = await call(client, "list_programs")
        assert [entry["program"] for entry in listing["programs"]] == [PROGRAM]

        card = await call(client, "open_program", {"path": SECOND})
        assert card["status"] == "ok" and "already_open" not in card
        assert await value(client, "gui_tabs()") == [SECOND, PROGRAM], "open_program opened the tab again"
        assert await value(client, "len(db.functions)", SECOND) > 100


async def test_a_timeout_stops_model_code_inside_a_write_section(live):
    """The section runs on Ghidra's GUI thread: an endless loop there would freeze the user's Ghidra."""
    code = """
def spin():
    listing.setComment(base.add(4), CommentType.EOL, 'spinning')
    while True:
        pass
db.write('spin', spin)
"""
    async with AnalysisClient(live.url) as client:
        await wait_until_ready(client, live.log)
        assert (await call(client, "open_program", {"path": PROGRAM}))["status"] == "ok"
        before = await value(
            client, SETUP + "(listing.getComment(CommentType.EOL, base.add(4)), str(program.getUndoName()))"
        )
        started = time.monotonic()
        envelope = await run(client, code, timeout_seconds=3)
        assert envelope["status"] == "timeout", envelope
        assert time.monotonic() - started < 30
        after = await value(
            client,
            "(listing.getComment(CommentType.EOL, base.add(4)), program.getCurrentTransactionInfo() is None,"
            " str(program.getUndoName()), db.gui.context()['tool'])",
        )
        assert after == [before[0], True, before[1], "CodeBrowser"], "rolled back, and the GUI thread is free again"


async def test_a_write_under_ghidras_save_prompt_is_refused_and_ghidra_stays_responsive(live):
    """While "Save Program?" waits, Ghidra holds the program's lock: a transaction started then would never
    begin, on the very thread that has to close the prompt, and Ghidra would freeze for good."""
    async with AnalysisClient(live.url) as client:
        assert await value(client, "bool(program.isChanged())"), "the earlier edits are unsaved"
        # The user closes the tab: Ghidra asks whether to save, and waits for them.
        await value(client, "post_to_edt(lambda: gui_manager().closeProgram(program, False))")
        assert await until(client, "modal_dialog_titles()") == ["Save Program?"]
        assert await value(client, "(bool(program.isLocked()), program.getCurrentTransactionInfo() is None)") == [
            True,
            True,
        ], "locked, and idle to a check that looks at transactions only"
        refused = await run(client, "db.set_comment(base.add(6), 'under the prompt')")
        assert refused["status"] == "error" and refused["error"]["type"] == "PROGRAM_BUSY", refused
        details = refused["error"]["details"]
        assert details["locked"] is True and details["modal_dialogs"] == ["Save Program?"]
        # Nothing ran on the GUI thread that waits for the lock: it still answers, and reads go on.
        assert (await value(client, "db.gui.context()"))["modal_dialogs"] == ["Save Program?"]
        assert await value(client, "listing.getComment(CommentType.EOL, base.add(6))") is None
        # The user cancels: the tab stays, the lock goes, and the same write works.
        await value(client, "human_dismiss_dialogs()")
        assert await until(client, "not modal_dialog_titles()")
        assert await value(client, f"({PROGRAM!r} in gui_tabs(), bool(program.isLocked()))") == [True, False]
        written = await value(
            client, "db.set_comment(base.add(6), 'after the prompt')\nlisting.getComment(CommentType.EOL, base.add(6))"
        )
        assert written == "after the prompt"


async def test_cancel_during_code_browser_startup_does_not_show_a_tab(live):
    """Hold a real open at the return from CodeBrowser readiness until MCP cancels it."""
    async with AnalysisClient(live.url) as client:
        await wait_until_ready(client, live.log)
        assert (await call(client, "open_program", {"path": PROGRAM}))["status"] == "ok"
        await value(
            client,
            HUMAN
            + """
import threading
from mecha_ghidra.gui import backend as gui_backend
open_monitors = []
resume_open = threading.Event()
ensure_browser = gui_backend.readiness.ensure_code_browser
def pause_after_ready(project):
    tool = ensure_browser(project)
    open_monitors.append(db._context.backend._local.monitor)
    assert resume_open.wait(30)
    return tool
gui_backend.readiness.ensure_code_browser = pause_after_ready
""",
        )
        try:
            pending = structured(await client.call_tool("open_program", {"path": UNANALYZED}))
            assert pending["status"] == "running" and await until(client, "bool(open_monitors)"), pending
            cancel = {"job_id": pending["job_id"], "action": "cancel", "wait_seconds": 0}
            assert structured(await client.call_tool("job", cancel))["status"] == "running"
            assert await until(client, "bool(open_monitors[0].isCancelled())")
        finally:
            await value(client, "gui_backend.readiness.ensure_code_browser = ensure_browser\nresume_open.set()")
        assert (await call(client, "job", {"job_id": pending["job_id"]}))["status"] == "cancelled"
        assert await value(
            client, f"run_on_edt(lambda: None)\n{UNANALYZED!r} not in gui_tabs() and not modal_dialog_titles()"
        )


async def test_the_analysis_prompt_is_left_to_the_user(live):
    async with AnalysisClient(live.url) as client:
        card = await call(client, "open_program", {"path": UNANALYZED})
        assert card["status"] == "ok" and card["analysis"] == "not_analyzed" and card["analyzed"] is False
        assert "Auto Analyze" in card["hint"]
        assert await value(client, "modal_dialog_titles()") == [], "a tab that is not current asks nothing"
        await value(client, f"human_select({UNANALYZED!r})")
        assert await until(client, "modal_dialog_titles()") == ["Analyze?"]
        # The dialog waits for the user.  Calls go on meanwhile and say that it is there.
        listing = await call(client, "list_programs")
        assert listing["gui"]["modal_dialogs"] == ["Analyze?"]
        assert (await value(client, "db.gui.context()"))["modal_dialogs"] == ["Analyze?"]
        assert await value(client, "len(db.functions)") > 100
        assert await value(client, "db.info.analyzed", UNANALYZED) is False, "nobody answered for the user"

        await value(client, "human_dismiss_dialogs()")
        assert await until(client, "not modal_dialog_titles()")
        assert await value(client, "(db.info.analyzed, bool(program.isChanged()))", UNANALYZED) == [False, False]
        closed = await call(client, "close_program", {"program": UNANALYZED})
        assert closed["saved"] is False
        await value(client, f"human_close({UNANALYZED!r})")
        assert await until(client, f"{UNANALYZED!r} not in gui_tabs()")


@pytest.mark.skipif(os.name == "nt", reason=SDK_JOB_OBJECT)
async def test_a_project_another_ghidra_has_open_is_reported_without_a_second_window(live):
    """A client with a registry of its own finds no runtime, starts one, and Ghidra's project lock stops it."""
    other_home = live.workdir.root / "other-home"
    registry = live.workdir.registry(other_home)
    async with Client(live.workdir.relay(other_home)) as client:
        assert len((await client.list_tools()).tools) == 6
        first = structured(await client.call_tool("list_programs", {}))
        assert first["status"] == "error" and first["error"]["type"] in ("PROJECT_LOCKED", "STARTUP_FAILED"), first
        assert "open in another process" in first["error"]["message"]
        deadline = time.monotonic() + 60
        while registry.runtime_alive() and time.monotonic() < deadline:
            await anyio.sleep(0.2)
        assert not registry.runtime_alive(), "the runtime that could not open the project must end"
        later = structured(await client.call_tool("list_programs", {}))
        assert later["error"]["type"] == "PROJECT_LOCKED", later
    record = registry.read()
    assert record.state == "failed" and record.failure["type"] == "PROJECT_LOCKED"
    assert record.pid != live.process.pid and not alive(record.pid)
    assert live.process.poll() is None, "the running Ghidra is untouched"


async def test_save_is_ghidras_own_save(live):
    async with AnalysisClient(live.url) as client:
        # A program that cannot be saved in place is an error, not Ghidra's Save As dialog.
        await value(client, "program.getDomainFile().setReadOnly(True)")
        refused = await run(client, "db.save()")
        await value(client, "program.getDomainFile().setReadOnly(False)")
        assert refused["status"] == "error" and refused["error"]["type"] == "SAVE_REFUSED", refused
        assert await value(client, "(modal_dialog_titles(), bool(program.isChanged()))") == [[], True]
        nested = await run(client, "db.write('save inside a write', lambda: db.save())")
        assert nested["error"]["type"] == "WRITE_SECTION"

        envelope = await run(client, "db.save()\n(bool(program.isChanged()), bool(program.canUndo()))")
        assert envelope["status"] == "ok", envelope.get("error")
        assert envelope["result"] == [False, False] and envelope["unsaved"] is False
        card = await call(client, "open_program", {"path": PROGRAM})
        assert card["unsaved"] is False and card["already_open"] is True


async def open_test_tabs(client: Client, live: Runtime) -> None:
    """Drive Ghidra from PROGRAM while SECOND is busy or no longer bound."""
    await wait_until_ready(client, live.log)
    for path in (PROGRAM, SECOND):
        assert (await call(client, "open_program", {"path": path}))["status"] == "ok"
    await value(client, HUMAN)
    assert await until(client, "not modal_dialog_titles()")


async def test_joined_commit_observes_the_last_participants_checkpoint(live):
    """The worker must not read the outcome until the last participant leaves the manager monitor."""
    code = """
import threading, time
from mecha_ghidra.gui.write import _SwingEdt
from ghidra.program.model.listing import CommentType
published = threading.Event()
participants = []
def change():
    program.getListing().setComment(db.entry_points[0].raw.getEntryPoint(), CommentType.POST, 'joined commit')
    other = program.startTransaction('Auto Analysis')
    info = program.getCurrentTransactionInfo()
    def finish():
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with _SwingEdt.transaction_guard(program):
                if info.getOpenSubTransactions().size() == 1:
                    program.endTransaction(other, True)
                    # Keep the monitor a little longer so early reads are observable.
                    time.sleep(0.2)
                    published.set()
                    return
            time.sleep(0.01)
        program.endTransaction(other, False)
    worker = threading.Thread(target=finish)
    participants.append(worker)
    worker.start()
db.write('joined commit', change)
observed = published.is_set()
participants[0].join(5)
observed, db.comments(db.entry_points[0]).get('post')
"""
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        result = await run(client, code, SECOND)
        assert result["status"] == "ok" and result["result"] == [True, "joined commit"], result
        assert result["changes"] == [{"kind": "write", "count": 1, "example": "joined commit"}]
        assert await value(client, "db.undo()", SECOND) == ["joined commit"]


async def test_save_waits_for_a_transaction_starting_just_before_reservation(live):
    """Start a real background transaction after the worker has found the program idle."""
    code = (
        HUMAN
        + """
import threading
from mecha_ghidra.gui.backend import save_in_gui
from mecha_ghidra.gui.edt import is_edt
from mecha_ghidra.gui.write import WriteBoundary
started = threading.Event()
dialogs = []
locks = []
def background_command():
    tx = program.startTransaction('Auto Analysis')
    try:
        started.set()
        threading.Event().wait(0.25)
        dialogs.extend(modal_dialog_titles())
        if 'Save Program (Busy)' in dialogs:
            human_dismiss_dialogs()
    finally:
        program.endTransaction(tx, True)
worker = threading.Thread(target=background_command)
def probe():
    if is_edt():
        if not started.is_set():
            worker.start()
            assert started.wait(3)
        locks.append(bool(program.isLocked()))
original = db.comments(db.entry_points[0]).get('eol')
db.set_comment(db.entry_points[0], 'save reservation')
save_in_gui(AppInfo.getActiveProject(), program, WriteBoundary(), probe)
worker.join(5)
state = dialogs, locks[-1], bool(program.isLocked()), bool(program.isChanged())
db.set_comment(db.entry_points[0], original)
db.save()
state
"""
    )
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        assert await value(client, code, SECOND) == [[], True, False, False]


async def test_expired_undo_and_save_do_not_run_when_swing_becomes_available(live):
    """Hold the test GUI's event queue briefly while each operation reaches its timeout."""
    queue_work = """
import threading
from mecha_ghidra.gui.edt import post_to_edt, run_on_edt
started = threading.Event()
def hold_queue():
    started.set()
    threading.Event().wait(1.5)
post_to_edt(hold_queue)
assert started.wait(1)
"""
    state = "(db.comments(db.entry_points[0]).get('eol'), bool(program.isChanged()), str(program.getUndoName()))"
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        await value(client, "db.set_comment(db.entry_points[0], 'keep this change')", SECOND)
        before = await value(client, state, SECOND)
        assert before[0] == "keep this change" and before[1] and before[2].startswith("Mecha: ")
        await value(client, f"human_select({PROGRAM!r})")
        assert await until(client, "gui_manager().getCurrentProgram() == program")
        for operation in ("db.undo()", "db.save()", "db.gui.show(db.entry_points[0])"):
            result = await run(client, queue_work + operation, SECOND, timeout_seconds=0.5)
            assert result["status"] == "timeout", result
            # A synchronous no-op on Swing ensures every earlier message has been processed.
            assert await value(client, "run_on_edt(lambda: None)\n" + state, SECOND) == before
            assert await value(client, "gui_manager().getCurrentProgram() == program")
        await value(client, "db.undo()", SECOND)


@pytest.mark.parametrize(("reopen_immediately", "pending_action"), [(False, "save"), (True, "save"), (True, "close")])
async def test_dont_save_discards_the_edit_while_a_request_is_waiting(live, reopen_immediately, pending_action):
    discard = """
from java.awt import Container
from javax.swing import JButton
def discard_changes():
    pending = [w for w in Window.getWindows()
               if isinstance(w, Dialog) and w.isVisible() and str(w.getTitle()) == 'Save Program?']
    while pending:
        item = pending.pop()
        if isinstance(item, JButton) and str(item.getText()) == "Don't Save":
            item.doClick(0)
            return
        if isinstance(item, Container):
            pending.extend(item.getComponents())
    raise AssertionError("Ghidra's Don't Save button was not found")
run_on_edt(discard_changes)
"""
    read = "db.comments(db.entry_points[0]).get('eol')"
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        original = await value(client, read, SECOND)
        await value(client, "db.set_comment(db.entry_points[0], 'discard this edit')", SECOND)
        assert await value(client, read, SECOND) == "discard this edit" != original
        await value(
            client,
            f"""
closing = gui_program({SECOND!r})
reopened = []
def close_tab():
    manager = gui_manager()
    source = closing.getDomainFile()
    if manager.closeProgram(closing, False) and {reopen_immediately!r}:
        reopened.append(manager.openProgram(source))
post_to_edt(close_tab)
""",
        )
        assert await until(client, "modal_dialog_titles()") == ["Save Program?"]
        assert await value(client, "bool(closing.isLocked())")
        if pending_action == "save":
            # The reply deadline expires while db.save() is waiting for the prompt's lock.
            pending = structured(await client.call_tool("execute", {"program": SECOND, "code": "db.save()"}))
            assert pending["status"] == "running", pending
            await value(client, discard)
            refused = await call(client, "job", {"job_id": pending["job_id"]})
            assert refused["status"] == "error" and refused["error"]["type"] == "PROGRAM_NOT_OPEN", refused
        else:
            # Hold the close worker just before Swing takes its release. The tab
            # must still find the consumer and release it before the immediate reopen.
            await value(
                client,
                """
import threading
from mecha_ghidra.gui import backend as gui_backend
pending_release = threading.Event()
resume_release = threading.Event()
def pause_release(callback):
    gui_backend.run_on_edt = run_on_edt
    pending_release.set()
    assert resume_release.wait(30)
    return run_on_edt(callback)
gui_backend.run_on_edt = pause_release
""",
            )
            try:
                pending = structured(await client.call_tool("close_program", {"program": SECOND}))
                assert pending["status"] == "running" and await value(client, "pending_release.is_set()"), pending
                await value(client, discard)
                assert await until(client, "bool(reopened) and bool(closing.isClosed())")
            finally:
                await value(client, "gui_backend.run_on_edt = run_on_edt\nresume_release.set()")
            closed = await call(client, "job", {"job_id": pending["job_id"]})
            assert closed["status"] == "ok", closed
        assert await until(client, "bool(closing.isClosed())")
        if reopen_immediately:
            # A new tab, opened within the very same Swing callback, must show
            # the on-disk version. Close it before checking the disk again.
            assert await until(client, "bool(reopened)")
            assert await value(client, f"reopened[0] == gui_program({SECOND!r}) and reopened[0] != closing")
            assert (await call(client, "open_program", {"path": SECOND}))["unsaved"] is False
            assert await value(client, read, SECOND) == original
            await value(client, f"human_close({SECOND!r})")
            assert await until(client, "bool(reopened[0].isClosed())")
        assert (await call(client, "open_program", {"path": SECOND}))["status"] == "ok"
        assert await value(client, read, SECOND) == original


async def test_save_as_before_a_hidden_program_is_shown_leaves_it_hidden(live):
    """A plugin keeps a Program hidden while the user saves it under another name."""
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        code = f"""
from unittest.mock import patch
from ghidra.framework.model import DomainFile
from mecha_ghidra.gui import backend as gui_backend
project = AppInfo.getActiveProject()
source = project.getProjectData().getFile({UNANALYZED!r})
manager = gui_manager()
hidden = run_on_edt(lambda: manager.openProgram(source, DomainFile.DEFAULT_VERSION, ProgramManager.OPEN_HIDDEN))
def save_as_then_post(callback, **options):
    run_on_edt(lambda: source.getParent().createFile('HiddenCopy.exe', hidden, monitor))
    post_to_edt(callback, **options)
try:
    assert not manager.isVisible(hidden)
    with patch.object(gui_backend, 'post_to_edt', save_as_then_post):
        gui_backend.open_in_gui(project, source, monitor)
finally:
    hidden_path = str(hidden.getDomainFile().getPathname())
    was_shown = bool(manager.isVisible(hidden))
    run_on_edt(lambda: manager.closeProgram(hidden, True))
"""
        refused = await run(client, code)
        assert refused["status"] == "error" and refused["error"]["type"] == "PROGRAM_OPEN_FAILED", refused
        assert await value(client, "hidden_path, was_shown") == ["/HiddenCopy.exe", False]


async def test_save_as_after_the_tab_check_refuses_the_old_write(live):
    """Change the file of a real Program after its tab and file ID have been checked."""
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        await value(client, f"changing = gui_program({SECOND!r})")
        code = """
from unittest.mock import patch
edt = db._context.backend.boundary._edt
guard = edt.transaction_guard
def save_as_before_lock(target):
    target.getDomainFile().getParent().createFile('BeforeLock.exe', target, monitor)
    return guard(target)
with patch.object(edt, 'transaction_guard', save_as_before_lock):
    db.set_comment(db.entry_points[0], 'wrong target')
"""
        refused = await run(client, code, SECOND)
        assert refused["status"] == "error" and refused["error"]["type"] == "PROGRAM_NOT_OPEN", refused
        assert await value(client, "str(changing.getDomainFile().getPathname())") == "/BeforeLock.exe"
        assert await value(client, "bool(changing.isChanged())") is False
        await value(client, "human_close('/BeforeLock.exe')")
        assert await until(client, "bool(changing.isClosed())")


@pytest.mark.parametrize("reopen_immediately", [True, False])
async def test_save_as_expires_the_old_program_path(live, reopen_immediately):
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        copy_name = "Immediate.exe" if reopen_immediately else "SavedAs.exe"
        # The same call as Ghidra's SaveAsTask, with the destination already chosen.
        save_as = f"""
source = gui_program({SECOND!r})
source.getDomainFile().getParent().createFile({copy_name!r}, source, monitor)
str(source.getDomainFile().getPathname())
"""
        copy_path = "/" + copy_name
        assert await value(client, save_as) == copy_path
        if not reopen_immediately:
            assert await until(client, f"{copy_path!r} in gui_tabs()")
            refused = await run(client, "db.set_comment(db.entry_points[0], 'wrong target')", SECOND)
            assert refused["status"] == "error" and refused["error"]["type"] == "PROGRAM_NOT_OPEN", refused
        reopened = await call(client, "open_program", {"path": SECOND})
        assert reopened["status"] == "ok", (reopened, await value(client, "gui_tabs()"))
        assert await value(client, "str(program.getDomainFile().getPathname())", SECOND) == SECOND
        assert await value(client, "bool(source.isChanged())") is False
        await value(client, f"human_close({copy_path!r})")
        assert await until(client, f"{copy_path!r} not in gui_tabs()")


async def test_save_as_round_trip_never_revives_the_old_binding(live):
    """Replace the file behind a still-visible Program without checking it between Save As calls."""
    async with AnalysisClient(live.url) as client:
        await open_test_tabs(client, live)
        original = await value(client, "old_binding = True\ndb.comments(db.entry_points[0]).get('eol')", SECOND)
        round_trip = f"""
source = gui_program({SECOND!r})
old_file = source.getDomainFile()
old_id = str(old_file.getFileID())
folder = old_file.getParent()
folder.createFile('RoundTrip.exe', source, monitor)
old_file.setName('BeforeRoundTrip.exe')
folder.createFile('Second.exe', source, monitor)
bool(old_file.equals(source.getDomainFile())), old_id != str(source.getDomainFile().getFileID())
"""
        assert await value(client, round_trip) == [True, True]
        edit = "db.set_comment(db.entry_points[0], 'wrong generation')\ndb.save()"
        refused = await run(client, edit, SECOND)
        assert refused["status"] == "error" and refused["error"]["type"] == "PROGRAM_NOT_OPEN", refused
        assert (await call(client, "open_program", {"path": SECOND}))["status"] == "ok"
        assert await value(client, "'old_binding' in globals()", SECOND) is False
        assert await value(client, "db.comments(db.entry_points[0]).get('eol')", SECOND) == original


async def test_stdio_relays_attach_to_the_running_runtime_and_share_it(live):
    relay = live.workdir.relay()
    registry = live.workdir.registry()
    before = registry.read()
    async with Client(relay) as first:
        assert len((await first.list_tools()).tools) == 6
        listing = await call(first, "list_programs")
        assert listing["current"] is None
        assert (await call(first, "open_program", {"path": PROGRAM}))["already_open"]
        assert await value(first, "db.entry_points[0].name") == "mecha_entry", "and the edits made over HTTP"
        async with Client(relay) as second:
            await call(second, "open_program", {"path": PROGRAM})
            await call(second, "open_program", {"path": SECOND})
            results: dict[str, object] = {}

            async def ask(key: str, client: Client, program: str) -> None:
                results[key] = await value(client, "db.info.name", program)

            async with anyio.create_task_group() as group:
                group.start_soon(ask, "first", first, PROGRAM)
                group.start_soon(ask, "second", second, SECOND)
            assert results == {"first": "WinHelloCPP.exe", "second": "Second.exe"}
            # The edit is shared, while each relay owns its Python variables.
            await value(first, "shared_between_relays = 41")
            assert await value(second, "'shared_between_relays' in globals()", PROGRAM) is False
            await call(second, "close_program", {"program": PROGRAM})
            assert await value(first, "shared_between_relays + 1", PROGRAM) == 42
    after = registry.read()
    assert after.runtime_id == before.runtime_id and after.pid == live.process.pid, "no relay started a runtime"
    assert live.process.poll() is None, "the runtime outlives its clients"


async def test_after_ghidra_exits_the_relay_answers_runtime_unavailable(live):
    """Last: SIGTERM is Ghidra's own exit.  Nothing is unsaved, so no prompt holds it up."""
    registry = live.workdir.registry()
    async with Client(live.workdir.relay()) as client:
        assert (await call(client, "list_programs"))["status"] == "ok"
        code = await anyio.to_thread.run_sync(live.stop)
        if os.name != "nt":
            assert code == 0, f"Ghidra did not exit by itself: {code}\n{live.log()}"
            assert "asking the Ghidra GUI to exit" in live.log()
        gone = structured(await client.call_tool("execute", {"code": "1"}))
        assert gone["status"] == "error" and gone["error"]["type"] == "RUNTIME_UNAVAILABLE", gone
        assert "does not start it again" in gone["error"]["message"]
        again = structured(await client.call_tool("list_programs", {}))
        assert again["error"]["type"] == "RUNTIME_UNAVAILABLE"
    assert not registry.runtime_alive() and not alive(live.process.pid)


async def ghidra_asks_before_it_exits_with_unsaved_changes(client: Client, pid: int) -> None:
    """SIGTERM is File > Exit: Ghidra's own save prompt, once, and Cancel keeps Ghidra and the server running."""

    async def dialogs() -> list[str]:
        return (await call(client, "list_programs"))["gui"]["modal_dialogs"]

    async def dialogs_after(seconds: float, wanted: bool) -> list[str]:
        deadline = time.monotonic() + seconds
        while bool(found := await dialogs()) != wanted and time.monotonic() < deadline:
            await anyio.sleep(0.2)
        return found

    await value(client, SETUP + "db.set_comment(base, 'unsaved')")
    os.kill(pid, signal.SIGTERM)
    asked = await dialogs_after(20, True)
    assert len(asked) == 1 and "Save" in asked[0], f"Ghidra did not ask about the unsaved program: {asked}"
    os.kill(pid, signal.SIGTERM)  # a second signal while the prompt is up must not stack another one
    await anyio.sleep(1.5)
    assert await dialogs() == asked and alive(pid)
    assert await value(client, "len(db.functions)") > 100, "calls go on while the prompt waits"
    await value(client, "human_dismiss_dialogs()")  # the user cancels: Ghidra stays
    assert await dialogs_after(20, False) == []
    await anyio.sleep(1.0)
    assert alive(pid) and await value(client, "listing.getComment(CommentType.EOL, base)") == "unsaved"
    # Saved, so the exit that ends this test needs nobody's answer.
    assert await value(client, "db.save()\nbool(program.isChanged())") is False


CLOSE_PROJECT = """
from docking import DefaultActionContext
from ghidra.framework.main import AppInfo
from mecha_ghidra.gui.edt import post_to_edt
close_project = [a for a in AppInfo.getFrontEndTool().getAllActions() if str(a.getName()) == 'Close Project'][0]
post_to_edt(lambda: close_project.actionPerformed(DefaultActionContext()))  # File > Close Project
"""


async def the_runtime_gives_up_a_project_the_user_closed(client: Client, registry) -> None:
    """From then on every call says so, and the registry is free for a new runtime of that project."""
    await value(client, CLOSE_PROJECT)
    deadline = time.monotonic() + 60 * TIME_SCALE
    while (listing := await call(client, "list_programs"))["status"] == "ok" and time.monotonic() < deadline:
        await anyio.sleep(0.3)
    assert listing["status"] == "error" and listing["error"]["type"] == "PROJECT_CLOSED", listing
    assert (await call(client, "open_program", {"path": PROGRAM}))["error"]["type"] == "PROJECT_CLOSED"
    assert (await run(client, "1"))["error"]["type"] == "PROGRAM_NOT_OPEN"
    while (registry.runtime_alive() or registry.read() is not None) and time.monotonic() < deadline:
        await anyio.sleep(0.3)
    assert not registry.runtime_alive() and registry.read() is None


async def test_a_busy_port_ends_the_runtime_before_ghidra_starts(prepared, tmp_path):
    """No window: the listener is the first thing a runtime needs, and without it Ghidra is not started."""
    workdir = Workdir(tmp_path / "busy-port", prepared)
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        command = [
            sys.executable, "-m", "mecha_ghidra", "--backend", "gui", "--transport", "http",
            "--port", str(taken.getsockname()[1]), "--project-location", str(workdir.gpr),
        ]  # fmt: skip
        log_path = workdir.root / "runtime.log"
        with log_path.open("w") as log:
            process = subprocess.Popen(command, cwd=ROOT, env=workdir.environment(), stdout=log, stderr=log)
            try:
                code = await anyio.to_thread.run_sync(process.wait, 120 * TIME_SCALE)
            finally:
                if process.poll() is None:
                    stop_process(process.pid, popen=process)
    assert code == 1, log_path.read_text()
    address_in_use = getattr(errno, "WSAEADDRINUSE", errno.EADDRINUSE)
    assert f"[errno {address_in_use}]" in log_path.read_text().lower()
    assert "Opening project" not in log_path.read_text(), "GhidraRun must not have started"
    registry = workdir.registry()
    assert not registry.runtime_alive() and registry.read().state == "failed"


@pytest.mark.skipif(os.name == "nt", reason=SDK_JOB_OBJECT)
async def test_a_relay_starts_a_detached_runtime_that_outlives_it(prepared, tmp_path):
    """The stdio path an MCP client takes when no Ghidra runs yet (a second Ghidra window opens briefly)."""
    workdir = Workdir(tmp_path / "detached", prepared)
    registry = workdir.registry()
    pid = None
    try:
        async with Client(workdir.relay(None, "--reply-deadline-seconds", "2", "--open", SECOND)) as client:
            assert len((await client.list_tools()).tools) == 6
            record = registry.read()
            pid = record.pid
            assert registry.runtime_alive() and pid != os.getpid()
            assert record.endpoint.startswith("http://127.0.0.1:") and len(record.token) >= 32
            await wait_until_ready(client, lambda: registry.log_path.read_text(errors="replace")[-6000:])
            # --open reached the runtime the relay started: the program gets its tab once Ghidra is up.
            deadline = time.monotonic() + 60 * TIME_SCALE
            while not (listing := await call(client, "list_programs"))["programs"] and time.monotonic() < deadline:
                await anyio.sleep(0.3)
            assert [entry["program"] for entry in listing["programs"]] == [SECOND], listing
            card = await call(client, "open_program", {"path": PROGRAM})
            assert card["status"] == "ok" and card["analysis"] == "already_analyzed"
            assert await value(client, "len(db.functions)") > 100
        # The client and its relay are gone; Ghidra and its programs stay.
        assert registry.runtime_alive() and alive(pid)
        assert registry.read().state == "ready"
        async with httpx2.AsyncClient(trust_env=False) as http:
            headers = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
            assert (await http.post(record.endpoint, json=INITIALIZE, headers=headers)).status_code == 401
        async with Client(workdir.relay()) as again:
            await call(again, "open_program", {"path": PROGRAM})
            listing = await call(again, "list_programs")
            assert [entry["program"] for entry in listing["programs"]] == [SECOND, PROGRAM], "the same runtime"
            assert registry.read().pid == pid
            if os.name != "nt":
                await ghidra_asks_before_it_exits_with_unsaved_changes(again, pid)
            await the_runtime_gives_up_a_project_the_user_closed(again, registry)
        assert alive(pid), "a plain Ghidra now: it is the user's to exit"
    finally:
        if pid is not None:
            await anyio.to_thread.run_sync(stop_process, pid)
            assert not alive(pid), "the detached runtime is still running"
    assert not registry.runtime_alive()
