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
        assert gone["error"]["type"] == "PROGRAM_NOT_OPEN" and "closed in Ghidra" in gone["error"]["message"]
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
        started = time.monotonic()
        envelope = await run(client, code, timeout_seconds=3)
        assert envelope["status"] == "timeout", envelope
        assert time.monotonic() - started < 30
        after = await value(
            client,
            "(listing.getComment(CommentType.EOL, base.add(4)), program.getCurrentTransactionInfo() is None,"
            " str(program.getUndoName()), db.gui.context()['tool'])",
        )
        assert after == [None, True, "Set Comment", "CodeBrowser"], "rolled back, and the GUI thread is free again"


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
