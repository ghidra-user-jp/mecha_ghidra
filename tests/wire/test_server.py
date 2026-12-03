"""The MCP surface, driven by the SDK's client over in-memory streams (no JVM)."""

from __future__ import annotations

import json
import time

import anyio
import pytest
from jsonschema import Draft202012Validator
from mcp import Client, MCPError
from mcp.types import INVALID_PARAMS

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server import app as app_module
from mecha_ghidra.server.app import MechaServer
from tests.fakes import FakeBackend

pytestmark = pytest.mark.anyio
TOOLS_LIST_BUDGET_CHARS = 24_000
TOOL_NAMES = ["execute", "search", "open_program", "list_programs", "close_program", "job"]


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(params=["legacy", "auto"])
def mode(request):
    return request.param


def make_app(backend=None, **settings) -> MechaServer:
    gate = StartupGate()
    gate.mark_ready()
    options = {"default_timeout": 20.0, "reply_deadline": 5.0}
    options.update(settings)
    return MechaServer(Settings(**options), backend or FakeBackend(), gate)


@pytest.fixture
def app():
    server = make_app()
    yield server
    server.shutdown()


def structured(result) -> dict:
    assert result.structured_content is not None
    return result.structured_content


def text(result) -> str:
    return result.content[0].text


async def opened(client, path="/bin/sample.exe"):
    result = await client.call_tool("open_program", {"path": path})
    assert structured(result)["status"] == "ok", text(result)
    return result


async def test_tools_list_is_small_and_complete(app, mode):
    async with Client(app.server, mode=mode) as client:
        listed = await client.list_tools()
    assert [tool.name for tool in listed.tools] == TOOL_NAMES
    payload = json.dumps([tool.model_dump(by_alias=True, exclude_none=True) for tool in listed.tools])
    assert len(payload) <= TOOLS_LIST_BUDGET_CHARS, len(payload)
    for tool in listed.tools:
        Draft202012Validator.check_schema(tool.input_schema)
        Draft202012Validator.check_schema(tool.output_schema)
        assert tool.output_schema["$schema"].endswith("2020-12/schema")
        assert tool.annotations is not None and tool.annotations.title
    by_name = {tool.name: tool for tool in listed.tools}
    execute = by_name["execute"].annotations
    assert (execute.read_only_hint, execute.destructive_hint, execute.open_world_hint) == (False, True, True)
    assert by_name["search"].annotations.read_only_hint is True
    assert by_name["list_programs"].annotations.read_only_hint is True
    assert "class Database" in by_name["execute"].description


async def test_open_then_execute(app, mode):
    async with Client(app.server, mode=mode) as client:
        card = structured(await opened(client))
        assert card["program"] == "/sample.exe" and card["analysis"] == "completed"
        result = await client.call_tool("execute", {"code": "values = [1, 2, 3]\nsum(values)"})
        assert result.is_error is False
        assert structured(result)["result"] == 6
        assert text(result).startswith("[ok] /sample.exe")
        again = await client.call_tool("execute", {"code": "values + [4]", "program": "sample.exe"})
        assert structured(again)["result"] == [1, 2, 3, 4]


async def test_python_errors_are_tool_errors_the_model_can_read(app, mode):
    async with Client(app.server, mode=mode) as client:
        await opened(client)
        result = await client.call_tool("execute", {"code": "missing_name + 1"})
    assert result.is_error is True
    payload = structured(result)
    assert payload["status"] == "error" and payload["error"]["type"] == "NameError"
    assert "Traceback" in text(result) and "missing_name" in text(result)


async def test_execute_without_a_program(app, mode):
    async with Client(app.server, mode=mode) as client:
        result = await client.call_tool("execute", {"code": "1"})
    assert result.is_error is True
    assert structured(result)["error"]["type"] == "PROGRAM_NOT_OPEN"
    assert "open_program" in text(result)


async def test_bad_arguments_are_tool_errors(app, mode):
    async with Client(app.server, mode=mode) as client:
        result = await client.call_tool("execute", {"source": "1"})
        assert result.is_error is True
        assert structured(result)["error"]["type"] == "INVALID_ARGUMENTS"
        assert "code" in text(result)
        limited = await client.call_tool("search", {"query": "x", "limit": 0})
        assert structured(limited)["error"]["type"] == "INVALID_ARGUMENTS"


async def test_unknown_tool_is_a_protocol_error(app, mode):
    async with Client(app.server, mode=mode) as client:
        with pytest.raises(MCPError) as raised:
            await client.call_tool("no_such_tool", {})
    assert raised.value.error.code == INVALID_PARAMS


async def test_search_needs_no_ghidra(mode):
    gate = StartupGate()  # never started: Ghidra is "still starting"
    server = MechaServer(Settings(reply_deadline=0.3), FakeBackend(), gate)
    try:
        async with Client(server.server, mode=mode) as client:
            found = await client.call_tool("search", {"query": "who calls import"})
            assert structured(found)["results"][0]["name"] == "recipe:callers_of_imports"
            assert "recipe:callers_of_imports" in text(found)
            pending = await client.call_tool("list_programs", {})
            assert pending.is_error is True
            assert structured(pending)["error"]["type"] == "STARTUP_PENDING"
    finally:
        server.shutdown()


async def test_failed_startup_is_reported_on_every_call(mode):
    gate = StartupGate()

    def fail(_gate):
        raise MechaError("STARTUP_FAILED", "no JDK", hint="install one")

    gate.start(fail)
    server = MechaServer(Settings(), FakeBackend(), gate)
    try:
        async with Client(server.server, mode=mode) as client:
            result = await client.call_tool("execute", {"code": "1"})
        assert structured(result)["error"]["type"] == "STARTUP_FAILED"
        assert "no JDK" in text(result) and "install one" in text(result)
    finally:
        server.shutdown()


async def test_a_long_call_is_deferred_and_followed_up(mode):
    server = make_app(reply_deadline=0.4)
    try:
        async with Client(server.server, mode=mode) as client:
            await opened(client)
            started = time.monotonic()
            running = await client.call_tool("execute", {"code": "import time\ntime.sleep(1.2)\n'late'"})
            assert time.monotonic() - started < 1.1
            payload = structured(running)
            assert running.is_error is False
            assert payload["status"] == "running" and payload["program"] == "/sample.exe"
            assert payload["job_id"] in text(running)
            busy = structured(await client.call_tool("execute", {"code": "2"}))
            assert busy["status"] == "busy" and busy["busy_with"]["job_id"] == payload["job_id"]
            still = structured(await client.call_tool("job", {"job_id": payload["job_id"], "wait_seconds": 0.05}))
            assert still["status"] == "running"
            done = structured(await client.call_tool("job", {"job_id": payload["job_id"], "wait_seconds": 5}))
            if done["status"] == "running":  # the reply deadline also bounds the job tool
                done = structured(await client.call_tool("job", {"job_id": payload["job_id"]}))
                if done["status"] == "running":
                    done = structured(await client.call_tool("job", {"job_id": payload["job_id"]}))
            assert done["status"] == "ok" and done["result"] == "late"
            assert structured(await client.call_tool("execute", {"code": "3"}))["result"] == 3
    finally:
        server.shutdown()


async def test_job_cancel_stops_the_work(mode):
    server = make_app(reply_deadline=0.3)
    try:
        async with Client(server.server, mode=mode) as client:
            await opened(client)
            running = structured(await client.call_tool("execute", {"code": "while True:\n    pass"}))
            assert running["status"] == "running"
            cancelled = await client.call_tool("job", {"job_id": running["job_id"], "action": "cancel"})
            assert structured(cancelled)["status"] == "cancelled"
            assert cancelled.is_error is True
            assert structured(await client.call_tool("execute", {"code": "'free again'"}))["result"] == "free again"
            unknown = await client.call_tool("job", {"job_id": "nope"})
            assert structured(unknown)["error"]["type"] == "JOB_NOT_FOUND"
    finally:
        server.shutdown()


async def test_reply_deadline_zero_waits_for_the_result(mode):
    server = make_app(reply_deadline=0.0)
    try:
        async with Client(server.server, mode=mode) as client:
            await opened(client)
            result = structured(await client.call_tool("execute", {"code": "import time\ntime.sleep(0.6)\n'waited'"}))
        assert result["status"] == "ok" and result["result"] == "waited"
    finally:
        server.shutdown()


async def test_open_program_defers_a_long_analysis(mode):
    server = make_app(FakeBackend(analysis_seconds=1.0), reply_deadline=0.3)
    try:
        async with Client(server.server, mode=mode) as client:
            running = structured(await client.call_tool("open_program", {"path": "/bin/big.exe"}))
            assert running["status"] == "running" and running["phase"] == "analyzing"
            listing = structured(await client.call_tool("list_programs", {}))
            assert listing["programs"][0]["busy_with"]["kind"] == "open_program"
            assert listing["jobs"][0]["job_id"] == running["job_id"]
            card = running
            for _ in range(6):
                card = structured(await client.call_tool("job", {"job_id": running["job_id"]}))
                if card["status"] != "running":
                    break
            assert card["status"] == "ok" and card["analysis"] == "completed" and card["program"] == "/big.exe"
    finally:
        server.shutdown()


async def test_list_and_close(app, mode):
    async with Client(app.server, mode=mode) as client:
        await opened(client)
        listing = structured(await client.call_tool("list_programs", {}))
        assert listing["current"] == "/sample.exe"
        assert listing["programs"][0]["analyzed"] is True
        closed = structured(await client.call_tool("close_program", {}))
        assert closed["closed"] == "/sample.exe" and closed["status"] == "ok"
        assert structured(await client.call_tool("list_programs", {}))["programs"] == []


async def test_resources(app, mode):
    async with Client(app.server, mode=mode) as client:
        resources = await client.list_resources()
        assert [str(resource.uri) for resource in resources.resources] == ["ghidra://docs/api", "ghidra://docs/recipes"]
        templates = await client.list_resource_templates()
        assert templates.resource_templates[0].uri_template == "ghidra://docs/recipes/{name}"
        api = await client.read_resource("ghidra://docs/api")
        assert "class Database" in api.contents[0].text
        index = await client.read_resource("ghidra://docs/recipes")
        assert "callers_of_imports: Who calls" in index.contents[0].text
        recipe = await client.read_resource("ghidra://docs/recipes/overview")
        assert "db.info" in recipe.contents[0].text
        with pytest.raises(MCPError):
            await client.read_resource("ghidra://docs/recipes/does_not_exist")


async def test_progress_is_sent_while_waiting(monkeypatch):
    monkeypatch.setattr(app_module, "PROGRESS_INTERVAL_SECONDS", 0.1)
    server = make_app()
    seen: list[tuple[float, str | None]] = []

    async def on_progress(progress, total, message):
        seen.append((progress, message))

    try:
        async with Client(server.server, mode="legacy") as client:
            await opened(client)
            result = await client.call_tool(
                "execute", {"code": "import time\ntime.sleep(0.6)\n'done'"}, progress_callback=on_progress
            )
        assert structured(result)["result"] == "done"
        assert len(seen) >= 2 and all(message == "execute" for _value, message in seen)
        assert seen == sorted(seen)
    finally:
        server.shutdown()


async def test_client_cancellation_stops_the_job():
    server = make_app(reply_deadline=30.0)
    try:
        async with Client(server.server, mode="legacy") as client:
            await opened(client)
            with anyio.move_on_after(0.5):
                await client.call_tool("execute", {"code": "while True:\n    pass"})
            with anyio.fail_after(10):  # the server shares this event loop: wait without blocking it
                while server.jobs.running():
                    await anyio.sleep(0.05)
            assert structured(await client.call_tool("execute", {"code": "'usable'"}))["result"] == "usable"
    finally:
        server.shutdown()


async def test_text_and_structured_content_carry_the_same_facts(app):
    code = (
        "print('printed line')\n"
        "db.write('label things', lambda: None)\n"
        "[{'name': 'item%d' % i, 'value': i} for i in range(400)]"
    )
    async with Client(app.server) as client:
        await opened(client)
        result = await client.call_tool("execute", {"code": code, "max_output_chars": 600})
    payload, rendered = structured(result), text(result)
    assert payload["truncated"]["total_items"] == 400
    assert f"showing {payload['truncated']['shown_items']} of 400 items" in rendered
    assert "printed line" in rendered and payload["stdout"] == "printed line\n"
    assert "label things" in rendered and payload["changes"][0]["example"] == "label things"
    assert "modified" in rendered and payload["modified"] is True
    assert json.dumps(payload["result"][0], separators=(",", ":")) in rendered
    assert "`_`" in rendered


async def test_search_from_code_uses_the_same_index(app):
    async with Client(app.server) as client:
        await opened(client)
        result = structured(
            await client.call_tool("execute", {"code": "search('rename function')['results'][0]['name']"})
        )
    assert result["result"] in ("Function.rename", "db.rename")


async def test_gui_backend_refuses_import_options():
    from mecha_ghidra.runtime.backend import Capabilities

    backend = FakeBackend(capabilities=Capabilities(import_files=False, analyze=False, save_on_close=False, gui=True))
    server = make_app(backend)
    try:
        async with Client(server.server) as client:
            refused = structured(await client.call_tool("open_program", {"path": "/x.bin", "loader": "BinaryLoader"}))
            assert refused["error"]["type"] == "GUI_UNSUPPORTED"
            refused = structured(await client.call_tool("open_program", {"path": "/x.bin", "analyze": True}))
            assert refused["error"]["type"] == "GUI_UNSUPPORTED"
            listed = {tool.name: tool for tool in (await client.list_tools()).tools}
            assert "user's Ghidra" in listed["open_program"].description
            assert listed["close_program"].annotations.destructive_hint is False
    finally:
        server.shutdown()


async def test_cancelling_a_request_during_admission_never_runs_it(app, monkeypatch):
    import threading
    import time

    from mecha_ghidra.runtime.backend import OpenSpec
    from mecha_ghidra.server.tools import ExecuteInput

    assert app.workspace.start_open(OpenSpec("/sample")).done.wait(5)
    session = app.workspace.resolve(None)
    release = session.namespace["release"] = threading.Event()
    first = app.jobs.create("execute", session.key)
    assert session.submit(first, session.execute("release.wait(5)", timeout=10, max_output_chars=500), wait=1)
    waiting = threading.Event()
    submit = session.submit
    pending = []

    def observe(job, *args, **kwargs):
        pending.append(job)
        waiting.set()
        return submit(job, *args, **kwargs)

    monkeypatch.setattr(session, "submit", observe)
    try:
        async with anyio.create_task_group() as group:
            group.start_soon(
                app._execute,
                None,
                ExecuteInput(code="after_cancel = True"),
                time.monotonic(),
                app.jobs.create("execute", session.key),
            )
            assert await anyio.to_thread.run_sync(waiting.wait, 3)
            group.cancel_scope.cancel()
    finally:
        release.set()
    assert first.done.wait(5)
    assert pending[0].done.wait(3) and pending[0].result["status"] == "cancelled"
    assert "after_cancel" not in session.namespace


async def test_clients_have_independent_targets_namespaces_and_close(app, mode):
    import threading

    async with Client(app.server, mode=mode) as a, Client(app.server, mode=mode) as b:

        async def execute(client, code, **options):
            return structured(await client.call_tool("execute", {"code": code, **options}))

        await opened(a, "/bin/first")
        await opened(b, "/bin/second")
        assert (await execute(a, "1"))["program"] == "/first"
        await opened(b, "/bin/first")
        assert (await execute(a, "own = 7\n7"))["result"] == 7
        assert (await execute(b, "'own' in globals()"))["result"] is False
        assert (await execute(a, "_"))["result"] == 7
        await execute(a, "db.write('shared change', lambda: None)")
        assert (await execute(b, "program.changed"))["result"]
        await execute(b, "other = programs['/first']", program="/second")
        shared = app.backend.files["/first"]
        shared.entered, shared.resume = threading.Event(), threading.Event()
        async with anyio.create_task_group() as group:
            group.start_soon(execute, a, "program.entered.set()\nprogram.resume.wait(8)")
            try:
                assert await anyio.to_thread.run_sync(shared.entered.wait, 3)
                released = structured(await b.call_tool("close_program", {"save": False}))
            finally:
                shared.resume.set()
        assert released["released"] and released["current"] == "/second"
        assert (await execute(a, "own"))["result"] == 7
        assert (await execute(b, "1", program="/first"))["error"]["type"] == "PROGRAM_NOT_OPEN"
        assert (await execute(b, "other.write('stale binding', lambda: None)"))["error"]["type"] == "PROGRAM_NOT_OPEN"


async def test_closing_a_program_another_client_holds_saves_it_and_keeps_it_open(app, mode):
    """The other holder may be a client that left without closing: the changes must not wait for its close."""
    async with Client(app.server, mode=mode) as a, Client(app.server, mode=mode) as b:
        await opened(a)
        await opened(b)
        await a.call_tool("execute", {"code": "program.changed = True"})
        program = app.backend.files["/sample.exe"]
        saves = program.saved
        released = structured(await a.call_tool("close_program", {}))
        assert released["released"] and released["saved"] is True and "note" not in released
        assert program.saved == saves + 1 and not program.changed and not program.closed
        assert structured(await b.call_tool("execute", {"code": "1"}))["result"] == 1
        await b.call_tool("execute", {"code": "program.changed = True"})
        kept = structured(await b.call_tool("close_program", {"save": False}))
        assert kept["saved"] is False and program.closed, "the last holder's close closes it, saving only if asked"


async def test_a_release_does_not_wait_for_the_other_clients_call_in_order_to_save(app, mode):
    import threading

    async with Client(app.server, mode=mode) as a, Client(app.server, mode=mode) as b:
        await opened(a)
        await opened(b)
        await a.call_tool("execute", {"code": "program.changed = True"})
        program = app.backend.files["/sample.exe"]
        program.entered, program.resume = threading.Event(), threading.Event()
        async with anyio.create_task_group() as group:
            group.start_soon(b.call_tool, "execute", {"code": "program.entered.set()\nprogram.resume.wait(8)"})
            try:
                assert await anyio.to_thread.run_sync(program.entered.wait, 3)
                released = structured(await a.call_tool("close_program", {}))
            finally:
                program.resume.set()
        assert released["released"] and released["saved"] is False
        assert "not saved" in released["note"] and program.changed, "said, so the model can save explicitly"


async def test_close_program_answers_within_the_reply_deadline_while_an_open_holds_the_workspace(mode):
    """An import, or a GUI open that waits for the user at a dialog, must not hold a close without an answer."""

    class SlowOpen(FakeBackend):
        def open_program(self, spec, monitor, phase):
            if "slow" in spec.path:
                time.sleep(1.5)
            return super().open_program(spec, monitor, phase)

    server = make_app(SlowOpen(), reply_deadline=0.3)
    try:
        async with Client(server.server, mode=mode) as client:
            await opened(client, "/bin/quick.exe")
            assert structured(await client.call_tool("open_program", {"path": "/bin/slow.exe"}))["status"] == "running"
            started = time.monotonic()
            closing = structured(await client.call_tool("close_program", {"program": "/quick.exe"}))
            assert time.monotonic() - started < 1.0 and closing["status"] == "running", closing
            assert closing["kind"] == "close_program" and closing["job_id"] == closing["operation_id"]
            deadline = time.monotonic() + 10
            while closing["status"] == "running" and time.monotonic() < deadline:
                closing = structured(await client.call_tool("job", {"job_id": closing["job_id"], "wait_seconds": 1}))
            assert closing["status"] == "ok" and closing["closed"] == "/quick.exe", closing
    finally:
        server.shutdown()


async def test_job_reports_worker_exit_and_commits_after_initial_timeout(monkeypatch):
    import mecha_ghidra.runtime.session as sessions

    app = make_app(reply_deadline=1)
    monkeypatch.setattr(sessions, "JAVA_INTERRUPT_GRACE_SECONDS", 0.01)
    monkeypatch.setattr(sessions, "ABANDON_GRACE_SECONDS", 0.01)
    try:
        async with Client(app.server) as client:
            await opened(client)
            result = structured(
                await client.call_tool(
                    "execute",
                    {
                        "code": "import time\ndb.write('first edit', lambda: None)\ntime.sleep(.55)",
                        "timeout_seconds": 0.15,
                    },
                )
            )
            assert result["status"] == "running" and result["still_running"]
            done = structured(await client.call_tool("job", {"job_id": result["job_id"]}))
            assert done["status"] == "timeout" and not done.get("still_running")
            assert done["changes"][0]["count"] == 1 and done["unsaved"]
    finally:
        app.shutdown()


async def test_operation_receipts_survive_restart_and_block_reexecution(tmp_path):
    import subprocess
    import sys
    from uuid import uuid4

    app = make_app(project_location=tmp_path)
    operation = uuid4().hex
    arguments = {
        "operation_id": operation,
        "program": "/sample.exe",
        "code": "db.write('change', lambda: None)\ndb.save()\n99",
    }
    try:
        async with Client(app.server) as client:
            await opened(client)
            first = structured(await client.call_tool("execute", arguments))
            assert first["result"] == 99 and first["operation_id"] == operation
            retry = structured(await client.call_tool("execute", arguments))
            assert retry["result"] == 99 and len(app.backend.undo_stack) == 1
            conflict = structured(await client.call_tool("execute", dict(arguments, code="123")))
            assert conflict["error"]["type"] == "OPERATION_ID_CONFLICT"
    finally:
        app.shutdown()
    # Exit the disposable server inside the snippet after its transaction commits.
    interrupted = uuid4().hex
    crash = """
import sys
from pathlib import Path
import anyio
from mcp import Client
from tests.wire.test_server import make_app, opened

async def run():
    app = make_app(project_location=Path(sys.argv[1]))
    async with Client(app.server) as client:
        await opened(client)
        await client.call_tool("execute", {"operation_id":sys.argv[2],
            "code":"import os\\ndb.write('change', lambda: None)\\nos._exit(77)"})

anyio.run(run)
"""
    stopped = subprocess.run([sys.executable, "-c", crash, str(tmp_path), interrupted], timeout=30)
    assert stopped.returncode == 77
    restarted = make_app(project_location=tmp_path)
    try:
        async with Client(restarted.server) as client:
            receipt = structured(await client.call_tool("job", {"job_id": operation}))
            assert receipt["receipt"] and receipt["program"] == "/sample.exe"
            assert receipt["status"] == "ok" and receipt["unsaved"] is False
            assert {e["kind"] for e in receipt["effects"]} == {"write", "save"}
            history = structured(await client.call_tool("job", {"job_id": operation, "action": "history"}))
            assert [(e["kind"], e["description"]) for e in history["events"]] == [("write", "change"), ("save", "")]
            assert "result" not in receipt and "code" not in receipt
            assert structured(await client.call_tool("execute", arguments))["receipt"]
            unknown = structured(await client.call_tool("job", {"job_id": interrupted}))
            assert unknown["error"]["type"] == "OPERATION_OUTCOME_UNKNOWN"
            assert unknown["effects"] == [{"program": "/sample.exe", "kind": "write", "count": 1}]
    finally:
        restarted.shutdown()
