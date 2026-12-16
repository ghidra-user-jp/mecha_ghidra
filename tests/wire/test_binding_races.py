"""Closing a program and cancelling work across competing calls."""

from __future__ import annotations

import threading

import anyio
import pytest
from mcp import Client

from mecha_ghidra.runtime.backend import OpenSpec, ProgramHandle
from mecha_ghidra.runtime.startup import StartupGate
from tests.fakes import FakeBackend, FakeProgram
from tests.wire.test_server import make_app, opened, structured

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def wait_for_result(client, job_id):
    with anyio.fail_after(5):
        while True:
            result = structured(await client.call_tool("job", {"job_id": job_id}))
            if result["status"] != "running":
                return result


@pytest.mark.parametrize("program", [None, "/manual"])
async def test_execute_waiting_for_startup_never_follows_a_manual_open(monkeypatch, program):
    entered, resume, waiting = threading.Event(), threading.Event(), threading.Event()
    server = make_app()
    analyze = server.backend.analyze
    startup_binding = server._startup_binding

    def hold_analysis(handle, monitor):
        entered.set()
        assert resume.wait(5)
        return analyze(handle, monitor)

    async def wait_for_startup(*args):
        waiting.set()
        return await startup_binding(*args)

    monkeypatch.setattr(server.backend, "analyze", hold_analysis)
    monkeypatch.setattr(server, "_startup_binding", wait_for_startup)
    startup = server.workspace.start_open(OpenSpec("/startup"))
    try:
        assert await anyio.to_thread.run_sync(entered.wait, 2)
        async with Client(server.server) as client:
            reply = {}

            async def execute():
                args = {"program": program, "code": "db.write('pinned', lambda: None)\nprogram.getName()"}
                reply.update(structured(await client.call_tool("execute", args)))

            async with anyio.create_task_group() as group:
                group.start_soon(execute)
                assert await anyio.to_thread.run_sync(waiting.wait, 2)
                manual = await client.call_tool("open_program", {"path": "/manual", "analyze": False})
                assert structured(manual)["current"]
                resume.set()
            assert startup.result["status"] == "ok"
            if program is None:
                assert reply["status"] == "ok" and reply["result"] == "startup"
                assert server.backend.files["/startup"].changed
            else:
                assert reply["error"]["type"] == "PROGRAM_NOT_OPEN"
            assert not server.backend.files["/manual"].changed
            assert structured(await client.call_tool("list_programs", {}))["current"] == "/manual"
    finally:
        resume.set()
        server.shutdown()


@pytest.mark.parametrize("outcome", ["ok", "busy", "error"])
async def test_only_successful_listings_preserve_their_target_without_claiming_programs(monkeypatch, outcome):
    server = make_app(reply_deadline=0.25 if outcome == "busy" else 5)
    workspace = server.workspace
    entered, resume = threading.Event(), threading.Event()
    reading, finish = threading.Event(), threading.Event()
    analyze = server.backend.analyze
    project_files = server.backend.project_files

    def read_files():
        reading.set()
        if outcome == "busy":
            assert finish.wait(5)
        if outcome == "error":
            raise OSError("listing failed")
        return project_files()

    def slow(handle, monitor):
        entered.set()
        assert resume.wait(5)
        return analyze(handle, monitor)

    try:
        first = workspace.start_open(OpenSpec("/a", analyze=False))
        assert await anyio.to_thread.run_sync(first.done.wait, 2)
        monkeypatch.setattr(server.backend, "analyze", slow)
        second = workspace.start_open(OpenSpec("/b"))
        async with Client(server.server) as client:
            assert await anyio.to_thread.run_sync(entered.wait, 2)
            with monkeypatch.context() as patch:
                patch.setattr(server.backend, "project_files", read_files)
                listing = structured(await client.call_tool("list_programs", {}))
                assert reading.is_set() and listing["status"] == outcome
                assert listing.get("current") == ("/a" if outcome == "ok" else None)
            finish.set()
            assert not workspace._leases.by_owner
            resume.set()
            assert await anyio.to_thread.run_sync(second.done.wait, 2)
            assert workspace.list("new")["current"] == "/b"
            result = await client.call_tool("execute", {"code": "db.write('marker', lambda: None)"})
            expected = "/a" if outcome == "ok" else "/b"
            assert structured(result)["program"] == expected
            assert [key for key, f in server.backend.files.items() if f.changed] == [expected]
            assert structured(await client.call_tool("list_programs", {}))["current"] == expected
    finally:
        finish.set()
        resume.set()
        server.shutdown()


async def test_listing_cannot_remember_a_program_missing_from_its_snapshot(monkeypatch):
    server = make_app()
    workspace = server.workspace
    entered, resume = threading.Event(), threading.Event()
    describe, analyze = server.backend.describe, server.backend.analyze

    def slow_description(handle, **kwargs):
        if handle.key == "/a":
            entered.set()
            assert resume.wait(5)
        return describe(handle, **kwargs)

    analyzing, complete = threading.Event(), threading.Event()

    def slow_analysis(handle, monitor):
        analyzing.set()
        assert complete.wait(5)
        return analyze(handle, monitor)

    try:
        assert workspace.start_open(OpenSpec("/a", analyze=False)).done.wait(2)
        monkeypatch.setattr(server.backend, "describe", slow_description)
        monkeypatch.setattr(server.backend, "analyze", slow_analysis)
        async with Client(server.server) as client:

            async def interleave():
                assert await anyio.to_thread.run_sync(entered.wait, 2)
                assert workspace.start_open(OpenSpec("/b", analyze=False)).done.wait(2)
                last = workspace.start_open(OpenSpec("/c"))
                assert await anyio.to_thread.run_sync(analyzing.wait, 2)
                resume.set()
                assert await anyio.to_thread.run_sync(last.done.wait, 5)

            async with anyio.create_task_group() as group:
                group.start_soon(interleave)
                listing = structured(await client.call_tool("list_programs", {}))
                complete.set()
            assert listing["current"] is None and [p["program"] for p in listing["programs"]] == ["/a"]
            result = await client.call_tool("execute", {"code": "db.write('marker', lambda: None)"})
            assert structured(result)["program"] == "/c"
    finally:
        resume.set()
        complete.set()
        server.shutdown()


@pytest.mark.parametrize("invalidate", [None, "closed", "listed", "released"])
async def test_implicit_startup_waiters_share_the_first_selected_program(monkeypatch, invalidate):
    server = make_app()
    analyze, startup_binding = server.backend.analyze, server._startup_binding
    gates = {key: threading.Event() for key in ("/a", "/b")}
    first_waiting, second_waiting = anyio.Event(), anyio.Event()
    resume, first_done = anyio.Event(), anyio.Event()
    replies = {}

    def pause(handle, monitor):
        assert gates[handle.key].wait(5)
        return analyze(handle, monitor)

    async def stagger(*args):
        if first_waiting.is_set():
            second_waiting.set()
            await resume.wait()
        else:
            first_waiting.set()
        return await startup_binding(*args)

    monkeypatch.setattr(server.backend, "analyze", pause)
    monkeypatch.setattr(server, "_startup_binding", stagger)
    jobs = {key: server.workspace.start_open(OpenSpec(key)) for key in gates}
    try:
        async with Client(server.server) as client:

            async def execute(index, code):
                replies[index] = structured(await client.call_tool("execute", {"code": code}))
                if index == 0:
                    first_done.set()

            with anyio.fail_after(5):
                while not all(j.phase == "analyzing" for j in jobs.values()):
                    await anyio.sleep(0.005)
                async with anyio.create_task_group() as group:
                    group.start_soon(execute, 0, "x = 42")
                    await first_waiting.wait()
                    group.start_soon(execute, 1, "db.write('pinned', lambda: None)\nx")
                    await second_waiting.wait()
                    gates["/a"].set()
                    await first_done.wait()
                    assert replies[0]["program"] == "/a"
                    gates["/b"].set()
                    assert await anyio.to_thread.run_sync(jobs["/b"].done.wait, 2)
                    assert structured(await client.call_tool("list_programs", {}))["current"] == "/a"
                    if invalidate in ("closed", "listed"):
                        server.backend.files["/a"].closed = True
                    if invalidate == "released":
                        close = await client.call_tool("close_program", {"program": "/a", "save": False})
                        assert structured(close)["current"] == "/b"
                    if invalidate in ("listed", "released"):
                        assert structured(await client.call_tool("list_programs", {}))["current"] == "/b"
                    resume.set()
            if invalidate:
                assert replies[1]["error"]["type"] == "PROGRAM_NOT_OPEN"
                fresh = await client.call_tool("execute", {"code": "program.getName()"})
                assert structured(fresh)["result"] == "b"
            else:
                assert replies[1]["program"] == "/a" and replies[1]["result"] == 42
                assert server.backend.files["/a"].changed
            assert not server.backend.files["/b"].changed
    finally:
        for gate in gates.values():
            gate.set()
        server.shutdown()


@pytest.mark.parametrize("startup_pending", [True, False])
async def test_ambiguous_name_never_falls_back_to_the_startup_program(startup_pending):
    entered, resume = threading.Event(), threading.Event()
    paths = ["/left/x.bin", "/right/x.bin"]

    class ProjectFolders(FakeBackend):
        def open_program(self, spec, monitor, phase):
            program = self.files[spec.path] = FakeProgram(spec.path.rsplit("/", 1)[-1])
            return ProgramHandle(key=spec.path, name=program.name, program=program)

        def analyze(self, handle, monitor, *, force=False):
            entered.set()
            assert resume.wait(5)
            return super().analyze(handle, monitor, force=force)

    server = make_app(ProjectFolders(), autosave=False)
    try:
        startup = server.workspace.start_open(OpenSpec(paths[0], analyze=False))
        assert await anyio.to_thread.run_sync(startup.done.wait, 2)
        assert startup.result["status"] == "ok"
        async with Client(server.server) as client:
            manual = await client.call_tool("open_program", {"path": paths[1], "analyze": False})
            assert structured(manual)["status"] == "ok"
            if startup_pending:
                server.workspace.start_open(OpenSpec("/other", analyze=True))
                assert await anyio.to_thread.run_sync(entered.wait, 2)

            for tool, args in (
                ("execute", {"code": "db.write('wrong', lambda: 1)"}),
                ("close_program", {"save": False}),
            ):
                result = structured(await client.call_tool(tool, {"program": "x.bin", **args}))
                assert result["status"] == "error", result
                assert result["error"]["type"] == "AMBIGUOUS_PROGRAM"
                assert sorted(result["error"]["details"]["candidates"]) == paths
            for path in paths:
                result = structured(await client.call_tool("execute", {"program": path, "code": "program.changed"}))
                assert result["status"] == "ok" and result["program"] == path
                assert result["result"] is False
    finally:
        resume.set()
        server.shutdown()


@pytest.mark.parametrize("first", ["/left/x.bin", "/right/x.bin"])
async def test_startup_waits_for_both_names_before_picking_a_short_name(monkeypatch, first):
    paths = ("/left/x.bin", "/right/x.bin")
    waiting, registered, checked, resume = (threading.Event() for _ in range(4))

    class ProjectFolders(FakeBackend):
        def open_program(self, spec, monitor, phase):
            program = self.files[spec.path] = FakeProgram("x.bin")
            program.analyzed = True
            return ProgramHandle(key=spec.path, name=program.name, program=program)

    server = make_app(ProjectFolders(), open_paths=paths, autosave=False)
    server.gate = StartupGate()
    gate_wait = server.gate.wait
    workspace = server.workspace
    start, select = workspace._open, workspace.select

    def observe(timeout):
        waiting.set()
        return gate_wait(timeout)

    def schedule(spec, job):
        if spec.path != first:
            assert resume.wait(5)
        start(spec, job)
        if spec.path == first:
            registered.set()

    def observe_choice(program, *args, **kwargs):
        try:
            return select(program, *args, **kwargs)
        finally:
            if program == "x.bin" and kwargs.get("startup_only"):
                checked.set()

    monkeypatch.setattr(server.gate, "wait", observe)
    monkeypatch.setattr(server.index, "build_javadoc_async", lambda: None)
    monkeypatch.setattr(workspace, "_open", schedule)
    monkeypatch.setattr(workspace, "select", observe_choice)
    try:
        async with Client(server.server) as client:
            reply = {}

            async def execute():
                args = {"program": "x.bin", "code": "db.write('wrong', lambda: 1)"}
                reply.update(structured(await client.call_tool("execute", args)))

            async with anyio.create_task_group() as group:
                group.start_soon(execute)
                assert await anyio.to_thread.run_sync(waiting.wait, 2)
                server.start_background_work()
                assert await anyio.to_thread.run_sync(registered.wait, 2)
                server.gate.mark_ready()
                assert await anyio.to_thread.run_sync(checked.wait, 2)
                explicit = await client.call_tool("execute", {"program": first, "code": "42"})
                assert structured(explicit)["result"] == 42
                close = await client.call_tool("close_program", {"program": "x.bin", "save": False})
                assert structured(close)["error"]["type"] == "STARTUP_PENDING"
                resume.set()
            assert reply["error"]["type"] == "AMBIGUOUS_PROGRAM", reply
            assert reply["error"]["details"]["candidates"] == list(paths)
            assert all(not item.closed and not item.changed for item in server.backend.files.values())
    finally:
        resume.set()
        server.gate.mark_ready()
        server.shutdown()


async def test_delayed_close_cannot_discard_edits_on_a_reacquired_lease():
    entered, resume = threading.Event(), threading.Event()

    class DelayedClose(FakeBackend):
        def attach_thread(self, name):
            if name == "mecha-close" and not entered.is_set():
                entered.set()
                resume.wait(8)
            return super().attach_thread(name)

    server = make_app(DelayedClose(), reply_deadline=0.2)
    try:
        async with Client(server.server) as a, Client(server.server) as b:
            await opened(a)
            await opened(b)
            try:
                pending = structured(await a.call_tool("close_program", {"save": False}))
                assert pending["status"] == "running" and entered.wait(2)
                # B keeps the same ProgramSession alive while A closes and reopens.
                assert structured(await a.call_tool("close_program", {"save": False}))["released"]
                await opened(a)
                assert structured(await b.call_tool("close_program", {"save": False}))["released"]
                edit = structured(await a.call_tool("execute", {"code": "db.write('new edit', lambda: None)"}))
                assert edit["unsaved"]
            finally:
                resume.set()
            result = await wait_for_result(a, pending["job_id"])
            assert result["status"] == "error" and result["error"]["type"] == "PROGRAM_NOT_OPEN", result
            assert structured(await a.call_tool("execute", {"code": "program.changed"}))["result"]
    finally:
        server.shutdown()


async def test_cancel_during_decompiler_disposal_prevents_discard():
    entered, resume = threading.Event(), threading.Event()

    class Decompiler:
        def dispose(self):
            entered.set()
            resume.wait(8)

    server = make_app(reply_deadline=0.2)
    try:
        async with Client(server.server) as client:
            await opened(client)
            session = server.workspace.resolve(None)
            session.db._decompiler._interface = Decompiler()
            edit = structured(await client.call_tool("execute", {"code": "db.write('edit', lambda: None)"}))
            assert edit["unsaved"]
            try:
                pending = structured(await client.call_tool("close_program", {"save": False}))
                assert pending["status"] == "running" and entered.wait(2)
                cancel = {"job_id": pending["job_id"], "action": "cancel", "wait_seconds": 0}
                assert structured(await client.call_tool("job", cancel))["status"] == "running"
            finally:
                resume.set()
            result = await wait_for_result(client, pending["job_id"])
            assert result["status"] == "cancelled", result
            assert structured(await client.call_tool("execute", {"code": "program.changed"}))["result"]
    finally:
        server.shutdown()


async def test_cancel_wait_budget_includes_waiting_for_a_worker_thread():
    server = make_app(reply_deadline=0.2)
    job = server.jobs.create("execute", "/sample.exe")
    try:
        async with Client(server.server) as client:
            limiter = anyio.to_thread.current_default_thread_limiter()
            original_tokens = limiter.total_tokens
            borrower = object()
            limiter.total_tokens = 1
            try:
                with anyio.fail_after(2):
                    await limiter.acquire_on_behalf_of(borrower)
                try:
                    cancel = {"job_id": job.id, "action": "cancel", "wait_seconds": 0.1}
                    with anyio.fail_after(1):
                        result = structured(await client.call_tool("job", cancel))
                    assert result["status"] == "running" and job.cancel_requested == "cancelled"
                finally:
                    limiter.release_on_behalf_of(borrower)
            finally:
                limiter.total_tokens = original_tokens
    finally:
        job.finish({"status": "cancelled"})
        server.shutdown()
