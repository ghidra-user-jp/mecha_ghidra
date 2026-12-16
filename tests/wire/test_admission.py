"""MCP admission, durable retries and event-loop responsiveness without a JVM."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import zipfile
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from mcp import Client

from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.jobs import MAX_FINISHED_JOBS, Job
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server.app import MAX_ACTIVE_LISTINGS, MAX_ACTIVE_VALIDATIONS
from tests.wire.test_server import make_app, opened, structured

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.parametrize("program", [None, "/startup.exe"])
async def test_first_execute_waits_for_startup_when_there_was_no_binding(monkeypatch, program):
    server = make_app(open_paths=("/startup.exe",))
    server.gate = StartupGate()
    waiting, locating, resume = threading.Event(), threading.Event(), threading.Event()
    wait = server.gate.wait
    locate = server.backend.locate

    def observe_wait(timeout):
        waiting.set()
        return wait(timeout)

    def hold_open(spec, **kwargs):
        locating.set()
        resume.wait(5)
        return locate(spec, **kwargs)

    monkeypatch.setattr(server.gate, "wait", observe_wait)
    monkeypatch.setattr(server.backend, "locate", hold_open)
    monkeypatch.setattr(server.index, "build_javadoc_async", lambda: None)
    try:
        async with Client(server.server) as client:
            operation = uuid4().hex

            async def execute():
                args = {"operation_id": operation, "code": "program.getName()", "program": program}
                result = structured(await client.call_tool("execute", args))
                assert result["status"] == "ok" and result["result"] == "startup.exe"

            async with anyio.create_task_group() as group:
                group.start_soon(execute)
                assert await anyio.to_thread.run_sync(waiting.wait, 2)
                server.start_background_work()
                assert await anyio.to_thread.run_sync(locating.wait, 2)
                server.gate.mark_ready()
                pending = await client.call_tool("job", {"job_id": operation, "wait_seconds": 0.1})
                assert structured(pending)["status"] == "running"
                resume.set()
    finally:
        resume.set()
        server.gate.mark_ready()
        server.shutdown()


@pytest.mark.parametrize("tool", ["execute", "close_program"])
async def test_accepted_operation_keeps_default_when_an_open_completes(tmp_path, monkeypatch, tool):
    server = make_app(project_location=tmp_path, autosave=False)
    operation = uuid4().hex
    analyzing, accepted = threading.Event(), threading.Event()
    finish_analysis, dispatch = threading.Event(), threading.Event()
    analyze = server.backend.analyze
    accept = server.jobs.accept

    def paused_analysis(handle, monitor):
        analyzing.set()
        finish_analysis.wait(5)
        return analyze(handle, monitor)

    def paused_accept(kind, arguments, *args, **kwargs):
        result = accept(kind, arguments, *args, **kwargs)
        if arguments.get("operation_id") == operation:
            accepted.set()
            dispatch.wait(5)
        return result

    monkeypatch.setattr(server.backend, "analyze", paused_analysis)
    monkeypatch.setattr(server.jobs, "accept", paused_accept)
    try:
        async with Client(server.server) as client:
            first = await client.call_tool("open_program", {"path": "/a", "analyze": False})
            assert structured(first)["current"]
            args = {"code": "db.write('edit A', lambda: 42)"} if tool == "execute" else {"save": False}
            args["operation_id"] = operation
            results = {}

            async def send(name, arguments):
                results[name] = structured(await client.call_tool(name, arguments))

            async with anyio.create_task_group() as group:
                group.start_soon(send, "open_program", {"path": "/b"})
                assert await anyio.to_thread.run_sync(analyzing.wait, 2)
                group.start_soon(send, tool, args)
                assert await anyio.to_thread.run_sync(accepted.wait, 2)
                assert structured(await client.call_tool("list_programs", {}))["current"] == "/a"
                pending = structured(await client.call_tool("job", {"job_id": operation, "wait_seconds": 0}))
                assert pending["status"] == "running" and pending["program"] == "/a"
                finish_analysis.set()
                with anyio.fail_after(2):
                    while "open_program" not in results:
                        await anyio.sleep(0.01)
                assert results["open_program"]["current"] and results["open_program"]["unsaved"]
                dispatch.set()

            for response in (results[tool], structured(await client.call_tool(tool, args))):
                assert response["status"] == "ok"
                assert response["program" if tool == "execute" else "closed"] == "/a"
            assert not server.backend.files["/b"].closed
            assert structured(await client.call_tool("list_programs", {}))["current"] == "/b"
    finally:
        finish_analysis.set()
        dispatch.set()
        server.shutdown()


@pytest.mark.parametrize("tool", ["execute", "close_program"])
async def test_accepted_operation_rejects_a_reacquired_binding(monkeypatch, tool):
    server = make_app()
    accepted, dispatch = threading.Event(), threading.Event()
    operation = uuid4().hex
    accept = server.jobs.accept

    def hold(kind, arguments, *args, **kwargs):
        result = accept(kind, arguments, *args, **kwargs)
        if arguments.get("operation_id") == operation:
            accepted.set()
            dispatch.wait(5)
        return result

    monkeypatch.setattr(server.jobs, "accept", hold)
    try:
        async with Client(server.server) as client, Client(server.server) as other:
            await opened(client, "/a")
            await opened(other, "/a")  # Keeps the same session alive across release and reacquisition.
            args = {"code": "db.write('stale', lambda: None)"} if tool == "execute" else {"save": False}
            args.update(operation_id=operation, program="/a")

            async def send():
                result = structured(await client.call_tool(tool, args))
                assert result["error"]["type"] == "PROGRAM_NOT_OPEN"

            async with anyio.create_task_group() as group:
                group.start_soon(send)
                assert await anyio.to_thread.run_sync(accepted.wait, 2)
                owner = server.jobs.get(operation).owner
                assert server.workspace.close("/a", False, owner)["released"]
                reopened = server.workspace.start_open(OpenSpec("/a"), Job("open_program", "/a", owner=owner))
                assert await anyio.to_thread.run_sync(reopened.done.wait, 2)
                assert reopened.result["status"] == "ok"
                dispatch.set()
            assert not server.backend.transactions
            assert structured(await client.call_tool("list_programs", {}))["current"] == "/a"
    finally:
        dispatch.set()
        server.shutdown()


async def test_retry_requires_the_same_explicit_lease_even_after_restart(tmp_path):
    lease, other = uuid4().hex, uuid4().hex
    args = {"operation_id": uuid4().hex, "code": "db.write('once', lambda: 42)"}
    for restart in (False, True):
        server = make_app(project_location=tmp_path)
        try:
            async with Client(server.server) as client:
                if not restart:
                    for path, owner in (("/a", lease), ("/b", other)):
                        await client.call_tool("open_program", {"path": path, "lease_id": owner})
                for _ in range(2):
                    result = structured(await client.call_tool("execute", dict(args, lease_id=lease)))
                    assert result["status"] == "ok" and result["program"] == "/a"
                for changed in (args, dict(args, lease_id=other)):
                    reply = await client.call_tool("execute", changed)
                    assert reply.is_error and structured(reply)["error"]["type"] == "OPERATION_ID_CONFLICT"
                assert len(server.backend.undo_stack) == (0 if restart else 1)
        finally:
            server.shutdown()


async def test_concurrent_retries_dispatch_only_once():
    server = make_app()
    args = {"operation_id": uuid4().hex, "code": "db.write('once', lambda: 42)"}
    replies = []
    try:
        async with Client(server.server) as client:
            await opened(client)

            async def send():
                replies.append(structured(await client.call_tool("execute", args)))

            async with anyio.create_task_group() as group:
                for _ in range(8):
                    group.start_soon(send)
            assert len(server.backend.undo_stack) == 1
            assert any(reply.get("result") == 42 for reply in replies)
            assert all(
                reply["status"] in ("ok", "running") and reply["job_id"] == args["operation_id"] for reply in replies
            )
    finally:
        server.shutdown()


@pytest.mark.parametrize("evicted", [False, True])
async def test_locked_journal_cannot_hide_a_retry_or_conflict(tmp_path, evicted):
    server = make_app(project_location=tmp_path, reply_deadline=0.4 if evicted else 0.12)
    args = {"operation_id": uuid4().hex, "code": "db.write('once', lambda: 42)"}
    try:
        async with Client(server.server) as client:
            await opened(client)
            original = structured(await client.call_tool("execute", args))
            assert original["result"] == 42
            if evicted:
                for _ in range(MAX_FINISHED_JOBS + 2):
                    server.jobs.create("execute", "/other").finish({"status": "ok"})
                assert args["operation_id"] not in server.jobs._jobs
                server.operations._connection().execute("PRAGMA busy_timeout=50")
            writer = sqlite3.connect(server.operations.path)
            try:
                writer.execute("BEGIN IMMEDIATE")
                retry = structured(await client.call_tool("execute", args))
                assert retry["status"] == "ok" and retry["operation_id"] == args["operation_id"], retry
                if evicted:
                    assert retry["receipt"] and retry["effects"] == [
                        {"program": "/sample.exe", "kind": "write", "count": 1}
                    ]
                else:
                    assert retry["result"] == 42
                for tool, changed in (
                    ("execute", dict(args, code="43")),
                    ("execute", dict(args, lease_id=uuid4().hex)),
                    ("close_program", {"operation_id": args["operation_id"]}),
                ):
                    conflict = await client.call_tool(tool, changed)
                    assert conflict.is_error and structured(conflict)["error"]["type"] == "OPERATION_ID_CONFLICT"
                assert len(server.backend.undo_stack) == 1
            finally:
                writer.close()
    finally:
        server.shutdown()


async def test_cancel_during_registration_stops_close_within_the_wait_budget(tmp_path, monkeypatch):
    server = make_app(project_location=tmp_path, reply_deadline=2)
    operation = uuid4().hex
    entered = threading.Event()
    reserve = server.operations.reserve

    def observe(key, *args):
        if key == operation:
            entered.set()
        return reserve(key, *args)

    monkeypatch.setattr(server.operations, "reserve", observe)
    try:
        async with Client(server.server) as client:
            await opened(client)
            edit_args = {"operation_id": uuid4().hex, "code": "db.write('keep', lambda: 1)"}
            edit = structured(await client.call_tool("execute", edit_args))
            assert edit["unsaved"]

            async def close():
                args = {"operation_id": operation, "save": False}
                assert structured(await client.call_tool("close_program", args))["status"] == "cancelled"

            writer = sqlite3.connect(server.operations.path)
            writer.execute("BEGIN IMMEDIATE")
            async with anyio.create_task_group() as group:
                try:
                    group.start_soon(close)
                    assert await anyio.to_thread.run_sync(entered.wait, 1)
                    with anyio.fail_after(0.6):
                        # These pass a blocked reservation in the journal queue.
                        assert structured(await client.call_tool("execute", edit_args))["result"] == 1
                        changed = await client.call_tool("execute", dict(edit_args, code="42"))
                        assert structured(changed)["error"]["type"] == "OPERATION_ID_CONFLICT"
                        for action in ("wait", "history", "cancel"):
                            query = {"job_id": operation, "action": action, "wait_seconds": 0.02}
                            result = structured(await client.call_tool("job", query))
                            assert result["job_id"] == operation
                            if action == "history":
                                assert result["status"] == "busy"
                            else:
                                assert result["status"] == "running" and result["phase"] == "registering"
                        assert "Cancel" in result["hint"]
                finally:
                    writer.close()
            assert structured(await client.call_tool("job", {"job_id": operation}))["status"] == "cancelled"
            assert structured(await client.call_tool("execute", {"code": "program.changed"}))["result"]
            assert len(server.backend.undo_stack) == 1
            assert not server._admissions
    finally:
        server.shutdown()


@pytest.mark.parametrize("overlap", [True, False])
async def test_cancelled_queued_close_stays_cancelled_across_retries(tmp_path, overlap):
    server = make_app(project_location=tmp_path, reply_deadline=0.4)
    operation = uuid4().hex
    args = {"operation_id": operation, "program": "/sample.exe", "save": False}
    resume = threading.Event()
    first_done = anyio.Event()

    try:
        async with Client(server.server) as client:
            await opened(client)
            edit = await client.call_tool("execute", {"code": "db.write('keep', lambda: 1)"})
            assert structured(edit)["unsaved"]

            async def close():
                assert structured(await client.call_tool("close_program", args))["status"] == "busy"
                first_done.set()

            async def retry():
                result = structured(await client.call_tool("close_program", args))
                assert result["status"] in ("running", "cancelled")

            # Hold the writer before the first INSERT, so a deadline could drop the queued request.
            server._journal.submit(resume.wait, 5)
            with anyio.fail_after(2):
                async with anyio.create_task_group() as group:
                    group.start_soon(close)
                    while operation not in server._admissions:
                        await anyio.sleep(0.01)
                    query = {"job_id": operation, "action": "cancel", "wait_seconds": 0.02}
                    cancel = structured(await client.call_tool("job", query))
                    assert cancel["status"] == "running" and cancel["phase"] == "registering"
                    if overlap:
                        await anyio.sleep(0.15)
                        group.start_soon(retry)
                        while len(server._admissions[operation]) < 2:
                            await anyio.sleep(0.01)
                    await first_done.wait()
                    if not overlap:
                        group.start_soon(retry)
                        while operation not in server._admissions:
                            await anyio.sleep(0.01)
                    resume.set()
            assert structured(await client.call_tool("job", {"job_id": operation}))["status"] == "cancelled"
            assert structured(await client.call_tool("close_program", args))["status"] == "cancelled"
            changed = await client.call_tool("close_program", dict(args, save=True))
            assert structured(changed)["error"]["type"] == "OPERATION_ID_CONFLICT"
            assert structured(await client.call_tool("execute", {"code": "program.changed"}))["result"]
            assert server.operations.receipt(operation)["status"] == "cancelled"
            assert not server._admissions
    finally:
        resume.set()
        server.shutdown()


@pytest.mark.parametrize("retry_after_failure", [False, True])
async def test_cancelled_registration_survives_a_failed_insert(tmp_path, monkeypatch, retry_after_failure):
    server = make_app(project_location=tmp_path, reply_deadline=0.3)
    operation = uuid4().hex
    args = {"operation_id": operation, "program": "/sample.exe", "save": False}
    entered, resume, failed = threading.Event(), threading.Event(), threading.Event()
    reserve = server.operations.reserve

    def locked(key, *params):
        if key != operation or entered.is_set():
            return reserve(key, *params)
        entered.set()
        assert resume.wait(5)
        try:
            return reserve(key, *params)
        except sqlite3.OperationalError:
            failed.set()
            raise

    monkeypatch.setattr(server.operations, "reserve", locked)
    try:
        async with Client(server.server) as client:
            await opened(client)
            edit = await client.call_tool("execute", {"code": "db.write('keep', lambda: 1)"})
            assert structured(edit)["unsaved"]
            server.operations._connection().execute("PRAGMA busy_timeout=50")
            writer = sqlite3.connect(server.operations.path)
            writer.execute("BEGIN IMMEDIATE")
            first_done = anyio.Event()

            async def first():
                result = structured(await client.call_tool("close_program", args))
                assert result["status"] == "busy"
                first_done.set()

            async def retry():
                result = structured(await client.call_tool("close_program", args))
                assert result["status"] == "cancelled", result

            try:
                with anyio.fail_after(4):
                    async with anyio.create_task_group() as group:
                        group.start_soon(first)
                        assert await anyio.to_thread.run_sync(entered.wait, 2)
                        query = {"job_id": operation, "action": "cancel", "wait_seconds": 0.01}
                        cancel = structured(await client.call_tool("job", query))
                        assert cancel["status"] == "running" and cancel["phase"] == "registering"
                        await first_done.wait()
                        assert operation not in server._admissions
                        if not retry_after_failure:
                            group.start_soon(retry)
                            while operation not in server._admissions:
                                await anyio.sleep(0.005)
                        resume.set()
                        assert await anyio.to_thread.run_sync(failed.wait, 2)
                        if retry_after_failure:
                            # Fail the queued attempt to persist the cancellation as well.
                            drained = threading.Event()
                            server._journal.submit(drained.set)
                            assert await anyio.to_thread.run_sync(drained.wait, 2)
                        writer.close()
                        if retry_after_failure:
                            conflict = structured(await client.call_tool("close_program", dict(args, save=True)))
                            assert conflict["error"]["type"] == "OPERATION_ID_CONFLICT"
                            await retry()
            finally:
                resume.set()
                writer.close()
            assert structured(await client.call_tool("execute", {"code": "program.changed"}))["result"]
            history = structured(await client.call_tool("job", {"job_id": operation, "action": "history"}))
            assert history["status"] == "cancelled" and history["events"] == []
    finally:
        resume.set()
        server.shutdown()

    restarted = make_app(project_location=tmp_path)
    try:
        async with Client(restarted.server) as client:
            assert structured(await client.call_tool("close_program", args))["status"] == "cancelled"
    finally:
        restarted.shutdown()


async def test_locked_journal_cannot_block_live_cancellation_or_dispatch_late(tmp_path, monkeypatch):
    server = make_app(project_location=tmp_path, reply_deadline=0.15)
    live = server.jobs.create("execute", "/other")
    operation = uuid4().hex
    entered = threading.Event()
    reserve = server.operations.reserve

    def observe(key, *args):
        if key == operation:
            entered.set()
        return reserve(key, *args)

    monkeypatch.setattr(server.operations, "reserve", observe)
    try:
        async with Client(server.server) as client:
            await opened(client)
            writer = sqlite3.connect(server.operations.path)
            writer.execute("BEGIN IMMEDIATE")

            async def execute():
                args = {"operation_id": operation, "code": "db.write('must not run', lambda: 1)"}
                result = await client.call_tool("execute", args)
                assert result.is_error and structured(result)["status"] == "busy"

            try:
                start = time.monotonic()
                async with anyio.create_task_group() as group:
                    group.start_soon(execute)
                    assert await anyio.to_thread.run_sync(entered.wait, 1)
                    request = {"job_id": live.id, "action": "cancel", "wait_seconds": 0}
                    cancel = structured(await client.call_tool("job", request))
                    assert live.cancel_requested and cancel["status"] == "running"
                    history = await client.call_tool("job", {"job_id": operation, "action": "history"})
                    assert history.is_error and structured(history)["status"] == "busy"
                assert time.monotonic() - start < 1
            finally:
                writer.close()
            # A late INSERT may reserve the ID. It must settle without running any user code.
            with anyio.fail_after(3):
                while True:
                    receipt = await client.call_tool("job", {"job_id": operation, "action": "history"})
                    if structured(receipt).get("receipt") and structured(receipt)["status"] != "running":
                        break
                    await anyio.sleep(0.01)
            assert receipt.is_error and structured(receipt)["status"] == "busy"
            assert not server.backend.transactions
    finally:
        live.finish({"status": "cancelled"})
        server.shutdown()


async def test_open_does_not_require_an_anyio_worker_slot():
    server = make_app(reply_deadline=0.08)
    try:
        async with Client(server.server) as client:
            limiter = anyio.to_thread.current_default_thread_limiter()
            previous = limiter.total_tokens
            limiter.total_tokens = 1
            other = object()
            try:
                with anyio.fail_after(1):
                    await limiter.acquire_on_behalf_of(other)
                    try:
                        reply = structured(await client.call_tool("open_program", {"path": "/a"}))
                    finally:
                        limiter.release_on_behalf_of(other)
                assert reply["status"] in ("ok", "running")
                if reply["status"] == "running":
                    assert structured(await client.call_tool("job", {"job_id": reply["job_id"]}))["status"] == "ok"
            finally:
                limiter.total_tokens = previous
    finally:
        server.shutdown()


@pytest.mark.parametrize("step", ["reserve", "target"])
async def test_cancel_during_journal_io_never_dispatches(step, monkeypatch):
    server = make_app()
    entered, resume = threading.Event(), threading.Event()
    operation = uuid4().hex
    record = getattr(server.operations, step)

    def slow(key, *args):
        if key == operation:
            entered.set()
            resume.wait(3)
        return record(key, *args)

    monkeypatch.setattr(server.operations, step, slow)
    try:
        async with Client(server.server) as client:
            lease = structured(await opened(client))["lease_id"]
            args = {"operation_id": operation, "lease_id": lease, "code": "db.write('never', lambda: 42)"}
            params = SimpleNamespace(name="execute", arguments=args)
            async with anyio.create_task_group() as group:
                group.start_soon(server.handle_call_tool, None, params)
                assert await anyio.to_thread.run_sync(entered.wait, 1)
                group.cancel_scope.cancel()
            resume.set()
            with anyio.fail_after(2):
                reply = structured(await client.call_tool("job", {"job_id": operation}))
            assert reply["status"] == "cancelled" and not server.backend.transactions
    finally:
        resume.set()
        server.shutdown()


async def test_timed_out_listings_bound_the_number_of_blocked_readers(monkeypatch):
    server = make_app(reply_deadline=0.08)
    resume = threading.Event()
    readers = []
    listing = server.workspace.prepare_list

    def slow(owner):
        readers.append(owner)
        resume.wait(5)
        return listing(owner)

    monkeypatch.setattr(server.workspace, "prepare_list", slow)
    try:
        async with Client(server.server) as client:
            with anyio.fail_after(2):
                for _ in range(MAX_ACTIVE_LISTINGS + 2):
                    reply = await client.call_tool("list_programs", {})
                    assert reply.is_error and structured(reply)["status"] == "busy"
                assert len(readers) == MAX_ACTIVE_LISTINGS
                resume.set()
                while structured(await client.call_tool("list_programs", {}))["status"] != "ok":
                    await anyio.sleep(0.01)
    finally:
        resume.set()
        server.shutdown()


@pytest.mark.parametrize(("budget", "delay", "expected"), [(5.0, 6.0, "busy"), (5.0, 4.0, "ok"), (0, 6.0, "ok")])
async def test_execute_checks_the_original_deadline_when_the_worker_becomes_free(monkeypatch, budget, delay, expected):
    server = make_app(reply_deadline=budget)
    operation = uuid4().hex
    submit = server.workspace.submit_owned
    attempts = 0
    now = 100.0
    clock = SimpleNamespace(monotonic=lambda: now)

    def delayed_retry(binding, job, run, **options):
        nonlocal attempts, now
        attempts += 1
        if attempts == 1:
            with binding.session._busy:
                return submit(binding, job, run, **options)
        # A delayed poll or lock acquisition can outlast the original
        # budget, even though the program is free by the time we check it.
        now += delay
        return submit(binding, job, run, **options)

    try:
        async with Client(server.server) as client:
            await opened(client)
            monkeypatch.setattr("mecha_ghidra.server.app.time", clock)
            monkeypatch.setattr("mecha_ghidra.runtime.session.time", clock)
            monkeypatch.setattr(server.workspace, "submit_owned", delayed_retry)
            args = {"operation_id": operation, "code": "db.write('edit', lambda: 42)", "timeout_seconds": 2}
            reply = structured(await client.call_tool("execute", args))
            assert attempts == 2 and reply["status"] == expected, reply
            history = structured(await client.call_tool("job", {"job_id": operation, "action": "history"}))
            assert history["status"] == expected
            assert server.jobs.get(operation).dispatched.is_set() == (expected == "ok")
            assert len(server.backend.transactions) == len(history["events"]) == int(expected == "ok")
    finally:
        server.shutdown()


async def test_timed_out_execute_bounds_the_number_of_blocked_validations(monkeypatch):
    server = make_app(reply_deadline=0.08)
    resume = threading.Event()
    calls = []
    validate = server.workspace.validate

    def slow(binding):
        calls.append(binding)
        resume.wait(5)
        return validate(binding)

    try:
        async with Client(server.server) as client:
            await opened(client)
            monkeypatch.setattr(server.workspace, "validate", slow)
            with anyio.fail_after(2):
                args = {"code": "db.write('never', lambda: 1)"}
                for _ in range(MAX_ACTIVE_VALIDATIONS + 2):
                    reply = await client.call_tool("execute", args)
                    assert reply.is_error and structured(reply)["status"] == "busy"
                assert len(calls) == MAX_ACTIVE_VALIDATIONS
                # Stalled validation must not consume the independent listing slots.
                assert structured(await client.call_tool("list_programs", {}))["status"] == "ok"
                resume.set()
                while structured(await client.call_tool("execute", {"code": "42"}))["status"] != "ok":
                    await anyio.sleep(0.01)
                assert not server.backend.transactions
    finally:
        resume.set()
        server.shutdown()


async def test_javadoc_search_is_off_loop_and_reuses_details_until_archive_changes(tmp_path, monkeypatch):
    path = tmp_path / "docs" / "GhidraAPI_javadoc.zip"
    path.parent.mkdir()

    def write(comment):
        with zipfile.ZipFile(path, "w") as archive:
            entry = {"name": "Example", "comment": comment, "access": "public"}
            archive.writestr("api/ghidra/example/Example.json", json.dumps(entry))

    write("First.")
    server = make_app(ghidra_path=tmp_path)
    try:
        server.index.build_javadoc()
        readers = []
        read = zipfile.ZipFile.read

        def observe(self, *args, **kwargs):
            readers.append(threading.get_ident())
            return read(self, *args, **kwargs)

        monkeypatch.setattr(zipfile.ZipFile, "read", observe)
        async with Client(server.server) as client:

            async def search():
                reply = await client.call_tool("search", {"query": "Example", "scope": "ghidra"})
                return structured(reply)["detail"]["text"]

            assert "First." in await search()
            assert "First." in await search()
            assert len(readers) == 1 and readers[0] != threading.get_ident()
            write("Second version.")
            assert "Second version." in await search()
            assert len(readers) == 2
    finally:
        server.shutdown()
