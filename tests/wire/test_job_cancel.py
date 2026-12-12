"""Cancellation stays responsive during slow monitor callbacks and journal writes."""

from __future__ import annotations

import threading
import time

import pytest
from mcp import Client

from mecha_ghidra.errors import ExecutionInterrupted
from tests.wire.test_server import make_app


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.parametrize(("deadline", "wait"), [(0.1, None), (5.0, 0), (0, 0.1)])
async def test_job_cancel_respects_both_wait_limits_during_a_slow_listener(deadline, wait):
    server = make_app(reply_deadline=deadline)
    job = server.jobs.create("execute", "/sample.exe")
    release = threading.Event()
    entered = threading.Event()

    def slow_listener(reason):
        entered.set()
        release.wait(3)
        job.finish({"status": reason})

    job.on_cancel(slow_listener)
    try:
        async with Client(server.server) as client:
            args = {"job_id": job.id, "action": "cancel"}
            if wait is not None:
                args["wait_seconds"] = wait
            start = time.monotonic()
            response = (await client.call_tool("job", args)).structured_content
            assert time.monotonic() - start < 1
            assert response["status"] == "running" and response["job_id"] == job.id
            assert "Cancel was requested" in response["hint"]
            assert job.cancel_requested == "cancelled" and entered.wait(1)
            release.set()
            assert job.done.wait(1)
            done = await client.call_tool("job", {"job_id": job.id})
            assert done.structured_content["status"] == "cancelled"
    finally:
        release.set()
        server.shutdown()


@pytest.mark.anyio
async def test_cancel_while_persisting_does_not_wait_or_override_the_outcome(monkeypatch):
    server = make_app(reply_deadline=0.1)
    job, _ = server.jobs.accept("execute", {"code": "42"}, "owner")
    release = threading.Event()
    entered = threading.Event()
    cancelled = threading.Event()
    job.on_cancel(lambda _reason: cancelled.set())
    persist = server.operations.finish

    def slow_finish(key, result):
        entered.set()
        release.wait(3)
        persist(key, result)

    monkeypatch.setattr(server.operations, "finish", slow_finish)
    worker = threading.Thread(target=job.finish, args=({"status": "ok", "result": 42},))
    worker.start()
    try:
        assert entered.wait(1)
        async with Client(server.server) as client:
            start = time.monotonic()
            args = {"job_id": job.id, "action": "cancel", "wait_seconds": 0}
            response = (await client.call_tool("job", args)).structured_content
            assert time.monotonic() - start < 1
            assert response["status"] == "running" and response["job_id"] == job.id
            assert "being recorded" in response["hint"]
            assert job.cancel_requested is None and not cancelled.is_set()
            assert not job.finish({"status": "cancelled"})
            job.stopping({"still_running": True})
            assert not job.reply_ready.is_set()
            release.set()
            assert job.done.wait(1)
            finished = await client.call_tool("job", {"job_id": job.id})
            assert finished.structured_content["result"] == 42
            assert server.operations.receipt(job.id)["status"] == "ok"
    finally:
        release.set()
        worker.join(5)
        server.shutdown()


@pytest.mark.parametrize("failure", [ValueError("unexpected journal error"), ExecutionInterrupted()])
def test_failing_journal_always_releases_waiters(monkeypatch, failure):
    server = make_app()
    job, _ = server.jobs.accept("execute", {"code": "42"}, "owner")

    def fail(_key, _result):
        raise failure

    monkeypatch.setattr(server.operations, "finish", fail)
    try:
        result = {"status": "ok", "result": 42}
        if isinstance(failure, ExecutionInterrupted):
            with pytest.raises(ExecutionInterrupted):
                job.finish(result)
        else:
            assert job.finish(result)
        assert job.result["journal_error"]
        assert job.done.is_set() and job.reply_ready.is_set()
        assert job.result["result"] == 42 and not job.cancel()
    finally:
        server.shutdown()
