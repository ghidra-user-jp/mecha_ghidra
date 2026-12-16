"""The stdio relay of the GUI backend against a stand-in runtime: the real MCP server over HTTP, no JVM."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import stat
import sys
import time
from unittest.mock import AsyncMock

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from mecha_ghidra import __version__
from mecha_ghidra.config import Settings
from mecha_ghidra.errors import MechaError
from mecha_ghidra.gui import relay as relay_module
from mecha_ghidra.gui.registry import ProjectRegistry, RuntimeRecord
from mecha_ghidra.gui.relay import Relay, compatibility_problem, locate_runtime, routing_headers, unavailable
from mecha_ghidra.server import app as app_module
from tests.fakes import wait_until
from tests.gui import support
from tests.unit.gui_fakes import StandInRuntime, home_environment, make_project, registry_directory

pytestmark = pytest.mark.anyio
SETTINGS = Settings(backend="gui")
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}
SLOW = "import time\nfor _ in range(600):\n    time.sleep(0.05)\n'finished'"


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def test_gui_listing_wait_keeps_startup_stages_and_retries_busy(monkeypatch):
    busy = {"status": "busy", "error": {"type": "BUSY"}}
    pending = {"status": "error", "error": {"type": "STARTUP_PENDING", "details": {"stage": "JVM"}}}
    opened = {"status": "ok", "programs": [{"program": "/example"}]}
    replies = [pending, busy, {"status": "ok", "programs": []}, busy, opened]
    monkeypatch.setattr(support, "call", AsyncMock(side_effect=replies))
    listing, stages = await support.wait_until_ready(None, str, accept=lambda row: bool(row["programs"]), seconds=5)
    assert listing == opened and stages == ["JVM"]


async def test_gui_listing_wait_fails_on_persistent_busy_or_startup_failure(monkeypatch):
    busy = {"status": "busy", "error": {"type": "BUSY"}}
    monkeypatch.setattr(support, "call", AsyncMock(return_value=busy))
    with pytest.raises(AssertionError, match="not ready.*BUSY"):
        await support.wait_until_ready(None, str, seconds=0.05)
    failed = {"status": "error", "error": {"type": "STARTUP_FAILED"}}
    monkeypatch.setattr(support, "call", AsyncMock(side_effect=[failed]))
    with pytest.raises(AssertionError, match="STARTUP_FAILED"):
        await support.wait_until_ready(None, str, seconds=1)


@pytest.fixture
def runtime():
    stand_in = StandInRuntime(token="relay-token")
    yield stand_in
    stand_in.close()


@pytest.fixture
def registry(tmp_path):
    return ProjectRegistry(make_project(tmp_path / "project"), directory=tmp_path / "registry")


def call(tool: str, arguments: dict, request_id: int = 2, **meta) -> dict:
    params: dict = {"name": tool, "arguments": arguments}
    if meta:
        params["_meta"] = meta
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}


async def ask(relay: Relay, message: dict) -> list[dict]:
    """What the relay writes to the client for ``message``."""
    sent: list[dict] = []

    async def send(reply: dict) -> None:
        sent.append(reply)

    await relay.handle(message, send)
    return sent


def content(reply: dict) -> dict:
    return reply["result"]["structuredContent"]


async def test_relay_forwards_a_session_with_the_bearer_token(runtime, registry):
    record = runtime.record(registry)
    registry.write(record)
    relay = Relay(SETTINGS, record=record, registry=registry)
    async with relay.connected():
        (initialized,) = await ask(relay, INITIALIZE)
        assert initialized["id"] == 1 and initialized["result"]["serverInfo"]["name"] == "mecha_ghidra"
        assert relay.protocol_version == initialized["result"]["protocolVersion"] == "2025-06-18"
        assert await ask(relay, {"jsonrpc": "2.0", "method": "notifications/initialized"}) == []
        (listed,) = await ask(relay, {"jsonrpc": "2.0", "id": "list", "method": "tools/list"})
        assert listed["id"] == "list" and len(listed["result"]["tools"]) == 6
        (opened,) = await ask(relay, call("open_program", {"path": "/bin/sample.exe"}))
        assert content(opened)["status"] == "ok" and content(opened)["program"] == "/sample.exe"
        (ran,) = await ask(relay, call("execute", {"code": "sum(range(10))"}, request_id=3))
        assert ran["id"] == 3 and content(ran)["result"] == 45 and ran["result"]["isError"] is False
        (unknown,) = await ask(relay, call("no_such_tool", {}, request_id=4))
        assert unknown["error"]["code"] == -32602, "protocol errors of the runtime pass through unchanged"
    assert relay.refusal is None

    intruder = Relay(SETTINGS, record=runtime.record(registry, token="not-the-token"), registry=registry)
    async with intruder.connected():
        (refused,) = await ask(intruder, call("execute", {"code": "1"}))
    assert content(refused)["error"]["type"] == "RUNTIME_UNAVAILABLE"
    assert runtime.backend.transactions == []


async def test_relay_forwards_progress_before_the_response(runtime, registry, monkeypatch):
    monkeypatch.setattr(app_module, "PROGRESS_INTERVAL_SECONDS", 0.1)
    relay = Relay(SETTINGS, record=runtime.record(registry), registry=registry)
    async with relay.connected():
        await ask(relay, INITIALIZE)
        await ask(relay, call("open_program", {"path": "/bin/sample.exe"}))
        slow = call("execute", {"code": "import time\ntime.sleep(0.6)\n'done'"}, request_id=9, progressToken="p1")
        sent = await ask(relay, slow)
    assert [message.get("method") for message in sent[:-1]] == ["notifications/progress"] * (len(sent) - 1)
    assert len(sent) >= 2 and sent[0]["params"]["progressToken"] == "p1"
    assert sent[-1]["id"] == 9 and content(sent[-1])["result"] == "done"


async def test_a_cancel_closes_the_request_and_stops_the_work(runtime, registry):
    """Over stateless HTTP a cancel notification reaches nothing: the closed stream is the cancel."""
    relay = Relay(SETTINGS, record=runtime.record(registry), registry=registry)
    sent: list[dict] = []

    async def send(reply: dict) -> None:
        sent.append(reply)

    async with relay.connected():
        await ask(relay, INITIALIZE)
        await ask(relay, call("open_program", {"path": "/bin/sample.exe"}))
        message = call("execute", {"code": SLOW, "timeout_seconds": 60}, request_id=7)
        task = asyncio.create_task(relay.handle(message, send))
        relay.track(message, task)
        assert await asyncio.to_thread(wait_until, lambda: bool(runtime.app.jobs.running()), 10)
        (job,) = runtime.app.jobs.running()
        cancel = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}
        assert await ask(relay, cancel) == []
        with pytest.raises(asyncio.CancelledError):
            await task
        assert await asyncio.to_thread(job.done.wait, 15), "the runtime did not stop the cancelled call"
        assert job.result["status"] == "cancelled"
        (after,) = await ask(relay, call("execute", {"code": "'free again'"}, request_id=8))
    assert sent == [], "a cancelled request gets no response"
    assert content(after)["result"] == "free again"


async def test_a_relay_gives_its_lease_back_once_its_client_is_gone(runtime, registry):
    """The runtime cannot see a client leave; without this every past client's variables would stay."""
    workspace = runtime.app.workspace
    relay = Relay(SETTINGS, record=runtime.record(registry), registry=registry)
    async with relay.connected():
        await ask(relay, INITIALIZE)
        assert content((await ask(relay, call("open_program", {"path": "/bin/sample.exe"})))[-1])["status"] == "ok"
        await ask(relay, call("execute", {"code": "kept = bytearray(1000)"}, 3))
        session = workspace.sessions["/sample.exe"]
        assert len(workspace._leases.by_owner) == 1 and len(session.namespaces) == 1
        await relay.release()
        assert await asyncio.to_thread(
            wait_until, lambda: not workspace._leases.by_owner and not workspace.sessions, 10
        )
    assert not session.namespaces or session.closed


async def test_after_the_runtime_dies_calls_are_refused_and_nothing_is_restarted(runtime, registry):
    record = runtime.record(registry)
    registry.write(record)
    relay = Relay(SETTINGS, record=record, registry=registry)
    async with relay.connected():
        await ask(relay, INITIALIZE)
        (before,) = await ask(relay, call("open_program", {"path": "/bin/sample.exe"}))
        assert content(before)["status"] == "ok"
        runtime.stop()  # Ghidra was exited: the listener and the registry lock are gone
        (gone,) = await ask(relay, call("execute", {"code": "1"}, request_id=5))
        assert gone["id"] == 5 and gone["result"]["isError"] is True
        assert content(gone)["error"]["type"] == "RUNTIME_UNAVAILABLE"
        assert "does not start it again" in content(gone)["error"]["message"]
        assert relay.refusal is not None and relay.refusal.details["reason"] == "runtime_gone"
        (again,) = await ask(relay, call("list_programs", {}, request_id=6))
        assert content(again)["error"]["type"] == "RUNTIME_UNAVAILABLE"
        (listed,) = await ask(relay, {"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
        assert len(listed["result"]["tools"]) == 6, "the client still sees its tools"
    assert registry.read() == record and not registry.runtime_alive(), "the relay starts nothing and cleans nothing"


async def test_a_runtime_that_is_alive_but_did_not_answer_is_not_written_off(runtime, registry):
    record = runtime.record(registry)
    registry.write(record)
    lock = registry.runtime_lock()
    assert lock.try_acquire()  # the runtime's process lives on; only its listener is not answering
    relay = Relay(SETTINGS, record=record, registry=registry)
    try:
        async with relay.connected():
            runtime.stop()
            (reply,) = await ask(relay, call("execute", {"code": "1"}))
        assert content(reply)["error"]["details"]["outcome"] == "not_run"
        assert relay.refusal is None
    finally:
        lock.release()


async def test_a_call_cut_off_in_flight_has_an_unknown_outcome(registry):
    """The runtime took the request and then went away: the change may or may not have been made."""

    async def take_the_request_and_die(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(take_the_request_and_die, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    record = RuntimeRecord(
        runtime_id="dying", pid=1, endpoint=f"http://127.0.0.1:{port}/mcp", token="t", project_file="x"
    )
    relay = Relay(SETTINGS, record=record, registry=registry)
    async with server, relay.connected():
        (reply,) = await ask(relay, call("execute", {"code": "db.rename('a', 'b')"}))
    error = content(reply)["error"]
    assert error["type"] == "RUNTIME_UNAVAILABLE" and error["details"]["outcome"] == "unknown"
    assert "may have run" in error["message"]


async def test_a_relay_without_a_runtime_lists_its_tools_and_refuses_calls():
    reason = MechaError("STARTUP_FAILED", "the Ghidra GUI runtime did not start: no display", hint="log in first")
    relay = Relay(SETTINGS, record=None, refusal=reason)
    async with relay.connected():
        (initialized,) = await ask(relay, INITIALIZE)
        result = initialized["result"]
        assert result["protocolVersion"] == "2025-06-18" and result["serverInfo"]["version"] == __version__
        assert "tools" in result["capabilities"] and "Ghidra" in result["instructions"]
        (newer,) = await ask(relay, {**INITIALIZE, "params": {**INITIALIZE["params"], "protocolVersion": "2099-01-01"}})
        assert newer["result"]["protocolVersion"] == "2025-11-25"
        assert (await ask(relay, {"jsonrpc": "2.0", "id": 2, "method": "ping"})) == [
            {"jsonrpc": "2.0", "id": 2, "result": {}}
        ]
        assert await ask(relay, {"jsonrpc": "2.0", "method": "notifications/initialized"}) == []
        (listed,) = await ask(relay, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tools = {tool["name"]: tool for tool in listed["result"]["tools"]}
        assert list(tools) == ["execute", "search", "open_program", "list_programs", "close_program", "job"]
        assert "class Gui" in tools["execute"]["description"], "the GUI backend's own tool descriptions"
        assert "outputSchema" in tools["execute"] and "inputSchema" in tools["execute"]
        (refused,) = await ask(relay, call("execute", {"code": "1"}, request_id=4))
        assert refused["result"]["isError"] is True
        assert content(refused)["error"] == {
            "type": "STARTUP_FAILED",
            "message": "the Ghidra GUI runtime did not start: no display",
            "hints": ["log in first"],
        }
        (unknown_tool,) = await ask(relay, call("nope", {}, request_id=5))
        assert unknown_tool["error"]["code"] == -32602
        (unknown_method,) = await ask(relay, {"jsonrpc": "2.0", "id": 6, "method": "server/discover"})
        assert unknown_method["error"]["code"] == -32601
    default = Relay(SETTINGS, record=None)
    assert default.refusal is not None and default.refusal.code == "RUNTIME_UNAVAILABLE"


def test_routing_headers_are_what_an_http_client_sends():
    assert routing_headers(INITIALIZE, "2025-06-18") == [("mcp-method", "initialize")]
    listed = routing_headers({"method": "tools/list", "id": 1}, "2025-06-18")
    assert listed == [("mcp-protocol-version", "2025-06-18"), ("mcp-method", "tools/list")]
    modern = call("execute", {"code": "1"}, **{"io.modelcontextprotocol/protocolVersion": "2026-07-28"})
    assert routing_headers(modern, "2025-06-18") == [
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", "execute"),
    ]
    odd = routing_headers({"method": "resources/read", "params": {"uri": "ghidra://docs/レシピ"}}, None)
    assert odd[0] == ("mcp-method", "resources/read") and odd[1][1].startswith("=?base64?")


def test_a_relay_checks_that_the_runtime_fits(registry):
    record = RuntimeRecord(runtime_id="r", pid=1, endpoint="http://127.0.0.1:1/mcp", token="t", project_file="x")
    assert compatibility_problem(record, SETTINGS) is None
    assert compatibility_problem(record, Settings(backend="gui", read_only=True)).details["reason"] == (
        "read_only_mismatch"
    )
    record.read_only = True
    assert compatibility_problem(record, Settings(backend="gui", read_only=True)) is None
    assert compatibility_problem(record, SETTINGS) is None, "a read-only runtime refuses the writes itself"
    record.mecha_version = "1.9.0"
    problem = compatibility_problem(record, SETTINGS)
    assert problem.code == "RUNTIME_UNAVAILABLE" and problem.details["reason"] == "version_mismatch"
    assert unavailable("x").hint


@pytest.mark.skipif(os.name == "nt", reason="the POSIX detach path; the Windows one needs a Windows machine")
def test_a_relay_starts_the_runtime_detached_and_a_second_relay_finds_it(tmp_path, monkeypatch):
    """``launch_runtime`` for real, with a stand-in for the runtime module (no JVM)."""
    for name, value in home_environment(tmp_path / "home").items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(relay_module, "RUNTIME_MODULE", "tests.unit.gui_standin_runtime")
    gpr = make_project(tmp_path / "project")
    registry = ProjectRegistry(gpr)
    assert registry.directory == registry_directory(tmp_path / "home")
    pid = None
    try:
        record = locate_runtime(["--project-location", str(gpr)], registry)
        assert isinstance(record, RuntimeRecord), record
        pid = record.pid
        assert pid != os.getpid() and registry.runtime_alive()
        assert os.getsid(pid) != os.getsid(0), "a session of its own: ending the client's process group spares it"
        assert stat.S_IMODE(registry.log_path.stat().st_mode) == 0o600
        assert wait_until(lambda: "registered" in registry.log_path.read_text(), 5)
        again = locate_runtime(["--project-location", str(gpr)], registry)
        assert isinstance(again, RuntimeRecord) and again.runtime_id == record.runtime_id and again.pid == pid
    finally:
        if pid is not None:
            os.kill(pid, signal.SIGKILL)
            with contextlib.suppress(ChildProcessError):
                os.waitpid(pid, 0)
    assert wait_until(lambda: not registry.runtime_alive(), 5)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_stdio_relays_started_by_the_cli_share_one_runtime(tmp_path, mode):
    """``mecha_ghidra --backend gui`` over stdio, as an MCP client starts it: two relays, one runtime."""
    stand_in = StandInRuntime(token="relay-token")
    home = tmp_path / "home"
    gpr = make_project(tmp_path / "project")
    registry = ProjectRegistry(gpr, directory=registry_directory(home))
    lock = registry.runtime_lock()
    assert lock.try_acquire()
    registry.write(stand_in.record(registry))
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mecha_ghidra", "--backend", "gui", "--project-location", str(gpr), "--log-level", "WARNING"],
        env=home_environment(home),
    )
    try:
        async with Client(server, mode=mode) as first:
            assert len((await first.list_tools()).tools) == 6
            opened = await first.call_tool("open_program", {"path": "/bin/sample.exe"})
            assert opened.structured_content["status"] == "ok"
            async with Client(server, mode=mode) as second:
                await second.call_tool("open_program", {"path": "/bin/sample.exe"})
                shared = await second.call_tool("execute", {"code": "'second relay'"})
                assert shared.structured_content["program"] == "/sample.exe"
                assert shared.structured_content["result"] == "second relay"
                assert len(stand_in.app.workspace._leases.by_owner) == 2
            # The second client is gone: its relay gave the lease back, the first one's is untouched.
            assert await asyncio.to_thread(wait_until, lambda: len(stand_in.app.workspace._leases.by_owner) == 1, 10)
            assert (await first.call_tool("execute", {"code": "1"})).structured_content["program"] == "/sample.exe"
            stand_in.stop()
            lock.release()
            started = time.monotonic()
            gone = await first.call_tool("execute", {"code": "1"})
            assert gone.is_error and gone.structured_content["error"]["type"] == "RUNTIME_UNAVAILABLE"
            assert time.monotonic() - started < 20
            assert len((await first.list_tools()).tools) == 6
        assert not registry.runtime_alive(), "the relay must not have started a runtime of its own"
    finally:
        lock.release()
        stand_in.close()
