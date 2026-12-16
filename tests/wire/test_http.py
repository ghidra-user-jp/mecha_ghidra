"""Streamable HTTP end to end with a real listener (no JVM)."""

from __future__ import annotations

import socket
import threading
import time

import httpx2
import pytest
from mcp import Client

from mecha_ghidra.config import Settings
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server import app as app_module
from mecha_ghidra.server.app import MechaServer
from mecha_ghidra.server.transports import build_http_app, serve_http
from tests.fakes import FakeBackend

pytestmark = pytest.mark.anyio
SERVERS: dict[str, MechaServer] = {}  # the app behind each ``http_server`` URL, for tests that prepare its state
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}
HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}


@pytest.fixture
def anyio_backend():
    return "asyncio"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def http_server(request):
    token = getattr(request, "param", None)
    gate = StartupGate()
    gate.mark_ready()
    server = MechaServer(Settings(default_timeout=20.0, reply_deadline=5.0), FakeBackend(), gate)
    port = free_port()
    stop: list = []
    thread = threading.Thread(
        target=serve_http,
        kwargs={
            "server": server.server,
            "host": "127.0.0.1",
            "port": port,
            "path": "/mcp",
            "token": token,
            "log_level": "warning",
            "on_serving": stop.append,
            "on_release": server.release_lease,
        },  # fmt: skip
        daemon=True,
    )
    thread.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    url = f"http://127.0.0.1:{port}/mcp"
    SERVERS[url] = server
    yield url
    del SERVERS[url]
    stop[0]()
    thread.join(10)
    server.shutdown()


async def test_tools_over_http(http_server):
    async with Client(http_server) as client:
        assert len((await client.list_tools()).tools) == 6
        opened = await client.call_tool("open_program", {"path": "/bin/sample.exe"})
        assert opened.structured_content["status"] == "ok"
        result = await client.call_tool("execute", {"code": "sum(range(10))"})
        assert result.structured_content["result"] == 45
    async with Client(http_server) as second:
        again = await second.call_tool("execute", {"code": "'second client'"})
        assert again.structured_content["error"]["type"] == "PROGRAM_NOT_OPEN"
        resumed = await second.call_tool("execute", {"code": "1", "lease_id": opened.structured_content["lease_id"]})
        assert resumed.structured_content["program"] == "/sample.exe"


async def test_progress_over_http(http_server, monkeypatch):
    monkeypatch.setattr(app_module, "PROGRESS_INTERVAL_SECONDS", 0.1)
    seen: list[float] = []

    async def on_progress(progress, total, message):
        seen.append(progress)

    async with Client(http_server) as client:
        await client.call_tool("open_program", {"path": "/bin/sample.exe"})
        result = await client.call_tool(
            "execute", {"code": "import time\ntime.sleep(0.6)\n'done'"}, progress_callback=on_progress
        )
    assert result.structured_content["result"] == "done"
    assert seen, "no progress notification arrived over HTTP"


async def test_foreign_host_and_origin_are_rejected(http_server):
    async with httpx2.AsyncClient() as http:
        ok = await http.post(http_server, json=INITIALIZE, headers=HEADERS)
        assert ok.status_code == 200
        rebinding = await http.post(http_server, json=INITIALIZE, headers={**HEADERS, "host": "evil.example:8081"})
        assert rebinding.status_code in (400, 403, 421)
        cross_site = await http.post(http_server, json=INITIALIZE, headers={**HEADERS, "origin": "http://evil.example"})
        assert cross_site.status_code in (400, 403)


@pytest.mark.parametrize("http_server", ["s3cret-token"], indirect=True)
async def test_bearer_token_is_required_when_configured(http_server):
    async with httpx2.AsyncClient() as http:
        assert (await http.post(http_server, json=INITIALIZE, headers=HEADERS)).status_code == 401
        wrong = {**HEADERS, "authorization": "Bearer nope"}
        assert (await http.post(http_server, json=INITIALIZE, headers=wrong)).status_code == 401
        right = {**HEADERS, "authorization": "Bearer s3cret-token"}
        assert (await http.post(http_server, json=INITIALIZE, headers=right)).status_code == 200


def tool_call(name: str, arguments: dict, request_id: int = 2) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


async def call_without_cookies(url: str, name: str, arguments: dict) -> dict:
    """One tool call from a client that keeps no cookies, as Claude Code and Codex do over HTTP."""
    async with httpx2.AsyncClient() as http:
        reply = await http.post(url, json=tool_call(name, arguments), headers=HEADERS)
    assert reply.status_code == 200, reply.text
    body = reply.text
    if reply.headers["content-type"].startswith("text/event-stream"):
        body = [line[5:] for line in body.splitlines() if line.startswith("data:")][-1]
    return httpx2.Response(200, text=body).json()["result"]["structuredContent"]


async def test_startup_listings_are_bounded_and_keep_the_first_http_choice(http_server, monkeypatch):
    server = SERVERS[http_server]
    workspace = server.workspace
    entered, resume = threading.Event(), threading.Event()
    analyze = server.backend.analyze

    def slow(handle, monitor):
        entered.set()
        assert resume.wait(10)
        return analyze(handle, monitor)

    monkeypatch.setattr("mecha_ghidra.runtime.leases.MAX_LISTED_DEFAULTS", 2)
    try:
        assert workspace.start_open(OpenSpec("/a", analyze=False)).done.wait(2)
        monkeypatch.setattr(server.backend, "analyze", slow)
        last = workspace.start_open(OpenSpec("/b"))
        assert entered.wait(2)
        first, second, overflow = [await call_without_cookies(http_server, "list_programs", {}) for _ in range(3)]
        assert first["current"] == second["current"] == "/a"
        assert first["lease_id"] != second["lease_id"]
        assert overflow["current"] is None and not any(row["current"] for row in overflow["programs"])
        assert len(workspace._leases._listed_defaults) == 2 and not workspace._leases.by_owner
        resume.set()
        assert last.done.wait(2)
        kept = await call_without_cookies(http_server, "execute", {"code": "1", "lease_id": first["lease_id"]})
        assert kept["program"] == "/a" and len(workspace._leases._listed_defaults) == 1
        assert (await call_without_cookies(http_server, "list_programs", {}))["current"] == "/b"
    finally:
        resume.set()


async def test_a_client_without_cookies_is_told_to_pass_its_lease(http_server):
    opened = await call_without_cookies(http_server, "open_program", {"path": "/bin/sample.exe"})
    assert opened["status"] == "ok" and "lease_id" in opened["lease_note"], "say so when the lease is handed out"
    lost = await call_without_cookies(http_server, "execute", {"code": "1"})
    assert lost["error"]["type"] == "PROGRAM_NOT_OPEN"
    assert "lease_id" in lost["error"]["hints"][0], "the way out is the lease, not another open_program"
    listed = await call_without_cookies(http_server, "list_programs", {})
    assert listed["programs"] == [] and "lease_id" in listed["lease_note"]
    closing = await call_without_cookies(http_server, "close_program", {})
    assert closing["error"]["type"] == "PROGRAM_NOT_OPEN" and "lease_id" in closing["error"]["hints"][0]
    lease = {"lease_id": opened["lease_id"]}
    found = await call_without_cookies(http_server, "execute", {"code": "6 * 7", **lease})
    assert found["result"] == 42
    assert "lease_note" not in await call_without_cookies(http_server, "list_programs", lease)
    assert "lease_note" not in await call_without_cookies(http_server, "open_program", {"path": "/sample.exe", **lease})


async def test_a_program_the_server_opened_itself_still_needs_the_lease_for_variables(http_server):
    """With --open no open_program is needed, so nothing else would hand such a client its lease."""
    assert SERVERS[http_server].workspace.start_open(OpenSpec(path="/bin/sample.exe")).done.wait(10)
    first = await call_without_cookies(http_server, "execute", {"code": "x = 41"})
    assert first["status"] == "ok" and "lease_id" in first["lease_note"]
    assert (await call_without_cookies(http_server, "execute", {"code": "x + 1"}))["error"]["type"] == "NameError"
    lease = {"lease_id": first["lease_id"]}
    kept = await call_without_cookies(http_server, "execute", {"code": "x + 1", **lease})
    assert kept["result"] == 42 and "lease_note" not in kept


async def test_lost_cookieless_execute_recovers_the_original_lease(http_server):
    server = SERVERS[http_server]
    assert server.workspace.start_open(OpenSpec(path="/bin/sample.exe")).done.wait(10)
    operation = "recover-lease-001"
    arguments = {"code": "x = 41\ndb.write('edit', lambda: 1)", "operation_id": operation}
    first = await call_without_cookies(http_server, "execute", arguments)
    retry = await call_without_cookies(http_server, "execute", arguments)
    recovered = await call_without_cookies(http_server, "job", {"job_id": operation})
    history = await call_without_cookies(http_server, "job", {"job_id": operation, "action": "history"})
    for reply in (retry, recovered, history):
        assert reply["status"] == "ok"
        assert reply["lease_id"] == first["lease_id"] and "lease_id" in reply["lease_note"]
    assert len(server.backend.undo_stack) == 1
    assert "lease_id" not in server.operations.receipt(operation)
    lease = {"lease_id": recovered["lease_id"]}
    kept = await call_without_cookies(http_server, "execute", {"code": "x + 1", **lease})
    assert kept["result"] == 42 and "lease_note" not in kept
    closed = await call_without_cookies(http_server, "close_program", lease)
    assert closed["closed"] == "/sample.exe"
    assert not (await call_without_cookies(http_server, "list_programs", lease))["programs"]


async def test_a_client_that_keeps_the_cookie_needs_no_note(http_server):
    async with Client(http_server) as client:
        opened = await client.call_tool("open_program", {"path": "/bin/sample.exe"})
        assert "lease_note" not in opened.structured_content


async def test_a_leaving_client_gives_its_lease_back_with_delete(http_server):
    """What the GUI's stdio relay does when its own client has gone: the server cannot see a client leave."""
    async with httpx2.AsyncClient() as anonymous:
        assert (await anonymous.delete(http_server)).status_code != 204, "only a lease cookie is a lease to release"
    async with httpx2.AsyncClient() as http:  # keeps the cookie, as the relay's client does
        assert (await http.post(http_server, json=INITIALIZE, headers=HEADERS)).status_code == 200
        lease = http.cookies["mecha_lease"]
        opened = await http.post(
            http_server, json=tool_call("open_program", {"path": "/bin/sample.exe"}), headers=HEADERS
        )
        assert opened.status_code == 200
        await http.post(http_server, json=tool_call("execute", {"code": "kept = 1"}, 3), headers=HEADERS)
        foreign = await http.delete(http_server, headers={"host": "evil.example:8081"})
        assert foreign.status_code in (400, 403, 421), "the release is behind the same Host check as the endpoint"
        assert (await http.delete(http_server)).status_code == 204
    held = await call_without_cookies(http_server, "execute", {"code": "kept", "lease_id": lease})
    assert held["error"]["type"] == "PROGRAM_NOT_OPEN", "the lease, its binding and its variables are gone"


@pytest.mark.parametrize("path", ["/mcp", "/custom/api"])
async def test_delete_on_a_child_path_keeps_the_lease_and_unsaved_changes(path):
    gate = StartupGate()
    gate.mark_ready()
    server = MechaServer(Settings(autosave=False), FakeBackend(), gate)
    app = build_http_app(server.server, host="127.0.0.1", path=path, token=None, on_release=server.release_lease)
    try:
        async with Client(server.server) as client:
            opened = await client.call_tool("open_program", {"path": "/sample.exe"})
            lease = opened.structured_content["lease_id"]
            edited = await client.call_tool("execute", {"code": "kept = db.write('keep', lambda: 42)"})
            assert edited.structured_content["unsaved"]
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1") as http:
                http.cookies.set("mecha_lease", lease, path=path)
                wrong = await http.delete(path + "/not-the-endpoint")
                assert wrong.status_code == 404
                assert "set-cookie" not in wrong.headers and http.cookies["mecha_lease"] == lease
                result = await client.call_tool("execute", {"code": "kept"})
                assert result.structured_content["result"] == 42 and result.structured_content["unsaved"]
                assert (await http.delete(path)).status_code == 204
                assert server.backend.files["/sample.exe"].closed
    finally:
        server.shutdown()


async def test_delete_waits_only_for_the_departing_lease_generation(http_server):
    """Reusing the same explicit ID before the original worker stops must be safe."""
    import anyio

    server = SERVERS[http_server]
    workspace = server.workspace
    entered, resume = threading.Event(), threading.Event()
    async with httpx2.AsyncClient() as http:
        await http.post(http_server, json=tool_call("open_program", {"path": "/a"}), headers=HEADERS)
        lease = http.cookies["mecha_lease"]
        old = workspace.client(lease)
        a = workspace.resolve("/a", old)
        a.namespaces.setdefault(old, {"__name__": "__mecha__"}).update(entered=entered, resume=resume)

        async def blocked():
            args = {"code": "entered.set()\nresume.wait(8)", "lease_id": lease}
            result = await call_without_cookies(http_server, "execute", args)
            assert result["status"] == "ok", result

        async with anyio.create_task_group() as tg:
            tg.start_soon(blocked)
            try:
                assert await anyio.to_thread.run_sync(entered.wait, 5)
                assert (await http.delete(http_server)).status_code == 204
                assert "mecha_lease" not in http.cookies
                new = await call_without_cookies(http_server, "open_program", {"path": "/b", "lease_id": lease})
                assert new["program"] == "/b"
                args = {"code": "db.write('new edit', lambda: None)", "lease_id": lease}
                assert (await call_without_cookies(http_server, "execute", args))["unsaved"]
            finally:
                resume.set()
        with anyio.fail_after(5):
            while not a.closed or old in workspace._leases.by_owner:
                await anyio.sleep(0.02)
        check = await call_without_cookies(http_server, "execute", {"code": "program.changed", "lease_id": lease})
        assert check["program"] == "/b" and check["result"] is True, check
