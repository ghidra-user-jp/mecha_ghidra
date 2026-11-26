"""Streamable HTTP end to end with a real listener (no JVM)."""

from __future__ import annotations

import socket
import threading
import time

import httpx2
import pytest
from mcp import Client

from mecha_ghidra.config import Settings
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server import app as app_module
from mecha_ghidra.server.app import MechaServer
from mecha_ghidra.server.transports import serve_http
from tests.fakes import FakeBackend

pytestmark = pytest.mark.anyio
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
    yield f"http://127.0.0.1:{port}/mcp"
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
