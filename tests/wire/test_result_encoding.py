"""Send non-UTF-8 results through the SDK's actual JSON encoders on both transports."""

from __future__ import annotations

import sys
from uuid import uuid4

import httpx2
import pytest
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from mecha_ghidra.server.transports import build_http_app, serve_stdio
from tests.wire.test_server import make_app

pytestmark = [pytest.mark.anyio, pytest.mark.parametrize("mode", ["legacy", "auto"])]


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def check_results(client):
    opened = await client.call_tool("open_program", {"path": "/bin/sample.exe"})
    assert opened.structured_content["status"] == "ok"
    code = r"""
        import sys
        name = b'\xff'.decode('utf8', 'surrogateescape')
        db.write(name, lambda: 1)
        print(name)
        print(name, file=sys.stderr)
        {name: ['正常', name]}
    """
    reply = await client.call_tool("execute", {"code": code})
    body = reply.structured_content
    assert body["status"] == "ok" and body["modified"]
    assert body["changes"][0]["example"] == r"\udcff"
    assert body["result"] == {r"\udcff": ["正常", r"\udcff"]}
    assert body["stdout"] == body["stderr"] == "\\udcff\n"
    assert r"\udcff" in reply.content[0].text
    recovered = await client.call_tool("job", {"job_id": body["job_id"]})
    assert recovered.structured_content["result"] == body["result"]
    history = await client.call_tool("job", {"job_id": body["job_id"], "action": "history"})
    assert history.structured_content["events"][0]["description"] == r"\udcff"
    failed = await client.call_tool("execute", {"code": "raise ValueError(name)"})
    assert failed.is_error and failed.structured_content["error"]["message"] == r"\udcff"
    assert r"\udcff" in failed.content[0].text
    again = await client.call_tool("execute", {"code": "ord(name)"})
    assert again.structured_content["result"] == 0xDCFF
    large = await client.call_tool("execute", {"code": "1 << 16_384", "max_output_chars": 256})
    assert large.structured_content["result"] == hex(1 << 16_384)[:254]
    assert large.structured_content["truncated"]["shown_chars"] == 254
    collision = await client.call_tool("execute", {"code": "{1: 'int', '1': 'str'}"})
    assert collision.is_error and collision.structured_content["error"]["type"] == "RESULT_KEY_COLLISION"
    retained = await client.call_tool("execute", {"code": "_.bit_length()"})
    assert retained.structured_content["result"] == 16_385


async def test_result_encoding_over_stdio(mode):
    params = StdioServerParameters(command=sys.executable, args=["-m", __name__])
    async with Client(params, mode=mode, read_timeout_seconds=10) as client:
        await check_results(client)


async def test_result_encoding_over_http(mode):
    server = make_app()
    app = build_http_app(server.server, host="localhost", path="/mcp", token=None)
    try:
        async with (
            server.server.session_manager.run(),
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
        ):
            transport = streamable_http_client("http://localhost/mcp", http_client=http)
            async with Client(transport, mode=mode, read_timeout_seconds=10) as client:
                await check_results(client)
    finally:
        server.shutdown()


async def test_iterator_mutation_does_not_rewrite_job_or_retry(mode):
    server = make_app()
    try:
        async with Client(server.server, mode=mode) as client:
            await client.call_tool("open_program", {"path": "/sample.exe"})
            args = {
                "code": "iter([{'name': 'before'}, {'text': 'x' * 400}])",
                "operation_id": uuid4().hex,
                "max_output_chars": 256,
            }
            first = (await client.call_tool("execute", args)).structured_content
            assert first["result"] == [{"name": "before"}]
            edited = await client.call_tool("execute", {"code": "_[0]['name'] = 'after'\n_[0]['name']"})
            assert edited.structured_content["result"] == "after"
            recovered = await client.call_tool("job", {"job_id": first["job_id"]})
            replayed = await client.call_tool("execute", args)
            assert recovered.structured_content["result"] == replayed.structured_content["result"] == first["result"]
    finally:
        server.shutdown()


if __name__ == "__main__":
    app = make_app()
    try:
        serve_stdio(app.server, lambda: None)
    finally:
        app.shutdown()


async def test_error_details_are_json_snapshots_including_retries(mode):
    server = make_app()
    try:
        async with Client(server.server, mode=mode) as client:
            await client.call_tool("open_program", {"path": "/sample.exe"})
            args = {
                "code": """
                    from mecha_ghidra.errors import MechaError
                    info = {'rows': ['before'], 'payload': b'bytes'}
                    db.write('edit', lambda: None)
                    raise MechaError('OOPS', 'failed', details=info)
                """,
                "operation_id": uuid4().hex,
            }
            reply = await client.call_tool("execute", args)
            failed = reply.structured_content
            expected = {"rows": ["before"], "payload": b"bytes".hex()}
            assert reply.is_error and failed["error"]["details"] == expected
            assert failed["modified"] and failed["changes"][0]["example"] == "edit"
            assert not (await client.call_tool("execute", {"code": "info['rows'][0] = 'after'"})).is_error
            job = await client.call_tool("job", {"job_id": failed["job_id"]})
            retry = await client.call_tool("execute", args)
            for fetched in (job, retry):
                assert fetched.structured_content["error"]["details"] == expected
                assert fetched.structured_content["modified"]
    finally:
        server.shutdown()
