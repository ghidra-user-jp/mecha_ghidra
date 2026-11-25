"""The installed command over stdio and HTTP, with the SDK client and a real Ghidra."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest
from mcp import Client, StdioServerParameters

from tests.conftest import FIXTURE

pytestmark = pytest.mark.anyio
PASSED_ENV = ("JAVA_HOME", "JAVA_HOME_OVERRIDE", "GHIDRA_INSTALL_DIR", "PATH", "HOME")


@pytest.fixture
def anyio_backend():
    return "asyncio"


def command(*arguments: str) -> list[str]:
    return [sys.executable, "-m", "mecha_ghidra", *arguments]


def environment(**extra: str) -> dict[str, str]:
    env = {key: os.environ[key] for key in PASSED_ENV if key in os.environ}
    env.update(extra)
    return env


async def test_stdio_end_to_end(tmp_path):
    sample = tmp_path / "samples" / "WinHelloCPP.exe"
    sample.parent.mkdir()
    shutil.copy(FIXTURE, sample)
    arguments = command("--project-location", str(tmp_path / "project"), "--import-root", str(sample.parent))[1:]
    params = StdioServerParameters(command=sys.executable, args=arguments, env=environment(MECHA_SECRET="not-used"))
    async with Client(params, read_timeout_seconds=300) as client:
        started = time.monotonic()
        tools = (await client.list_tools()).tools
        assert time.monotonic() - started < 10, "tools/list must not wait for the JVM"
        assert len(tools) == 6
        card = (await client.call_tool("open_program", {"path": str(sample)})).structured_content
        assert card["status"] == "ok" and card["analysis"] == "completed", card
        # the three operations that drove the call count in the experiment, one call each
        largest = "db.decompile(sorted(db.functions, key=lambda f: -f.size)[:5])"
        decompiled = await client.call_tool("execute", {"code": largest, "max_output_chars": 200_000})
        assert len(decompiled.structured_content["result"]) == 5
        budgeted = (await client.call_tool("execute", {"code": largest})).structured_content  # default budget
        assert budgeted["truncated"]["total_items"] == 5 and budgeted["truncated"]["omitted_keys"]
        rest = await client.call_tool("execute", {"code": "sorted(_)"})  # the full value is still there
        assert len(rest.structured_content["result"]) == 5
        callers = await client.call_tool(
            "execute",
            {
                "code": "{n: sorted({x.function for x in db.xrefs_to(n) if x.function}) for n in [s.name for s in db.imports()][:20]}"
            },
        )
        assert len(callers.structured_content["result"]) == 20
        walk = await client.call_tool(
            "execute",
            {
                "code": "[(s.value, sorted({x.function for x in s.xrefs if x.function})) for s in db.strings('win', xrefs=True)]"
            },
        )
        assert any(users for _value, users in walk.structured_content["result"])
        printed = await client.call_tool("execute", {"code": "print('stdout stays off the wire')\n1"})
        assert printed.structured_content["stdout"] == "stdout stays off the wire\n"
        outside = await client.call_tool("open_program", {"path": str(FIXTURE)})
        assert outside.structured_content["error"]["type"] == "PATH_NOT_ALLOWED"
        found = await client.call_tool("search", {"query": "DecompInterface.decompileFunction"})
        if "detail" not in found.structured_content:  # the javadoc index builds in the background
            time.sleep(3)
            found = await client.call_tool("search", {"query": "DecompInterface.decompileFunction"})
        assert "DecompileResults decompileFunction" in found.structured_content["detail"]["text"]
        closed = await client.call_tool("close_program", {})
        assert closed.structured_content["status"] == "ok"


async def test_http_end_to_end_and_clean_shutdown(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        command(
            "--transport",
            "http",
            "--port",
            str(port),
            "--project-location",
            str(tmp_path / "project"),
            "--open",
            str(FIXTURE),
        ),
        env=environment(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        async with Client(f"http://127.0.0.1:{port}/mcp", read_timeout_seconds=300) as client:
            listing = {}
            for _ in range(120):  # --open imports and analyses in the background
                listing = (await client.call_tool("list_programs", {})).structured_content
                programs = listing.get("programs") or []
                if programs and programs[0].get("analyzed") and "busy_with" not in programs[0]:
                    break
                time.sleep(1)
            assert listing["programs"][0]["program"] == "/WinHelloCPP.exe", json.dumps(listing)[:500]
            renamed = await client.call_tool(
                "execute", {"code": "db.function(0x401040).rename('kept_after_restart')\ndb.function(0x401040).name"}
            )
            assert renamed.structured_content["result"] == "kept_after_restart"
            assert renamed.structured_content["unsaved"] is True
    finally:
        process.terminate()  # SIGTERM: cancel jobs, save and close programs, then exit
        process.wait(120)
    assert process.returncode in (0, 143), process.stderr.read().decode()[-2000:]
    # the autosave at shutdown made the rename durable
    params = StdioServerParameters(
        command=sys.executable,
        args=command("--project-location", str(tmp_path / "project"))[1:],
        env=environment(),
    )
    async with Client(params, read_timeout_seconds=300) as client:
        card = (await client.call_tool("open_program", {"path": "/WinHelloCPP.exe"})).structured_content
        assert card["status"] == "ok" and card["analysis"] == "already_analyzed" and "imported" not in card
        name = await client.call_tool("execute", {"code": "db.function(0x401040).name"})
        assert name.structured_content["result"] == "kept_after_restart"
