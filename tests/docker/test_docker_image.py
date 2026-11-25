"""Opt-in checks of a built Docker image: its default command end to end, and shutdown on each signal.

Set MECHA_GHIDRA_DOCKER_IMAGE to the image, for example the tag ./build_docker_image.sh built.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import subprocess
import time
from contextlib import contextmanager
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

import pytest
from mcp import Client

IMAGE = os.environ.get("MECHA_GHIDRA_DOCKER_IMAGE", "")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set MECHA_GHIDRA_DOCKER_IMAGE to a built image")

# The Windows program of Ghidra's own class exercises, taken from the image's Ghidra.
EXERCISE_PE = "/opt/ghidra/docs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe"
CLEANUP_LOG = "received {}: cancelling jobs and closing programs"


def _docker(*args: str, timeout: float = 180) -> str:
    completed = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.strip()


def _logs(container: str) -> str:
    # The server logs to stderr.
    return subprocess.run(
        ["docker", "logs", container], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60
    ).stdout


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    """A samples directory holding the exercise PE, readable by the image's user."""
    samples = tmp_path_factory.mktemp("samples")
    holder = _docker("create", IMAGE)
    try:
        _docker("cp", f"{holder}:{EXERCISE_PE}", str(samples))
    finally:
        _docker("rm", holder)
    samples.chmod(0o755)
    (samples / "WinHelloCPP.exe").chmod(0o644)
    return samples


@contextmanager
def _server(samples):
    """Run the image's default command, as docs/docker.md does; yield the container and its endpoint."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    container = _docker(
        "run",
        "--detach",
        "--publish",
        f"127.0.0.1:{port}:8081",
        "--volume",
        f"{samples}:/samples:ro",
        "--tmpfs",
        "/data/projects:uid=10001,gid=10001,mode=0755",
        "--tmpfs",
        "/data/exports:uid=10001,gid=10001,mode=0755",
        IMAGE,
    )
    try:
        url = f"http://127.0.0.1:{port}/mcp"
        _wait_until_serving(container, url)
        yield container, url
    finally:
        subprocess.run(["docker", "rm", "--force", container], capture_output=True, timeout=120)


def _wait_until_serving(container, url):
    """The published port accepts before the server listens, so wait for any HTTP answer."""
    opener = build_opener(ProxyHandler({}))
    deadline = time.monotonic() + 180
    while True:
        try:
            opener.open(url, timeout=5).close()
            return
        except HTTPError:
            return
        except OSError:
            assert _docker("inspect", "--format", "{{.State.Running}}", container) == "true", _logs(container)
            assert time.monotonic() < deadline, _logs(container)
            time.sleep(0.5)


async def _follow(client, reply):
    """Wait out a deferred call: analysis under emulation can outlast the reply deadline."""
    result = reply.structured_content
    while result.get("status") == "running":
        result = (await client.call_tool("job", {"job_id": result["job_id"]})).structured_content
    return result


async def _analyze_the_exercise_pe(url) -> int:
    async with Client(url, read_timeout_seconds=600) as client:
        tools = (await client.list_tools()).tools
        card = await _follow(client, await client.call_tool("open_program", {"path": "/samples/WinHelloCPP.exe"}))
        assert card["status"] == "ok" and card["analyzed"] is True, card
        assert card["imported"] is True and card["function_count"] > 200
        code = await _follow(client, await client.call_tool("execute", {"code": "db.decompile(db.entry_points[0])"}))
        assert code["status"] == "ok" and "entry" in code["result"], code
        callers = await client.call_tool(
            "execute", {"code": "sorted({x.function for x in db.xrefs_to('ExitProcess')})"}
        )
        assert callers.structured_content["result"] == ["___crtExitProcess"]
        renamed = await client.call_tool("execute", {"code": "db.entry_points[0].rename('image_entry')\ndb.undo()"})
        assert renamed.structured_content["result"] == ["rename entry to image_entry"]
        outside = await client.call_tool("open_program", {"path": "/etc/passwd"})
        assert outside.structured_content["error"]["type"] == "PATH_NOT_ALLOWED"
        found = await client.call_tool("search", {"query": "db.strings"})
        assert found.structured_content["detail"]["name"] == "db.strings"
        return len(tools)


async def _wait_for_startup(url):
    """A tool call that needs Ghidra waits until the JVM is up and the project is open."""
    async with Client(url, read_timeout_seconds=300) as client:
        for _ in range(60):
            reply = await client.call_tool("list_programs", {})
            if not reply.is_error:
                return
            assert reply.structured_content["error"]["type"] == "STARTUP_PENDING", reply
            time.sleep(1)
        raise AssertionError("Ghidra did not start in the container")


def test_default_command_analyzes_the_exercise_pe_and_stops_on_sigterm(samples):
    with _server(samples) as (container, url):
        tool_count = asyncio.run(_analyze_the_exercise_pe(url))
        _docker("stop", "--time", "60", container, timeout=120)
        exit_code = _docker("inspect", "--format", "{{.State.ExitCode}}", container)
        logs = _logs(container)
    assert tool_count == 6
    assert exit_code == str(128 + signal.SIGTERM), logs
    assert CLEANUP_LOG.format("SIGTERM") in logs


@pytest.mark.parametrize("signame", ["SIGINT", "SIGHUP"])
def test_other_shutdown_signals_also_close_the_programs(samples, signame):
    """docker kill signals uv, PID 1, which passes the signal on to the server."""
    with _server(samples) as (container, url):
        asyncio.run(_wait_for_startup(url))
        _docker("kill", "--signal", signame, container)
        exit_code = _docker("wait", container, timeout=120)
        logs = _logs(container)
    assert exit_code == str(128 + signal.Signals[signame]), logs
    assert CLEANUP_LOG.format(signame) in logs
