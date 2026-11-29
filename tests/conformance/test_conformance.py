"""The conformance fixtures stay out of the product, and (opt-in) the official suite passes.

The official suite is an npm package: it runs only with ``MCP_CONFORMANCE_VALIDATION=1`` and needs Node
(``MECHA_CONFORMANCE_COMMAND`` replaces the ``npx`` command, e.g. with an offline wrapper).  Scenarios for
features this server deliberately does not implement are listed in ``expected-failures-<revision>.yml`` with
their reasons; the run fails on any other failing scenario, and on a listed one that starts to pass.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import Client

from mecha_ghidra.config import Settings
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server.app import MechaServer
from tests.conformance.fixtures import FIXTURE_TOOLS, STATIC_TEXT_URI
from tests.conformance.server import build_app
from tests.fakes import FakeBackend

HERE = Path(__file__).resolve().parent
SUITE_ENABLED = os.environ.get("MCP_CONFORMANCE_VALIDATION") == "1"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_the_product_publishes_none_of_the_fixtures():
    gate = StartupGate()
    gate.mark_ready()
    product = MechaServer(Settings(), FakeBackend(), gate)
    try:
        async with Client(product.server) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            resources = {str(resource.uri) for resource in (await client.list_resources()).resources}
        assert not names & {fixture.tool.name for fixture in FIXTURE_TOOLS}
        assert STATIC_TEXT_URI not in resources
    finally:
        product.shutdown()


@pytest.mark.anyio
async def test_the_fixture_server_adds_them_on_top_of_the_product_tools():
    app = build_app()
    try:
        async with Client(app.server) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            assert {"execute", "search", "test_simple_text", "test_tool_with_progress"} <= names
            simple = await client.call_tool("test_simple_text", {})
            assert simple.content[0].text
            product = await client.call_tool("search", {"query": "rename function"})
            assert product.structured_content["status"] == "ok"
    finally:
        app.shutdown()


@pytest.mark.skipif(
    not SUITE_ENABLED, reason="official MCP conformance suite: set MCP_CONFORMANCE_VALIDATION=1 (needs Node)"
)
def test_official_conformance_suite(tmp_path):
    if not os.environ.get("MECHA_CONFORMANCE_COMMAND") and shutil.which("npx") is None:
        pytest.fail("npx is not installed; install Node or set MECHA_CONFORMANCE_COMMAND")
    completed = subprocess.run(
        [sys.executable, str(HERE / "run.py"), "--output-dir", str(tmp_path / "results")],
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert completed.returncode == 0, (completed.stdout + completed.stderr)[-6000:]
