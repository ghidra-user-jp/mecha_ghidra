"""The product's MCP server over its real HTTP stack, plus the conformance fixtures; no Ghidra needed.

    python tests/conformance/server.py <port>

The tools, the handlers and the HTTP options (stateless Streamable HTTP that may answer with a stream, the
Host and Origin checks) are the ones ``mecha_ghidra --transport http`` uses; ``fixtures.py`` adds what the
official conformance suite calls by name.  The product's own tools run against a backend without a JVM here:
the suite never calls them.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TESTS.parent), str(TESTS.parent / "src")]

from mecha_ghidra.config import Settings  # noqa: E402
from mecha_ghidra.runtime.startup import StartupGate  # noqa: E402
from mecha_ghidra.server.app import MechaServer  # noqa: E402
from mecha_ghidra.server.transports import serve_http  # noqa: E402
from tests.conformance.fixtures import install_fixtures  # noqa: E402
from tests.fakes import FakeBackend  # noqa: E402


def build_app() -> MechaServer:
    gate = StartupGate()
    gate.mark_ready()
    app = MechaServer(Settings(transport="http"), FakeBackend(), gate)
    install_fixtures(app.server)
    return app


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("port", type=int)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--log-level", default="warning")
    arguments = parser.parse_args(argv)
    app = build_app()
    serve_http(
        app.server,
        host=arguments.host,
        port=arguments.port,
        path="/mcp",
        token=None,
        log_level=arguments.log_level,
        on_serving=lambda _stop: None,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
