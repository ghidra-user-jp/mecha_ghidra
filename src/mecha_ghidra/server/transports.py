"""stdio and Streamable HTTP.

HTTP runs stateless (application state lives in the process, keyed by program
and job ids) and is allowed to answer with an SSE stream: in JSON-only mode
the SDK drops progress notifications and never tells a handler that its client
went away.  A short call still gets a plain JSON response.

Only loopback Host and Origin values are accepted unless the server is bound
to a specific address, even when it listens on 0.0.0.0 inside a container:
that is what stops a web page from reaching the server through DNS rebinding.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hmac
import logging
import signal
import socket
import threading
import uuid
from collections.abc import Awaitable
from typing import Any, Callable

from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from starlette.requests import Request

logger = logging.getLogger(__name__)
http_lease: contextvars.ContextVar[str | None] = contextvars.ContextVar("mecha_http_lease", default=None)
# True while a request is handled that came without the lease cookie.  Its lease was made up for it, and
# a client that keeps no cookies (Claude Code, Codex) will not present it again: it has to pass lease_id.
http_lease_is_new: contextvars.ContextVar[bool] = contextvars.ContextVar("mecha_http_lease_is_new", default=False)

_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
_WILDCARD_HOSTS = ("0.0.0.0", "::")  # noqa: S104 - compared, not bound


def normalize_http_path(path: str) -> str:
    cleaned = "/" + path.strip().strip("/")
    return cleaned if cleaned != "/" else "/mcp"


def _security_for(hosts: tuple[str, ...]) -> TransportSecuritySettings:
    allowed_hosts: list[str] = []
    allowed_origins: list[str] = []
    for host in hosts:
        # Host omits the port on a scheme's default port and carries it otherwise.
        allowed_hosts.extend((host, f"{host}:*"))
        for scheme in ("http", "https"):
            allowed_origins.extend((f"{scheme}://{host}", f"{scheme}://{host}:*"))
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts, allowed_origins=allowed_origins
    )


def transport_security(host: str) -> TransportSecuritySettings:
    normalized = host.strip().lower()
    if normalized in ("127.0.0.1", "localhost", "::1") or normalized in _WILDCARD_HOSTS:
        if normalized in _WILDCARD_HOSTS:
            logger.warning(
                "MCP listens on %s but accepts only loopback Host/Origin headers (DNS-rebinding protection). "
                "execute runs arbitrary code: bind a specific address and add TLS and access control for remote use.",
                host,
            )
        return _security_for(_LOOPBACK_HOSTS)
    if ":" in normalized and not normalized.startswith("["):
        normalized = f"[{normalized}]"
    return _security_for((normalized,))


class BearerToken:
    """ASGI middleware: refuse HTTP requests without ``Authorization: Bearer <token>``."""

    def __init__(self, app: Any, token: str):
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            values = [value for name, value in scope.get("headers", ()) if name.lower() == b"authorization"]
            if len(values) != 1 or not hmac.compare_digest(values[0], self._expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"www-authenticate", b"Bearer"), (b"content-length", b"0")],
                    }
                )
                await send({"type": "http.response.body", "body": b""})
                return
        await self.app(scope, receive, send)


def build_http_app(
    server: Any,
    *,
    host: str,
    path: str,
    token: str | None,
    on_release: Callable[[str], Awaitable[None]] | None = None,
) -> Any:
    """The MCP endpoint, with the lease cookie around it.

    Stateless HTTP has no end of a client's connection, so nothing releases a
    lease by itself.  A client that knows it is leaving says so with ``DELETE``
    on the endpoint, carrying its lease cookie (the GUI's stdio relay does,
    when its own client has gone); ``on_release`` then frees that lease.
    """
    security = transport_security(host)
    endpoint = normalize_http_path(path)
    app = server.streamable_http_app(
        streamable_http_path=endpoint,
        stateless_http=True,
        json_response=False,
        transport_security=security,
        host=host,
    )
    guard = TransportSecurityMiddleware(security)

    async def with_lease(scope: Any, receive: Any, send: Any) -> None:
        # A cookie scoped to /mcp is also sent to every child path. Only
        # requests to the endpoint itself can acquire or release a lease.
        if scope["type"] != "http" or scope.get("path") != endpoint:
            await app(scope, receive, send)
            return
        cookie = Request(scope).cookies.get("mecha_lease", "")
        valid = len(cookie) == 32 and all(c in "0123456789abcdef" for c in cookie)
        if valid and scope["method"] == "DELETE" and on_release is not None:
            refused = await guard.validate_request(Request(scope, receive))
            if refused is not None:
                await refused(scope, receive, send)
                return
            await on_release(cookie)
            expired = f"mecha_lease=; Path={endpoint}; Max-Age=0; HttpOnly; SameSite=Strict"
            await send(
                {
                    "type": "http.response.start",
                    "status": 204,
                    "headers": [
                        (b"content-length", b"0"),
                        (b"set-cookie", expired.encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return
        lease = cookie if valid else uuid.uuid4().hex
        marker = http_lease.set(lease)
        fresh = http_lease_is_new.set(not valid)

        async def send_with_cookie(message: Any) -> None:
            if not valid and message["type"] == "http.response.start":
                value = f"mecha_lease={lease}; Path={endpoint}; HttpOnly; SameSite=Strict"
                message = {**message, "headers": [*message.get("headers", ()), (b"set-cookie", value.encode())]}
            await send(message)

        try:
            await app(scope, receive, send_with_cookie)
        finally:
            http_lease_is_new.reset(fresh)
            http_lease.reset(marker)

    return BearerToken(with_lease, token) if token else with_lease


@contextlib.contextmanager
def _graceful_hangup(http_server: Any):
    """Give SIGHUP the graceful shutdown uvicorn gives only SIGINT and SIGTERM.

    uvicorn stops accepting, finishes the requests in flight and then replays
    the signals it caught to the handlers installed before it.  SIGHUP is
    replayed here the same way once serving ends, so the CLI's handler saves
    and closes the programs and the process exits with 128 + SIGHUP.
    """
    sighup = getattr(signal, "SIGHUP", None)
    if (
        sighup is None
        or threading.current_thread() is not threading.main_thread()
        or signal.getsignal(sighup) is signal.SIG_IGN
    ):
        yield
        return
    hangups: list[int] = []

    def hang_up(signum: int, frame: Any) -> None:
        hangups.append(signum)
        http_server.handle_exit(signum, frame)

    previous = signal.signal(sighup, hang_up)
    try:
        yield
    finally:
        signal.signal(sighup, signal.SIG_DFL if previous is None else previous)
    if hangups:
        signal.raise_signal(sighup)


def serve_stdio(server: Any, on_serving: Callable[[], None]) -> None:
    """Serve one stdio client until it disconnects.  ``on_serving`` runs once the wire is safe."""

    async def run() -> None:
        from mcp.server.stdio import stdio_server

        async with stdio_server() as (read_stream, write_stream):
            # fd 1 now carries only MCP frames, so start-up output cannot corrupt the stream.
            on_serving()
            await server.run(read_stream, write_stream, server.create_initialization_options())

    asyncio.run(run())


def serve_http(
    server: Any,
    *,
    host: str,
    port: int,
    path: str,
    token: str | None,
    log_level: str,
    on_serving: Callable[[Callable[[], None]], None],
    sock: socket.socket | None = None,
    on_release: Callable[[str], Awaitable[None]] | None = None,
) -> None:
    """Serve HTTP until a shutdown signal.  ``on_serving(stop)`` gets a function that ends the server."""

    async def run() -> None:
        import uvicorn

        app = build_http_app(server, host=host, path=path, token=token, on_release=on_release)
        level = {"warn": "warning", "fatal": "critical"}.get(log_level.lower(), log_level.lower())
        config = uvicorn.Config(app, host=host, port=port, log_level=level)
        http_server = uvicorn.Server(config)

        def stop() -> None:
            http_server.should_exit = True

        on_serving(stop)
        with _graceful_hangup(http_server):
            await (http_server.serve() if sock is None else http_server.serve(sockets=[sock]))

    asyncio.run(run())


__all__ = [
    "BearerToken",
    "build_http_app",
    "http_lease",
    "http_lease_is_new",
    "normalize_http_path",
    "serve_http",
    "serve_stdio",
    "transport_security",
]
