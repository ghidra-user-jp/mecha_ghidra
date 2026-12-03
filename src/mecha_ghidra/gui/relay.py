"""The stdio relay of the GUI backend: an MCP client reaches the project's runtime through it.

A relay starts no JVM.  It finds the runtime of its project in the registry,
or starts one detached from itself, and then forwards each JSON-RPC message
from stdin to the runtime's loopback endpoint as it is, with the runtime's
bearer token, writing whatever comes back (a JSON body, or the messages of an
SSE stream: progress, then the response) to stdout.  The runtime serves
stateless Streamable HTTP, so forwarding needs no MCP session of its own; the
relay only adds the routing headers an HTTP client would send (the protocol
version, ``Mcp-Method`` and ``Mcp-Name``), which the runtime checks against
the body from protocol 2026-07-28 on.

Over stateless HTTP a ``notifications/cancelled`` cannot reach the request it
names; closing that request's response stream is the cancel, so the relay
does that instead of forwarding the notification.

The runtime keeps each client's open programs and variables under a lease,
which it tells apart by a cookie the relay keeps.  The runtime cannot see a
client leave, so a relay whose client has closed stdin gives its lease back
(``DELETE`` on the endpoint): the variables are freed and the bindings
released, while the programs stay open in Ghidra.

The runtime outlives its clients, and a relay never starts it twice: once it
is gone, every tool call answers ``RUNTIME_UNAVAILABLE``.  A relay without a
runtime still answers ``initialize`` and ``tools/list`` itself (the tools are
built from the settings alone), so a client sees why its calls are refused
instead of a server that failed to start.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Mapping
from typing import Any, Callable

import httpx2
from jsonschema import Draft202012Validator
from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    NAME_BEARING_METHODS,
    encode_header_value,
)
from mcp.types import ListToolsResult
from mcp_types import PROTOCOL_VERSION_META_KEY
from mcp_types.methods import serialize_server_result
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, LATEST_HANDSHAKE_VERSION, MODERN_PROTOCOL_VERSIONS

from mecha_ghidra import __version__
from mecha_ghidra.config import Settings
from mecha_ghidra.errors import RUNTIME_UNAVAILABLE, STARTUP_FAILED, MechaError
from mecha_ghidra.gui.backend import GUI_CAPABILITIES
from mecha_ghidra.gui.registry import FAILED, LAUNCH_WAIT_SECONDS, ProjectRegistry, RuntimeRecord
from mecha_ghidra.server.envelope import error_envelope, to_call_result
from mecha_ghidra.server.tools import INSTRUCTIONS, build_tools

logger = logging.getLogger(__name__)

# The module a relay starts the runtime with: not a public entry point.
RUNTIME_MODULE = "mecha_ghidra.gui.runtime"
_LOG_TAIL_BYTES = 4000
_CONNECT_TIMEOUT_SECONDS = 5.0
# How long a relay that is ending waits for the runtime to take its lease back.
_RELEASE_TIMEOUT_SECONDS = 5.0
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_INTERNAL_ERROR = -32603

Send = Callable[[dict[str, Any]], Awaitable[None]]


# --------------------------------------------------------------------------- refusals


def unavailable(message: str, *, hint: str | None = None, **details: Any) -> MechaError:
    return MechaError(
        RUNTIME_UNAVAILABLE,
        message,
        hint=hint or "The user starts Ghidra again by restarting this MCP server (the client's server entry).",
        details=details,
    )


def _log_tail(path: os.PathLike[str] | str) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - _LOG_TAIL_BYTES))
            text = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [line for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def _failed_to_start(record: RuntimeRecord | None, *, log_line: str = "", log_file: str | None = None) -> MechaError:
    failure = record.failure if record is not None else None
    if failure:
        hints = failure.get("hints") or [None]
        return MechaError(
            str(failure.get("type") or STARTUP_FAILED),
            f"the Ghidra GUI runtime did not start: {failure.get('message')}",
            hint=hints[0],
            details=dict(failure.get("details") or {}),
        )
    return MechaError(
        STARTUP_FAILED,
        "the Ghidra GUI runtime ended before it registered" + (f": {log_line}" if log_line else ""),
        hint="Its log has the reason." if log_file else None,
        details={"log_file": log_file} if log_file else {},
    )


def compatibility_problem(record: RuntimeRecord, settings: Settings) -> MechaError | None:
    """Why this relay cannot use the running runtime as it is, or None.

    Tools and their behaviour come from the code, so the versions must match.
    A relay asked for ``--read-only`` must not hand its client a runtime that
    writes; the other way round is harmless (the runtime refuses the writes).
    """
    if record.mecha_version != __version__:
        return unavailable(
            f"the Ghidra GUI runtime of this project runs mecha_ghidra {record.mecha_version}, this client "
            f"started {__version__}",
            hint="The user exits that Ghidra; the next start of this MCP server starts a matching one.",
            reason="version_mismatch",
        )
    if settings.read_only and not record.read_only:
        return unavailable(
            "this client asked for --read-only, but the Ghidra GUI runtime of this project runs with writes enabled",
            hint="The user exits that Ghidra and starts it read-only, or drops --read-only here.",
            reason="read_only_mismatch",
        )
    return None


# --------------------------------------------------------------------------- starting the runtime


def _runtime_python(*, windows: bool = os.name == "nt") -> tuple[str, dict[str, str] | None]:
    """The interpreter the runtime starts with, and its environment (None: this process's).

    UNTESTED ON THIS MACHINE (ported from v1, where it ran on Windows 11).  On
    Windows a venv's python.exe is a redirector that runs the base interpreter
    as its child: the runtime would not be the process started here (whose pid
    the relay waits for in the record), and a detached redirector gives that
    child a console window of its own, whose closing ends the runtime.  So the
    base interpreter starts directly, told which venv it runs for, as
    multiprocessing does (bpo-35797).
    """
    executable = sys.executable
    base = getattr(sys, "_base_executable", None) or executable
    if windows and os.path.normcase(base) != os.path.normcase(executable):
        return base, {**os.environ, "__PYVENV_LAUNCHER__": executable}
    return executable, None


# ---- Windows only, UNTESTED ON THIS MACHINE (ported from v1, where it ran on Windows 11) ----

# OpenProcess access right enough for IsProcessInJob.
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_SYNCHRONIZE = 0x00100000
_STILL_ACTIVE = 259
# The detached runtime's exit code when a job of its client's kept it and would end it with the client.
EXIT_KEPT_BY_CLIENT_JOB = 3


def _in_a_job(pid: int) -> bool:
    """Whether the Windows process ``pid`` belongs to any job object; OSError when that cannot be read."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]
    try:
        result = wintypes.BOOL()
        if not kernel32.IsProcessInJob(handle, None, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]
        return bool(result.value)
    finally:
        kernel32.CloseHandle(handle)


def _own_job_limit_flags() -> int:
    """The limit flags of the job this Windows process is directly in; OSError outside every job."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]  # fmt: skip
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION; LimitFlags follows its two LARGE_INTEGERs.
    info = (ctypes.c_ubyte * (144 if ctypes.sizeof(ctypes.c_void_p) == 8 else 112))()
    returned = wintypes.DWORD()
    # A NULL handle is the calling process's own job (the nearest one when jobs nest).
    if not kernel32.QueryInformationJobObject(
        None, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, info, ctypes.sizeof(info), ctypes.byref(returned)
    ):
        raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]
    return ctypes.c_uint32.from_buffer(info, 16).value


def kept_by_a_client_job(
    *, in_a_job: Callable[[int], bool] = _in_a_job, job_limit_flags: Callable[[], int] = _own_job_limit_flags
) -> bool:
    """Whether this runtime, just started detached, stayed in a job that would end it with the client.

    When the relay's own job forbids breaking away, starting the runtime fails
    (OSError in ``locate_runtime``).  When it allows it but a job around it
    does not, Windows starts the runtime in that outer job without an error.
    Only the runtime can read that job's limits (a process reads its nearest
    job's).  A job that ends its processes when its last handle closes
    (KILL_ON_JOB_CLOSE, as the MCP Python SDK's) would end the GUI with the
    client; one that only groups processes lets the runtime outlive the client.
    """
    if not in_a_job(os.getpid()):
        return False
    return bool(job_limit_flags() & _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)


def _cannot_detach(cause: str) -> MechaError:
    return unavailable(
        "the Ghidra GUI runtime cannot be detached from this client's job object",
        hint="The user starts it first in a terminal: mecha_ghidra --backend gui --transport http "
        "--project-location <project.gpr>; this client then attaches to it.",
        cause=cause,
    )


# The runtime starts through this starter, which then ends, so that the runtime's parent is a process
# that is gone.  A client that ends its server's process tree by parent pid (Claude Code does, when the
# server still runs a few seconds after its stdin closed) then cannot reach the runtime.  The starter
# keeps the runtime's handle, and with it the pid and the exit code, until the relay holds one of its
# own: it reads its stdin to the end first.  The base interpreter takes __PYVENV_LAUNCHER__ out of its
# environment (bpo-35873), so the starter hands it on.  Where the job the starter stayed in does not
# let it leave (a job around the client's), it starts the runtime in that job, which the runtime then
# reads itself (``kept_by_a_client_job``).
_STARTER = """\
import os, subprocess, sys
flags, log, launcher, *command = sys.argv[1:]
env = dict(os.environ)
if launcher:
    env["__PYVENV_LAUNCHER__"] = launcher

def start(creationflags):
    with open(log, "ab") as out:
        return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                close_fds=True, creationflags=creationflags, env=env)

try:
    runtime = start(int(flags))
except PermissionError:
    runtime = start(int(flags) & ~subprocess.CREATE_BREAKAWAY_FROM_JOB)
print(runtime.pid, flush=True)
sys.stdin.read()
"""


class _DetachedRuntime:
    """The runtime a starter started, watched through the relay's own handle as ``Popen`` watches a child."""

    def __init__(self, pid: int, handle: int | None, returncode: int | None = None) -> None:
        self.pid = pid
        self.returncode = returncode
        self._handle = handle  # None: nothing to watch (the runtime never started, or could not be opened)

    def poll(self) -> int | None:
        if self.returncode is None and self._handle:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            code = wintypes.DWORD()
            if kernel32.GetExitCodeProcess(self._handle, ctypes.byref(code)) and code.value != _STILL_ACTIVE:
                self.returncode = code.value
                kernel32.CloseHandle(self._handle)
                self._handle = None
        return self.returncode


def _handle_to_watch(pid: int) -> int | None:
    """A handle to the Windows process ``pid`` that reads its exit code; None where it cannot be opened."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    return kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid) or None


def _start_detached(command: list[str], env: dict[str, str] | None, log_path: Any, log: Any) -> _DetachedRuntime:
    """Start ``command`` outside the relay's console, process group, job object and process tree.

    ``OSError`` when the relay's job does not let the starter leave it; nothing
    starts then.  A starter that could not start the runtime leaves its
    traceback in ``log`` and counts as a runtime that ended at once.
    """
    flags = (
        subprocess.DETACHED_PROCESS  # type: ignore[attr-defined]
        | subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
        | subprocess.CREATE_BREAKAWAY_FROM_JOB  # type: ignore[attr-defined]
    )
    launcher = (env or {}).get("__PYVENV_LAUNCHER__", "")
    starter = subprocess.Popen(  # noqa: S603 - this Python, the operator's arguments
        [command[0], "-I", "-S", "-c", _STARTER, str(flags), str(log_path), launcher, *command],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=log,
        close_fds=True,
        creationflags=flags,
        env=env,
    )
    with starter:  # leaving closes the starter's stdin (it ends then) and waits for it
        line = starter.stdout.readline().strip() if starter.stdout is not None else b""
        pid = int(line) if line.isdigit() else None
        handle = _handle_to_watch(pid) if pid is not None else None
    if pid is None:
        return _DetachedRuntime(starter.pid, None, returncode=starter.returncode or 1)
    return _DetachedRuntime(pid, handle)


# ---- every OS ----


def launch_runtime(argv: list[str], registry: ProjectRegistry) -> Any:
    """Start the runtime detached from this relay; it outlives the relay and its client.

    It runs with this Python and package, reads nothing from stdin, and writes
    to the registry's log file.  On POSIX it gets a session of its own, so a
    client that ends the relay's process group does not end Ghidra.  On
    Windows it leaves the client's job object and process tree
    (``_start_detached``).
    """
    python, env = _runtime_python()
    command = [python, "-m", RUNTIME_MODULE, *argv]
    # The log may name the user's paths: for its owner only, as the rest of the registry.
    fd = os.open(registry.log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if os.name != "nt":
        os.fchmod(fd, 0o600)  # a log an older launch left keeps its mode otherwise
    with open(fd, "wb") as log:
        if os.name == "nt":
            return _start_detached(command, env, registry.log_path, log)
        return subprocess.Popen(  # noqa: S603 - this Python, the operator's arguments
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            close_fds=True,
            env=env,
            start_new_session=True,
        )


def _wait_for_registration(registry: ProjectRegistry, process: Any) -> RuntimeRecord | MechaError:
    deadline = time.monotonic() + LAUNCH_WAIT_SECONDS
    log_file = str(registry.log_path)
    while True:
        record = registry.read()
        if record is not None and record.pid == process.pid and registry.runtime_alive():
            return record
        if process.poll() is not None:
            if os.name == "nt" and process.returncode == EXIT_KEPT_BY_CLIENT_JOB:
                return _cannot_detach("a job object of this client would end the Ghidra GUI runtime with the client")
            return _failed_to_start(registry.read(), log_line=_log_tail(log_file), log_file=log_file)
        if time.monotonic() >= deadline:
            return unavailable(
                f"the Ghidra GUI runtime did not register within {LAUNCH_WAIT_SECONDS:g} s", log_file=log_file
            )
        time.sleep(0.05)


def locate_runtime(
    argv: list[str], registry: ProjectRegistry, *, launch: Callable[[list[str], ProjectRegistry], Any] = launch_runtime
) -> RuntimeRecord | MechaError:
    """The project's live runtime, started if none is alive."""
    launch_lock = registry.launch_lock()
    if not launch_lock.acquire(LAUNCH_WAIT_SECONDS):
        return unavailable(f"another client was still starting the Ghidra GUI runtime after {LAUNCH_WAIT_SECONDS:g} s")
    try:
        if registry.runtime_alive():
            # A runtime writes its record before the launch lock is let go.
            record = registry.read()
            if record is None:
                return unavailable(
                    "a Ghidra GUI runtime of this project is running, but it left no record this version can read",
                    hint="It may be another mecha_ghidra version. The user exits that Ghidra; the next start of "
                    "this MCP server starts a matching one.",
                    reason="no_record",
                )
            return record
        registry.remove()  # a record the ended runtime left behind
        try:
            process = launch(argv, registry)
        except OSError as exc:
            if os.name == "nt":
                return _cannot_detach(str(exc))
            return unavailable(f"the Ghidra GUI runtime did not start: {exc}")
        logger.info("started the Ghidra GUI runtime (pid %d); its log is %s", process.pid, registry.log_path)
        return _wait_for_registration(registry, process)
    finally:
        launch_lock.release()


# --------------------------------------------------------------------------- forwarding


class RuntimeGone(Exception):
    """The runtime did not answer; ``reached`` says whether the request may have reached it."""

    def __init__(self, message: str, *, reached: bool) -> None:
        super().__init__(message)
        self.reached = reached


def routing_headers(message: Mapping[str, Any], negotiated: str | None) -> list[tuple[str, str]]:
    """The routing headers a Streamable HTTP client sends with ``message``.

    The protocol version is the request's own (``params._meta``, from protocol
    2026-07-28 on) or the one ``initialize`` settled; ``initialize`` itself
    carries none.  ``Mcp-Method`` names the method, and ``Mcp-Name`` the tool,
    prompt or resource a request names.
    """
    params = message.get("params")
    params = params if isinstance(params, Mapping) else {}
    meta = params.get("_meta")
    version = meta.get(PROTOCOL_VERSION_META_KEY) if isinstance(meta, Mapping) else None
    method = message.get("method")
    if not isinstance(version, str):
        version = None if method == "initialize" else negotiated
    headers: list[tuple[str, str]] = [(MCP_PROTOCOL_VERSION_HEADER, version)] if version else []
    if isinstance(method, str):
        headers.append((MCP_METHOD_HEADER, method))
        name_key = NAME_BEARING_METHODS.get(method)
        name = params.get(name_key) if name_key else None
        if isinstance(name, str):
            headers.append((MCP_NAME_HEADER, encode_header_value(name)))
    return headers


def _error_reply(message_id: Any, code: int, text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": text}}


class Relay:
    """Forward JSON-RPC to the runtime; answer for it once it cannot."""

    def __init__(
        self,
        settings: Settings,
        *,
        record: RuntimeRecord | None,
        refusal: MechaError | None = None,
        registry: ProjectRegistry | None = None,
    ) -> None:
        self.tools = {tool.name: tool for tool in build_tools(settings, GUI_CAPABILITIES)}
        self._validators = {name: Draft202012Validator(tool.output_schema) for name, tool in self.tools.items()}
        self.record = record
        self.registry = registry
        # None while the runtime answers; otherwise why every tool call is refused.
        self.refusal = refusal if refusal is not None or record is not None else unavailable("no Ghidra GUI runtime")
        self.protocol_version: str | None = None
        self._client: httpx2.AsyncClient | None = None
        self._in_flight: dict[Any, asyncio.Task[None]] = {}

    @contextlib.asynccontextmanager
    async def connected(self) -> Any:
        """The HTTP client for the life of the relay.

        ``trust_env=False``: a proxy set in the environment never sees the
        loopback traffic or the token.  No kept-alive connections: one that
        uvicorn closes when idle would look like a call broken halfway.  No
        read timeout: a call may legitimately run for as long as the runtime
        allows, and a runtime that dies closes the connection.
        """
        headers = {}
        if self.record is not None and self.record.token:
            headers["Authorization"] = f"Bearer {self.record.token}"
        async with httpx2.AsyncClient(
            headers=headers,
            timeout=httpx2.Timeout(None, connect=_CONNECT_TIMEOUT_SECONDS),
            limits=httpx2.Limits(max_connections=None, max_keepalive_connections=0),
            trust_env=False,
        ) as client:
            self._client = client
            try:
                yield self
            finally:
                self._client = None

    async def release(self) -> None:
        """Give this client's lease back to the runtime; a runtime that does not answer has none to free."""
        if self._client is None or self.record is None or self.refusal is not None:
            return
        try:
            await self._client.delete(self.record.endpoint, timeout=_RELEASE_TIMEOUT_SECONDS)
        except httpx2.HTTPError as exc:
            logger.debug("could not release the lease at the Ghidra GUI runtime: %r", exc)

    # ------------------------------------------------------------------ one message

    async def handle(self, message: dict[str, Any], send: Send) -> None:
        """Forward one client message and write whatever answers it with ``send``."""
        method = message.get("method")
        if not isinstance(method, str):
            return  # a response of the client: the runtime never asks it anything
        is_request = "id" in message
        if method == "notifications/cancelled":
            self._cancel(message)
            return
        if self.refusal is None:
            try:
                await self._forward(message, send)
                return
            except RuntimeGone as exc:
                still_ours = self._runtime_gone(str(exc))
                if is_request and method == "tools/call" and (exc.reached or still_ours):
                    await send(self._tool_refusal(message, self._in_flight_error(exc)))
                    return
        reply = self._local_reply(message) if is_request else None
        if reply is not None:
            await send(reply)

    def track(self, message: dict[str, Any], task: asyncio.Task[None]) -> None:
        """Remember the task that forwards a request, so the client's cancel can end it."""
        if "id" in message and isinstance(message.get("method"), str):
            key = json.dumps(message["id"])
            self._in_flight[key] = task

            def forget(done: asyncio.Task[None]) -> None:
                if self._in_flight.get(key) is done:  # a reused id may already name its successor
                    del self._in_flight[key]

            task.add_done_callback(forget)

    def _cancel(self, message: dict[str, Any]) -> None:
        params = message.get("params")
        request_id = params.get("requestId") if isinstance(params, Mapping) else None
        task = self._in_flight.get(json.dumps(request_id))
        if task is not None:
            task.cancel()  # closes the request's response stream, which is the cancel the runtime sees

    async def _forward(self, message: dict[str, Any], send: Send) -> None:
        assert self._client is not None and self.record is not None, "Relay.connected() first"
        method = message.get("method")
        headers = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            *routing_headers(message, self.protocol_version),
        ]
        try:
            async with self._client.stream(
                "POST", self.record.endpoint, content=json.dumps(message).encode(), headers=headers
            ) as response:
                if response.status_code == 401:  # another runtime took the address (the token is not its)
                    raise RuntimeGone("the runtime at the recorded address does not know this relay", reached=False)
                if "id" not in message:
                    await response.aread()  # a notification: acknowledged, nothing to write
                    return
                if response.headers.get("content-type", "").lower().startswith("text/event-stream"):
                    async for event in httpx2.EventSource(response):
                        if not event.data:
                            continue
                        reply = json.loads(event.data)
                        if not isinstance(reply, dict):
                            continue
                        final = reply.get("id") == message["id"] and ("result" in reply or "error" in reply)
                        if final:
                            self._note(method, reply)
                        await send(reply)
                        if final:
                            return
                    raise RuntimeGone("the response stream ended without an answer", reached=True)
                reply = self._parse(response.status_code, await response.aread(), message["id"])
                self._note(method, reply)
                await send(reply)
        except (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout) as exc:
            raise RuntimeGone(f"cannot connect: {exc}", reached=False) from exc
        except httpx2.TransportError as exc:
            raise RuntimeGone(f"the connection broke: {exc!r}", reached=True) from exc

    @staticmethod
    def _parse(status: int, payload: bytes, message_id: Any) -> dict[str, Any]:
        try:
            reply = json.loads(payload) if payload else None
        except ValueError:
            reply = None
        if not isinstance(reply, dict):
            return _error_reply(
                message_id, _INTERNAL_ERROR, f"the Ghidra GUI runtime answered HTTP {status} without JSON-RPC"
            )
        if reply.get("id") is None and "error" in reply:
            reply["id"] = message_id  # refused before its id was read: keep the client's correlation
        return reply

    def _note(self, method: Any, reply: dict[str, Any]) -> None:
        result = reply.get("result")
        if method == "initialize" and isinstance(result, dict) and result.get("protocolVersion"):
            self.protocol_version = str(result["protocolVersion"])

    # ------------------------------------------------------------------ without the runtime

    def _runtime_gone(self, cause: str) -> bool:
        """Decide what later calls hear; True when the runtime is alive after all (only this call failed)."""
        registry, ours = self.registry, self.record
        record = registry.read() if registry is not None else None
        same = record is not None and ours is not None and record.runtime_id == ours.runtime_id
        if registry is not None and same and registry.runtime_alive() and record.state != FAILED:
            logger.warning("the Ghidra GUI runtime did not answer (%s); it is still running", cause)
            return True
        if same and record.state == FAILED:
            self.refusal = _failed_to_start(record)
        else:
            self.refusal = unavailable(
                "the Ghidra GUI runtime of this project went away (Ghidra was exited or its process ended); "
                "this client does not start it again",
                reason="runtime_gone",
            )
        logger.error("the Ghidra GUI runtime is gone (%s): %s", cause, self.refusal.message)
        return False

    @staticmethod
    def _in_flight_error(exc: RuntimeGone) -> MechaError:
        if not exc.reached:
            return unavailable(
                "the Ghidra GUI runtime did not answer; the call did not run",
                hint="Call again in a moment.",
                outcome="not_run",
            )
        return unavailable(
            "the Ghidra GUI runtime went away during the call; it may have run",
            hint="Check the program before repeating a change: the call's outcome is unknown.",
            outcome="unknown",
        )

    def _tool_refusal(self, message: dict[str, Any], error: MechaError) -> dict[str, Any]:
        params = message.get("params")
        name = str(params.get("name")) if isinstance(params, Mapping) else ""
        if name not in self.tools:
            return _error_reply(message.get("id"), _INVALID_PARAMS, f"Unknown tool: {name}")
        result = to_call_result(name, error_envelope(error), self._validators[name])
        return self._result(message, result.model_dump(mode="json", by_alias=True, exclude_none=True))

    def _result(self, message: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        """A response in the shape of the protocol version the client speaks, as the runtime's SDK makes it.

        A client that settled on 2026-07-28 with the runtime keeps that version
        after the runtime is gone, and its results need ``resultType`` and the
        cache fields that earlier versions do not know.
        """
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, Mapping) else None
        version = meta.get(PROTOCOL_VERSION_META_KEY) if isinstance(meta, Mapping) else None
        if not isinstance(version, str):
            version = self.protocol_version or LATEST_HANDSHAKE_VERSION
        try:
            result = serialize_server_result(str(message.get("method")), version, result)
        except (KeyError, ValueError):  # a method or version the SDK has no shape for: as it is
            result = dict(result)
        if version in MODERN_PROTOCOL_VERSIONS:
            result.setdefault("resultType", "complete")
        return {"jsonrpc": "2.0", "id": message.get("id"), "result": result}

    def _local_reply(self, message: dict[str, Any]) -> dict[str, Any]:
        """The relay's own answer to a request the runtime cannot answer."""
        method = message.get("method")
        params = message.get("params")
        params = params if isinstance(params, Mapping) else {}
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in HANDSHAKE_PROTOCOL_VERSIONS else LATEST_HANDSHAKE_VERSION
            self.protocol_version = version
            result: dict[str, Any] = {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mecha_ghidra", "title": "Mecha Ghidra", "version": __version__},
                "instructions": INSTRUCTIONS,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            listed = ListToolsResult(tools=[tool.tool for tool in self.tools.values()])
            result = listed.model_dump(mode="json", by_alias=True, exclude_none=True)
        elif method == "tools/call":
            return self._tool_refusal(message, self.refusal or unavailable("no Ghidra GUI runtime"))
        else:
            reason = self.refusal.message if self.refusal is not None else "no Ghidra GUI runtime"
            return _error_reply(message.get("id"), _METHOD_NOT_FOUND, f"{method} is not available: {reason}")
        return self._result(message, result)


# --------------------------------------------------------------------------- serving


async def serve_stdio(relay: Relay) -> None:
    """Relay stdin to the runtime and its replies to stdout, one JSON-RPC message per line.

    Requests run concurrently, so a long call does not hold up the others;
    ``initialize`` is answered before the next line is read, since the
    protocol version it settles goes with every later request.  Anything else
    that writes to fd 1 goes to stderr instead.
    """
    wire = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)
    loop = asyncio.get_running_loop()
    lines: asyncio.Queue[bytes | None] = asyncio.Queue()

    def read_stdin() -> None:
        for line in sys.stdin.buffer:
            loop.call_soon_threadsafe(lines.put_nowait, line)
        loop.call_soon_threadsafe(lines.put_nowait, None)

    threading.Thread(target=read_stdin, name="relay-stdin", daemon=True).start()
    write_lock = asyncio.Lock()
    pending: set[asyncio.Task[None]] = set()

    async def send(message: dict[str, Any]) -> None:
        async with write_lock:
            wire.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")

    async def answer(message: dict[str, Any]) -> None:
        try:
            await relay.handle(message, send)
        except asyncio.CancelledError:
            raise  # the client cancelled the request: it gets no response
        except Exception as exc:
            logger.exception("relaying %s failed", message.get("method"))
            if "id" in message:
                await send(
                    _error_reply(message["id"], _INTERNAL_ERROR, f"the relay failed: {type(exc).__name__}: {exc}")
                )

    try:
        while (line := await lines.get()) is not None:
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except ValueError:
                await send(_error_reply(None, -32700, "Parse error"))
                continue
            for message in parsed if isinstance(parsed, list) else [parsed]:
                if not isinstance(message, dict):
                    await send(_error_reply(None, -32600, "Invalid Request"))
                elif message.get("method") == "initialize":
                    await answer(message)
                else:
                    task = asyncio.create_task(answer(message))
                    relay.track(message, task)
                    pending.add(task)
                    task.add_done_callback(pending.discard)
        if pending:
            # The client is gone: give its last calls a moment, then close their streams, which
            # cancels them in the runtime as a disconnected HTTP client's would be.
            _done, still = await asyncio.wait(pending, timeout=5)
            for task in still:
                task.cancel()
            if still:
                await asyncio.wait(still, timeout=5)
        await relay.release()
    finally:
        wire.close()


def run_relay(settings: Settings, registry: ProjectRegistry, runtime_argv: list[str]) -> int:
    """Find or start the runtime, then relay until the client closes stdin."""
    # One line per forwarded request is noise in a client's log.
    for noisy in ("httpx2", "httpcore2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    located = locate_runtime(runtime_argv, registry)
    record: RuntimeRecord | None = None
    if isinstance(located, MechaError):
        refusal: MechaError | None = located
    else:
        refusal = compatibility_problem(located, settings)
        if refusal is None:
            record = located
            logger.info(
                "relaying to the Ghidra GUI runtime %s (pid %d) at %s", record.runtime_id, record.pid, record.endpoint
            )
    if refusal is not None:
        logger.error("%s: %s", refusal.code, refusal.message)

    async def serve() -> None:
        relay = Relay(settings, record=record, refusal=refusal, registry=registry)
        async with relay.connected():
            await serve_stdio(relay)

    asyncio.run(serve())
    return 0


__all__ = [
    "EXIT_KEPT_BY_CLIENT_JOB",
    "RUNTIME_MODULE",
    "Relay",
    "RuntimeGone",
    "compatibility_problem",
    "kept_by_a_client_job",
    "launch_runtime",
    "locate_runtime",
    "routing_headers",
    "run_relay",
    "serve_stdio",
    "unavailable",
]
