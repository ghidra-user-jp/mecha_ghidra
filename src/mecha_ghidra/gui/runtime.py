"""The GUI backend's process model: one runtime per project, thin relays for stdio clients.

``--backend gui --transport http`` makes this process the runtime, in the
foreground: CPython, the JVM, the real Ghidra GUI and the MCP server over
HTTP, all in one process.  ``--backend gui --transport stdio`` makes it a
relay (``relay``) that finds the project's runtime, or starts one detached
with this module as its entry (``python -m mecha_ghidra.gui.runtime``).

Threads of a runtime:

- **main**: the JVM and the GUI (``GuiLaunch.run``).  On macOS it stays in
  CFRunLoop for good, so it never runs Python signal handlers again;
- **mcp-server**: the MCP server over HTTP.  It opens before the JVM starts,
  so a client's ``initialize`` never waits for Ghidra;
- **mecha-startup**: waits for the GUI to come up (``StartupGate``);
- **gui-signals**: turns SIGINT and SIGTERM into Ghidra's own exit, which asks
  about unsaved changes and can be cancelled; SIGHUP leaves the GUI running.

The runtime outlives its clients.  Only the user ends it, by exiting Ghidra:
Ghidra then ends the process with ``System.exit``, and from that moment
nothing here calls into the JVM again (a call that fails then makes JPype
abort the process); the main thread just sleeps until the JVM is done.
"""

from __future__ import annotations

import contextlib
import dataclasses
import logging
import os
import signal
import socket
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import STARTUP_FAILED, MechaError
from mecha_ghidra.gui.registry import READY, ProjectRegistry, RuntimeRegistration, claim_runtime
from mecha_ghidra.runtime.headless import split_project_location

logger = logging.getLogger(__name__)

# Windows has no SIGHUP, and only Windows has SIGBREAK (Ctrl+Break, the console event another program can send).
_SIGHUP = getattr(signal, "SIGHUP", None)
_SIGBREAK = getattr(signal, "SIGBREAK", None)
_SIGNALS = tuple(signum for signum in (signal.SIGINT, signal.SIGTERM, _SIGHUP, _SIGBREAK) if signum is not None)
# The signals that ask Ghidra to exit the way File > Exit does.
_EXIT_SIGNALS = tuple(signum for signum in (signal.SIGINT, signal.SIGTERM, _SIGBREAK) if signum is not None)
# How long the main thread waits for the MCP server to stop after the GUI was not started.
_SERVER_STOP_SECONDS = 30.0
# How long the main thread waits for the exiting JVM to end the process.
_JVM_EXIT_SECONDS = 30.0
# How long the main thread waits for the MCP listener to answer before it starts the JVM.
_LISTENER_SECONDS = 15.0
# How often the runtime looks whether the user closed its project.
_CLOSURE_POLL_SECONDS = 1.0


def existing_project(settings: Settings) -> Path:
    """The ``.gpr`` file of the project the GUI opens.  The GUI backend never creates a project."""
    if settings.project_location is None:
        raise MechaError(
            "BAD_ARGUMENT",
            "--backend gui needs --project-location: the existing project the Ghidra GUI opens "
            "(the path of its .gpr file, or its directory together with --project-name)",
        )
    directory, name = split_project_location(settings.project_location.expanduser(), settings.project_name)
    gpr = directory / f"{name}.gpr"
    if not gpr.is_file():
        raise MechaError(
            "BAD_ARGUMENT",
            f"--backend gui opens an existing project and creates none: {gpr} not found "
            "(create the project in Ghidra first: File > New Project)",
        )
    return gpr.resolve()


def runtime_arguments(settings: Settings, gpr: Path) -> list[str]:
    """The command line of the detached runtime for ``settings``.

    The relay's own transport options are not the runtime's: it serves a free
    loopback port with a token of its own.  Secrets are not passed on.
    """
    argv = ["--backend", "gui", "--transport", "http", "--project-location", str(gpr)]
    if settings.ghidra_path is not None:
        argv += ["--ghidra-path", str(settings.ghidra_path)]
    for path in settings.open_paths:
        argv += ["--open", path]
    for root in settings.import_roots:
        argv += ["--import-root", str(root)]
    if settings.read_only:
        argv.append("--read-only")
    argv += [
        "--default-timeout", f"{settings.default_timeout:g}",
        "--max-timeout", f"{settings.max_timeout:g}",
        "--reply-deadline-seconds", f"{settings.reply_deadline:g}",
        "--max-output-chars", str(settings.max_output_chars),
        "--log-level", settings.log_level,
    ]  # fmt: skip
    return argv


def _endpoint_host(host: str) -> str:
    """Where a relay on this machine reaches a listener bound to ``host``."""
    normalized = (host or "").strip().lower()
    if normalized in {"", "0.0.0.0", "localhost"}:  # noqa: S104 - reaching, not binding
        return "127.0.0.1"
    if normalized in {"::", "::1", "[::]", "[::1]"}:
        return "[::1]"
    return f"[{normalized}]" if ":" in normalized and not normalized.startswith("[") else normalized


def _detach_from_terminal() -> None:
    """Point stdout and stderr, Python's and the JVM's (one process), at the null device."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):  # the terminal may be gone already
            stream.flush()
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    finally:
        os.close(devnull)


def _ignore_signal(_signum: int, _frame: Any) -> None:
    """Registered so Python's C-level handler writes the signal to the wakeup fd; the watcher acts on it."""


def _wakeup_channel() -> tuple[Callable[[], bytes], tuple[Any, ...]]:
    """Point Python's signal wakeup fd at a new channel: the watcher's blocking read, and what must stay open.

    Windows gets a socket pair: its pipes can be made non-blocking only from Python 3.12.
    """
    if os.name == "nt":
        reader, writer = socket.socketpair()
        writer.setblocking(False)
        signal.set_wakeup_fd(writer.fileno(), warn_on_full_buffer=False)
        return (lambda: reader.recv(64)), (reader, writer)
    read_fd, write_fd = os.pipe()
    os.set_blocking(write_fd, False)
    signal.set_wakeup_fd(write_fd, warn_on_full_buffer=False)
    return (lambda: os.read(read_fd, 64)), (read_fd, write_fd)


def _hard_exit(code: int) -> None:
    """Leave without the interpreter's exit handlers: JPype's would wait on, or call into, a JVM we must not touch."""
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)


class GuiRuntime:
    """One process: the Ghidra GUI on the main thread and the MCP server beside it."""

    def __init__(self, settings: Settings, registration: RuntimeRegistration, *, detached: bool) -> None:
        from mecha_ghidra.gui.backend import GuiBackend
        from mecha_ghidra.runtime.startup import StartupGate
        from mecha_ghidra.server.app import MechaServer

        self.settings = settings
        self.registration = registration
        self.detached = detached
        self.backend = GuiBackend(settings)
        self.launch = self.backend.launch
        self.gate = StartupGate()
        self.app = MechaServer(settings, self.backend, self.gate)
        self._stop_server: Callable[[], None] | None = None
        self._server_stopped = threading.Event()
        self._wakeup_ends: tuple[Any, ...] = ()  # the signal wakeup channel, kept open for the process's life

    # ------------------------------------------------------------------ serving

    def run(self) -> int:
        """Serve MCP on its own thread and run the GUI on this (main) thread; returns only if the GUI never ran."""
        from mecha_ghidra.server.transports import normalize_http_path

        settings = self.settings
        if self.detached:
            # A free loopback port and a token of its own: only relays, which read both from the
            # registry record (0600), can reach a runtime nobody started by hand.
            sock: socket.socket | None = socket.create_server(("127.0.0.1", 0), backlog=128)
            sock.set_inheritable(False)
            host, port, path, token = "127.0.0.1", sock.getsockname()[1], "/mcp", self.registration.token
        else:
            sock, host, port, path = None, settings.host, settings.port, normalize_http_path(settings.http_path)
            token = settings.auth_token
        endpoint = f"http://{_endpoint_host(host)}:{port}{path}"
        self.registration.publish(
            endpoint=endpoint,
            token=token,
            read_only=settings.read_only,
            log_file=str(self.registration.registry.log_path) if self.detached else None,
        )
        logger.info(
            "Ghidra GUI runtime %s: serving MCP at %s (project %s); the GUI starts on the main thread",
            self.registration.runtime_id,
            endpoint,
            self.launch.gpr_path,
        )
        self._watch_signals()
        self.gate.on_change(self._startup_ended)
        # PyGhidra takes the working directory out of sys.path right after the JVM starts.  A thread
        # that walks sys.path for an import at that moment skips an entry (site-packages, once) and
        # its import fails.  Taken out now, before any other thread exists, PyGhidra finds nothing to remove.
        working_directory = os.getcwd()
        sys.path[:] = [entry for entry in sys.path if entry != working_directory]
        server = threading.Thread(
            target=self._serve,
            kwargs={"host": host, "port": port, "path": path, "token": token, "sock": sock},
            name="mcp-server",
            daemon=True,
        )
        server.start()
        self._await_listener(_endpoint_host(host), port, path, token)
        if self._server_stopped.is_set():
            # The listener could not start (its address is in use, say): no Ghidra without a server.
            self.registration.on_startup_end(
                "failed", {"type": STARTUP_FAILED, "message": f"the MCP listener at {endpoint} could not start"}
            )
            return 1
        self.launch.run()
        # Back here only when the GUI was not started (a failed check), or the JVM is exiting.
        if self.launch.failure is None:
            self.backend.stop.set()
            self._await_jvm_exit()
        # The start-up thread has reported the failure to the registry and stopped the server.
        self._server_stopped.wait(_SERVER_STOP_SECONDS)
        if self.launch.jvm_ready.is_set():
            _hard_exit(1)
        return 1

    def _await_listener(self, host: str, port: int, path: str, token: str | None) -> None:
        """Serve first: return once the listener has answered a request, before the JVM starts.

        Besides keeping the promise to clients, this gets the server thread's
        lazy imports (uvicorn's protocol classes, the SDK's request path) done
        before PyGhidra hooks into the import system: while the JVM comes up,
        its finder raises for every module the standard finders do not know.
        """
        import http.client
        import json
        import time

        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "mecha_ghidra-runtime-selfcheck", "version": "0"},
                },
            }
        )
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        deadline = time.monotonic() + _LISTENER_SECONDS
        while not self._server_stopped.is_set() and time.monotonic() < deadline:
            connection = http.client.HTTPConnection(host.strip("[]"), port, timeout=2)
            try:
                connection.request("POST", path, body=body, headers=headers)
                connection.getresponse().read()
                return
            except OSError:
                time.sleep(0.02)
            finally:
                connection.close()
        if not self._server_stopped.is_set():
            logger.warning("the MCP listener did not answer within %g s; starting Ghidra anyway", _LISTENER_SECONDS)

    def _serve(self, **listener: Any) -> None:
        from mecha_ghidra.server.transports import serve_http

        try:
            serve_http(
                self.app.server,
                log_level=self.settings.log_level,
                on_serving=self._on_serving,
                on_release=self.app.release_lease,
                **listener,
            )
        except BaseException:
            logger.exception("the MCP server stopped with an error")
        finally:
            self._server_stopped.set()
            self.backend.stop.set()
            if not self.launch.abort() and not self.launch.finished.is_set():
                logger.error("the MCP server stopped; the Ghidra GUI stays open without it")

    def _on_serving(self, stop: Callable[[], None]) -> None:
        self._stop_server = stop
        self.gate.start(self._start_up, on_failure=self._startup_failed)

    def _start_up(self, gate: Any) -> None:
        self.backend.start(gate.set_stage)
        gate.set_stage("opening start-up programs")
        self.app.start_background_work()
        threading.Thread(target=self._watch_project_closure, name="gui-project-closure", daemon=True).start()

    def _startup_ended(self, state: str) -> None:
        if state == READY:
            self.registration.on_startup_end(READY)

    def _startup_failed(self, error: MechaError) -> None:
        """Relays read the reason from the record; a GUI that never came up ends the runtime."""
        self.registration.on_startup_end("failed", error.to_wire())
        if not self.launch.ghidra_run_started.is_set():
            if self._stop_server is not None:
                self._stop_server()
        else:
            # Ghidra is up for the user even though the server cannot use it: keep answering
            # STARTUP_FAILED until they exit it.
            logger.error("start-up failed after the Ghidra GUI came up; every call answers STARTUP_FAILED")

    def _watch_project_closure(self) -> None:
        """Give the project up once the user closes it or opens another one.

        The registry record goes and the lock is released, so a new relay
        starts a new runtime, while this process stays a plain Ghidra until
        the user exits it.  Its own calls answer PROJECT_CLOSED from then on.
        """
        from mecha_ghidra.runtime import jvm

        jvm.attach_current_thread("gui-project-closure")
        while not self.backend.stop.wait(_CLOSURE_POLL_SECONDS):
            if self.launch.exiting.is_set():
                return
            try:
                closed = not self.backend.project_is_open()
            except Exception:  # the JVM is going down
                return
            if closed:
                logger.info("the user closed this server's project in Ghidra: the runtime gives it up")
                self.registration.close()
                return

    @staticmethod
    def _await_jvm_exit() -> None:
        """Let Ghidra's ``System.exit`` end the process instead of returning to Python's clean-up."""
        threading.Event().wait(_JVM_EXIT_SECONDS)
        logger.warning("the JVM did not end the process %g s after Ghidra exited; exiting", _JVM_EXIT_SECONDS)
        _hard_exit(0)

    # ------------------------------------------------------------------ signals

    def _watch_signals(self) -> None:
        """Route SIGINT, SIGTERM and SIGHUP (SIGBREAK on Windows) to a watcher thread.

        Python runs signal handlers on the main thread only, which the GUI
        holds (on macOS for good).  Python's C-level handler still writes each
        signal to the wakeup fd; the handlers themselves do nothing, so a
        signal is acted on once, by the watcher, on every OS.
        """
        if threading.current_thread() is not threading.main_thread():
            return
        for signum in _SIGNALS:
            if signal.getsignal(signum) is not signal.SIG_IGN:
                signal.signal(signum, _ignore_signal)
        receive, self._wakeup_ends = _wakeup_channel()
        threading.Thread(target=self._signal_watcher, args=(receive,), name="gui-signals", daemon=True).start()

    def _signal_watcher(self, receive: Callable[[], bytes]) -> None:
        while True:
            try:
                received = receive()
            except OSError:
                return
            if not received:
                return
            for number in received:
                self._on_signal(number)

    def _on_signal(self, number: int) -> None:
        try:
            name = signal.Signals(number).name
        except ValueError:
            return
        if number == _SIGHUP:
            # The terminal is gone: the GUI keeps running, and nothing is written to the terminal any more.
            logger.info("received SIGHUP: the Ghidra GUI keeps running; terminal output stops")
            _detach_from_terminal()
            return
        if number not in _EXIT_SIGNALS or self.launch.exiting.is_set():
            return
        if self.launch.ghidra_run_started.is_set():
            from mecha_ghidra.gui.launch import request_gui_exit

            try:
                if request_gui_exit():
                    logger.info("received %s: asking the Ghidra GUI to exit (it may ask about unsaved changes)", name)
                    return
            except Exception:
                logger.exception("could not ask the Ghidra GUI to exit")
        # Before the GUI's project window exists there is nothing to save.
        logger.info("received %s before the Ghidra GUI was up: exiting", name)
        _hard_exit(128 + number)


def run_runtime(settings: Settings, registry: ProjectRegistry, *, detached: bool) -> int:
    """Become the project's runtime.  Returns only when the GUI was never started."""
    try:
        registration = claim_runtime(registry, wait_for_launch=not detached)
    except TimeoutError as exc:
        logger.error("%s", exc)
        return 1
    if registration is None:
        record = registry.read()
        where = f" (pid {record.pid}, {record.endpoint})" if record is not None else ""
        logger.error(
            "the Ghidra GUI runtime of this project is already running%s: connect to it, or use --transport stdio, "
            "which relays to it",
            where,
        )
        return 1
    try:
        runtime = GuiRuntime(settings, registration, detached=detached)
        # What can be checked without the JVM is checked before serving: a misconfiguration is an
        # operator error and ends with one line, before any client connects.
        runtime.launch.prepare()
    except Exception as exc:
        logger.error("cannot start the Ghidra GUI: %s: %s", type(exc).__name__, exc)
        registration.close()
        return 1
    return runtime.run()


def serve_gui(settings: Settings) -> int:
    """``--backend gui``: relay for a stdio client, runtime for ``--transport http``."""
    try:
        gpr = existing_project(settings)
    except MechaError as exc:
        sys.stderr.write(f"error: {exc.message}\n")
        return 2
    if settings.bsim is not None:
        logger.warning("--bsim-* options have no effect with --backend gui")
        settings = dataclasses.replace(settings, bsim=None)
    registry = ProjectRegistry(gpr)
    if settings.transport == "stdio":
        from mecha_ghidra.gui.relay import run_relay

        return run_relay(settings, registry, runtime_arguments(settings, gpr))
    return run_runtime(settings, registry, detached=False)


def _exit_if_kept_by_a_client_job() -> None:
    """Windows: end at once, before touching the project, if a job of the client's keeps this runtime.

    UNTESTED ON THIS MACHINE (ported from v1, where it ran on Windows 11).
    """
    from mecha_ghidra.gui.relay import EXIT_KEPT_BY_CLIENT_JOB, kept_by_a_client_job

    try:
        kept = kept_by_a_client_job()
    except OSError as exc:  # the job cannot be read: go on, as outside one
        sys.stderr.write(f"could not read this process's job object: {exc}\n")
        return
    if kept:
        sys.stderr.write(
            "a job object of the client would end the Ghidra GUI runtime when the client exits: not starting\n"
        )
        sys.exit(EXIT_KEPT_BY_CLIENT_JOB)


def main(argv: list[str] | None = None) -> int:
    """The entry of a runtime that a relay starts detached; not a public command."""
    from mecha_ghidra import cli

    if os.name == "nt":
        _exit_if_kept_by_a_client_job()
    args = cli.build_parser().parse_args(argv)
    settings = cli.settings_from_args(args)
    cli.configure_logging(settings.log_level)
    try:
        gpr = existing_project(settings)
    except MechaError as exc:
        sys.stderr.write(f"error: {exc.message}\n")
        return 2
    return run_runtime(dataclasses.replace(settings, bsim=None), ProjectRegistry(gpr), detached=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))


__all__ = ["GuiRuntime", "existing_project", "main", "run_runtime", "runtime_arguments", "serve_gui"]
