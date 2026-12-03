"""Command line: ``mecha_ghidra [serve]``, ``mecha_ghidra api`` and ``mecha_ghidra doctor``."""

from __future__ import annotations

import argparse
import atexit
import contextlib
import json
import logging
import os
import platform
import signal
import sys
import threading
from pathlib import Path
from typing import Any, NoReturn

from mecha_ghidra import __version__
from mecha_ghidra.config import (
    DEFAULT_HTTP_PORT,
    DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_PROJECT_NAME,
    DEFAULT_REPLY_DEADLINE_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    BsimSettings,
    Settings,
    SharedProjectSettings,
)

logger = logging.getLogger("mecha_ghidra")

SHUTDOWN_SIGNALS = tuple(
    getattr(signal, name) for name in ("SIGTERM", "SIGINT", "SIGHUP", "SIGBREAK") if hasattr(signal, name)
)


class _Terminated(SystemExit):
    """Raised by the shutdown signal handler with exit code 128 + the signal number."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mecha_ghidra",
        description="Code Mode MCP server for Ghidra: six tools, the main one runs Python against the open program.",
    )
    parser.add_argument("command", nargs="?", choices=("serve", "api", "doctor"), default="serve")
    parser.add_argument("--version", action="version", version=f"mecha_ghidra {__version__}")

    ghidra = parser.add_argument_group("Ghidra")
    ghidra.add_argument("--ghidra-path", help="Ghidra installation directory (default: $GHIDRA_INSTALL_DIR).")
    ghidra.add_argument(
        "--backend",
        choices=("headless", "gui"),
        default="headless",
        help="headless: a project owned by this server. gui: run inside a Ghidra GUI so the user sees changes live.",
    )
    ghidra.add_argument(
        "--project-location",
        help="Directory of the Ghidra project, or the path of its .gpr file (default: ~/.mecha_ghidra/projects).",
    )
    ghidra.add_argument("--project-name", default=DEFAULT_PROJECT_NAME, help="Project name (default: %(default)s).")
    ghidra.add_argument(
        "--open",
        action="append",
        default=[],
        metavar="PATH",
        help="Open this file or project program at start-up (repeatable).",
    )
    ghidra.add_argument(
        "--import-root",
        action="append",
        default=[],
        metavar="DIR",
        help="open_program may import files only from under this directory (repeatable; default: anywhere).",
    )
    ghidra.add_argument("--read-only", action="store_true", help="Refuse db write methods, db.write and db.save.")
    ghidra.add_argument(
        "--no-autosave", action="store_true", help="Do not save programs when they are closed or at exit."
    )

    transport = parser.add_argument_group("MCP transport")
    transport.add_argument("--transport", choices=("stdio", "http", "streamable-http"), default="stdio")
    transport.add_argument("--host", "--mcp-host", dest="host", default="127.0.0.1")
    transport.add_argument("--port", "--mcp-port", dest="port", type=int, default=DEFAULT_HTTP_PORT)
    transport.add_argument("--path", "--mcp-path", dest="http_path", default="/mcp")
    transport.add_argument(
        "--auth-token-env", metavar="VAR", help="Require 'Authorization: Bearer <value of VAR>' on HTTP requests."
    )

    limits = parser.add_argument_group("Limits")
    limits.add_argument(
        "--default-timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS, help="execute timeout in seconds."
    )
    limits.add_argument("--max-timeout", type=float, default=MAX_TIMEOUT_SECONDS)
    limits.add_argument(
        "--reply-deadline-seconds",
        type=float,
        default=DEFAULT_REPLY_DEADLINE_SECONDS,
        help="A call still running after this answers status 'running' with a job id (0: always wait).",
    )
    limits.add_argument("--max-output-chars", type=int, default=DEFAULT_MAX_OUTPUT_CHARS)

    shared = parser.add_argument_group("Ghidra Server and BSim (connection settings; nothing is exposed unless set)")
    shared.add_argument("--ghidra-server-user", help="User name for the Ghidra Server of a shared project.")
    shared.add_argument(
        "--ghidra-server-password-env",
        metavar="VAR",
        help="Environment variable holding that user's password. It is removed from the environment at start-up.",
    )
    shared.add_argument("--bsim-url", help="Default BSim database, e.g. postgresql://host:5432/db or file:/path/db.")
    shared.add_argument("--bsim-password-env", metavar="VAR", help="Environment variable holding the BSim password.")

    parser.add_argument("--log-level", default="INFO")
    return parser


def _take_secret(name: str | None, flag: str) -> str | None:
    """Read a secret from the environment and remove it, so executed code cannot read it back."""
    if not name:
        return None
    value = os.environ.pop(name, None)
    if not value:
        raise SystemExit(f"error: {flag} names the environment variable {name!r}, which is not set or empty")
    return value


def settings_from_args(args: argparse.Namespace) -> Settings:
    ghidra_path = args.ghidra_path or os.environ.get("GHIDRA_INSTALL_DIR")
    shared = None
    if args.ghidra_server_user or args.ghidra_server_password_env:
        if not (args.ghidra_server_user and args.ghidra_server_password_env):
            raise SystemExit("error: --ghidra-server-user and --ghidra-server-password-env must be given together")
        if args.backend == "gui":
            raise SystemExit(
                "error: the GUI backend logs in through Ghidra's own dialog; remove --ghidra-server-user / "
                "--ghidra-server-password-env"
            )
        password = _take_secret(args.ghidra_server_password_env, "--ghidra-server-password-env")
        shared = SharedProjectSettings(user=args.ghidra_server_user, password=password or "")
    bsim = None
    if args.bsim_url:
        bsim = BsimSettings(url=args.bsim_url, password=_take_secret(args.bsim_password_env, "--bsim-password-env"))
    elif args.bsim_password_env:
        raise SystemExit("error: --bsim-password-env needs --bsim-url")
    return Settings(
        ghidra_path=Path(ghidra_path).expanduser() if ghidra_path else None,
        backend=args.backend,
        project_location=Path(args.project_location).expanduser() if args.project_location else None,
        project_name=args.project_name,
        open_paths=tuple(args.open),
        import_roots=tuple(Path(root).expanduser() for root in args.import_root),
        read_only=args.read_only,
        autosave=not args.no_autosave,
        transport="stdio" if args.transport == "stdio" else "http",
        host=args.host,
        port=args.port,
        http_path=args.http_path,
        auth_token=_take_secret(args.auth_token_env, "--auth-token-env"),
        default_timeout=args.default_timeout,
        max_timeout=max(args.max_timeout, args.default_timeout),
        reply_deadline=max(0.0, args.reply_deadline_seconds),
        max_output_chars=args.max_output_chars,
        shared=shared,
        bsim=bsim,
        log_level=args.log_level,
    )


def configure_logging(level: str) -> None:
    normalized = {"WARN": "WARNING", "FATAL": "CRITICAL"}.get(level.upper(), level.upper())
    logging.basicConfig(
        level=getattr(logging, normalized, logging.INFO),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _exit_now(code: int) -> NoReturn:
    """End the process without joining threads.

    The stdio transport reads stdin on a thread that cannot be interrupted, and
    a GUI-less JVM thread may still be busy; interpreter shutdown would wait
    for them.  Exit handlers still run (one of them shuts the JVM down).
    """
    atexit._run_exitfuncs()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)


def _install_signal_handlers() -> None:
    if threading.current_thread() is not threading.main_thread():
        return

    def terminate(signum: int, _frame: Any) -> NoReturn:
        logger.info("received %s: cancelling jobs and closing programs", signal.Signals(signum).name)
        raise _Terminated(128 + signum)

    for signum in SHUTDOWN_SIGNALS:
        if signal.getsignal(signum) is not signal.SIG_IGN:
            signal.signal(signum, terminate)


def serve_headless(settings: Settings) -> int:
    from mecha_ghidra.runtime.headless import HeadlessBackend
    from mecha_ghidra.runtime.jvm import drop_working_directory_from_path
    from mecha_ghidra.runtime.startup import StartupGate
    from mecha_ghidra.runtime.streams import install_routing
    from mecha_ghidra.server.app import MechaServer
    from mecha_ghidra.server.transports import serve_http, serve_stdio

    drop_working_directory_from_path()  # the JVM starts on another thread while this one serves
    stdio = settings.transport == "stdio"
    # Per-thread capture of print().  The proxy keeps the real stdout underneath: on stdio the SDK
    # claims fd 1 for the MCP wire and diverts stray writes to stderr, and it must find fd 1 to do so.
    install_routing()
    backend = HeadlessBackend(settings)
    gate = StartupGate()
    app = MechaServer(settings, backend, gate)
    code = 0

    def start_up(startup: StartupGate) -> None:
        startup.set_stage("starting Ghidra")
        backend.start()
        startup.set_stage("opening start-up programs")
        app.start_background_work()

    try:
        # Also for HTTP: uvicorn shuts down gracefully on a signal and then replays it to the handler
        # that was installed before it, which must be ours for the programs to be saved and closed.
        _install_signal_handlers()
        if stdio:
            # A failed start-up keeps answering, with the failure, until the client disconnects.
            serve_stdio(app.server, lambda: gate.start(start_up))
        else:
            logger.info(
                "serving MCP at http://%s:%s%s (project %s)",
                settings.host,
                settings.port,
                settings.http_path,
                backend.project_dir / backend.project_name,
            )

            def on_serving(stop: Any) -> None:
                gate.start(start_up, on_failure=lambda _error: stop())

            serve_http(
                app.server,
                host=settings.host,
                port=settings.port,
                path=settings.http_path,
                token=settings.auth_token,
                log_level=settings.log_level,
                on_serving=on_serving,
                on_release=app.release_lease,
            )
            if gate.error is not None:
                logger.error("start-up failed: %s", gate.error)
                code = 1
    except _Terminated as exc:
        code = int(exc.code or 0)
    except KeyboardInterrupt:
        code = 130
    finally:
        try:
            app.shutdown()
        except Exception:
            logger.exception("shutdown failed")
    return code


# --------------------------------------------------------------------------- doctor


def decompiler_platform() -> str:
    system, machine = platform.system().lower(), platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if system == "darwin":
        return "mac_arm_64" if arm else "mac_x86_64"
    if system == "windows":
        return "win_arm_64" if arm else "win_x86_64"
    return "linux_arm_64" if arm else "linux_x86_64"


def _application_properties(install: Path) -> dict[str, str]:
    properties: dict[str, str] = {}
    path = install / "Ghidra" / "application.properties"
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, separator, value = line.partition("=")
            if separator and not key.startswith("#"):
                properties[key.strip()] = value.strip()
    return properties


def doctor(settings: Settings) -> int:
    """Check the installation without starting a JVM; prints a JSON report."""
    report: dict[str, Any] = {"mecha_ghidra": __version__, "python": platform.python_version()}
    problems: list[str] = []
    install = settings.ghidra_path
    if install is None or not install.is_dir():
        problems.append("Ghidra installation not found: set GHIDRA_INSTALL_DIR or pass --ghidra-path.")
    else:
        properties = _application_properties(install)
        report["ghidra"] = {"path": str(install), "version": properties.get("application.version")}
        required_java = properties.get("application.java.min")
        report["ghidra"]["requires_java"] = required_java
        if not str(properties.get("application.version", "")).startswith("12."):
            problems.append(f"Ghidra 12.x is required; found {properties.get('application.version')!r}.")
        native = install / "Ghidra" / "Features" / "Decompiler" / "os" / decompiler_platform()
        binary = native / ("decompile.exe" if platform.system() == "Windows" else "decompile")
        report["decompiler"] = {"platform": decompiler_platform(), "path": str(binary), "present": binary.is_file()}
        if not binary.is_file() or not os.access(binary, os.X_OK):
            problems.append(
                f"No native decompiler for {decompiler_platform()} at {binary}. Install the decompiler natives for "
                "this platform (see the project's releases) or build them with Ghidra's support/buildNatives."
            )
        javadoc = install / "docs" / "GhidraAPI_javadoc.zip"
        report["javadoc"] = {"path": str(javadoc), "present": javadoc.is_file()}
        if not javadoc.is_file():
            problems.append("docs/GhidraAPI_javadoc.zip is missing: search will cover the db API and recipes only.")
        java_home = os.environ.get("JAVA_HOME_OVERRIDE") or os.environ.get("JAVA_HOME")
        report["java_home"] = java_home
        release = Path(java_home) / "release" if java_home else None
        if release is not None and release.is_file() and required_java:
            version = next(
                (
                    line.split("=", 1)[1].strip().strip('"')
                    for line in release.read_text().splitlines()
                    if line.startswith("JAVA_VERSION=")
                ),
                "",
            )
            report["java_version"] = version
            if version and int(version.split(".")[0]) < int(required_java):
                problems.append(f"This Ghidra needs JDK {required_java} or later; JAVA_HOME points at {version}.")
    try:
        import pyghidra

        report["pyghidra"] = pyghidra.__version__
    except Exception as exc:
        problems.append(f"pyghidra cannot be imported: {exc}")
    report["problems"] = problems
    report["ok"] = not [problem for problem in problems if "javadoc" not in problem]
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    settings = settings_from_args(args)
    configure_logging(settings.log_level)
    if args.command == "api":
        from mecha_ghidra.docs.digest import build_digest

        sys.stdout.write(build_digest(settings.features()) + "\n")
        return
    if args.command == "doctor":
        raise SystemExit(doctor(settings))
    if settings.gui:
        from mecha_ghidra.gui.runtime import serve_gui

        code = serve_gui(settings)
    else:
        code = serve_headless(settings)
    _exit_now(code)


__all__ = ["build_parser", "decompiler_platform", "doctor", "main", "settings_from_args"]
