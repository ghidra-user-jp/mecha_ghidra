"""Run one snippet of model-written Python and describe what happened.

Result rule (the same as ida-nexus, minus the entry-point auto-call): the value
of a single or trailing expression is the result; otherwise the variable
``result``; otherwise nothing.  Output is captured per thread.  Every outcome,
including a syntax error or a timeout, becomes one envelope dictionary; nothing
is raised to the caller.
"""

from __future__ import annotations

import ast
import itertools
import linecache
import sys
import textwrap
import threading
import time
import traceback
from types import CodeType
from typing import TYPE_CHECKING, Any

from mecha_ghidra.config import STREAM_CAPTURE_CHARS
from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime.hints import hints_for
from mecha_ghidra.runtime.interrupt import INTERRUPT_GLOBAL, USER_FILENAME_PREFIX, guard_handlers
from mecha_ghidra.runtime.serialize import fit_to_budget, to_jsonable, type_label
from mecha_ghidra.runtime.streams import CapturedOutput

if TYPE_CHECKING:
    from mecha_ghidra.runtime.session import ProgramSession

MAX_MESSAGE_CHARS = 2_000
MAX_JAVA_FRAMES = 8
KEPT_SOURCES = 64
_snippet_numbers = itertools.count(1)
_NO_RESULT_NOTE = (
    "The code ended with a statement, so there is no result. "
    "End with an expression (its value is returned) or assign `result = ...`."
)
_SKIPPED_JAVA_FRAMES = ("jdk.internal.", "java.lang.reflect.", "org.jpype.", "java.lang.Thread.")


def user_filename(number: int) -> str:
    return f"{USER_FILENAME_PREFIX}{number}>"


def compile_snippet(source: str, filename: str) -> tuple[CodeType | None, CodeType | None, bool]:
    """Compile to ``(statements, trailing expression, ends_with_assignment)``."""
    tree = ast.parse(source, filename=filename, mode="exec")
    tree = guard_handlers(tree)
    body = tree.body
    ends_with_assignment = bool(body) and isinstance(body[-1], (ast.Assign, ast.AugAssign, ast.AnnAssign))
    expression: CodeType | None = None
    if body and isinstance(body[-1], ast.Expr):
        last = body.pop()
        expression = compile(ast.Expression(last.value), filename, "eval")
    statements = compile(tree, filename, "exec") if body else None
    return statements, expression, ends_with_assignment


def remember_source(source: str, filename: str, kept: list[str]) -> None:
    """Let tracebacks show the snippet's lines; forget snippets older than ``KEPT_SOURCES`` calls."""
    linecache.cache[filename] = (len(source), None, source.splitlines(True), filename)
    kept.append(filename)
    while len(kept) > KEPT_SOURCES:
        linecache.cache.pop(kept.pop(0), None)


def _is_java_exception(exc: BaseException) -> bool:
    jpype = sys.modules.get("jpype")
    return jpype is not None and isinstance(exc, jpype.JException)


def _java_details(exc: BaseException) -> dict[str, Any]:
    details: dict[str, Any] = {"class": type(exc).__name__}
    try:
        details["class"] = str(exc.getClass().getName())
        message = exc.getMessage()
        details["message"] = None if message is None else str(message)[:MAX_MESSAGE_CHARS]
        frames = []
        for element in exc.getStackTrace():
            text = str(element)
            if text.startswith(_SKIPPED_JAVA_FRAMES):
                continue
            frames.append(text)
            if len(frames) >= MAX_JAVA_FRAMES:
                break
        details["frames"] = frames
        cause = exc.getCause()
        if cause is not None:
            details["cause"] = f"{cause.getClass().getName()}: {cause.getMessage()}"
    except Exception:
        pass
    return details


def describe_exception(exc: BaseException, namespace: dict[str, Any] | None = None) -> dict[str, Any]:
    """The ``error`` object of an envelope: type, message, user-frame traceback, Java details, hints."""
    java = _java_details(exc) if _is_java_exception(exc) else None
    if isinstance(exc, MechaError):
        type_name, message = exc.code, exc.message
    elif java is not None:
        type_name, message = java["class"], java.get("message") or ""
    elif isinstance(exc, SystemExit):
        type_name, message = "SystemExit", "the code called sys.exit(); the server keeps running"
    else:
        type_name, message = type(exc).__name__, str(exc)
    message = message[:MAX_MESSAGE_CHARS]

    if isinstance(exc, SyntaxError):
        trace = "".join(traceback.format_exception_only(type(exc), exc))
    else:
        frames = [
            frame
            for frame in traceback.extract_tb(exc.__traceback__)
            if frame.filename.startswith(USER_FILENAME_PREFIX)
        ]
        trace = "Traceback (most recent call last):\n" + "".join(traceback.format_list(frames)) if frames else ""
        trace += f"{type_name}: {message}\n" if message else f"{type_name}\n"

    error: dict[str, Any] = {"type": type_name, "message": message, "traceback": trace}
    if java is not None:
        error["java"] = java
    hints = hints_for(exc, namespace)
    if hints:
        error["hints"] = hints
    if isinstance(exc, MechaError) and exc.details:
        error["details"] = exc.details
    return error


def _new_threads(before: set[threading.Thread]) -> list[str]:
    current = threading.current_thread()
    return sorted(
        thread.name
        for thread in threading.enumerate()
        if thread not in before
        and thread is not current
        and thread.is_alive()
        and not isinstance(thread, threading._DummyThread)
        and not thread.name.startswith("mecha-")
    )


def run_snippet(session: ProgramSession, code: str, *, timeout: float, max_output_chars: int) -> dict[str, Any]:
    """Execute ``code`` on the calling thread (the session's own) and return its envelope."""
    started = time.monotonic()
    envelope: dict[str, Any] = {"status": "ok", "program": session.key}
    filename = user_filename(next(_snippet_numbers))
    source = textwrap.dedent(code).strip("\n")
    namespace = session.namespace

    def finish() -> dict[str, Any]:
        envelope["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return envelope

    if not source.strip():
        envelope["status"] = "error"
        envelope["error"] = {"type": "EMPTY_CODE", "message": "code is empty", "traceback": ""}
        return finish()
    remember_source(source, filename, session.kept_sources)
    try:
        statements, expression, ends_with_assignment = compile_snippet(source, filename)
    except SyntaxError as exc:
        envelope["status"] = "error"
        envelope["error"] = describe_exception(exc, namespace)
        return finish()
    for compiled in (statements, expression):
        if compiled is not None:
            session.interrupter.register(compiled)

    session.begin_execution(timeout)
    deadline = time.monotonic() + timeout
    namespace[INTERRUPT_GLOBAL] = ExecutionInterrupted
    namespace.pop("result", None)
    threads_before = set(threading.enumerate())
    value: Any = None
    jsonable: Any = None
    failure: BaseException | None = None
    with CapturedOutput(STREAM_CAPTURE_CHARS) as captured:
        session.capture = captured
        session.interrupter.install()
        try:
            if statements is not None:
                exec(statements, namespace)
            value = eval(expression, namespace) if expression is not None else namespace.get("result")
            # Inside the guarded region: converting may run the snippet's own generators.
            jsonable = to_jsonable(value)
        except BaseException as exc:
            failure = exc
        finally:
            session.interrupter.uninstall()
            session.capture = None

    interrupted = session.cancel_reason
    if interrupted is None and time.monotonic() >= deadline:
        interrupted = "timeout"
    state = session.end_execution()
    if isinstance(failure, ExecutionInterrupted) or interrupted is not None:
        # A Java call woken by the interrupt raises its own exception (InterruptedException, a
        # cancelled-task error...); the cause is still our timeout or cancel.  The session's reason
        # comes first: an interrupt raised elsewhere (the GUI's write section asks the monitor, which
        # only knows that it was cancelled) may name the wrong one.
        reason = interrupted or (failure.reason if isinstance(failure, ExecutionInterrupted) else "cancelled")
        envelope["status"] = reason if reason in ("timeout", "cancelled") else "cancelled"
        envelope["error"] = {
            "type": "TIMEOUT" if envelope["status"] == "timeout" else "CANCELLED",
            "message": (
                f"execution exceeded timeout_seconds={timeout:g}"
                if envelope["status"] == "timeout"
                else "execution was cancelled"
            ),
            "traceback": "",
            "hints": [
                "Variables assigned before the interruption are kept. Narrow the work (filter first, "
                "process a slice) or pass a larger timeout_seconds."
            ],
        }
    elif failure is not None:
        envelope["status"] = "error"
        envelope["error"] = describe_exception(failure, namespace)
    else:
        namespace["_"] = jsonable if hasattr(value, "__next__") else value
        shown, truncated = fit_to_budget(jsonable, max_output_chars)
        envelope["result"] = shown
        envelope["result_type"] = type_label(value)
        if truncated is not None:
            envelope["truncated"] = truncated
        if value is None and ends_with_assignment and not captured.stdout.total:
            envelope["note"] = _NO_RESULT_NOTE

    if captured.stdout.total:
        envelope["stdout"] = captured.stdout.getvalue()
    if captured.stderr.total:
        envelope["stderr"] = captured.stderr.getvalue()
    envelope.update(state)
    stray = _new_threads(threads_before)
    if stray:
        envelope["stray_threads"] = stray
    return finish()


__all__ = ["compile_snippet", "describe_exception", "run_snippet", "user_filename"]
