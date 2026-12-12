"""Run one snippet of model-written Python and describe what happened.

Result rule (the same as ida-nexus, minus the entry-point auto-call): the value
of a single or trailing expression is the result; otherwise the variable
``result``; otherwise nothing.  Output is captured per thread.  Every outcome,
including a syntax error or a timeout, becomes one envelope dictionary; nothing
is raised to the caller.
"""

from __future__ import annotations

import ast
import copy
import itertools
import linecache
import sys
import textwrap
import threading
import time
import traceback
from types import CodeType, FunctionType
from typing import TYPE_CHECKING, Any

from mecha_ghidra.config import DEFAULT_MAX_OUTPUT_CHARS, STREAM_CAPTURE_CHARS
from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime.hints import hints_for
from mecha_ghidra.runtime.interrupt import INTERRUPT_GLOBAL, USER_FILENAME_PREFIX, guard_handlers
from mecha_ghidra.runtime.serialize import (
    IterationStats,
    close_result,
    fit_to_budget,
    formatting_error,
    to_jsonable,
    type_label,
)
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


def _conversion_stats(session: ProgramSession | None, deadline: float | None) -> IterationStats:
    return IterationStats(check_cancelled=session.check_cancelled if session else None, deadline=deadline)


@formatting_error()
def describe_exception(
    exc: BaseException,
    namespace: dict[str, Any] | None = None,
    *,
    session: ProgramSession | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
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
    if isinstance(exc, MechaError):
        # Details may come from the snippet. Freeze the same JSON representation
        # for the first response, job lookups and operation-id retries.
        try:
            if exc.details:
                stats = _conversion_stats(session, deadline)
                details = to_jsonable(exc.details, iterations=stats)
                if isinstance(details, dict):
                    shown, truncated = fit_to_budget(details, DEFAULT_MAX_OUTPUT_CHARS, iterations=stats)
                    error["details"] = shown
                    if truncated:
                        error.setdefault("hints", []).append("Some error details were truncated.")
        except ExecutionInterrupted:
            raise
        except BaseException:
            # Even a broken converter must leave the original failure intact.
            error.setdefault("hints", []).append("Could not convert the error details to JSON.")
    return error


class _ThreadWatch:
    """A process-wide thread snapshot alone cannot attribute overlapping executions."""

    _lock = threading.Lock()
    _active: set[_ThreadWatch] = set()

    def __enter__(self) -> _ThreadWatch:
        with self._lock:
            self.before = {id(thread): thread for thread in threading.enumerate()}
            self.overlap = bool(self._active)
            for other in self._active:
                other.overlap = True
            self._active.add(self)
        return self

    def __exit__(self, *_exc: Any) -> None:
        with self._lock:
            self._active.discard(self)
            self.started = [thread for thread in threading.enumerate() if id(thread) not in self.before]

    def remaining(self, namespace: dict[str, Any]) -> list[str]:
        names = []
        references = tuple(namespace.values()) if self.overlap and self.started else ()
        for thread in self.started:
            if not thread.is_alive() or isinstance(thread, threading._DummyThread) or thread.name.startswith("mecha-"):
                continue
            if self.overlap:
                # Only report a thread linked to this program. An anonymous
                # thread running a library function cannot be attributed.
                target = getattr(thread, "_target", None) if type(thread) is threading.Thread else None
                local_target = type(target) is FunctionType and target.__globals__ is namespace
                if not local_target and not any(thread is item for item in references):
                    continue
            names.append(thread.name)
        return sorted(names)


def _prepare_result(value: Any, max_output_chars: int, iterations: IterationStats) -> tuple[dict[str, Any], Any]:
    converted = to_jsonable(value, iterations=iterations)
    shown, truncated = fit_to_budget(converted, max_output_chars, iterations=iterations)
    # One-shot iterators are exhausted even when nested inside another container.
    # Keep their materialized values in the namespace. Only the displayed portion
    # needs an independent copy for job history and operation-id retries.
    snapshot = iterations.consumed_iterator or (iterations.limited and not iterations.root_range)
    output = {"result": copy.deepcopy(shown) if snapshot else shown, "result_type": type_label(value)}
    if truncated is not None:
        output["truncated"] = truncated
    return output, converted if snapshot else value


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
    iterations = _conversion_stats(session, deadline)
    failure: dict[str, Any] | None = None
    interrupt_reason = None
    with _ThreadWatch() as threads, CapturedOutput(STREAM_CAPTURE_CHARS) as captured:
        session.capture = captured
        session.interrupter.install()
        try:
            namespace[INTERRUPT_GLOBAL] = ExecutionInterrupted
            value = None
            prepared = False
            try:
                if statements is not None:
                    exec(statements, namespace)
                value = eval(expression, namespace) if expression is not None else namespace.get("result")
                output, previous = _prepare_result(value, max_output_chars, iterations)
                prepared = True
            finally:
                # A trailing expression or an exception may have left a
                # different, partially consumed iterator in the reserved slot.
                reserved = namespace.pop("result", None)
                if reserved is not value:
                    if prepared:
                        close_result(reserved)
                    else:
                        iterations.close_after_failure(reserved)
            if value is None and ends_with_assignment and not captured.stdout.total:
                output["note"] = _NO_RESULT_NOTE
            if session.cancel_reason is None and time.monotonic() < deadline:
                namespace["_"] = previous
        except ExecutionInterrupted as exc:
            interrupt_reason = exc.reason or "cancelled"
        except BaseException as exc:
            # Formatting an exception may itself invoke user code.
            try:
                failure = describe_exception(exc, namespace, session=session, deadline=deadline)
            except ExecutionInterrupted as interruption:
                interrupt_reason = interruption.reason or "cancelled"
            except BaseException:
                failure = {"type": type(exc).__name__, "message": "could not format exception", "traceback": ""}
        finally:
            namespace.pop("result", None)
            value = previous = reserved = None
            session.interrupter.uninstall()
            session.capture = None

    interrupted = session.cancel_reason
    if interrupted is None and time.monotonic() >= deadline:
        interrupted = "timeout"
    state = session.end_execution()
    if interrupt_reason is not None or interrupted is not None:
        # A Java call woken by the interrupt raises its own exception (InterruptedException, a
        # cancelled-task error...); the cause is still our timeout or cancel.  The session's reason
        # comes first: an interrupt raised elsewhere (the GUI's write section asks the monitor, which
        # only knows that it was cancelled) may name the wrong one.
        reason = interrupted or interrupt_reason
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
        envelope["error"] = failure
    else:
        envelope.update(output)

    if iterations.cleanup_errors and "error" in envelope:
        envelope["error"].setdefault("hints", []).extend(iterations.cleanup_errors)
    if captured.stdout.total:
        envelope["stdout"] = captured.stdout.getvalue()
    if captured.stderr.total:
        envelope["stderr"] = captured.stderr.getvalue()
    envelope.update(state)
    stray = threads.remaining(namespace)
    if stray:
        envelope["stray_threads"] = stray
    return finish()


__all__ = ["compile_snippet", "describe_exception", "run_snippet", "user_filename"]
