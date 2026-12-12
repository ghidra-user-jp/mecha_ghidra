"""Stop model-written Python on another thread without touching JPype's own frames.

An exception injected at an arbitrary bytecode (``PyThreadState_SetAsyncExc``)
can land inside JPype's Java-to-Python bridge and abort the process, so the
interrupt is raised only at a line of code that came from an ``execute`` call
(file name ``<execute#N>``), the way PyGhidra's own interpreter does it.

* Python 3.12+: ``sys.monitoring``.  Nothing is instrumented while code runs
  normally; a cancel enables events on the snippet's code objects, which also
  reaches frames that are already running.  Measured overhead before a cancel:
  none.
* Python 3.10 / 3.11: a ``sys.settrace`` function that follows only snippet
  frames (about 5x slower tight loops, and it can raise only once because the
  interpreter drops a trace function that raised).

``guard_handlers`` rewrites the snippet so a bare ``except:`` or ``except
BaseException`` cannot swallow the interrupt.
"""

from __future__ import annotations

import ast
import sys
import threading
import time
import weakref
from types import CodeType
from typing import Any

from mecha_ghidra.errors import ExecutionInterrupted

USER_FILENAME_PREFIX = "<execute#"
INTERRUPT_GLOBAL = "__mecha_interrupt__"
_HANDLER_NAME = "__mecha_exc__"
RERAISE_GRACE_SECONDS = 2.0
MAX_RAISES = 3


# --------------------------------------------------------------------------- AST guard


def _catches_base_exception(node: ast.expr | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Name):
        return node.id == "BaseException"
    if isinstance(node, ast.Attribute):
        return node.attr == "BaseException"
    if isinstance(node, ast.Tuple):
        return any(_catches_base_exception(element) for element in node.elts)
    return False


class _HandlerGuard(ast.NodeTransformer):
    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.ExceptHandler:
        self.generic_visit(node)
        if not _catches_base_exception(node.type):
            return node
        if node.type is None:
            node.type = ast.Name(id="BaseException", ctx=ast.Load())
        if node.name is None:
            node.name = _HANDLER_NAME
        check = ast.If(
            test=ast.Call(
                func=ast.Name(id="isinstance", ctx=ast.Load()),
                args=[ast.Name(id=node.name, ctx=ast.Load()), ast.Name(id=INTERRUPT_GLOBAL, ctx=ast.Load())],
                keywords=[],
            ),
            body=[ast.Raise(exc=None, cause=None)],
            orelse=[],
        )
        node.body.insert(0, check)
        return node


def guard_handlers(tree: ast.Module) -> ast.Module:
    """Make every handler that could catch the interrupt re-raise it first."""
    guarded = _HandlerGuard().visit(tree)
    ast.fix_missing_locations(guarded)
    return guarded


def nested_code_objects(code: CodeType) -> list[CodeType]:
    found = [code]
    for constant in code.co_consts:
        if isinstance(constant, CodeType):
            found.extend(nested_code_objects(constant))
    return found


# --------------------------------------------------------------------------- strategies


class _Request:
    __slots__ = ("next_raise", "raised", "reason")

    def __init__(self, reason: str):
        self.reason = reason
        self.raised = 0
        self.next_raise = 0.0

    def due(self) -> bool:
        if self.raised >= MAX_RAISES:
            return False
        now = time.monotonic()
        if now < self.next_raise:
            return False
        self.raised += 1
        # Leave ``finally`` blocks time to run before raising again.
        self.next_raise = now + RERAISE_GRACE_SECONDS
        return True


class TraceInterrupter:
    """``sys.settrace`` strategy; ``install`` / ``uninstall`` run on the executing thread."""

    strategy = "settrace"

    def __init__(self) -> None:
        self._request: _Request | None = None

    def register(self, code: CodeType) -> None:
        return None

    def install(self) -> None:
        sys.settrace(self._trace)

    def uninstall(self) -> None:
        sys.settrace(None)

    def arm(self, thread_id: int, reason: str) -> None:
        self._request = _Request(reason)

    def disarm(self) -> None:
        self._request = None

    def _trace(self, frame, event, _arg):
        if event == "call":
            return self._trace if frame.f_code.co_filename.startswith(USER_FILENAME_PREFIX) else None
        request = self._request
        if event == "line" and request is not None and request.due():
            raise ExecutionInterrupted(request.reason)
        return self._trace


class _Monitoring:
    """Process-wide ``sys.monitoring`` tool shared by every program session."""

    tool_id: int | None = None
    requests: dict[int, _Request] = {}
    lock = threading.Lock()
    events = 0

    @classmethod
    def acquire(cls) -> bool:
        with cls.lock:
            if cls.tool_id is not None:
                return True
            monitoring = getattr(sys, "monitoring", None)
            if monitoring is None:
                return False
            for candidate in (4, 3):
                try:
                    monitoring.use_tool_id(candidate, "mecha_ghidra")
                except ValueError:
                    continue
                events = monitoring.events
                cls.events = events.LINE | events.JUMP | events.PY_START | events.PY_RESUME
                for event in (events.LINE, events.JUMP, events.PY_START, events.PY_RESUME):
                    monitoring.register_callback(candidate, event, cls._on_event)
                cls.tool_id = candidate
                return True
            return False

    @classmethod
    def _on_event(cls, *_args: Any) -> None:
        request = cls.requests.get(threading.get_ident())
        if request is not None and request.due():
            raise ExecutionInterrupted(request.reason)


class MonitoringInterrupter:
    """``sys.monitoring`` strategy: instruments the snippets only once a cancel is requested."""

    strategy = "monitoring"

    def __init__(self) -> None:
        # Recompiling a function can produce equal code objects. Monitoring events
        # are local to each object, including earlier definitions still in use.
        self._codes: weakref.WeakValueDictionary[int, CodeType] = weakref.WeakValueDictionary()
        self._thread_id: int | None = None
        self._lock = threading.Lock()

    def register(self, code: CodeType) -> None:
        with self._lock:
            for nested in nested_code_objects(code):
                self._codes[id(nested)] = nested

    def install(self) -> None:
        return None

    def uninstall(self) -> None:
        return None

    def arm(self, thread_id: int, reason: str) -> None:
        with self._lock:
            self._thread_id = thread_id
            _Monitoring.requests[thread_id] = _Request(reason)
            for code in list(self._codes.values()):
                sys.monitoring.set_local_events(_Monitoring.tool_id, code, _Monitoring.events)

    def disarm(self) -> None:
        with self._lock:
            if self._thread_id is None:
                return
            _Monitoring.requests.pop(self._thread_id, None)
            self._thread_id = None
            for code in list(self._codes.values()):
                sys.monitoring.set_local_events(_Monitoring.tool_id, code, 0)


def make_interrupter(prefer: str | None = None) -> TraceInterrupter | MonitoringInterrupter:
    """The best strategy this interpreter supports (``prefer="settrace"`` forces the fallback)."""
    if prefer != "settrace" and _Monitoring.acquire():
        return MonitoringInterrupter()
    return TraceInterrupter()


__all__ = [
    "INTERRUPT_GLOBAL",
    "USER_FILENAME_PREFIX",
    "MonitoringInterrupter",
    "TraceInterrupter",
    "guard_handlers",
    "make_interrupter",
    "nested_code_objects",
]
