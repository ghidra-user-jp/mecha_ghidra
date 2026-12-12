"""One decompiler process per program, with a cache keyed by the program's modification number.

Rules carried over from v1: a ``DecompInterface`` is created lazily, used on
the program's thread, and thrown away after a failed call (its native process
may be in an unknown state).  A decompile timeout of 0 means "unlimited" to
Ghidra, so at least one second is always passed.
"""

from __future__ import annotations

import math
import threading
from collections import OrderedDict
from typing import Any

from mecha_ghidra.errors import WRITE_SECTION, MechaError

CACHE_ENTRIES = 512


class Decompiler:
    def __init__(self, context: Any):
        self._context = context
        self._interface: Any = None
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[int | str, int], str] = OrderedDict()

    def _open(self) -> Any:
        if self._interface is None:
            from ghidra.app.decompiler import DecompileOptions, DecompInterface

            interface = DecompInterface()
            options = DecompileOptions()
            options.grabFromProgram(self._context.program)
            interface.setOptions(options)
            interface.toggleCCode(True)
            interface.toggleSyntaxTree(True)
            interface.setSimplificationStyle("decompile")
            if not interface.openProgram(self._context.program):
                message = str(interface.getLastMessage())
                interface.dispose()
                raise MechaError(
                    "DECOMPILER_UNAVAILABLE",
                    f"the decompiler could not start: {message.strip() or 'no native decompiler for this platform'}",
                    hint="Run `mecha_ghidra doctor`: the Ghidra installation needs the native `decompile` binary for this OS and CPU.",
                )
            self._interface = interface
        return self._interface

    def dispose(self) -> None:
        with self._lock:
            if self._interface is not None:
                try:
                    self._interface.dispose()
                except Exception:
                    pass
                self._interface = None
            self._cache.clear()

    def _check_access(self) -> None:
        if self._context.in_write_section:
            raise MechaError(
                WRITE_SECTION,
                "decompiling inside db.write() is not allowed",
                hint="Decompile first, keep what you need in variables, then call db.write() for the changes only.",
            )
        self._context.check_cancelled()

    def results(self, function: Any, timeout: float = 30) -> Any:
        """Raw ``DecompileResults`` for ``function`` (not cached)."""
        self._check_access()
        context = self._context
        seconds = max(1, math.ceil(timeout))
        with self._lock:
            interface = self._open()
            results = interface.decompileFunction(function, seconds, context.monitor)
            if not results.decompileCompleted():
                # The native process may be gone or mid-reply: start a fresh one next time.
                try:
                    interface.dispose()
                except Exception:
                    pass
                self._interface = None
        context.check_cancelled()
        return results

    def c_code(self, function: Any, timeout: float = 30) -> str:
        """Decompiled C for ``function``; raises ``DECOMPILE_FAILED`` with Ghidra's message."""
        self._check_access()
        entry = function.getEntryPoint()
        key = (str(entry), int(self._context.program.getModificationNumber()))
        cached = self._cache.get(key)
        if cached is not None:
            self._cache.move_to_end(key)
            return cached
        if function.isExternal():
            raise MechaError(
                "DECOMPILE_FAILED",
                f"{function.getName()} is an external (imported) function: it has no body in this program",
                hint="Decompile its callers instead: db.function(name).callers.",
            )
        results = self.results(function, timeout)
        if not results.decompileCompleted():
            message = str(results.getErrorMessage()).strip() or "no output"
            if results.isTimedOut():
                message = f"timed out after {timeout:g} s"
            raise MechaError(
                "DECOMPILE_FAILED",
                f"{function.getName()} at {entry}: {message}",
                hint="Pass a larger timeout, or read the disassembly with db.disassemble(ref).",
            )
        code = str(results.getDecompiledFunction().getC())
        self._cache[key] = code
        while len(self._cache) > CACHE_ENTRIES:
            self._cache.popitem(last=False)
        return code


__all__ = ["Decompiler"]
