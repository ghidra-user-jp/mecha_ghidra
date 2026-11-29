"""Start the Ghidra JVM the way every headless entry point must.

Rules carried over from v1 (each one cost a debugging session):

* ``-Djava.awt.headless=true`` has to be a JVM argument.  PyGhidra sets the
  property only after the JVM is up, which is too late: on macOS the first AWT
  initialization from a worker thread then blocks forever on the AppKit main
  thread.
* ``-Xrs`` leaves SIGTERM, SIGINT and SIGHUP to Python, so a signal can cancel
  work and close the project instead of killing the process mid-write.
* A thread other than the Python main thread that starts the JVM is the JVM's
  non-daemon main thread; it must detach before it ends or JPype's exit handler
  waits for it forever.
* Never write to Java's ``System.out`` on stdio: fd 1 is the MCP wire.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from mecha_ghidra.errors import STARTUP_FAILED, MechaError

HEADLESS_VM_ARG = "-Djava.awt.headless=true"
REDUCE_SIGNAL_USAGE_VM_ARG = "-Xrs"


def drop_working_directory_from_path() -> None:
    """Take the working directory out of ``sys.path`` before any other thread exists.

    PyGhidra removes it right after the JVM starts.  A thread that walks
    ``sys.path`` for an import at that moment can skip an entry (site-packages,
    once, in the GUI runtime) and fail the import.  With the entry already gone,
    PyGhidra finds nothing to remove and the list is never mutated under a reader.
    """
    import os
    import sys

    working_directory = os.getcwd()
    sys.path[:] = [entry for entry in sys.path if entry != working_directory]


def jvm_started() -> bool:
    import pyghidra

    return bool(pyghidra.started())


def start_headless_jvm(install_dir: Path | None = None, *, redirect_stdout: bool = True) -> None:
    """Start Ghidra headless on the calling thread, then detach that thread from the JVM."""
    import pyghidra
    from pyghidra.launcher import HeadlessPyGhidraLauncher

    if pyghidra.started():
        from java.awt import GraphicsEnvironment

        if not GraphicsEnvironment.isHeadless():
            raise MechaError(
                STARTUP_FAILED,
                f"the JVM was started elsewhere without {HEADLESS_VM_ARG}; worker threads would block on AWT",
            )
        return
    try:
        launcher = HeadlessPyGhidraLauncher(verbose=False, install_dir=install_dir)
        launcher.add_vmargs(HEADLESS_VM_ARG, REDUCE_SIGNAL_USAGE_VM_ARG)
        launcher.check_ghidra_version()
        launcher.start()
    except MechaError:
        raise
    except BaseException as exc:
        raise MechaError(
            STARTUP_FAILED,
            f"Ghidra did not start: {type(exc).__name__}: {exc}",
            hint="Set GHIDRA_INSTALL_DIR (or --ghidra-path) to a Ghidra 12.x installation and JAVA_HOME to the JDK it needs; `mecha_ghidra doctor` checks both.",
        ) from exc
    prepare_jvm(redirect_stdout=redirect_stdout)
    detach_current_thread()


def prepare_jvm(*, redirect_stdout: bool) -> None:
    """One-time JVM set-up shared by the headless and the GUI backend."""
    import jpype
    from java.lang import System

    if redirect_stdout:
        System.setOut(System.err)
    # Loaded now so a Java interrupt during a call converts cleanly (PyGhidra does the same).
    jpype.JClass("java.lang.InterruptedException", initialize=True)
    jpype.JClass("java.nio.channels.ClosedByInterruptException", initialize=True)


def attach_current_thread(name: str | None = None) -> Any:
    """Attach the calling thread as a daemon Java thread; returns its ``java.lang.Thread``."""
    import jpype

    if not jpype.isJVMStarted():
        return None
    java_thread = jpype.JClass("java.lang.Thread")
    if not java_thread.isAttached():
        java_thread.attachAsDaemon()
    current = java_thread.currentThread()
    if name:
        try:
            current.setName(name)
        except Exception:
            pass
    return current


def detach_current_thread() -> None:
    """Detach the calling thread from the JVM (no-op on the Python main thread)."""
    import jpype

    if threading.current_thread() is threading.main_thread() or not jpype.isJVMStarted():
        return
    java_thread = jpype.JClass("java.lang.Thread")
    if java_thread.isAttached():
        java_thread.detach()


def clear_interrupt() -> None:
    import jpype

    if jpype.isJVMStarted():
        jpype.JClass("java.lang.Thread").interrupted()


def new_monitor(timeout: float) -> Any:
    """A cancellable monitor whose cancel reaches the decompiler, cancelling itself after ``timeout``.

    ``PyGhidraTaskMonitor`` is not used: its ``cancel()`` does not notify
    listeners, and ``DecompInterface`` stops a running decompile only through
    its listener.
    """
    import math

    from ghidra.util.task import TaskMonitorAdapter, TimeoutTaskMonitor
    from java.util.concurrent import TimeUnit

    return TimeoutTaskMonitor.timeoutIn(max(1, math.ceil(timeout)), TimeUnit.SECONDS, TaskMonitorAdapter(True))


__all__ = [
    "HEADLESS_VM_ARG",
    "REDUCE_SIGNAL_USAGE_VM_ARG",
    "attach_current_thread",
    "clear_interrupt",
    "detach_current_thread",
    "drop_working_directory_from_path",
    "jvm_started",
    "new_monitor",
    "prepare_jvm",
    "start_headless_jvm",
]
