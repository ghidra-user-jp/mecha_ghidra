"""Serve first, start Ghidra in the background.

The transport accepts requests before the JVM is up: ``initialize`` and
``tools/list`` answer at once, and a client's own start-up timeout cannot
expire while Ghidra boots.  Only calls that need Ghidra wait at this gate, and
only for as long as their reply deadline allows.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from mecha_ghidra.errors import STARTUP_FAILED, STARTUP_PENDING, MechaError

logger = logging.getLogger(__name__)


class StartupGate:
    def __init__(self) -> None:
        self.stage = "not started"
        self.error: MechaError | None = None
        self.started_at: float | None = None
        self._ready = threading.Event()
        self._finished = threading.Event()
        self._thread: threading.Thread | None = None
        self._listeners: list[Callable[[str], None]] = []

    @property
    def ready(self) -> bool:
        return self._ready.is_set()

    @property
    def state(self) -> str:
        if self._ready.is_set():
            return "ready"
        return "failed" if self.error is not None else "starting"

    def on_change(self, listener: Callable[[str], None]) -> None:
        """Call ``listener(state)`` when start-up ends (at once if it already has)."""
        self._listeners.append(listener)
        if self._finished.is_set():
            listener(self.state)

    def set_stage(self, stage: str) -> None:
        self.stage = stage
        logger.info("start-up: %s", stage)

    def start(
        self, steps: Callable[[StartupGate], None], *, on_failure: Callable[[MechaError], None] | None = None
    ) -> None:
        """Run ``steps(gate)`` on the start-up thread (idempotent)."""
        if self._thread is not None:
            return
        self.started_at = time.monotonic()

        def run() -> None:
            try:
                steps(self)
            except BaseException as exc:  # a JVM that fails to boot may raise anything
                self.error = (
                    exc if isinstance(exc, MechaError) else MechaError(STARTUP_FAILED, f"{type(exc).__name__}: {exc}")
                )
                logger.error("start-up failed at stage %r: %s", self.stage, self.error)
                if on_failure is not None:
                    on_failure(self.error)
            else:
                self.set_stage("ready")
                self._ready.set()
            finally:
                self._finished.set()
                for listener in self._listeners:
                    try:
                        listener(self.state)
                    except Exception:
                        logger.exception("start-up listener failed")

        self._thread = threading.Thread(target=run, name="mecha-startup", daemon=True)
        self._thread.start()

    def mark_ready(self) -> None:
        """For a backend that is already up (tests, an attached runtime)."""
        self.stage = "ready"
        self._ready.set()
        self._finished.set()

    def wait(self, timeout: float) -> None:
        """Return once Ghidra is ready; raise STARTUP_PENDING or STARTUP_FAILED otherwise."""
        if not self._ready.is_set() and self.error is None:
            self._finished.wait(max(0.0, timeout))
        if self._ready.is_set():
            return
        if self.error is not None:
            raise MechaError(
                STARTUP_FAILED,
                f"Ghidra did not start (stage: {self.stage}): {self.error.message}",
                hint=self.error.hint or "The server must be restarted after the cause is fixed; tell the user.",
                details=self.error.details,
            )
        waited = 0.0 if self.started_at is None else time.monotonic() - self.started_at
        raise MechaError(
            STARTUP_PENDING,
            f"Ghidra is still starting (stage: {self.stage}, {waited:.0f} s so far)",
            hint="Call again in a few seconds.",
            details={"stage": self.stage},
        )


__all__ = ["StartupGate"]
