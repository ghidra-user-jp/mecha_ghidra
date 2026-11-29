"""Error types shared by every layer.

``MechaError`` is the one exception the server turns into a tool result with a
stable ``CODE``.  ``ExecutionInterrupted`` derives from ``BaseException`` so that
``except Exception`` in model-written code cannot swallow a timeout or a cancel.
"""

from __future__ import annotations

from typing import Any


class MechaError(Exception):
    """A failure with a stable code, a message for the model and an optional way out."""

    def __init__(self, code: str, message: str, *, hint: str | None = None, details: dict[str, Any] | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.hint = hint
        self.details = details or {}

    def to_wire(self) -> dict[str, Any]:
        wire: dict[str, Any] = {"type": self.code, "message": self.message}
        if self.hint:
            wire["hints"] = [self.hint]
        if self.details:
            wire["details"] = self.details
        return wire


class ExecutionInterrupted(BaseException):
    """Raised inside model-written code when its call timed out or was cancelled."""

    def __init__(self, reason: str = "cancelled"):
        super().__init__(f"execution {reason}")
        self.reason = reason


# Codes used in more than one module.
BUSY = "BUSY"
GUI_UNSUPPORTED = "GUI_UNSUPPORTED"
NOT_CONFIGURED = "NOT_CONFIGURED"
OPEN_TRANSACTION = "OPEN_TRANSACTION"
PATH_NOT_ALLOWED = "PATH_NOT_ALLOWED"
PROGRAM_NOT_FOUND = "PROGRAM_NOT_FOUND"
PROGRAM_NOT_OPEN = "PROGRAM_NOT_OPEN"
READ_ONLY = "READ_ONLY"
RUNTIME_UNAVAILABLE = "RUNTIME_UNAVAILABLE"
STARTUP_FAILED = "STARTUP_FAILED"
STARTUP_PENDING = "STARTUP_PENDING"
WRITE_SECTION = "WRITE_SECTION"

__all__ = [
    "BUSY",
    "GUI_UNSUPPORTED",
    "NOT_CONFIGURED",
    "OPEN_TRANSACTION",
    "PATH_NOT_ALLOWED",
    "PROGRAM_NOT_FOUND",
    "PROGRAM_NOT_OPEN",
    "READ_ONLY",
    "RUNTIME_UNAVAILABLE",
    "STARTUP_FAILED",
    "STARTUP_PENDING",
    "WRITE_SECTION",
    "ExecutionInterrupted",
    "MechaError",
]
