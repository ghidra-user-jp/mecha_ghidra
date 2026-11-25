"""Records of work that may outlive the request that started it.

A tool call that is still running at the reply deadline answers
``status: "running"`` with a ``job_id``; the ``job`` tool waits for the result
or cancels the work.  The status names match MCP Tasks (``working``,
``completed``, ``failed``, ``cancelled``) so a Tasks adapter can be added
without a second queue.
"""

from __future__ import annotations

import secrets
import threading
import time
from typing import Any, Callable

from mecha_ghidra.errors import MechaError

FINISHED_RETENTION_SECONDS = 3600.0
MAX_FINISHED_JOBS = 200


class Job:
    def __init__(self, kind: str, program: str | None, description: str = ""):
        # Unguessable: over HTTP the id is the only thing that protects a job from other clients.
        self.id = secrets.token_urlsafe(12)
        self.kind = kind
        self.program = program
        self.description = description
        self.status = "working"
        self.result: dict[str, Any] | None = None
        self.phase: str | None = None
        self.created = time.monotonic()
        self.finished: float | None = None
        self.done = threading.Event()
        self._cancel: Callable[[str], None] | None = None
        self._cancel_requested: str | None = None
        self._lock = threading.Lock()

    def on_cancel(self, callback: Callable[[str], None]) -> None:
        """Register how to stop the work; fires at once if a cancel already arrived."""
        with self._lock:
            self._cancel = callback
            pending = self._cancel_requested
        if pending is not None:
            callback(pending)

    def cancel(self, reason: str = "cancelled") -> bool:
        """Ask the work to stop.  Returns False when it had already finished."""
        with self._lock:
            if self.done.is_set():
                return False
            self._cancel_requested = reason
            callback = self._cancel
        if callback is not None:
            callback(reason)
        return True

    @property
    def cancel_requested(self) -> str | None:
        return self._cancel_requested

    def finish(self, result: dict[str, Any]) -> bool:
        """Store the final envelope once; later calls (a stuck thread returning) are ignored."""
        with self._lock:
            if self.done.is_set():
                return False
            self.result = result
            status = result.get("status")
            self.status = {"ok": "completed", "cancelled": "cancelled"}.get(status, "failed")
            self.finished = time.monotonic()
            self.done.set()
            return True

    def elapsed_ms(self) -> int:
        end = self.finished if self.finished is not None else time.monotonic()
        return int((end - self.created) * 1000)

    def summary(self) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "job_id": self.id,
            "kind": self.kind,
            "state": self.status,
            "elapsed_ms": self.elapsed_ms(),
        }
        if self.program:
            summary["program"] = self.program
        if self.phase:
            summary["phase"] = self.phase
        return summary


class JobRegistry:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def create(self, kind: str, program: str | None, description: str = "") -> Job:
        job = Job(kind, program, description)
        with self._lock:
            self._prune()
            self._jobs[job.id] = job
        return job

    def get(self, job_id: str) -> Job:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise MechaError(
                "JOB_NOT_FOUND",
                f"no job with id {job_id!r}",
                hint="Job ids come from a result with status 'running'; finished jobs are kept for one hour.",
            )
        return job

    def running(self) -> list[Job]:
        with self._lock:
            return [job for job in self._jobs.values() if not job.done.is_set()]

    def _prune(self) -> None:
        now = time.monotonic()
        finished = sorted(
            (job for job in self._jobs.values() if job.finished is not None),
            key=lambda job: job.finished or 0.0,
        )
        excess = len(finished) - MAX_FINISHED_JOBS
        for index, job in enumerate(finished):
            if index < excess or now - (job.finished or now) > FINISHED_RETENTION_SECONDS:
                self._jobs.pop(job.id, None)


__all__ = ["Job", "JobRegistry"]
