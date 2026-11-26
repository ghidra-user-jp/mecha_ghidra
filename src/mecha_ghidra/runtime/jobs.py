"""Records of work that may outlive the request that started it.

A tool call that is still running at the reply deadline answers
``status: "running"`` with a ``job_id``; the ``job`` tool waits for the result
or cancels the work.  The status names match MCP Tasks (``working``,
``completed``, ``failed``, ``cancelled``) so a Tasks adapter can be added
without a second queue.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.operations import OperationLog

FINISHED_RETENTION_SECONDS = 3600.0
MAX_FINISHED_JOBS = 200


class Job:
    def __init__(
        self,
        kind: str,
        program: str | None,
        description: str = "",
        *,
        operation_id: str | None = None,
        journal: OperationLog | None = None,
        owner: str | None = None,
    ):
        # Unguessable: over HTTP the id is the only thing that protects a job from other clients.
        self.id = operation_id or secrets.token_urlsafe(18)
        self.journal = journal
        self.owner = owner
        self.kind = kind
        self.program = program
        self.description = description
        self.status = "working"
        self.result: dict[str, Any] | None = None
        self.phase: str | None = None
        self.created = time.monotonic()
        self.finished: float | None = None
        self.done = threading.Event()
        self.reply_ready = threading.Event()
        self.dispatched = threading.Event()
        self.interim: dict[str, Any] | None = None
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

    def stopping(self, result: dict[str, Any]) -> None:
        with self._lock:
            if not self.done.is_set():
                self.interim = dict(result, status="running", job_id=self.id)
                self.phase = "stopping"
                self.reply_ready.set()

    def set_program(self, program: str) -> None:
        self.program = program
        if self.journal:
            self.journal.target(self.id, program)

    def effect(self, target: str, kind: str, description: str = "") -> None:
        if self.journal:
            self.journal.effect(self.id, target, kind, description)

    def finish(self, result: dict[str, Any]) -> bool:
        """Publish the worker's final outcome once."""
        with self._lock:
            if self.done.is_set():
                return False
            if self.journal:
                result.update(operation_id=self.id, job_id=self.id)
                if self.kind == "open_program":
                    result["lease_id"] = self.owner
                try:
                    self.journal.finish(self.id, result)
                except (sqlite3.Error, OSError):
                    logging.getLogger(__name__).exception("Could not persist operation outcome")
                    result["journal_error"] = "Final outcome could not be persisted."
            self.result = result
            status = result.get("status")
            self.status = {"ok": "completed", "cancelled": "cancelled"}.get(status, "failed")
            self.finished = time.monotonic()
            self.done.set()
            self.reply_ready.set()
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
    def __init__(self, journal: OperationLog | None = None) -> None:
        self.journal = journal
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
                hint="Check the operation_id or job_id and use the project that accepted the call.",
            )
        return job

    def accept(self, kind: str, arguments: dict[str, Any], owner: str) -> tuple[Job | None, dict[str, Any] | None]:
        """Atomically reserve an ID before dispatch, including requests racing a retry."""
        assert self.journal is not None
        operation_id = arguments.pop("operation_id", None)
        arguments.pop("lease_id", None)
        target = arguments.get("program") or arguments.get("path")
        fingerprint = hashlib.sha256(json.dumps(arguments, sort_keys=True).encode()).hexdigest()
        job = Job(kind, target, operation_id=operation_id, journal=self.journal, owner=owner)
        with self._lock:
            if not self.journal.reserve(job.id, kind, fingerprint, target):
                existing = self._jobs.get(job.id)
                if existing is not None:
                    return None, existing.result or {"status": "running", "job_id": job.id, "operation_id": job.id}
                return None, self.journal.receipt(job.id)
            self._prune()
            self._jobs[job.id] = job
        return job, None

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
