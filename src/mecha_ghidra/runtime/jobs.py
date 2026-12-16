"""Records of work that may outlive the request that started it.

A tool call that is still running at the reply deadline answers
``status: "running"`` with a ``job_id``; the ``job`` tool waits for the result
or cancels the work.  The status names match MCP Tasks (``working``,
``completed``, ``failed``, ``cancelled``) so a Tasks adapter can be added
without a second queue.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime.operations import OperationLog

FINISHED_RETENTION_SECONDS = 3600.0
MAX_FINISHED_JOBS = 200


def _fingerprint(arguments: dict[str, Any]) -> str:
    request = arguments.copy()
    request.pop("operation_id", None)
    # A retry without cookies gets a fresh owner. Only a caller-supplied lease is part of the request.
    if request.get("lease_id") is None:
        request.pop("lease_id", None)
    return hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()


@dataclass(eq=False)
class ClientLease:
    """One connection generation. Only the external ID crosses the wire."""

    id: str
    retired: bool = False


@dataclass
class _LoopWaiters:
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    count: int = 0


class _JobEvent(threading.Event):
    """A one-shot worker signal shared by synchronous and asynchronous callers."""

    def __init__(self) -> None:
        super().__init__()
        self._listeners: dict[asyncio.AbstractEventLoop, _LoopWaiters] = defaultdict(_LoopWaiters)
        self._listeners_lock = threading.Lock()

    async def wait_async(self) -> None:
        loop = asyncio.get_running_loop()
        with self._listeners_lock:
            if self.is_set():
                return
            listeners = self._listeners[loop]
            listeners.count += 1
        try:
            await listeners.ready.wait()
        finally:
            with self._listeners_lock:
                listeners.count -= 1
                if not listeners.count:
                    self._listeners.pop(loop, None)

    def set(self) -> None:
        # Register and publish under the same lock so a worker finishing between
        # a caller's readiness check and its first await cannot miss that caller.
        with self._listeners_lock:
            super().set()
            targets = tuple(self._listeners.items())
            self._listeners.clear()
        for loop, listeners in targets:
            try:
                loop.call_soon_threadsafe(listeners.ready.set)
            except RuntimeError:
                # One connection's loop closed. Other loops still need waking.
                continue


class Job:
    def __init__(
        self,
        kind: str,
        program: str | None,
        description: str = "",
        *,
        operation_id: str | None = None,
        fingerprint: str | None = None,
        journal: OperationLog | None = None,
        owner: str | ClientLease | None = None,
        lease_note: str | None = None,
    ):
        # Unguessable: over HTTP the id is the only thing that protects a job from other clients.
        self.id = operation_id or secrets.token_urlsafe(18)
        self.fingerprint = fingerprint
        self.journal = journal
        self.owner = owner
        self.lease_note = lease_note
        self.kind = kind
        self.program = program
        self.description = description
        self.status = "working"
        self.result: dict[str, Any] | None = None
        self.phase: str | None = None
        self.created = time.monotonic()
        # Identical startup requests can share work without sharing their rank.
        self.last_requested = self.created
        self.finished: float | None = None
        self.done = _JobEvent()
        self.reply_ready = _JobEvent()
        self.dispatched = threading.Event()
        self.interim: dict[str, Any] | None = None
        self._cancel: Callable[[str], None] | None = None
        self._cancel_requested: str | None = None
        self._effects: Counter[tuple[str, str]] = Counter()
        self._incomplete_history = False
        self._finish_started = False
        self._lock = threading.Lock()

    def on_cancel(self, callback: Callable[[str], None]) -> None:
        """Register how to stop the work; fires at once if a cancel already arrived."""
        with self._lock:
            if self._finish_started:
                return
            self._cancel = callback
            pending = self._cancel_requested
        if pending is not None:
            callback(pending)

    def cancel(self, reason: str = "cancelled", *, background: bool = False) -> bool:
        """Record cancellation immediately. MCP dispatches slow monitor listeners off the event loop."""
        with self._lock:
            if self._finish_started:
                return False
            if self._cancel_requested is not None:
                return True
            self._cancel_requested = reason
            callback = self._cancel
        if callback is not None:
            if background:
                threading.Thread(target=callback, args=(reason,), name="mecha-cancel", daemon=True).start()
            else:
                callback(reason)
        return True

    @property
    def cancel_requested(self) -> str | None:
        return self._cancel_requested

    def check_commit_allowed(self) -> None:
        """Order the start of an irreversible step against cancel()."""
        with self._lock:
            if self._cancel_requested:
                raise ExecutionInterrupted(self._cancel_requested)

    def stopping(self, result: dict[str, Any]) -> None:
        with self._lock:
            if not self._finish_started:
                self.interim = dict(result, status="running", job_id=self.id)
                self.phase = "stopping"
                self.reply_ready.set()

    def set_program(self, program: str) -> None:
        self.program = program
        if self.journal:
            self.journal.target(self.id, program)

    def effect(self, target: str, kind: str, description: str = "") -> None:
        if self.journal:
            # An edit or save has already committed. A journal failure must never
            # make the caller believe that replaying the edit would be safe.
            self._effects[target, kind] += 1
            try:
                self.journal.effect(self.id, target, kind, description)
            except Exception:
                if not self._incomplete_history:
                    logging.getLogger(__name__).exception("Operation history is incomplete")
                self._incomplete_history = True

    def finish(self, result: dict[str, Any]) -> bool:
        """Publish the worker's final outcome once."""
        with self._lock:
            if self._finish_started:
                return False
            self._finish_started = True
            self._cancel = None  # retained job results must not keep the program session alive

        # The outcome is now fixed, but waiters must not see it until the journal write
        # has settled. A concurrent cancel can still return immediately during this I/O.
        try:
            if self.journal:
                result.update(operation_id=self.id, job_id=self.id)
                if self._incomplete_history:
                    result["journal_error"] = (
                        "Some committed changes could not be logged. Check effects before retrying."
                    )
                    result["effects"] = [
                        {"program": target, "kind": kind, "count": count}
                        for (target, kind), count in self._effects.items()
                    ]
                self.journal.finish(self.id, result)
        except BaseException as exc:
            result["journal_error"] = "Final outcome could not be persisted."
            if not isinstance(exc, Exception):
                raise
            logging.getLogger(__name__).exception("Could not persist operation outcome")
        finally:
            self.result = result
            status = result.get("status")
            self.status = {"ok": "completed", "cancelled": "cancelled"}.get(status, "failed")
            self.finished = time.monotonic()
            self.done.set()
            self.reply_ready.set()
        return True

    def reply(self, result: dict[str, Any]) -> dict[str, Any]:
        """Use the original request's lease on every live response. It never goes in the journal."""
        response = dict(result, operation_id=self.id)
        if self.owner and (self.kind == "open_program" or self.lease_note):
            response["lease_id"] = self.owner.id if isinstance(self.owner, ClientLease) else self.owner
            if self.lease_note:
                response["lease_note"] = self.lease_note
        return response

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
        # Serialize reservation and publication without blocking live lookups or cancellation on SQLite.
        self._admission = threading.Lock()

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

    def replay(self, kind: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
        """Answer a known retry or conflict without waiting on the SQLite writer."""
        operation_id = arguments.get("operation_id")
        if not operation_id:
            return None
        with self._lock:
            existing = self._jobs.get(operation_id)
        if existing is None:
            return None
        if existing.kind != kind or existing.fingerprint != _fingerprint(arguments):
            raise MechaError("OPERATION_ID_CONFLICT", "This operation ID belongs to a different request.")
        previous = existing.result or existing.interim or {"status": "running", "job_id": existing.id}
        return existing.reply(previous)

    def cancel_registration(self, kind: str, arguments: dict[str, Any]) -> None:
        """Run on the journal worker after the original registration attempt."""
        assert self.journal is not None
        key = arguments["operation_id"]
        with self._lock:
            if key in self._jobs:
                return  # The published job handles its own cancellation and outcome.
        target = arguments.get("program") or arguments.get("path")
        self.journal.cancel_registration(key, kind, _fingerprint(arguments), target)

    def accept(
        self,
        kind: str,
        arguments: dict[str, Any],
        owner: str | ClientLease,
        *,
        lease_note: str | None = None,
        on_reserved: Callable[[Job], None] | None = None,
    ) -> tuple[Job | None, dict[str, Any] | None]:
        """Atomically reserve an ID before dispatch, including requests racing a retry."""
        assert self.journal is not None
        target = arguments.get("program") or arguments.get("path")
        with self._admission:
            # A concurrent first request may have been accepted while this one waited in the queue.
            if (previous := self.replay(kind, arguments)) is not None:
                return None, previous
            fingerprint = _fingerprint(arguments)
            job = Job(
                kind,
                target,
                operation_id=arguments.get("operation_id"),
                fingerprint=fingerprint,
                journal=self.journal,
                owner=owner,
                lease_note=lease_note,
            )
            if not self.journal.reserve(job.id, kind, fingerprint, target):
                return None, self.journal.receipt(job.id)
            if on_reserved is not None:
                on_reserved(job)
            with self._lock:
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
