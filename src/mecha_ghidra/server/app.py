"""The MCP server: six tools over the official SDK's low-level ``Server``.

Compliance rules kept from v1:

* the low-level ``Server`` is used so input and output contracts stay ours:
  arguments are validated with Pydantic, results against Draft 2020-12 output
  schemas, both server-side;
* an unknown tool is a protocol error (-32602); everything else, including bad
  arguments and Python exceptions, is an ``isError`` result the model can read;
* a call that outlives the reply deadline answers ``status: "running"`` with a
  job id instead of letting the client's own timeout fire.
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import logging
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

import anyio
from jsonschema import Draft202012Validator
from mcp import MCPError
from mcp.server import Server
from mcp.types import (
    INVALID_PARAMS,
    CallToolResult,
    ListResourcesResult,
    ListResourceTemplatesResult,
    ListToolsResult,
    ReadResourceResult,
    Resource,
    ResourceTemplate,
    TextResourceContents,
)
from pydantic import ValidationError

from mecha_ghidra.config import Settings
from mecha_ghidra.docs.digest import build_digest
from mecha_ghidra.docs.index import SearchIndex, recipe_sources, split_recipe
from mecha_ghidra.errors import (
    BUSY,
    GUI_UNSUPPORTED,
    PROGRAM_NOT_OPEN,
    STARTUP_PENDING,
    ExecutionInterrupted,
    MechaError,
)
from mecha_ghidra.runtime.backend import Backend, OpenSpec
from mecha_ghidra.runtime.jobs import ClientLease, Job, JobRegistry
from mecha_ghidra.runtime.operations import OperationLog
from mecha_ghidra.runtime.session import ProgramBinding, Workspace
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server.envelope import error_envelope, to_call_result
from mecha_ghidra.server.tools import INSTRUCTIONS, ToolDef, build_tools
from mecha_ghidra.server.transports import http_lease, http_lease_is_new

logger = logging.getLogger(__name__)
T = TypeVar("T")

API_RESOURCE = "ghidra://docs/api"
RECIPES_RESOURCE = "ghidra://docs/recipes"
RECIPE_TEMPLATE = "ghidra://docs/recipes/{name}"
PROGRESS_INTERVAL_SECONDS = 2.0
CANCEL_SETTLE_SECONDS = 10.0
ADMISSION_POLL_SECONDS = 0.05
STARTUP_WAIT_SECONDS = 30.0
MAX_ACTIVE_LISTINGS = 4
MAX_ACTIVE_VALIDATIONS = 4
# For a call that named no lease over HTTP: neither a cookie nor lease_id.  Claude Code and Codex keep
# no cookies, so without lease_id every call of theirs is a client of its own.
_KEEP_LEASE_NOTE = (
    "This client sent no lease cookie: pass this lease_id with every later call "
    "(execute, list_programs, close_program, open_program). It keeps your open programs and variables."
)
_NO_LEASE_HINT = (
    "This call named no lease, so it sees no open program. If you opened one before, repeat the call with "
    "lease_id set to the value open_program returned (and pass it with every call). "
    "Otherwise call open_program(path) and keep the lease_id it returns."
)


def package_version() -> str:
    try:
        return importlib.metadata.version("mecha_ghidra")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"


def _busy(message: str) -> dict[str, Any]:
    return {"status": "busy", "error": {"type": BUSY, "message": message}}


async def _run_with_slot(slots: threading.BoundedSemaphore, read: Callable[[], T]) -> T | None:
    """Return None when full. A Java call may outlive the reply, so only its worker can free the slot."""

    def worker() -> T | None:
        if not slots.acquire(blocking=False):
            return None
        try:
            return read()
        finally:
            slots.release()

    return await anyio.to_thread.run_sync(worker, abandon_on_cancel=True)


@dataclass(eq=False)
class _Admission:
    """Per-call state until a reservation is confirmed or rejected."""

    kind: str
    arguments: dict[str, Any]
    binding: ProgramBinding | Exception | None = None
    cancelled: bool = False


class MechaServer:
    """Application state plus the handlers registered with the SDK server."""

    def __init__(self, settings: Settings, backend: Backend, gate: StartupGate | None = None):
        self.settings = settings
        self.backend = backend
        self.gate = gate or StartupGate()
        directory = getattr(backend, "project_dir", settings.project_location)
        project_name = getattr(backend, "project_name", settings.project_name)
        self.operations = OperationLog(directory / f".{project_name}.mecha-operations.sqlite3" if directory else None)
        # MCP handlers share a single SQLite connection. Keep its queue separate from both the
        # event loop and the worker threads waiting for jobs. Program workers still log directly.
        self._journal = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mecha-journal")
        self._admissions: dict[str, list[_Admission]] = {}
        self._listing_slots = threading.BoundedSemaphore(MAX_ACTIVE_LISTINGS)
        self._validation_slots = threading.BoundedSemaphore(MAX_ACTIVE_VALIDATIONS)
        self.jobs = JobRegistry(self.operations)
        self.workspace = Workspace(backend, settings, self.jobs)
        self.index = SearchIndex(settings.features(), settings.ghidra_path)
        self.workspace.search = self.search_from_code
        self.tools: dict[str, ToolDef] = {tool.name: tool for tool in build_tools(settings, backend.capabilities)}
        self._tool_list = ListToolsResult(tools=[tool.tool for tool in self.tools.values()])
        self._validators = {name: Draft202012Validator(tool.output_schema) for name, tool in self.tools.items()}
        self._handlers = {
            "execute": self._execute,
            "search": self._search,
            "open_program": self._open_program,
            "list_programs": self._list_programs,
            "close_program": self._close_program,
            "job": self._job,
        }
        self.server = Server(
            "mecha_ghidra",
            version=package_version(),
            title="Mecha Ghidra",
            instructions=INSTRUCTIONS,
            lifespan=self._lifespan,
            on_list_tools=self.handle_list_tools,
            on_call_tool=self.handle_call_tool,
            on_list_resources=self.handle_list_resources,
            on_list_resource_templates=self.handle_list_resource_templates,
            on_read_resource=self.handle_read_resource,
        )

    # ------------------------------------------------------------------ MCP handlers

    @asynccontextmanager
    async def _lifespan(self, _server: Any):
        owner = uuid.uuid4().hex
        try:
            yield owner
        finally:
            await anyio.to_thread.run_sync(self.workspace.release_client, owner)

    def _owner(self, context: Any, arguments: Any) -> ClientLease:
        return self.workspace.client(arguments.lease_id or http_lease.get() or context.lifespan_context)

    @staticmethod
    def _named_no_lease(arguments: Any) -> bool:
        """An HTTP call without the lease cookie and without ``lease_id``: its lease exists for this call only."""
        return http_lease_is_new.get() and getattr(arguments, "lease_id", None) is None

    @staticmethod
    def _explained(exc: BaseException, named_no_lease: bool) -> BaseException:
        """PROGRAM_NOT_OPEN for a call that named no lease says so, instead of sending the model to open again."""
        if isinstance(exc, MechaError) and exc.code == PROGRAM_NOT_OPEN and named_no_lease:
            return MechaError(exc.code, exc.message, hint=_NO_LEASE_HINT, details=exc.details)
        return exc

    async def release_lease(self, lease: str) -> None:
        """A client said it is leaving (``DELETE`` with its lease cookie): give up what it held."""
        await anyio.to_thread.run_sync(self.workspace.release_client, lease)

    async def handle_list_tools(self, _context: Any, _params: Any) -> ListToolsResult:
        return self._tool_list

    async def handle_call_tool(self, context: Any, params: Any) -> CallToolResult:
        name = params.name
        tool = self.tools.get(name)
        if tool is None:
            raise MCPError(code=INVALID_PARAMS, message=f"Unknown tool: {name}")
        try:
            arguments = tool.model.model_validate(params.arguments or {})
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(part) for part in error['loc']) or 'arguments'}: {error['msg']}"
                for error in exc.errors()
            )
            result = {
                "status": "error",
                "error": {
                    "type": "INVALID_ARGUMENTS",
                    "message": f"{name}: {problems}",
                    "hints": [f"Arguments of {name}: {', '.join(tool.model.model_fields)}."],
                },
            }
            return to_call_result(name, result, self._validators[name])
        started = time.monotonic()
        job = None
        admission = _Admission(name, arguments.model_dump())
        try:
            if name in ("execute", "open_program", "close_program"):
                owner = self._owner(context, arguments)
                # With --open the first execute may be the only way to learn this lease. Retain
                # that fact with the job so a lost HTTP response can be recovered without a cookie.
                note = _KEEP_LEASE_NOTE if name != "close_program" and self._named_no_lease(arguments) else None
                job, previous = await self._accept(admission, owner, note, started)
                if previous is not None:
                    return to_call_result(name, previous, self._validators[name])
            if tool.needs_ghidra and not self.gate.ready:
                remaining = self._remaining(started)
                wait = STARTUP_WAIT_SECONDS if remaining is None else min(STARTUP_WAIT_SECONDS, remaining)
                with anyio.move_on_after(wait) as startup:
                    await anyio.to_thread.run_sync(self.gate.wait, wait, abandon_on_cancel=True)
                if startup.cancel_called:
                    self.gate.wait(0)
            if job and job.cancel_requested:
                result = {"status": "cancelled"}
            elif isinstance(admission.binding, Exception):
                raise admission.binding
            elif admission.binding is not None:
                result = await self._handlers[name](context, arguments, started, job, admission.binding)
            elif job:
                result = await self._handlers[name](context, arguments, started, job)
            else:
                result = await self._handlers[name](context, arguments, started)
        except MechaError as exc:
            result = error_envelope(self._explained(exc, self._named_no_lease(arguments)))
        except anyio.get_cancelled_exc_class():
            if job is not None and not job.dispatched.is_set():
                self._journal.submit(job.finish, {"status": "cancelled", "note": "Cancelled before dispatch."})
            raise
        except Exception as exc:
            logger.exception("%s failed", name)
            result = error_envelope(exc)
        if job:
            if not job.done.is_set() and (not job.dispatched.is_set() or result.get("status") == "error"):
                # An undispatched job has no program worker to record its outcome. Once submitted
                # this write must run even if the reply deadline expires or the client disconnects.
                result.setdefault("job_id", job.id)
                pending = self._journal.submit(job.finish, dict(result))
                with anyio.move_on_after(self._remaining(started)):
                    await asyncio.shield(asyncio.wrap_future(pending))
                    result = job.result or result
            result = job.reply(result)
        result.setdefault("elapsed_ms", int((time.monotonic() - started) * 1000))
        return to_call_result(name, result, self._validators[name])

    async def handle_list_resources(self, _context: Any, _params: Any) -> ListResourcesResult:
        return ListResourcesResult(
            resources=[
                Resource(
                    name="db-api",
                    title="The db API",
                    uri=API_RESOURCE,
                    description="The API model-written code works against in the execute tool.",
                    mime_type="text/plain",
                ),
                Resource(
                    name="recipes",
                    title="Recipes",
                    uri=RECIPES_RESOURCE,
                    description="Names and titles of the task recipes for the execute tool.",
                    mime_type="text/plain",
                ),
            ]
        )

    async def handle_list_resource_templates(self, _context: Any, _params: Any) -> ListResourceTemplatesResult:
        return ListResourceTemplatesResult(
            resource_templates=[
                ResourceTemplate(
                    name="recipe",
                    title="Recipe",
                    uri_template=RECIPE_TEMPLATE,
                    description="The code of one recipe.",
                    mime_type="text/x-python",
                )
            ]
        )

    async def handle_read_resource(self, _context: Any, params: Any) -> ReadResourceResult:
        uri = str(params.uri)
        recipes = recipe_sources()
        if uri == API_RESOURCE:
            text, mime = build_digest(self.settings.features()), "text/plain"
        elif uri == RECIPES_RESOURCE:
            text = "\n".join(f"{name}: {split_recipe(source)[0]}" for name, source in recipes.items())
            mime = "text/plain"
        elif uri.startswith(RECIPES_RESOURCE + "/") and uri[len(RECIPES_RESOURCE) + 1 :] in recipes:
            text, mime = recipes[uri[len(RECIPES_RESOURCE) + 1 :]], "text/x-python"
        else:
            raise MCPError(code=INVALID_PARAMS, message=f"Unknown resource: {uri}", data={"uri": uri})
        return ReadResourceResult(contents=[TextResourceContents(uri=uri, text=text, mime_type=mime)])

    # ------------------------------------------------------------------ waiting

    def _deadline(self) -> float | None:
        """Seconds a call may take before it must answer; None when deferral is off."""
        return self.settings.reply_deadline if self.settings.reply_deadline > 0 else None

    def _remaining(self, started: float, limit: float | None = None) -> float | None:
        deadline = self._deadline()
        if limit is not None:
            deadline = limit if deadline is None else min(limit, deadline)
        return None if deadline is None else max(0.0, deadline - (time.monotonic() - started))

    async def _accept(
        self,
        admission: _Admission,
        owner: ClientLease,
        note: str | None,
        started: float,
    ) -> tuple[Job | None, dict[str, Any] | None]:
        name, arguments = admission.kind, admission.arguments
        if (previous := self.jobs.replay(name, arguments)) is not None:
            return None, previous

        def pin(job: Job) -> None:
            # Only a new reservation selects a target. Pin its lease token before publishing the
            # job, so a later open cannot redirect an implicit execute or close while we resume.
            if name in ("execute", "close_program") and not admission.cancelled:
                starting = not self.gate.ready
                program = arguments["program"]
                # The startup thread may still be scheduling --open requests.
                # A short name cannot identify its target until all are known.
                if starting and self.settings.open_paths and program and "/" not in program and "\\" not in program:
                    if name == "close_program":
                        admission.binding = MechaError(
                            STARTUP_PENDING, "Wait for startup or specify the full project path."
                        )
                    return
                try:
                    admission.binding = self.workspace.select(program, owner)
                    job.program = admission.binding.session.key
                except Exception as exc:
                    # An execute arriving before Ghidra starts can have no target yet.
                    # Wait for --open, but never replace a target that was already pinned.
                    if (
                        name == "execute"
                        and isinstance(exc, MechaError)
                        and exc.code == PROGRAM_NOT_OPEN
                        and (starting or self._preopening())
                    ):
                        return
                    # Publish the error as the new job's outcome, including on a retry.
                    admission.binding = exc

        pending = self._journal.submit(self.jobs.accept, name, arguments, owner, lease_note=note, on_reserved=pin)
        reservation = asyncio.wrap_future(pending)
        operation_id = arguments["operation_id"]
        if operation_id:
            waiting = self._admissions.setdefault(operation_id, [])
            # A cancel by ID includes retries arriving while the first INSERT is still queued.
            admission.cancelled = bool(waiting and waiting[0].cancelled)
            waiting.append(admission)
        try:
            with anyio.move_on_after(self._remaining(started)):
                # Decide below whether to drop a queued reservation. A deadline must not
                # erase a cancellation and allow the next request to take over the ID.
                job, previous = await asyncio.shield(reservation)
                if job is not None and admission.cancelled:
                    job.cancel()
                return job, previous
        except anyio.get_cancelled_exc_class():
            self._abandon_reservation(pending, admission, {"status": "cancelled", "note": "Cancelled before dispatch."})
            raise
        finally:
            if operation_id:
                waiting.remove(admission)
                if not waiting:
                    del self._admissions[operation_id]
            # A late conflict or I/O failure can arrive after the waiter has gone away.
            if not reservation.done():
                reservation.add_done_callback(lambda done: None if done.cancelled() else done.exception())
        result = _busy("The operation journal is busy. This request did not dispatch any work.")
        if operation_id:
            result["operation_id"] = operation_id
            result["hint"] = "Check this operation ID with job before issuing another request."
        self._abandon_reservation(pending, admission, result)
        return None, result

    def _abandon_reservation(self, pending: Future, admission: _Admission, result: dict[str, Any]) -> None:
        # Keep an explicitly cancelled ID in queue order, even if the INSERT has not begun.
        # Otherwise the request can simply leave the queue if it hasn't reserved anything.
        cancel_by_id = admission.cancelled
        admission.cancelled = True
        if not cancel_by_id and pending.cancel():
            return

        # A running INSERT cannot be cancelled. Only a new reservation needs closing.
        def settle() -> None:
            if pending.exception() is None:
                job, _previous = pending.result()
                if job is not None:
                    job.finish({"status": "cancelled"} if cancel_by_id else dict(result))

        self._journal.submit(settle)

    async def _await_job(self, context: Any, job: Job, wait: float | None, *, follow: bool = False) -> dict[str, Any]:
        """Wait for ``job`` up to ``wait`` seconds, sending progress; then answer ``running``."""
        ready = job.done if follow else job.reply_ready
        try:
            # The reply budget includes progress reporting. Waiting itself uses no worker slot.
            with anyio.move_on_after(wait) as budget:
                while not ready.is_set():
                    with anyio.move_on_after(PROGRESS_INTERVAL_SECONDS):
                        await ready.wait_async()
                    if not ready.is_set() and anyio.current_time() < budget.deadline:
                        await self._progress(context, job)
        except anyio.get_cancelled_exc_class():
            # The client cancelled the request (stdio) or went away (HTTP stream): stop the work too.
            if not follow:
                job.cancel(background=True)
            raise
        if job.done.is_set() and job.result is not None:
            return dict(job.result)
        if job.interim:
            return dict(job.interim)
        running: dict[str, Any] = {
            "status": "running",
            "job_id": job.id,
            "kind": job.kind,
            "hint": f"The work continues. Call job(job_id='{job.id}') to wait for its result, or with action='cancel' to stop it.",
        }
        if job.program:
            running["program"] = job.program
        if job.phase:
            running["phase"] = job.phase
        running["elapsed_ms"] = job.elapsed_ms()
        return running

    async def _progress(self, context: Any, job: Job) -> None:
        try:
            message = f"{job.kind}: {job.phase}" if job.phase else job.kind
            await context.session.report_progress(job.elapsed_ms() / 1000.0, None, message)
        except Exception:
            logger.debug("progress notification failed", exc_info=True)

    # ------------------------------------------------------------------ tools

    def _preopening(self) -> bool:
        return any(job.kind == "open_program" and job.owner is None for job in self.jobs.running())

    async def _startup_binding(self, program: str | None, job: Job, started: float) -> ProgramBinding | None:
        """The startup gate opens after --open jobs start, possibly before any of them have a binding."""
        while not job.cancel_requested:
            pending = self._preopening()
            try:
                return self.workspace.select(program, job.owner, startup_only=True, startup_requested_at=job.created)
            except MechaError as exc:
                if exc.code != STARTUP_PENDING and (exc.code != PROGRAM_NOT_OPEN or not pending):
                    raise
            left = self._remaining(started, STARTUP_WAIT_SECONDS)
            if not left:
                raise MechaError(STARTUP_PENDING, "The startup programs are still opening. Try again shortly.")
            await anyio.sleep(min(left, ADMISSION_POLL_SECONDS))
        return None

    async def _execute(
        self, context: Any, arguments: Any, started: float, job: Job, binding: ProgramBinding | None = None
    ) -> dict[str, Any]:
        settings = self.settings
        timeout = min(arguments.timeout_seconds or settings.default_timeout, settings.max_timeout)
        max_chars = arguments.max_output_chars or settings.max_output_chars
        if binding is None:
            binding = await self._startup_binding(arguments.program, job, started)
            if binding is None:
                return {"status": "cancelled"}
        session = binding.session

        def validate() -> bool:
            self.workspace.validate(binding)
            return True

        # Only validation may reach Ghidra. A late check can never dispatch code.
        with anyio.move_on_after(self._remaining(started)) as validation:
            await asyncio.wrap_future(self._journal.submit(job.set_program, session.key))
            validated = await _run_with_slot(self._validation_slots, validate)
        if validation.cancel_called:
            return dict(_busy("Program validation exceeded the reply deadline. No code ran."), program=session.key)
        if not validated:
            return dict(_busy("Program validation is busy. No code ran. Try again shortly."), program=session.key)
        runner = session.execute(arguments.code, timeout=timeout, max_output_chars=max_chars)
        # Queueing uses the original reply deadline. The execution timeout
        # applies to the snippet only, once a worker has accepted it.
        budget = self._deadline()
        deadline = started + budget if budget is not None else None
        try:
            # Wait on this task: a blocking thread could submit after its caller cancelled.
            while True:
                await anyio.lowlevel.checkpoint()
                if job.cancel_requested:
                    return {"status": "cancelled", "program": session.key}
                if self.workspace.submit_owned(binding, job, runner, deadline=deadline):
                    break
                left = deadline - time.monotonic() if deadline is not None else ADMISSION_POLL_SECONDS
                if left <= 0:
                    busy = session.busy_with(job.owner) or {}
                    return {
                        "status": "busy",
                        "program": session.key,
                        "busy_with": busy,
                        "error": {
                            "type": BUSY,
                            "message": f"The wait for {session.name} exceeded the reply deadline. No code ran.",
                            "hints": ["Wait for the running call or cancel it, then try again."],
                        },
                    }
                await anyio.sleep(min(left, ADMISSION_POLL_SECONDS))
        except anyio.get_cancelled_exc_class():
            job.cancel()
            if job.journal is None:
                job.finish({"status": "cancelled", "program": session.key})
            raise

        return await self._await_job(context, job, self._remaining(started))

    async def _search(self, _context: Any, arguments: Any, started: float) -> dict[str, Any]:
        with anyio.move_on_after(self._remaining(started)):
            return await anyio.to_thread.run_sync(
                self.index.search, arguments.query, arguments.scope, arguments.limit, abandon_on_cancel=True
            )
        return _busy("Search exceeded the reply deadline. Try again.")

    def search_from_code(self, query: str, scope: str = "all", limit: int = 8) -> dict[str, Any]:
        """``search(...)`` inside ``execute``: the same index, as Python data."""
        result = self.index.search(str(query), scope, limit)
        result.pop("status", None)
        return result

    async def _open_program(self, context: Any, arguments: Any, started: float, job: Job) -> dict[str, Any]:
        capabilities = self.backend.capabilities
        if not capabilities.import_files and any(
            value is not None
            for value in (
                arguments.language,
                arguments.compiler,
                arguments.loader,
                arguments.image_base,
                arguments.entry_point,
            )
        ):
            raise MechaError(
                GUI_UNSUPPORTED,
                "language, compiler, loader, image_base and entry_point apply only to headless imports",
                hint="Ask the user to import the file in Ghidra (File > Import File), then open it by its project path.",
            )
        if not capabilities.analyze and arguments.analyze:
            raise MechaError(
                GUI_UNSUPPORTED,
                "auto-analysis is not started from the AI side in the GUI backend",
                hint="Open the program without analyze; ask the user to run Analysis > Auto Analyze in Ghidra if needed.",
            )
        spec = OpenSpec(
            path=arguments.path,
            analyze=arguments.analyze,
            language=arguments.language,
            compiler=arguments.compiler,
            loader=arguments.loader,
            image_base=arguments.image_base,
            entry_point=arguments.entry_point,
        )
        # start_open only starts the dedicated open thread. Don't wait for an unrelated AnyIO worker.
        self.workspace.start_open(spec, job)
        return await self._await_job(context, job, self._remaining(started))

    async def _list_programs(self, _context: Any, _arguments: Any, started: float) -> dict[str, Any]:
        owner = self._owner(_context, _arguments)

        with anyio.move_on_after(self._remaining(started)) as lookup:
            finish = await _run_with_slot(self._listing_slots, lambda: self.workspace.prepare_list(owner))
        if lookup.cancel_called or finish is None or self._remaining(started) == 0:
            return _busy("The program list is not available yet. Try again.")
        running = [job.summary() for job in self.jobs.running() if job.owner == owner]
        listing = finish()
        if running:
            listing["jobs"] = running
        if listing["programs"] and listing["current"] is None:
            listing["hint"] = "No default is shown. Specify the full project path or retry after startup."
        if listing["current"] is not None and self._named_no_lease(_arguments):
            listing["lease_id"] = owner.id
            listing["lease_note"] = _KEEP_LEASE_NOTE
        elif not listing["programs"] and self.workspace.sessions and self._named_no_lease(_arguments):
            listing["lease_note"] = (
                "This call named no lease, so no open program is listed. "
                "Pass lease_id set to the value open_program returned."
            )
        return listing

    async def _close_program(
        self, context: Any, arguments: Any, started: float, job: Job, binding: ProgramBinding
    ) -> dict[str, Any]:
        """Close on a thread of its own and wait for it like any job.

        A close waits for the workspace's binding lock, which another
        program's open holds while it imports, or while Ghidra's GUI waits for
        the user at a dialog: the reply deadline then answers ``running``.
        """

        named_no_lease = self._named_no_lease(arguments)  # read here: the thread has another context

        def close() -> None:
            try:
                self.backend.attach_thread("mecha-close")
            except Exception:
                pass
            try:
                job.finish(self.workspace.close_session(binding, arguments.save, job))
            except ExecutionInterrupted:
                job.finish({"status": "cancelled"})
            except BaseException as exc:
                job.finish(error_envelope(self._explained(exc, named_no_lease)))
            finally:
                try:
                    self.backend.detach_thread()
                except Exception:
                    pass

        job.dispatched.set()
        threading.Thread(target=close, name="mecha-close", daemon=True).start()
        return await self._await_job(context, job, self._remaining(started))

    async def _job(self, context: Any, arguments: Any, started: float) -> dict[str, Any]:
        history = arguments.action == "history"
        cancel = arguments.action == "cancel"
        limit = arguments.wait_seconds
        if cancel:
            limit = CANCEL_SETTLE_SECONDS if limit is None else min(CANCEL_SETTLE_SECONDS, limit)
        try:
            job = self.jobs.get(arguments.job_id)
        except MechaError:
            job = None
        if job is None or history:
            # A new request can still be blocked on SQLite. Remember the cancellation now,
            # even when the caller has no time left to wait for publication or a receipt.
            registering = self._admissions.get(arguments.job_id)
            if cancel and registering:
                first = registering[0]
                if not first.cancelled:
                    # Queue independently of the caller's wait budget. If the original
                    # INSERT fails, settle its ID before a later retry can dispatch.
                    self._journal.submit(self.jobs.cancel_registration, first.kind, first.arguments)
                for admission in registering:
                    admission.cancelled = True
            running = job is None or not job.done.is_set()
            with anyio.move_on_after(self._remaining(started, limit)) as read:
                receipt = await asyncio.wrap_future(
                    self._journal.submit(
                        self.operations.receipt, arguments.job_id, offset=arguments.offset if history else None
                    )
                )
            if read.cancel_called:
                if registering and not history:
                    return {
                        "status": "running",
                        "job_id": arguments.job_id,
                        "phase": "registering",
                        "hint": "Cancel was requested during registration. Check this job again."
                        if cancel
                        else "Registration is pending. Check this job again.",
                    }
                return dict(_busy("The operation journal is busy. Check this job again."), job_id=arguments.job_id)
            if job is None:
                # A reservation queued before this lookup may just have published a live job.
                try:
                    job = self.jobs.get(arguments.job_id)
                except MechaError:
                    if receipt is None:
                        raise
                    return receipt
        if history:
            if receipt is None:
                raise MechaError("JOB_NOT_FOUND", "No durable operation has this ID.")
            if running and receipt.get("error", {}).get("type") == "OPERATION_OUTCOME_UNKNOWN":
                receipt.pop("error")
                receipt["status"] = "running"
            return job.reply(receipt)

        requested = cancel and job.cancel(background=True)
        wait = self._remaining(started, limit)
        result = await self._await_job(context, job, wait, follow=True)
        if cancel:
            if result.get("status") == "running" and not requested:
                result["hint"] = "The work has ended and its result is being recorded. Check this job again."
            elif result.get("status") == "running":
                result["hint"] = (
                    "Cancel was requested; the work has not stopped yet (it may be inside a long Java call). "
                    "Call job again to see the outcome."
                )
            elif not requested:
                result.setdefault("note", "The job had already finished; this is its result.")
        return job.reply(result)

    # ------------------------------------------------------------------ lifecycle

    def start_background_work(self) -> None:
        """After Ghidra is up: index the javadoc and open the programs named on the command line."""
        self.index.build_javadoc_async()
        for path in self.settings.open_paths:
            try:
                self.workspace.start_open(OpenSpec(path=path))
            except Exception:
                logger.exception("could not start opening %s", path)

    def shutdown(self) -> None:
        for job in self.jobs.running():
            job.cancel("cancelled")
        self.workspace.shutdown()
        try:
            self.backend.shutdown()
        except Exception:
            logger.exception("backend shutdown failed")
        self._journal.shutdown()
        self.operations.close()


__all__ = ["API_RESOURCE", "RECIPES_RESOURCE", "RECIPE_TEMPLATE", "MechaServer", "package_version"]
