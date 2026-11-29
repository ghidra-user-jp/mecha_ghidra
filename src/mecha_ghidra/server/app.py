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

import importlib.metadata
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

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
from mecha_ghidra.errors import BUSY, GUI_UNSUPPORTED, MechaError
from mecha_ghidra.runtime.backend import Backend, OpenSpec
from mecha_ghidra.runtime.jobs import Job, JobRegistry
from mecha_ghidra.runtime.operations import OperationLog
from mecha_ghidra.runtime.session import Workspace
from mecha_ghidra.runtime.startup import StartupGate
from mecha_ghidra.server.envelope import error_envelope, to_call_result
from mecha_ghidra.server.tools import INSTRUCTIONS, ToolDef, build_tools
from mecha_ghidra.server.transports import http_lease

logger = logging.getLogger(__name__)

API_RESOURCE = "ghidra://docs/api"
RECIPES_RESOURCE = "ghidra://docs/recipes"
RECIPE_TEMPLATE = "ghidra://docs/recipes/{name}"
PROGRESS_INTERVAL_SECONDS = 2.0
CANCEL_SETTLE_SECONDS = 10.0
ADMISSION_POLL_SECONDS = 0.05
STARTUP_WAIT_SECONDS = 30.0


def package_version() -> str:
    try:
        return importlib.metadata.version("mecha_ghidra")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"


class MechaServer:
    """Application state plus the handlers registered with the SDK server."""

    def __init__(self, settings: Settings, backend: Backend, gate: StartupGate | None = None):
        self.settings = settings
        self.backend = backend
        self.gate = gate or StartupGate()
        directory = getattr(backend, "project_dir", settings.project_location)
        project_name = getattr(backend, "project_name", settings.project_name)
        self.operations = OperationLog(directory / f".{project_name}.mecha-operations.sqlite3" if directory else None)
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

    def _owner(self, context: Any, arguments: Any) -> str:
        return arguments.lease_id or http_lease.get() or context.lifespan_context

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
        try:
            if name in ("execute", "open_program", "close_program"):
                owner = self._owner(context, arguments)
                job, previous = self.jobs.accept(name, arguments.model_dump(), owner)
                if previous is not None:
                    return to_call_result(name, previous, self._validators[name])
            if tool.needs_ghidra:
                wait = min(STARTUP_WAIT_SECONDS, self._deadline() or STARTUP_WAIT_SECONDS)
                await anyio.to_thread.run_sync(self.gate.wait, wait, abandon_on_cancel=True)
            if job:
                result = await self._handlers[name](context, arguments, started, job)
                result = dict(result, operation_id=job.id)
                if name == "open_program":
                    result["lease_id"] = job.owner
            else:
                result = await self._handlers[name](context, arguments, started)
        except MechaError as exc:
            result = error_envelope(exc)
        except anyio.get_cancelled_exc_class():
            if job is not None and not job.dispatched.is_set():
                job.finish({"status": "cancelled", "note": "Cancelled before dispatch."})
            raise
        except Exception as exc:
            logger.exception("%s failed", name)
            result = error_envelope(exc)
        if job and result.get("status") == "error" and not job.done.is_set():
            job.finish(result)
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

    def _remaining(self, started: float) -> float | None:
        deadline = self._deadline()
        return None if deadline is None else max(0.0, deadline - (time.monotonic() - started))

    async def _await_job(self, context: Any, job: Job, wait: float | None, *, follow: bool = False) -> dict[str, Any]:
        """Wait for ``job`` up to ``wait`` seconds, sending progress; then answer ``running``."""
        began = time.monotonic()
        ready = job.done if follow else job.reply_ready
        try:
            while not ready.is_set():
                remaining = None if wait is None else wait - (time.monotonic() - began)
                if remaining is not None and remaining <= 0:
                    break
                slice_seconds = (
                    PROGRESS_INTERVAL_SECONDS if remaining is None else min(PROGRESS_INTERVAL_SECONDS, remaining)
                )
                finished = await anyio.to_thread.run_sync(ready.wait, slice_seconds, abandon_on_cancel=True)
                if not finished:
                    await self._progress(context, job)
        except anyio.get_cancelled_exc_class():
            # The client cancelled the request (stdio) or went away (HTTP stream): stop the work too.
            if not follow:
                job.cancel("cancelled")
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

    async def _execute(self, context: Any, arguments: Any, started: float, job: Job) -> dict[str, Any]:
        settings = self.settings
        timeout = min(arguments.timeout_seconds or settings.default_timeout, settings.max_timeout)
        max_chars = arguments.max_output_chars or settings.max_output_chars
        session = await anyio.to_thread.run_sync(self.workspace.resolve, arguments.program, job.owner)
        job.set_program(session.key)
        runner = session.execute(arguments.code, timeout=timeout, max_output_chars=max_chars)
        remaining = self._remaining(started)
        deadline = time.monotonic() + (timeout if remaining is None else remaining)
        try:
            # Wait on this task: a blocking thread could submit after its caller cancelled.
            while True:
                await anyio.lowlevel.checkpoint()
                if job.cancel_requested:
                    result = {"status": "cancelled", "program": session.key}
                    job.finish(result)
                    return result
                if self.workspace.submit_owned(session, job, runner):
                    break
                left = deadline - time.monotonic()
                if left <= 0:
                    busy = session.busy_with(job.owner) or {}
                    result = {
                        "status": "busy",
                        "program": session.key,
                        "busy_with": busy,
                        "error": {
                            "type": BUSY,
                            "message": f"{session.name} is busy with another call ({busy.get('kind', 'job')})",
                            "hints": ["Wait for the running call or cancel it, then try again."],
                        },
                    }
                    job.finish(result)
                    return result
                await anyio.sleep(min(left, ADMISSION_POLL_SECONDS))
        except anyio.get_cancelled_exc_class():
            job.cancel()
            job.finish({"status": "cancelled", "program": session.key})
            raise
        except Exception as exc:
            job.finish(error_envelope(exc, program=session.key))
            raise

        return await self._await_job(context, job, self._remaining(started))

    async def _search(self, _context: Any, arguments: Any, _started: float) -> dict[str, Any]:
        return self.index.search(arguments.query, arguments.scope, arguments.limit)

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
        await anyio.to_thread.run_sync(self.workspace.start_open, spec, job)
        return await self._await_job(context, job, self._remaining(started))

    async def _list_programs(self, _context: Any, _arguments: Any, _started: float) -> dict[str, Any]:
        owner = self._owner(_context, _arguments)
        listing = await anyio.to_thread.run_sync(self.workspace.list, owner)
        running = [job.summary() for job in self.jobs.running() if job.owner == owner]
        if running:
            listing["jobs"] = running
        return listing

    async def _close_program(self, _context: Any, arguments: Any, _started: float, job: Job) -> dict[str, Any]:
        def close() -> dict[str, Any]:
            job.dispatched.set()
            if job.cancel_requested:
                result = {"status": "cancelled"}
                job.finish(result)
                return result
            result = self.workspace.close(arguments.program, arguments.save, job.owner, job)
            job.finish(result)
            return result

        return await anyio.to_thread.run_sync(close)

    async def _job(self, context: Any, arguments: Any, started: float) -> dict[str, Any]:
        if arguments.action == "history":
            receipt = self.operations.receipt(arguments.job_id, offset=arguments.offset)
            if receipt is None:
                raise MechaError("JOB_NOT_FOUND", "No durable operation has this ID.")
            if receipt.get("error", {}).get("type") == "OPERATION_OUTCOME_UNKNOWN":
                if any(job.id == arguments.job_id for job in self.jobs.running()):
                    receipt.pop("error")
                    receipt["status"] = "running"
            return receipt
        try:
            job = self.jobs.get(arguments.job_id)
        except MechaError:
            receipt = self.operations.receipt(arguments.job_id)
            if receipt is None:
                raise
            return receipt
        remaining = self._remaining(started)
        if arguments.action == "cancel":
            requested = job.cancel("cancelled")
            result = await self._await_job(context, job, CANCEL_SETTLE_SECONDS, follow=True)
            if result.get("status") == "running":
                result["hint"] = (
                    "Cancel was requested; the work has not stopped yet (it may be inside a long Java call). "
                    "Call job again to see the outcome."
                )
            elif not requested:
                result.setdefault("note", "The job had already finished; this is its result.")
            return result
        wait = remaining
        if arguments.wait_seconds is not None:
            wait = arguments.wait_seconds if remaining is None else min(arguments.wait_seconds, remaining)
        return await self._await_job(context, job, wait, follow=True)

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
        self.operations.close()


__all__ = ["API_RESOURCE", "RECIPES_RESOURCE", "RECIPE_TEMPLATE", "MechaServer", "package_version"]
