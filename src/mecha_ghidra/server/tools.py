"""The six tools: names, input models, descriptions, annotations and output schemas.

``tools/list`` is built once from the settings, before the JVM starts: the
SDK's HTTP entry asks for it on every ``tools/call``, and the whole point of
Code Mode is that this list is small.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from mcp.types import Tool, ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, field_validator

from mecha_ghidra.config import MAX_OUTPUT_CHARS_LIMIT, Settings
from mecha_ghidra.docs.digest import build_digest
from mecha_ghidra.runtime.backend import Capabilities

STATUS_VALUES = ["ok", "error", "timeout", "cancelled", "running", "busy"]

INSTRUCTIONS = (
    "Mecha Ghidra: reverse engineering of compiled binaries (ELF, PE, Mach-O, firmware) with Ghidra — decompiler, "
    "disassembly, cross references, strings, imports, types. Workflow: open_program(path) once, then "
    "execute(code): Python against the `db` API documented in the execute tool. Do many steps per execute call "
    "(loop, filter, return only what you need); use search before guessing a name."
)


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LeaseInput(_Input):
    lease_id: str | None = Field(
        default=None,
        pattern=r"^[a-f0-9]{32}$",
        description=(
            "The lease_id that open_program returned: it selects your open programs and variables. "
            "Pass it with every call unless the client keeps HTTP cookies."
        ),
    )


class OperationInput(LeaseInput):
    operation_id: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9_-]{16,80}$",
        description="Unique caller-generated ID for retry-safe execution and recovery via job(job_id=operation_id).",
    )


class ExecuteInput(OperationInput):
    code: str = Field(
        description=(
            "Python source. The value of the last expression (or of a variable named `result`) is returned, "
            "along with print() output. Variables, imports and functions persist for this lease and program."
        )
    )
    program: str | None = Field(
        default=None,
        description="Program to run against: its path or name as shown by list_programs. Default: the current program.",
    )
    timeout_seconds: float | None = Field(
        default=None,
        gt=0,
        description="Stop the code after this many seconds (default 120). Variables assigned before the stop are kept.",
    )
    max_output_chars: int | None = Field(
        default=None,
        ge=200,
        le=MAX_OUTPUT_CHARS_LIMIT,
        description=(
            "Size budget for the returned result (default 24000). A larger result is cut along its structure "
            "and kept in `_` for the next call. Iterators keep up to 200,000 items each."
        ),
    )


class SearchInput(_Input):
    query: str = Field(
        min_length=1,
        description=(
            "A task ('who calls an import', 'define a struct') or an exact name for its full text "
            "('db.strings', 'recipe:call_arguments', 'DecompInterface', 'FlatProgramAPI.getFunctionAt')."
        ),
    )
    scope: Literal["all", "api", "recipes", "ghidra"] = Field(
        default="all", description="Limit to the db API, to recipes, or to the Ghidra Java API."
    )
    limit: int = Field(default=8, ge=1, le=30, description="Maximum number of hits.")


class OpenProgramInput(OperationInput):
    path: str = Field(
        min_length=1,
        description=(
            "A file to import and open, or the project path of a program already in the project "
            "(e.g. '/sample.exe', as shown by list_programs)."
        ),
    )
    analyze: bool | None = Field(
        default=None, description="Run Ghidra's auto-analysis if the program is not analysed yet (default true)."
    )
    language: str | None = Field(
        default=None,
        description="Language id for an import when auto-detection is wrong or for a raw image, e.g. 'ARM:LE:32:Cortex'.",
    )
    compiler: str | None = Field(default=None, description="Compiler spec id for an import, e.g. 'gcc' or 'windows'.")
    loader: str | None = Field(
        default=None, description="Loader class name for an import, e.g. 'BinaryLoader' for a raw image."
    )
    image_base: int | None = Field(
        default=None, ge=0, le=2**64 - 1, description="Raw image load address (integer or 0x hex)."
    )
    entry_point: int | None = Field(
        default=None, ge=0, le=2**64 - 1, description="Raw image entry address, applied before analysis."
    )

    @field_validator("image_base", "entry_point", mode="before", json_schema_input_type=int | str | None)
    @classmethod
    def parse_address(cls, value: Any) -> Any:
        if isinstance(value, str):
            return int(value, 16 if value.lower().startswith("0x") else 10)
        if isinstance(value, (bool, float)):
            raise ValueError("expected an integer address")
        return value


class ListProgramsInput(LeaseInput):
    pass


class CloseProgramInput(OperationInput):
    program: str | None = Field(default=None, description="Program to close. Default: the current program.")
    save: bool | None = Field(
        default=None,
        description="Save changes before closing. Default: the server's setting (headless: save). Not available in the GUI backend.",
    )


class JobInput(_Input):
    job_id: str = Field(min_length=1, description="A live job_id or a durable operation_id, including after restart.")
    action: Literal["wait", "cancel", "history"] = Field(
        default="wait",
        description="Wait, request cancellation, or read the durable receipt and ordered edit/save events.",
    )
    offset: int = Field(default=0, ge=0, le=2**63 - 1, description="For history: start at this event (50 per page).")
    wait_seconds: float | None = Field(
        default=None,
        ge=0,
        description="Maximum wait including a receipt lookup. Cancellation can still be pending when this returns.",
    )


def _schema(model: type[BaseModel]) -> dict[str, Any]:
    schema = model.model_json_schema()
    schema.pop("title", None)
    for prop in schema.get("properties", {}).values():
        prop.pop("title", None)
    return schema


_ERROR_SCHEMA = {
    "type": "object",
    "properties": {
        "type": {"type": "string"},
        "message": {"type": "string"},
        "traceback": {"type": "string"},
        "hints": {"type": "array", "items": {"type": "string"}},
        "java": {"type": "object"},
        "details": {"type": "object"},
    },
    "required": ["type", "message"],
}


def _result_schema(properties: dict[str, Any]) -> dict[str, Any]:
    base = {
        "status": {"type": "string", "enum": STATUS_VALUES},
        "error": _ERROR_SCHEMA,
        "job_id": {"type": "string"},
        "operation_id": {"type": "string"},
        "elapsed_ms": {"type": "integer"},
        "hint": {"type": "string"},
    }
    base.update(properties)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": base,
        "required": ["status"],
    }


EXECUTION_SCHEMA = _result_schema(
    {
        "program": {"type": "string"},
        "lease_id": {"type": "string"},
        "lease_note": {"type": "string"},
        "result": {},
        "result_type": {"type": "string"},
        "truncated": {"type": "object"},
        "stdout": {"type": "string"},
        "stderr": {"type": "string"},
        "note": {"type": "string"},
        "changes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"kind": {"type": "string"}, "count": {"type": "integer"}, "example": {"type": "string"}},
                "required": ["kind", "count"],
            },
        },
        "modified": {"type": "boolean"},
        "unsaved": {"type": "boolean"},
        "open_transaction": {"type": "object"},
        "stray_threads": {"type": "array", "items": {"type": "string"}},
        "still_running": {"type": "boolean"},
        "receipt": {"type": "boolean"},
        "effects": {"type": "array", "items": {"type": "object"}},
        "busy_with": {"type": "object"},
        "phase": {"type": "string"},
        "kind": {"type": "string"},
    }
)
PROGRAM_SCHEMA = _result_schema(
    {
        "program": {"type": "string"},
        "name": {"type": "string"},
        "format": {"type": "string"},
        "language": {"type": "string"},
        "function_count": {"type": "integer"},
        "analyzed": {"type": "boolean"},
        "analysis": {"type": "string"},
        "lease_id": {"type": "string"},
        "lease_note": {"type": "string"},
        "image_base": {"type": "string"},
        "entry_point": {"type": "string"},
        "phase": {"type": "string"},
    }
)
LIST_SCHEMA = _result_schema(
    {
        "current": {"type": ["string", "null"]},
        "lease_id": {"type": "string"},
        "lease_note": {"type": "string"},
        "programs": {"type": "array", "items": {"type": "object"}},
        "project_files": {"type": "array", "items": {"type": "object"}},
        "backend": {"type": "string"},
        "project": {"type": "string"},
    }
)
CLOSE_SCHEMA = _result_schema({"closed": {"type": "string"}, "saved": {"type": "boolean"}})
SEARCH_SCHEMA = _result_schema(
    {
        "query": {"type": "string"},
        "results": {"type": "array", "items": {"type": "object"}},
        "detail": {"type": "object"},
    }
)


@dataclass(frozen=True)
class ToolDef:
    name: str
    model: type[BaseModel]
    tool: Tool
    output_schema: dict[str, Any]
    needs_ghidra: bool = True


def _execute_description(settings: Settings) -> str:
    digest = build_digest(settings.features())
    return (
        "Run Python inside Ghidra against an open program: decompile, disassemble, list and filter functions, "
        "strings, imports and symbols, follow cross references (who calls it, who uses it), read and search "
        "memory, rename, comment and retype. Prefer ONE call that loops, filters and returns exactly what you need "
        "over many small calls. The `db` API below is the short way; the whole Ghidra API is available too. "
        "If you are not sure a name exists, call search first instead of guessing.\n\n" + digest
    )


def _open_description(capabilities: Capabilities) -> str:
    if capabilities.gui:
        return (
            "Open a program of the user's Ghidra project (see list_programs) as a tab in their Ghidra window and "
            "make it the current program. Returns its facts (format, language, function count, entry points). "
            "Importing new files and running auto-analysis are done by the user in Ghidra."
        )
    return (
        "Open a binary for analysis and make it the current program: a file path (imported into the Ghidra "
        "project and auto-analysed; matching bytes and import options reuse an existing program) or a program already in the project. "
        "Returns its facts (format, language, function count, entry points), so no follow-up call is needed. "
        "Analysing a large binary takes minutes: the result then has status 'running' and a job_id for the job tool."
    )


def build_tools(settings: Settings, capabilities: Capabilities) -> list[ToolDef]:
    def tool(
        name: str,
        title: str,
        description: str,
        model: type[BaseModel],
        schema: dict[str, Any],
        *,
        read_only: bool,
        destructive: bool,
        idempotent: bool,
        open_world: bool,
        needs_ghidra: bool = True,
    ) -> ToolDef:
        annotations = ToolAnnotations(
            title=title,
            read_only_hint=read_only,
            destructive_hint=destructive,
            idempotent_hint=idempotent,
            open_world_hint=open_world,
        )
        definition = Tool(
            name=name,
            title=title,
            description=description,
            input_schema=_schema(model),
            output_schema=schema,
            annotations=annotations,
        )
        return ToolDef(name=name, model=model, tool=definition, output_schema=schema, needs_ghidra=needs_ghidra)

    close_description = (
        "Stop using an open program here. It stays open in the user's Ghidra window; nothing is saved or discarded."
        if capabilities.gui
        else "Close an open program, saving its changes first unless save is false."
    )
    return [
        # Arbitrary Python in the server process can reach files and the network: never read-only, always open-world.
        tool(
            "execute",
            "Run Python in Ghidra",
            _execute_description(settings),
            ExecuteInput,
            EXECUTION_SCHEMA,
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=True,
        ),
        tool(
            "search",
            "Search the API and recipes",
            (
                "Look up how to do something before writing code: the db API, ready-made recipes (task snippets for "
                "execute) and the whole Ghidra Java API. A task phrase returns short hits; an exact name returns its "
                "full text (signature, documentation, or the recipe's code). Use a Java hit's id for its exact declaration."
            ),
            SearchInput,
            SEARCH_SCHEMA,
            read_only=True,
            destructive=False,
            idempotent=True,
            open_world=False,
            needs_ghidra=False,
        ),
        tool(
            "open_program",
            "Open a program",
            _open_description(capabilities),
            OpenProgramInput,
            PROGRAM_SCHEMA,
            read_only=False,
            destructive=False,
            idempotent=True,
            open_world=False,
        ),
        tool(
            "list_programs",
            "List programs",
            (
                "Open programs and which one is current, the project's files, running jobs, and whether a Ghidra "
                "Server (shared project) connection or a BSim database is available."
            ),
            ListProgramsInput,
            LIST_SCHEMA,
            read_only=True,
            destructive=False,
            idempotent=True,
            open_world=False,
        ),
        tool(
            "close_program",
            "Close a program",
            close_description + " Specify program and reuse the same operation_id when retrying a lost response.",
            CloseProgramInput,
            CLOSE_SCHEMA,
            read_only=False,
            destructive=not capabilities.gui,
            idempotent=False,
            open_world=False,
        ),
        tool(
            "job",
            "Look up an operation",
            (
                "Use the job_id or operation_id to wait for a result, request cancellation, or read the "
                "edit and save history. After a restart or result eviction, the stored receipt is available."
            ),
            JobInput,
            EXECUTION_SCHEMA,
            read_only=False,
            destructive=False,
            idempotent=True,
            open_world=False,
            needs_ghidra=False,
        ),
    ]


__all__ = [
    "CLOSE_SCHEMA",
    "EXECUTION_SCHEMA",
    "INSTRUCTIONS",
    "LIST_SCHEMA",
    "PROGRAM_SCHEMA",
    "SEARCH_SCHEMA",
    "STATUS_VALUES",
    "CloseProgramInput",
    "ExecuteInput",
    "JobInput",
    "ListProgramsInput",
    "OpenProgramInput",
    "SearchInput",
    "ToolDef",
    "build_tools",
]
