"""From a result dictionary to an MCP ``CallToolResult``.

Two renderings of the same facts: ``structuredContent`` is the dictionary
itself, validated against the tool's output schema; the text block is laid out
for a model to read (code as code, one list item per line) because some
clients forward only the text.  Every failure is an ``isError`` result, never
a protocol error, so the model can read it and correct itself.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from jsonschema import Draft202012Validator
from mcp.types import CallToolResult, TextContent

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.serialize import utf8_safe

logger = logging.getLogger(__name__)

ERROR_STATUSES = frozenset({"error", "timeout", "cancelled", "busy"})
_ENVELOPE_KEYS = frozenset(
    {
        "status",
        "program",
        "result",
        "result_type",
        "truncated",
        "stdout",
        "stderr",
        "note",
        "changes",
        "modified",
        "unsaved",
        "open_transaction",
        "stray_threads",
        "still_running",
        "error",
        "job_id",
        "elapsed_ms",
        "hint",
        "busy_with",
        "phase",
        "kind",
    }
)


def compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def error_envelope(exc: BaseException, **extra: Any) -> dict[str, Any]:
    """An envelope for a failure outside model-written code."""
    if isinstance(exc, MechaError):
        error = exc.to_wire()
    else:
        error = {"type": "INTERNAL_ERROR", "message": f"{type(exc).__name__}: {exc}"}
    return {"status": "error", "error": error, **extra}


def render_value(value: Any) -> str:
    """Text a model can read: strings as they are, code maps as sections, lists one item per line."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and value and all(isinstance(item, str) and "\n" in item for item in value.values()):
        return "\n".join(f"=== {key} ===\n{text.strip()}\n" for key, text in value.items()).rstrip()
    if isinstance(value, list) and len(value) > 1 and any(isinstance(item, (dict, list)) for item in value):
        return "[\n" + ",\n".join(compact(item) for item in value) + "\n]"
    return compact(value)


def _truncation_line(truncated: dict[str, Any]) -> str:
    kind = truncated.get("kind")
    if kind == "string":
        shown = f"showing the first {truncated.get('shown_chars')} of {truncated.get('total_chars')} characters"
    elif kind == "iteration":
        shown = "iterator limit reached"
    else:
        if "kept_items" in truncated:
            shown = f"showing {truncated['shown_items']} of the first {truncated['kept_items']} items, more exist"
        else:
            shown = f"showing {truncated.get('shown_items')} of {truncated.get('total_items')} items"
        more = truncated.get("omitted_keys_more")
        if truncated.get("omitted_keys"):
            keys = ", ".join(str(key) for key in truncated["omitted_keys"])
            shown += f"; omitted: {keys}" + (f" and {more} more" if more else "")
        elif more:
            shown += f", {more} keys omitted"
        nested = truncated.get("cut_values") or (
            {"[0]": truncated["first_item"]} if truncated.get("first_item") else None
        )
        if nested:
            shown += "; also cut inside: " + compact(nested)
    return f"--- truncated: {shown}. {truncated.get('hint', '')}".rstrip()


def render_execution(envelope: dict[str, Any]) -> str:
    """The text block of an ``execute`` / ``job`` result."""
    status = envelope.get("status", "ok")
    head = [f"[{status}]"]
    if envelope.get("program"):
        head.append(str(envelope["program"]))
    if "elapsed_ms" in envelope:
        head.append(f"{envelope['elapsed_ms']} ms")
    if envelope.get("result_type") and status == "ok":
        head.append(f"-> {envelope['result_type']}")
    for flag in ("modified", "unsaved", "still_running"):
        if envelope.get(flag):
            head.append(flag)
    lines = [" ".join(head)]
    if status == "running":
        lines.append(
            f"Still running as job {envelope.get('job_id')}"
            + (f" (phase: {envelope['phase']})" if envelope.get("phase") else "")
            + "."
        )
    if "result" in envelope and not (envelope["result"] is None and (envelope.get("stdout") or envelope.get("note"))):
        lines.append(render_value(envelope["result"]))
    if envelope.get("truncated"):
        lines.append(_truncation_line(envelope["truncated"]))
    if envelope.get("note"):
        lines.append(f"--- note: {envelope['note']}")
    if envelope.get("stdout"):
        lines.append("--- stdout:\n" + envelope["stdout"].rstrip("\n"))
    if envelope.get("stderr"):
        lines.append("--- stderr:\n" + envelope["stderr"].rstrip("\n"))
    error = envelope.get("error")
    if error:
        trace = (error.get("traceback") or "").rstrip("\n")
        lines.append("--- error:\n" + (trace or f"{error.get('type')}: {error.get('message')}"))
        if not trace.endswith(str(error.get("message", ""))) and trace:
            lines.append(f"{error.get('type')}: {error.get('message')}")
        java = error.get("java")
        if java and java.get("frames"):
            lines.append("--- java stack:\n" + "\n".join(f"  at {frame}" for frame in java["frames"]))
            if java.get("cause"):
                lines.append(f"  caused by {java['cause']}")
        for hint in error.get("hints") or ():
            lines.append(f"--- hint: {hint}")
        if error.get("details"):
            lines.append("--- details: " + compact(error["details"]))
    if envelope.get("changes"):
        parts = []
        for change in envelope["changes"]:
            example = f" (e.g. {change['example']})" if change.get("example") else ""
            parts.append(f"{change['kind']} x{change['count']}{example}")
        lines.append("--- changes: " + "; ".join(parts))
    if envelope.get("open_transaction"):
        transaction = envelope["open_transaction"]
        lines.append(
            f"--- open transaction: {transaction.get('description')!r} (id {transaction.get('id')}). "
            f"{transaction.get('hint', '')}".rstrip()
        )
    if envelope.get("stray_threads"):
        lines.append("--- new threads still running: " + ", ".join(envelope["stray_threads"]))
    if envelope.get("busy_with"):
        lines.append("--- busy with: " + compact(envelope["busy_with"]))
    if envelope.get("hint"):
        lines.append(f"--- hint: {envelope['hint']}")
    extra = {key: value for key, value in envelope.items() if key not in _ENVELOPE_KEYS}
    if extra:
        lines.append(json.dumps(extra, ensure_ascii=False, indent=1))
    return "\n".join(lines)


def render_search(result: dict[str, Any]) -> str:
    lines: list[str] = []
    detail = result.get("detail")
    if detail:
        lines.append(f"=== {detail.get('name')} ({detail.get('kind')}) ===\n{detail.get('text', '').rstrip()}")
    hits = result.get("results") or []
    if hits:
        if detail:
            lines.append("\n--- related:")
        for hit in hits:
            signature = f"  {hit['signature']}" if hit.get("signature") and hit["signature"] != hit["name"] else ""
            lines.append(
                f"{hit.get('id', hit['name'])} [{hit['kind']}]{signature}\n    {hit.get('summary', '')}".rstrip()
            )
    for key in ("ghidra_api", "hint"):
        if result.get(key):
            lines.append(f"--- {result[key]}")
    error = result.get("error")
    if error:
        lines.append(f"--- error: {error.get('type')}: {error.get('message')}")
        lines.extend(f"--- hint: {hint}" for hint in error.get("hints") or ())
    return "\n".join(lines) if lines else "no results"


def render(tool_name: str, result: dict[str, Any]) -> str:
    if tool_name in ("execute", "job") and (tool_name == "execute" or "result" in result or "error" in result):
        return render_execution(result)
    if tool_name == "search":
        return render_search(result)
    if result.get("status") in ERROR_STATUSES or result.get("status") == "running":
        return render_execution(result)
    return json.dumps(result, ensure_ascii=False, indent=1)


def to_call_result(tool_name: str, result: dict[str, Any], validator: Draft202012Validator) -> CallToolResult:
    """Validate ``result`` against the tool's output schema and build the MCP result."""
    # Also cover stdout, errors, edit descriptions and job replies outside the result converter.
    result = utf8_safe(result)
    problem = next(iter(validator.iter_errors(result)), None)
    if problem is not None:
        logger.error("%s produced a result that violates its output schema: %s", tool_name, problem.message)
        result = {
            "status": "error",
            "error": {
                "type": "INTERNAL_ERROR",
                "message": f"the result of {tool_name} did not match its schema: {problem.message}",
            },
        }
    return CallToolResult(
        content=[TextContent(type="text", text=render(tool_name, result))],
        structured_content=result,
        is_error=result.get("status") in ERROR_STATUSES,
    )


__all__ = [
    "ERROR_STATUSES",
    "compact",
    "error_envelope",
    "render",
    "render_execution",
    "render_search",
    "render_value",
    "to_call_result",
]
