"""Turn any result into JSON-ready data, and cut it to a size budget without breaking its shape.

Two promises to the model:

* a result never fails because of its type (the IDA arm of the experiment lost
  calls to "result is not JSON"): unknown objects become tagged strings;
* a result that is too large is cut along its structure (whole list items,
  whole dict entries, the head of a string) and the cut is described, while
  the full value stays available as ``_`` for the next call.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import math
import sys
from collections.abc import Iterator, Mapping
from typing import Any

from mecha_ghidra.errors import ExecutionInterrupted

MAX_DEPTH = 12
MAX_ITERATED_ITEMS = 200_000
MAX_REPR_CHARS = 500
TRUNCATION_HINT = "The full value is kept in `_`; slice or filter it in the next execute call."

_JSON_SEPARATORS = (",", ":")


# --------------------------------------------------------------------------- Java side


class _Java:
    """Ghidra and Java classes used for dispatch, loaded on first use after the JVM is up."""

    ready = False

    @classmethod
    def load(cls) -> bool:
        if cls.ready:
            return True
        jpype = sys.modules.get("jpype")
        if jpype is None or not jpype.isJVMStarted():
            return False
        from ghidra.app.decompiler import DecompileResults
        from ghidra.framework.model import DomainFile
        from ghidra.program.model.address import Address, AddressRange, AddressSetView
        from ghidra.program.model.data import DataType
        from ghidra.program.model.listing import Data, Function, Instruction, Program
        from ghidra.program.model.symbol import Namespace, Reference, Symbol
        from java.lang import CharSequence, Enum, Iterable
        from java.util import Iterator as JIterator
        from java.util import Map

        cls.jpype = jpype
        cls.Address, cls.AddressRange, cls.AddressSetView = Address, AddressRange, AddressSetView
        cls.Function, cls.Instruction, cls.Data, cls.Program = Function, Instruction, Data, Program
        cls.Symbol, cls.Reference, cls.Namespace, cls.DataType = Symbol, Reference, Namespace, DataType
        cls.DecompileResults, cls.DomainFile = DecompileResults, DomainFile
        cls.CharSequence, cls.Enum, cls.Iterable, cls.JIterator, cls.Map = CharSequence, Enum, Iterable, JIterator, Map
        cls.ready = True
        return True


def format_address(address: Any) -> str | None:
    """``0x401000`` for ordinary memory; Ghidra's own text for stack, external and overlay spaces."""
    if address is None:
        return None
    try:
        space = address.getAddressSpace()
        if address.isMemoryAddress() and not space.isOverlaySpace() and "Segmented" not in type(space).__name__:
            bits = int(space.getSize())
            return hex(int(address.getOffset()) & ((1 << bits) - 1))
    except Exception:
        pass
    return str(address)


def function_summary(function: Any) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "name": str(function.getName()),
        "address": format_address(function.getEntryPoint()),
        "size": int(function.getBody().getNumAddresses()),
        "signature": str(function.getPrototypeString(False, False)),
    }
    if function.isThunk():
        summary["is_thunk"] = True
    if function.isExternal():
        summary["is_external"] = True
    return summary


def _java_to_jsonable(value: Any, depth: int, seen: set[int]) -> Any:
    j = _Java
    if isinstance(value, j.Address):
        return format_address(value)
    if isinstance(value, j.Function):
        return function_summary(value)
    if isinstance(value, j.Instruction):
        return f"{format_address(value.getAddress())}: {value}"
    if isinstance(value, j.Data):
        return {
            "address": format_address(value.getAddress()),
            "type": str(value.getDataType().getName()),
            "value": str(value.getDefaultValueRepresentation()),
            "size": int(value.getLength()),
        }
    if isinstance(value, j.Symbol):
        wire = {
            "name": str(value.getName()),
            "address": format_address(value.getAddress()),
            "type": str(value.getSymbolType()),
        }
        parent = value.getParentNamespace()
        if parent is not None and not parent.isGlobal():
            wire["namespace"] = str(parent.getName(True))
        return wire
    if isinstance(value, j.Reference):
        return {
            "from": format_address(value.getFromAddress()),
            "to": format_address(value.getToAddress()),
            "type": str(value.getReferenceType()),
        }
    if isinstance(value, j.DataType):
        return {"name": str(value.getName()), "path": str(value.getPathName()), "size": int(value.getLength())}
    if isinstance(value, j.AddressRange):
        return [format_address(value.getMinAddress()), format_address(value.getMaxAddress())]
    if isinstance(value, j.AddressSetView):
        ranges = []
        for index, address_range in enumerate(value.getAddressRanges()):
            if index >= 1000:
                ranges.append(f"... {int(value.getNumAddressRanges()) - index} more ranges")
                break
            ranges.append(
                [format_address(address_range.getMinAddress()), format_address(address_range.getMaxAddress())]
            )
        return ranges
    if isinstance(value, j.DecompileResults):
        if value.decompileCompleted():
            return str(value.getDecompiledFunction().getC())
        return f"<decompile failed: {str(value.getErrorMessage()).strip()}>"
    if isinstance(value, j.Program):
        return f"<Program {value.getName()}>"
    if isinstance(value, j.DomainFile):
        return str(value.getPathname())
    if isinstance(value, j.Namespace):
        return str(value.getName(True))
    if isinstance(value, j.Enum):
        return str(value.name())
    if isinstance(value, j.CharSequence):
        return str(value)
    if isinstance(value, j.jpype.JArray):
        component = str(type(value).__name__)
        if component.startswith("byte") or "JByte" in component:
            return bytes(value).hex()
        return [_convert(item, depth + 1, seen) for item in value]
    if isinstance(value, j.Map):
        return {_key(entry.getKey()): _convert(entry.getValue(), depth + 1, seen) for entry in value.entrySet()}
    if isinstance(value, (j.Iterable, j.JIterator)):
        return _drain(iter(value), depth, seen)
    return _tagged(value, str(type(value).__name__))


# --------------------------------------------------------------------------- Python side


def _tagged(value: Any, type_name: str) -> str:
    try:
        text = str(value)
    except Exception as exc:
        text = f"<str() failed: {exc}>"
    if len(text) > MAX_REPR_CHARS:
        text = text[:MAX_REPR_CHARS] + "..."
    return f"<{type_name}> {text}"


def _key(key: Any) -> str:
    if isinstance(key, str):
        return key
    if isinstance(key, bool) or key is None:
        return json.dumps(key)
    if isinstance(key, int):
        return str(int(key))
    converted = _convert(key, MAX_DEPTH - 1, set())
    return converted if isinstance(converted, str) else json.dumps(converted, ensure_ascii=False)


def _drain(iterator: Iterator[Any], depth: int, seen: set[int]) -> list[Any]:
    items: list[Any] = []
    for index, item in enumerate(iterator):
        if index >= MAX_ITERATED_ITEMS:
            items.append(f"... stopped after {MAX_ITERATED_ITEMS} items")
            break
        items.append(_convert(item, depth + 1, seen))
    return items


def _convert(value: Any, depth: int, seen: set[int]) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    type_name = type(value).__name__
    if type_name in ("JBoolean", "java.lang.Boolean"):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        number = float(value)
        return number if math.isfinite(number) else str(number)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if depth >= MAX_DEPTH:
        return _tagged(value, f"{type_name} (max depth)")
    is_container = isinstance(value, (Mapping, list, tuple, set, frozenset)) or dataclasses.is_dataclass(value)
    if is_container:
        if id(value) in seen:
            return f"<{type_name} (cycle)>"
        seen = seen | {id(value)}
    try:
        wire = getattr(value, "to_wire", None)
        if callable(wire) and not isinstance(value, type):
            return _convert(wire(), depth + 1, seen)
        if isinstance(value, enum.Enum):
            return value.name
        if isinstance(value, Mapping):
            return {_key(key): _convert(item, depth + 1, seen) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [_convert(item, depth + 1, seen) for item in value]
        if isinstance(value, (set, frozenset)):
            items = [_convert(item, depth + 1, seen) for item in value]
            try:
                return sorted(items)
            except TypeError:
                return items
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return {
                field.name: _convert(getattr(value, field.name), depth + 1, seen)
                for field in dataclasses.fields(value)
                if field.name != "raw" and not field.name.startswith("_")
            }
        if isinstance(value, range):
            return _drain(iter(value), depth, seen)
        if _Java.load() and isinstance(value, (_Java.jpype.JObject, _Java.jpype.JArray)):
            return _java_to_jsonable(value, depth, seen)
        if isinstance(value, Iterator):
            return _drain(value, depth, seen)
        if isinstance(value, BaseException):
            return f"<{type_name}> {value}"
    except ExecutionInterrupted:
        raise
    except Exception as exc:
        return f"<{type_name}: could not convert ({type(exc).__name__}: {exc})>"
    return _tagged(
        value, f"{type(value).__module__}.{type_name}" if type(value).__module__ != "builtins" else type_name
    )


def to_jsonable(value: Any) -> Any:
    """Convert ``value`` to JSON-ready data.  Never raises for an unknown type."""
    return _convert(value, 0, set())


def type_label(value: Any) -> str:
    """Short name of the original result type, reported next to the converted value."""
    if value is None:
        return "None"
    name = type(value).__name__
    if isinstance(value, (list, tuple, set, frozenset, dict)):
        return f"{name}[{len(value)}]"
    return name


# --------------------------------------------------------------------------- size budget


def json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=_JSON_SEPARATORS)


def _cut_string(text: str, max_chars: int) -> tuple[str, dict[str, Any]]:
    cut = max(0, max_chars)
    newline = text.rfind("\n", 0, cut)
    if newline >= cut * 4 // 5:
        cut = newline
    shown = text[:cut]
    return shown, {
        "kind": "string",
        "shown_chars": len(shown),
        "total_chars": len(text),
        "total_lines": text.count("\n") + 1,
    }


def _fit(value: Any, max_chars: int) -> tuple[Any, dict[str, Any] | None]:
    if len(json_text(value)) <= max_chars:
        return value, None
    if isinstance(value, str):
        # JSON escaping inflates text; cut on the raw length, which is what the model reads.
        return _cut_string(value, max(0, max_chars - 2))
    if isinstance(value, list):
        shown: list[Any] = []
        used = 2
        info: dict[str, Any] = {"kind": "list", "total_items": len(value)}
        for item in value:
            size = len(json_text(item)) + 1
            if used + size > max_chars:
                if not shown:
                    fitted, nested = _fit(item, max(0, max_chars - 2))
                    shown.append(fitted)
                    if nested:
                        info["first_item"] = nested
                break
            shown.append(item)
            used += size
        info["shown_items"] = len(shown)
        return shown, info
    if isinstance(value, dict):
        shown_dict: dict[str, Any] = {}
        omitted: list[str] = []
        nested_info: dict[str, Any] = {}
        used = 2
        for key, item in value.items():
            size = len(json_text(key)) + len(json_text(item)) + 2
            remaining = max_chars - used
            if size <= remaining:
                shown_dict[key] = item
                used += size
            elif not nested_info and remaining > max_chars // 4:
                fitted, nested = _fit(item, remaining - len(json_text(key)) - 2)
                shown_dict[key] = fitted
                used += len(json_text(key)) + len(json_text(fitted)) + 2
                if nested:
                    nested_info[key] = nested
            else:
                omitted.append(key)
        info = {"kind": "dict", "total_items": len(value), "shown_items": len(shown_dict)}
        if omitted:
            info["omitted_keys"] = omitted[:200]
            if len(omitted) > 200:
                info["omitted_keys_more"] = len(omitted) - 200
        if nested_info:
            info["cut_values"] = nested_info
        return shown_dict, info
    return value, None


def fit_to_budget(value: Any, max_chars: int) -> tuple[Any, dict[str, Any] | None]:
    """Cut JSON-ready ``value`` to about ``max_chars``; returns ``(shown, truncation or None)``."""
    shown, info = _fit(value, max_chars)
    if info is not None:
        info["total_chars"] = info.get("total_chars") or len(json_text(value))
        info["hint"] = TRUNCATION_HINT
    return shown, info


__all__ = [
    "TRUNCATION_HINT",
    "fit_to_budget",
    "format_address",
    "function_summary",
    "json_text",
    "to_jsonable",
    "type_label",
]
