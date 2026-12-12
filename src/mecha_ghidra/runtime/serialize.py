"""Turn any result into JSON-ready data, and cut it to a size budget without breaking its shape.

Two promises to the model:

* a result never fails because of its type (the IDA arm of the experiment lost
  calls to "result is not JSON"): unknown objects become tagged strings;
* a result that exceeds the display budget is cut along its structure (whole
  list items, whole dict entries, the head of a string) and the cut is described.
  Conversion has separate limits on each iterator and on the entire result.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import math
import re
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from functools import lru_cache, partial
from itertools import islice
from types import CoroutineType, FrameType, GeneratorType
from typing import Any

from mecha_ghidra.errors import ExecutionInterrupted, MechaError

MAX_DEPTH = 12
MAX_ITERATED_ITEMS = 200_000
MAX_RESULT_ITEMS = 1_000_000
MAX_RESULT_CHARS = 64 * 1024 * 1024
CHECK_INTERVAL = 1024
MAX_REPR_CHARS = 500
MAX_OMITTED_KEY_CHARS = 4_096
TRUNCATION_HINT = "The full value is kept in `_`; slice or filter it in the next execute call."

_JSON_SEPARATORS = (",", ":")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_closing_frames: ContextVar[frozenset[FrameType]] = ContextVar("mecha_closing_frames", default=frozenset())
_formatting_error = ContextVar("mecha_formatting_error", default=False)


@contextmanager
def formatting_error() -> Iterator[None]:
    """Diagnostic conversions can invoke snippet code after a transaction has rolled back."""
    token = _formatting_error.set(True)
    try:
        yield
    finally:
        _formatting_error.reset(token)


def is_formatting_error() -> bool:
    return _formatting_error.get()


def unmanaged_generator_exit() -> bool:
    """A garbage-collected generator may belong to a different, already finished job."""
    exc = sys.exc_info()[1]
    if exc is None:
        return False
    # A nested except block in a finalizer hides GeneratorExit from exc_info,
    # but the implicit exception context still includes it (even with 'from None').
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, GeneratorExit):
            tb = exc.__traceback__
            if tb is None or tb.tb_frame not in _closing_frames.get():
                return True
        exc = BaseException.__context__.__get__(exc)
    return False


def _close_generator(generator: GeneratorType | CoroutineType) -> None:
    # close() also closes a suspended `yield from` chain. Only those frames
    # may edit the program, even if their cleanup triggers a collection.
    frames = set()
    current = generator
    while type(current) is GeneratorType or type(current) is CoroutineType:
        frame = current.gi_frame if type(current) is GeneratorType else current.cr_frame
        if frame is None or frame in frames:
            break
        frames.add(frame)
        current = current.gi_yieldfrom if type(current) is GeneratorType else current.cr_await
    token = _closing_frames.set(frozenset(frames))
    try:
        generator.close()
    finally:
        _closing_frames.reset(token)


def close_result(value: Any) -> None:
    """Close generators behind known built-in adapters and propagate cleanup errors."""
    kind = type(value)
    if kind is GeneratorType or kind is CoroutineType:
        _close_generator(value)
        return
    if kind is not map and kind is not filter and kind is not zip and kind is not enumerate:
        return
    # The built-ins' pickle arguments expose their input iterators without
    # advancing them. Never invoke arbitrary user-defined reduction hooks.
    pending = [value]
    seen = set()
    with ExitStack() as cleanup:
        while pending:
            item = pending.pop()
            if id(item) in seen:
                continue
            seen.add(id(item))
            if type(item) is GeneratorType:
                cleanup.callback(_close_generator, item)
            elif type(item) is map or type(item) is filter:
                pending.extend(item.__reduce__()[1][1:])
            elif type(item) is zip:
                pending.extend(item.__reduce__()[1])
            elif type(item) is enumerate:
                pending.append(item.__reduce__()[1][0])


def utf8_text(text: str, *, stats: IterationStats | None = None) -> str:
    """Keep surrogateescaped binary data printable even on strict UTF-8 transports."""
    text = str.__str__(text)
    if text.isascii():
        return text
    # Check the expansion before joining large strings. The caller charges
    # every occurrence, including those served by its conversion cache.
    chunk = 65_536
    parts: list[str] = []
    kept = 0
    growth = 0
    for pos in range(0, len(text), chunk):
        if stats is not None and len(text) > chunk:
            stats.check()
        if _SURROGATE.search(text, pos, pos + chunk):
            source = text[pos : pos + chunk]
            escaped = source.encode("utf-8", "backslashreplace").decode("utf-8")
            if stats is not None:
                growth += len(escaped) - len(source)
                if stats.chars + growth > MAX_RESULT_CHARS:
                    stats.too_large()
            parts.extend((text[kept:pos], escaped))
            kept = pos + chunk
    if not parts:
        return text
    parts.append(text[kept:])
    return "".join(parts)


def utf8_safe(value: Any) -> Any:
    """Escape lone surrogates throughout a JSON value, including diagnostic fields and keys."""
    return _sanitize(value, lru_cache(maxsize=32)(utf8_text), reuse=False)


def _sanitize(value: Any, clean: Callable[[str], str], *, reuse: bool, stats: IterationStats | None = None) -> Any:
    if stats is not None:
        stats.poll()
    if isinstance(value, str):
        text = str.__str__(value)
        escaped = clean(text)
        if stats is not None and escaped is not text:
            stats.add_chars(len(escaped) - len(text))
        return escaped
    if isinstance(value, (list, tuple)):
        if reuse and isinstance(value, list):
            if stats is not None and id(value) in stats.range_ids:
                return value  # only integers and hexadecimal digits
            for index, item in enumerate(value):
                value[index] = _sanitize(item, clean, reuse=True, stats=stats)
            return value
        return [_sanitize(item, clean, reuse=reuse, stats=stats) for item in value]
    if isinstance(value, dict):
        result = value if reuse else {}
        for index, (key, item) in enumerate(value.items()):
            name = clean(str.__str__(key)) if isinstance(key, str) else key
            if name != key:
                # Preserve insertion order and literal escape sequences already used as keys.
                if result is value:
                    result = dict(islice(value.items(), index))
                while name in value or name in result:
                    name = "\\" + name
                if stats is not None:
                    stats.add_chars(len(name) - len(key))
            result[name] = _sanitize(item, clean, reuse=reuse, stats=stats)
        return result
    return value


@dataclasses.dataclass
class IterationStats:
    """Per-result limits and cancellation, shared across conversion and clipping."""

    limited: int = 0
    root_limited: bool = False
    root_range: bool = False
    consumed_iterator: bool = False
    check_cancelled: Callable[[], None] | None = None
    deadline: float | None = None
    items: int = 0
    chars: int = 0
    has_non_ascii: bool = dataclasses.field(default=False, init=False)
    steps: int = 0
    ranges: dict[int, tuple[range, list[Any]]] = dataclasses.field(default_factory=dict, repr=False)
    range_ids: set[int] = dataclasses.field(default_factory=set)
    hex_bytes: Callable[[bytes], str] = dataclasses.field(default_factory=lambda: lru_cache(maxsize=16)(bytes.hex))
    cleanup_errors: list[str] = dataclasses.field(default_factory=list, repr=False)

    def close_after_failure(self, value: Any) -> None:
        """Keep the original exception and report failures from closing the result separately."""
        try:
            close_result(value)
        except BaseException as exc:
            with formatting_error():
                try:
                    message = f"{type(exc).__name__}: {str(exc)[:MAX_REPR_CHARS]}"
                except BaseException:
                    message = "could not format exception"
                self.cleanup_errors.append(f"Result cleanup also failed: {message}")

    def check(self) -> None:
        if self.check_cancelled is not None:
            self.check_cancelled()
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise ExecutionInterrupted("timeout")

    def poll(self) -> None:
        self.steps += 1
        if self.steps % CHECK_INTERVAL == 0:
            self.check()

    def add_chars(self, size: int) -> None:
        self.chars += size
        if self.chars > MAX_RESULT_CHARS:
            self.too_large()

    def text(self, value: str) -> str:
        text = str.__str__(value)
        self.add_chars(len(text))
        if not text.isascii():
            self.has_non_ascii = True
        return text

    def too_large(self) -> None:
        self.check()
        limit = (
            f"{MAX_RESULT_ITEMS:,} values" if self.items > MAX_RESULT_ITEMS else f"{MAX_RESULT_CHARS:,} text characters"
        )
        raise MechaError(
            "RESULT_TOO_LARGE",
            f"result conversion exceeded {limit}",
            hint="Assign the data to a variable and return a smaller slice. The display limit applies after conversion.",
        )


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
    """Use the same space-aware representation for raw addresses and db models."""
    from mecha_ghidra.api.refs import address_to_int

    if address is None:
        return None
    try:
        value = address_to_int(address)
        return hex(value) if isinstance(value, int) else value
    except Exception:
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


def _java_summary(value: Any) -> Any:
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
    return None


def _java_to_jsonable(value: Any, depth: int, seen: set[int], stats: IterationStats) -> Any:
    j = _Java
    summary = _java_summary(value)
    if summary is not None:
        # Include the fields and text generated by Ghidra in the same limits.
        return _convert(summary, depth, seen, stats)
    if isinstance(value, j.jpype.JArray):
        component = str(type(value).__name__)
        if component.startswith("byte") or "JByte" in component:
            stats.add_chars(2 * len(value))
            return bytes(value).hex()
        return [_convert(item, depth + 1, seen, stats) for item in value]
    if isinstance(value, j.Map):
        entries = ((entry.getKey(), entry.getValue()) for entry in value.entrySet())
        return _mapping(entries, depth, seen, stats)
    if isinstance(value, (j.Iterable, j.JIterator)):
        if isinstance(value, j.JIterator):
            stats.consumed_iterator = True
        return _drain(iter(value), depth, seen, stats)
    return stats.text(_tagged(value, str(type(value).__name__)))


# --------------------------------------------------------------------------- Python side


def _tagged(value: Any, type_name: str) -> str:
    try:
        text = str(value)
    except Exception as exc:
        text = f"<str() failed: {exc}>"
    if len(text) > MAX_REPR_CHARS:
        text = text[:MAX_REPR_CHARS] + "..."
    return f"<{type_name}> {text}"


def _integer(value: int, stats: IterationStats | None = None) -> int | str:
    # 2048 bits fit in 617 digits, below even the smallest CPython decimal conversion limit.
    if value.bit_length() <= 2048:
        return value
    if stats is not None:
        stats.add_chars(2 + (value < 0) + (value.bit_length() + 3) // 4)
    return hex(value)


def _key(key: Any, depth: int, seen: set[int], stats: IterationStats) -> str:
    if isinstance(key, str):
        return stats.text(key)
    if isinstance(key, bool) or key is None:
        return stats.text(json.dumps(key))
    if isinstance(key, int):
        integer = _integer(int(key), stats)
        return integer if isinstance(integer, str) else stats.text(str(integer))
    # Compound keys need the same depth budget as their values so distinct
    # nested tuples don't collapse to the same depth marker.
    converted = _convert(key, depth, seen, stats)
    return converted if isinstance(converted, str) else stats.text(json.dumps(converted, ensure_ascii=False))


def _mapping(entries: Iterable[tuple[Any, Any]], depth: int, seen: set[int], stats: IterationStats) -> dict[str, Any]:
    result = {}
    for key, item in entries:
        name = _key(key, depth + 1, seen, stats)
        if name in result:
            raise MechaError(
                "RESULT_KEY_COLLISION",
                "distinct mapping keys produce the same JSON name",
                hint="Return a list of (key, value) pairs to preserve all entries.",
            )
        result[name] = _convert(item, depth + 1, seen, stats)
    return result


def _drain(iterator: Iterator[Any], depth: int, seen: set[int], stats: IterationStats) -> list[Any]:
    items: list[Any] = []
    try:
        for index, item in enumerate(iterator):
            if index >= MAX_ITERATED_ITEMS:
                stats.limited += 1
                if depth == 0:
                    stats.root_limited = True
                break
            items.append(_convert(item, depth + 1, seen, stats))
        else:
            return items
    except BaseException:
        stats.close_after_failure(iterator)
        raise
    close_result(iterator)
    return items


def _convert(value: Any, depth: int, seen: set[int], stats: IterationStats) -> Any:
    stats.poll()
    stats.items += 1
    if stats.items > MAX_RESULT_ITEMS:
        stats.too_large()
    if isinstance(value, str):
        return stats.text(value)
    if value is None or isinstance(value, bool):
        return value
    type_name = type(value).__name__
    if type_name in ("JBoolean", "java.lang.Boolean"):
        return bool(value)
    if isinstance(value, int):
        return _integer(int(value), stats)
    if isinstance(value, float):
        number = float(value)
        return number if math.isfinite(number) else stats.text(str(number))
    if isinstance(value, (bytes, bytearray, memoryview)):
        if type(value) is bytes:
            stats.add_chars(2 * len(value))
            return stats.hex_bytes(value)
        view = memoryview(value)
        stats.add_chars(2 * view.nbytes)
        return view.hex()
    if depth >= MAX_DEPTH:
        # Even a clipped repr would first traverse the entire subtree.
        stats.check()
        return stats.text(f"<{type_name} (max depth)>")
    is_container = isinstance(value, (Mapping, list, tuple, set, frozenset)) or dataclasses.is_dataclass(value)
    if is_container:
        if id(value) in seen:
            return stats.text(f"<{type_name} (cycle)>")
        seen = seen | {id(value)}
    try:
        wire = getattr(value, "to_wire", None)
    except Exception:
        wire = None
    # Iteration and explicit conversions may execute user code. A failure there
    # must propagate through every enclosing container to the execution result.
    if callable(wire) and not isinstance(value, type):
        return _convert(wire(), depth + 1, seen, stats)
    if isinstance(value, enum.Enum):
        return _convert(value.name, depth + 1, seen, stats)
    if isinstance(value, Mapping):
        return _mapping(value.items(), depth, seen, stats)
    if isinstance(value, (list, tuple)):
        return [_convert(item, depth + 1, seen, stats) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_convert(item, depth + 1, seen, stats) for item in value]
        try:
            return sorted(items)
        except TypeError:
            return items
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            stats.text(field.name): _convert(getattr(value, field.name), depth + 1, seen, stats)
            for field in dataclasses.fields(value)
            if field.name != "raw" and not field.name.startswith("_")
        }
    if isinstance(value, range):
        if depth == 0:
            stats.root_range = True
        # Reuse repeated references, but keep distinct ranges independent in
        # the mutable snapshot used for results containing iterators.
        if (cached := stats.ranges.get(id(value))) is not None:
            if value[MAX_ITERATED_ITEMS:]:
                stats.limited += 1
            return cached[1]
        items = _drain(iter(value), depth, seen, stats)
        if len(stats.ranges) < 16:
            stats.ranges[id(value)] = (value, items)
            stats.range_ids.add(id(items))
        return items
    if _Java.load() and isinstance(value, (_Java.jpype.JObject, _Java.jpype.JArray)):
        return _java_to_jsonable(value, depth, seen, stats)
    if isinstance(value, Iterator):
        stats.consumed_iterator = True
        return _drain(value, depth, seen, stats)
    if isinstance(value, BaseException):
        return stats.text(f"<{type_name}> {value}")
    label = f"{type(value).__module__}.{type_name}" if type(value).__module__ != "builtins" else type_name
    return stats.text(_tagged(value, label))


def to_jsonable(value: Any, *, iterations: IterationStats | None = None) -> Any:
    """Convert ``value`` to JSON-ready data.  Never raises for an unknown type."""
    stats = iterations or IterationStats()
    stats.check()
    converted = _convert(value, 0, set(), stats)
    if not stats.has_non_ascii:
        return converted
    # _convert created fresh containers. Clean them in place, caching repeated
    # strings only for the duration of this conversion.
    clean = lru_cache(maxsize=32)(partial(utf8_text, stats=stats))
    return _sanitize(converted, clean, reuse=True, stats=stats)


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


def _quoted_size(text: str, *, stats: IterationStats) -> int:
    """Exact size under ensure_ascii=False, without allocating a huge escaped string."""
    chunk = 8192
    if len(text) <= chunk:
        return len(json.encoder.encode_basestring(text))
    size = 2
    for pos in range(0, len(text), chunk):
        stats.check()
        size += len(json.encoder.encode_basestring(text[pos : pos + chunk])) - 2
    return size


class _JsonSize:
    """Count compact JSON characters without constructing a full JSON document."""

    def __init__(self, budget: int, stats: IterationStats) -> None:
        self.stats = stats
        self.quoted = lru_cache(maxsize=64)(partial(_quoted_size, stats=stats))
        self.budget = budget
        self.large: dict[int, int] = {}

    def __call__(self, value: Any) -> int:
        self.stats.poll()
        if isinstance(value, str):
            return self.quoted(value)
        if value is None:
            return 4
        if not isinstance(value, (list, dict)):
            # Booleans and JSON-ready numbers have the same length as in Python.
            return len(str(value))
        if (known := self.large.get(id(value))) is not None:
            return known
        if isinstance(value, list):
            entries = sum(map(self, value))
        else:
            entries = sum(self.quoted(key) + 1 + self(item) for key, item in value.items())
        size = 2 + max(0, len(value) - 1) + entries
        # When clipping descends into a large subtree, reuse its size. Bound
        # this index even if every row in a large table exceeds the budget.
        if id(value) in self.stats.range_ids or (size > self.budget and len(self.large) < 32):
            self.large[id(value)] = size
        return size


def _cut_string(text: str, max_chars: int) -> tuple[str, dict[str, Any]]:
    # Account for escaped quotes, newlines and control characters in the JSON representation.
    cut = min(len(text), max(0, max_chars - 2))
    if len(json_text(text[:cut])) > max_chars:
        lo, hi = 0, cut
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if len(json_text(text[:mid])) <= max_chars:
                lo = mid
            else:
                hi = mid
        cut = lo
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


def _fit(value: Any, max_chars: int, measure: _JsonSize) -> tuple[Any, dict[str, Any] | None]:
    """Cut a value already known to exceed the available room."""
    if isinstance(value, str):
        return _cut_string(value, max_chars)
    if isinstance(value, int) and not isinstance(value, bool):
        return _cut_string(hex(value), max_chars)
    if isinstance(value, list):
        shown: list[Any] = []
        used = 2
        info: dict[str, Any] = {"kind": "list", "total_items": len(value)}
        for item in value:
            size = measure(item) + bool(shown)
            if used + size > max_chars:
                if not shown:
                    fitted, nested = _fit(item, max(0, max_chars - 2), measure)
                    if nested and measure(fitted) <= max_chars - 2:
                        shown.append(fitted)
                        info["first_item"] = nested
                break
            shown.append(item)
            used += size
        info["shown_items"] = len(shown)
        return shown, info
    if isinstance(value, dict):
        shown_dict: dict[str, Any] = {}
        omitted: list[str] = []
        key_budget = min(max_chars, MAX_OMITTED_KEY_CHARS) - 2  # reserve the surrounding brackets
        nested_info: dict[str, Any] = {}
        used = 2
        for key, item in value.items():
            measure.stats.poll()
            key_size = measure.quoted(key) + 1 + bool(shown_dict)
            room = max_chars - used - key_size
            if room >= 1 and (size := measure(item)) <= room:
                shown_dict[key] = item
                used += key_size + size
                continue
            if not nested_info and room > max_chars // 4 and key_size <= key_budget:
                fitted, nested = _fit(item, room, measure)
                if nested and (size := measure(fitted)) <= room:
                    shown_dict[key] = fitted
                    used += key_size + size
                    nested_info[key] = nested
                    key_budget -= key_size
                    continue
            if len(omitted) < 200 and key_size <= key_budget:
                omitted.append(key)
                key_budget -= key_size
        info = {"kind": "dict", "total_items": len(value), "shown_items": len(shown_dict)}
        if omitted:
            info["omitted_keys"] = omitted
        unnamed = len(value) - len(shown_dict) - len(omitted)
        if unnamed:
            info["omitted_keys_more"] = unnamed
        if nested_info:
            info["cut_values"] = nested_info
        return shown_dict, info
    return value, None


def fit_to_budget(
    value: Any, max_chars: int, *, iterations: IterationStats | None = None
) -> tuple[Any, dict[str, Any] | None]:
    """Cut JSON-ready ``value`` to about ``max_chars``; returns ``(shown, truncation or None)``."""
    stats = iterations or IterationStats()
    stats.check()
    measure = _JsonSize(max_chars, stats)
    if isinstance(value, int) and not isinstance(value, bool):
        value = _integer(value)
    total = measure(value)
    shown, info = _fit(value, max_chars, measure) if total > max_chars else (value, None)
    if info is not None:
        info.setdefault("total_chars", total)
        info["hint"] = TRUNCATION_HINT
    if iterations and iterations.limited:
        info = info or {"kind": "iteration"}
        info.update(iteration_limit=MAX_ITERATED_ITEMS, limited_iterators=iterations.limited, has_more=True)
        if iterations.root_limited:
            info.pop("total_items", None)
            info.pop("total_chars", None)
            info.update(kind="list", kept_items=len(value), shown_items=len(shown))
        info["hint"] = (
            "The original range is kept in `_`. Slice it to retrieve later items."
            if iterations.root_range
            else f"`_` retains only the first {MAX_ITERATED_ITEMS} items of each limited iterator. "
            "Recreate and slice the source to retrieve later items."
        )
    return shown, info


__all__ = [
    "IterationStats",
    "TRUNCATION_HINT",
    "close_result",
    "formatting_error",
    "is_formatting_error",
    "fit_to_budget",
    "format_address",
    "function_summary",
    "json_text",
    "to_jsonable",
    "type_label",
    "unmanaged_generator_exit",
    "utf8_safe",
    "utf8_text",
]
