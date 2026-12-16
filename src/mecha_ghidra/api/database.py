"""``db``: the facade model-written code starts from.

Design rules:

* every reference argument takes a name, an int, ``"0x..."``, an Address or a
  model — and a list of them where that saves a loop;
* reads return models that serialize on their own; ``.raw`` reaches Ghidra;
* each write method is one short named transaction ("Mecha: ..."), so it is
  one undo step and, in the GUI, never shares a transaction with the user.
"""

from __future__ import annotations

import dataclasses
import inspect
import traceback
from collections import OrderedDict, UserDict, defaultdict
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import ExitStack
from itertools import chain
from typing import Any, Callable, TypeVar

from mecha_ghidra.api.decompiler import Decompiler
from mecha_ghidra.api.functions import Function, Functions, compile_pattern
from mecha_ghidra.api.memory import find_bytes, parse_pattern, read_bytes
from mecha_ghidra.api.models import Data, DataType, Instruction, ProgramInfo, Segment, String, Symbol, Variable, Xref
from mecha_ghidra.api.refs import (
    Address,
    Ref,
    Refs,
    address_to_int,
    as_list,
    check_write_address,
    checked_raw,
    explicit_address,
    is_java,
    named_symbol,
    to_address,
    to_function,
)
from mecha_ghidra.api.strings import StringTable, strings_referenced_by
from mecha_ghidra.api.types import Types, data_model
from mecha_ghidra.api.xrefs import references_from, references_to
from mecha_ghidra.errors import NOT_CONFIGURED, MechaError
from mecha_ghidra.runtime.serialize import CHECK_INTERVAL, close_result

T = TypeVar("T")

DEFAULT_DISASSEMBLE_COUNT = 32
MAX_CALLGRAPH_NODES = 2_000
_COMMENT_KINDS = {"eol": "EOL", "pre": "PRE", "post": "POST", "plate": "PLATE", "repeatable": "REPEATABLE"}
# Only these exact model types have known, synchronous wire conversions.
# Subclasses may override to_wire() with arbitrary deferred work.
_WRITE_MODELS = (Data, DataType, Function, Instruction, ProgramInfo, Segment, String, Symbol, Variable, Xref)
_SEQUENCES = (list, tuple, set, frozenset)


def _comment_type(kind: str) -> Any:
    from ghidra.program.model.listing import CommentType

    key = kind.strip().lower()
    if key not in _COMMENT_KINDS:
        raise MechaError(
            "BAD_COMMENT_KIND",
            f"unknown comment kind {kind!r}",
            hint="Kinds: eol, pre, post, plate, repeatable. Function header comments: db.function(ref).set_comment(text).",
        )
    return getattr(CommentType, _COMMENT_KINDS[key])


def _custom_traversal(value: Any) -> bool:
    """Only inspect containers whose traversal can be repeated after the transaction."""
    cls = type(value)
    if cls is dict or cls in _SEQUENCES:
        return False
    if isinstance(value, Mapping):
        # Mapping.items() can delegate to arbitrary __iter__ and __getitem__
        # methods. Even a dict subclass can shadow items on the instance.
        if cls is UserDict:
            return type(value.data) is not dict or "items" in vars(value)
        if not isinstance(value, dict):
            return True
        base = next(t for t in (OrderedDict, defaultdict, dict) if isinstance(value, t))
        if inspect.getattr_static(value, "items", None) is not base.items:
            return True
    elif isinstance(value, _SEQUENCES):
        base = next(t for t in _SEQUENCES if isinstance(value, t))
    else:
        return False
    # The serializer also reads len() to label the result. Allow inherited built-in slots.
    return (
        cls.__iter__ is not base.__iter__
        or cls.__len__ is not base.__len__
        or cls.__getattribute__ is not base.__getattribute__
    )


def _write_fields(value: Any) -> Iterator[Any]:
    for field in dataclasses.fields(value):
        if field.name != "raw" and not field.name.startswith("_"):
            yield getattr(value, field.name)


def _deferred_results(result: Any, check_cancelled: Callable[[], None]) -> Iterator[Any]:
    """Find deferred work in the same containers the executor serializes, including mapping keys."""
    # Stream children instead of copying a whole list or mapping before the
    # next cancellation point. Count scalars and repeated references as well.
    pending = [iter((result,))]
    exhausted = object()
    seen: set[int] = set()
    steps = 0
    while pending:
        value = next(pending[-1], exhausted)
        if value is exhausted:
            pending.pop()
            continue
        steps += 1
        if steps % CHECK_INTERVAL == 0:
            check_cancelled()
        if value is None or isinstance(value, (str, int, float, bytes, bytearray, memoryview)) or id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, (Iterator, AsyncIterator)) or inspect.isawaitable(value):
            yield value
            continue
        if _custom_traversal(value):
            yield value
            continue
        # Invoking a custom converter now to inspect its return would run it
        # twice. Ask the caller to convert explicitly inside the transaction.
        if (
            type(value) not in _WRITE_MODELS
            and not isinstance(value, type)
            and callable(getattr(value, "to_wire", None))
        ):
            yield value
        if isinstance(value, Mapping):
            pending.append(chain.from_iterable(value.items()))
        elif isinstance(value, _SEQUENCES):
            pending.append(iter(value))
        elif dataclasses.is_dataclass(value) and not isinstance(value, type):
            pending.append(_write_fields(value))


def _validate_write_result(result: T, check_cancelled: Callable[[], None]) -> T:
    # Close all discovered generators before rollback, even if scanning is
    # cancelled or another generator fails during cleanup. A later implicit
    # finalizer for an unvisited generator has no permission to start edits.
    with ExitStack() as cleanup:
        deferred = False
        for value in _deferred_results(result, check_cancelled):
            deferred = True
            cleanup.callback(close_result, value)
        if deferred:
            raise MechaError(
                "BAD_ARGUMENT",
                "db.write requires a synchronous callback that finishes its work before returning",
                hint="Collect iterators and custom containers into a plain list or dict and call custom to_wire() methods inside the callback.",
            )
    return result


def _rename_target(program: Any, text: str) -> Any:
    """Keep secondary labels intact instead of resolving them to their primary symbol's address."""
    address = explicit_address(program, text)
    if address is not None:
        return address
    symbol = named_symbol(program, text)
    return symbol if symbol is not None else text


class Database:
    """The open program."""

    functions: Functions
    types: Types

    def __init__(self, context: Any):
        self._context = context
        self._decompiler = Decompiler(context)
        self._string_table = StringTable(context)
        self.functions = Functions(self)
        self.types = Types(self)

    # ------------------------------------------------------------------ plumbing

    def _monitor(self) -> Any:
        monitor = self._context.monitor
        if monitor is None:
            from ghidra.util.task import TaskMonitor

            return TaskMonitor.DUMMY
        return monitor

    def _functions_sorted(self, raws: Any) -> list[Function]:
        functions = [Function(self, raw) for raw in raws]
        functions.sort(key=lambda function: (function.is_external, str(function.raw.getEntryPoint())))
        return functions

    def _strings_referenced_by(self, function: Any) -> list[String]:
        return strings_referenced_by(self, function)

    def _instruction(self, raw: Any) -> Instruction:
        address = address_to_int(raw.getAddress())
        return Instruction(
            address=address,
            mnemonic=str(raw.getMnemonicString()),
            text=str(raw),
            bytes=memoryview(raw.getBytes()).tobytes().hex(),
            raw=raw,
        )

    def _instructions_in(self, address_set: Any, count: int | None = None) -> list[Instruction]:
        instructions: list[Instruction] = []
        for raw in self._context.program.getListing().getInstructions(address_set, True):
            self._context.check_cancelled()
            instructions.append(self._instruction(raw))
            if count is not None and len(instructions) >= count:
                break
        return instructions

    def _high_function(self, function: Any) -> Any:
        results = self._decompiler.results(function, 30)
        high = results.getHighFunction() if results.decompileCompleted() else None
        if high is None:
            raise MechaError(
                "DECOMPILE_FAILED",
                f"{function.getName()}: {str(results.getErrorMessage()).strip() or 'no decompiler output'}",
            )
        return high

    def dispose(self) -> None:
        self._string_table.clear()
        self._decompiler.dispose()

    def __repr__(self) -> str:
        try:
            return f"<db {self._context.program.getName()}: {len(self.functions)} functions>"
        except Exception:
            return "<db>"

    # ------------------------------------------------------------------ facts

    @property
    def info(self) -> ProgramInfo:
        """Name, format, language, address range, hashes and analysis state."""
        program = self._context.program
        options = program.getOptions("Program Information")
        domain_file = program.getDomainFile()
        return ProgramInfo(
            name=str(program.getName()),
            path=str(domain_file.getPathname()) if domain_file is not None else str(program.getName()),
            format=str(program.getExecutableFormat()),
            language=str(program.getLanguageID()),
            compiler=str(program.getCompilerSpec().getCompilerSpecID()),
            image_base=address_to_int(program.getImageBase()),
            min_address=address_to_int(program.getMinAddress()),
            max_address=address_to_int(program.getMaxAddress()),
            sha256=None if program.getExecutableSHA256() is None else str(program.getExecutableSHA256()),
            analyzed=bool(options.contains("Analyzed") and options.getBoolean("Analyzed", False)),
            function_count=len(self.functions),
        )

    @property
    def segments(self) -> list[Segment]:
        """Memory blocks with their permissions."""
        segments = []
        for block in self._context.program.getMemory().getBlocks():
            perms = (
                ("r" if block.isRead() else "-")
                + ("w" if block.isWrite() else "-")
                + ("x" if block.isExecute() else "-")
            )
            start, end = address_to_int(block.getStart()), address_to_int(block.getEnd())
            segments.append(
                Segment(
                    name=str(block.getName()),
                    start=start,
                    end=end,
                    size=int(block.getSize()),
                    perms=perms,
                    initialized=bool(block.isInitialized()),
                    raw=block,
                )
            )
        return segments

    @property
    def entry_points(self) -> list[Function]:
        """Functions at the program's entry points and exported addresses."""
        program = self._context.program
        manager = program.getFunctionManager()
        found: list[Function] = []
        for address in program.getSymbolTable().getExternalEntryPointIterator():
            raw = manager.getFunctionAt(address)
            if raw is not None:
                found.append(Function(self, raw))
        return found

    # ------------------------------------------------------------------ functions and code

    def function(self, ref: Ref) -> Function:
        """The function named by, at or containing ``ref``; raises if there is none."""
        return Function(self, to_function(self._context.program, ref))

    def decompile(self, refs: Refs, *, timeout: float = 30) -> str | dict[str, str]:
        """Decompiled C: a str for one ref, ``{name: code}`` for a list (failures become a note in place)."""
        items, single = as_list(refs)
        program = self._context.program
        if single:
            return self._decompiler.c_code(to_function(program, items[0]), timeout)
        decompiled: dict[str, str] = {}
        suffixes: dict[str, int] = {}
        for item in items:
            self._context.check_cancelled()
            raw = None
            try:
                raw = to_function(program, item)
                code = self._decompiler.c_code(raw, timeout)
            except MechaError as exc:
                code = f"/* {exc.code}: {exc.message} */"
            if raw is not None:
                name = str(raw.getName())
                if name in decompiled:
                    name = f"{name}@{raw.getEntryPoint()}"
            else:
                try:
                    name = str(getattr(item, "name", item))
                except Exception:  # A stale model or huge integer can fail even when formatted as a key.
                    name = type(item).__name__
            key = name
            if key in decompiled:
                suffix = suffixes.get(name, 2)
                while f"{name}#{suffix}" in decompiled:
                    suffix += 1
                key = f"{name}#{suffix}"
                suffixes[name] = suffix + 1
            decompiled[key] = code
        return decompiled

    def disassemble(self, ref: Ref, count: int | None = None) -> list[Instruction]:
        """Without count, a whole function at its entry or 32 instructions elsewhere. Nonpositive counts return []."""
        if count is not None and count <= 0:
            return []
        program = self._context.program
        raw = checked_raw(program, ref)
        function = raw if is_java(raw, "ghidra.program.model.listing.Function") else None
        if function is None:
            address = to_address(program, ref)
            if count is None or (isinstance(ref, str) and explicit_address(program, ref.strip()) is None):
                function = program.getFunctionManager().getFunctionAt(address)
            if function is None:
                from ghidra.program.model.address import AddressSet

                tail = AddressSet(address, address.getAddressSpace().getMaxAddress())
                return self._instructions_in(tail, DEFAULT_DISASSEMBLE_COUNT if count is None else count)
        return self._instructions_in(function.getBody(), count)

    def callgraph(self, root: Ref, *, depth: int = 2, direction: str = "callees") -> dict[str, list[str]]:
        """``{function: [neighbours]}`` out to ``depth`` levels ('callees' or 'callers'). Duplicate names use name@address."""
        from collections import Counter

        if direction not in ("callees", "callers"):
            raise MechaError("BAD_DIRECTION", f"direction must be 'callees' or 'callers', got {direction!r}")
        monitor = self._monitor()
        # Collect edges by entry point first. Even a leaf discovered at the last level
        # may share a name with an earlier node, so label both ends after traversal.
        graph: dict[str, list[str]] = {}
        frontier = [to_function(self._context.program, root)]
        names = {str(frontier[0].getEntryPoint()): str(frontier[0].getName())}
        for _level in range(max(0, depth)):
            if not frontier:
                break
            following = []
            for raw in frontier:
                self._context.check_cancelled()
                neighbours = (
                    raw.getCalledFunctions(monitor) if direction == "callees" else raw.getCallingFunctions(monitor)
                )
                # Keep the expansion order deterministic when the node limit is reached.
                targets = []
                for item in sorted(neighbours, key=lambda fn: (str(fn.getName()), str(fn.getEntryPoint()))):
                    key = str(item.getEntryPoint())
                    targets.append(key)
                    if key not in names:
                        names[key] = str(item.getName())
                        if len(names) <= MAX_CALLGRAPH_NODES:
                            following.append(item)
                graph[str(raw.getEntryPoint())] = targets
            frontier = following

        counts = Counter(names.values())
        used = set(names.values())
        for key, name in names.items():
            if counts[name] > 1:
                label = f"{name}@{key}"
                while label in used:  # a literal symbol may already have this spelling
                    label += "@"
                used.add(label)
                names[key] = label
        return {names[key]: sorted(names[target] for target in targets) for key, targets in graph.items()}

    # ------------------------------------------------------------------ strings, references, symbols

    def strings(
        self, pattern: str | None = None, *, min_length: int = 4, xrefs: bool = False, limit: int | None = None
    ) -> list[String]:
        """Defined strings matching ``pattern`` (case-insensitive substring or regex); ``xrefs=True`` adds who uses each."""
        found = self._string_table.find(pattern, min_length, limit)
        if not xrefs:
            return found
        with_xrefs = []
        for string in found:
            self._context.check_cancelled()
            with_xrefs.append(dataclasses.replace(string, xrefs=references_to(self, string)))
        return with_xrefs

    def xrefs_to(self, refs: Refs) -> list[Xref]:
        """Call sites of a function or import, or users of data. Each distinct target or data range is scanned once."""
        items, _single = as_list(refs)
        found: list[Xref] = []
        seen = None
        if len(items) > 1:
            from ghidra.program.model.address import AddressSet

            seen = AddressSet()
        for item in items:
            found.extend(references_to(self, item, seen=seen))
        return found

    def xrefs_from(self, refs: Refs) -> list[Xref]:
        """Calls and data uses from a function or address. ``function`` names the source function and ``target`` the destination symbol."""
        items, _single = as_list(refs)
        found: list[Xref] = []
        for item in items:
            found.extend(references_from(self, item))
        return found

    def _symbol(self, raw: Any) -> Symbol:
        parent = raw.getParentNamespace()
        external = bool(raw.isExternal())
        namespace = None if parent is None or parent.isGlobal() else str(parent.getName(True))
        return Symbol(
            name=str(raw.getName()),
            address=address_to_int(raw.getAddress()),
            kind=str(raw.getSymbolType()),
            namespace=None if external else namespace,
            library=namespace if external else None,
            raw=raw,
        )

    def symbols(self, pattern: str | None = None, *, limit: int | None = None) -> list[Symbol]:
        """Named symbols (functions, labels, imports) matching ``pattern``; auto-generated labels are skipped."""
        if limit is not None and limit <= 0:
            return []
        table = self._context.program.getSymbolTable()
        regex = compile_pattern(pattern) if pattern else None
        found: list[Symbol] = []
        for raw in table.getAllSymbols(False):
            self._context.check_cancelled()
            if regex is not None and not regex.search(str(raw.getName())):
                continue
            found.append(self._symbol(raw))
            if limit is not None and len(found) >= limit:
                break
        return found

    def imports(self, pattern: str | None = None) -> list[Symbol]:
        """Imported functions and data, with the library each comes from."""
        regex = compile_pattern(pattern) if pattern else None
        found = []
        for raw in self._context.program.getSymbolTable().getExternalSymbols():
            if regex is None or regex.search(str(raw.getName())):
                found.append(self._symbol(raw))
        found.sort(key=lambda symbol: (symbol.library or "", symbol.name))
        return found

    def exports(self, pattern: str | None = None) -> list[Symbol]:
        """Exported symbols and entry points."""
        table = self._context.program.getSymbolTable()
        regex = compile_pattern(pattern) if pattern else None
        found = []
        for address in table.getExternalEntryPointIterator():
            raw = table.getPrimarySymbol(address)
            if raw is not None and (regex is None or regex.search(str(raw.getName()))):
                found.append(self._symbol(raw))
        return found

    # ------------------------------------------------------------------ memory and data

    def data_at(self, ref: Ref) -> Data | None:
        """The defined data item containing ``ref``, or None."""
        program = self._context.program
        raw = program.getListing().getDefinedDataContaining(to_address(program, ref))
        return None if raw is None else data_model(raw)

    def bytes(self, ref: Ref, size: int) -> bytes:
        """Up to ``size`` bytes of memory starting at ``ref``. A partial read returns the available prefix."""
        return read_bytes(self._context.program, ref, size)

    def read_int(self, ref: Ref, size: int = 4, *, signed: bool = False) -> int:
        """An integer in the program's byte order. A short read raises MEMORY_UNREADABLE."""
        order = "big" if self._context.program.getLanguage().isBigEndian() else "little"
        data = self.bytes(ref, size)
        if len(data) != size:
            raise MechaError(
                "MEMORY_UNREADABLE",
                f"expected {size} bytes for an integer, read only {len(data)}",
                hint="Check the initialized range in db.segments or read the available bytes with db.bytes().",
            )
        return int.from_bytes(data, order, signed=signed)

    def read_cstring(self, ref: Ref, max_length: int = 1024) -> str:
        """A NUL-terminated string at ``ref`` (UTF-8, undecodable bytes replaced)."""
        raw = self.bytes(ref, max(0, max_length))
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")

    def search_bytes(self, pattern: str | bytes, *, limit: int = 100) -> list[int | str]:
        """Addresses where a byte pattern occurs; ``??`` matches any byte: ``'48 8b ?? 05'``."""
        values, mask = parse_pattern(pattern)
        return find_bytes(self._context, values, mask, limit, self._monitor())

    def search_text(self, text: str, *, limit: int = 100) -> list[int | str]:
        """Find raw UTF-8 text and UTF-16 text in the program's byte order, including strings Ghidra did not define."""
        hits: set[int | str] = set()
        utf16 = "utf-16-be" if self._context.program.getLanguage().isBigEndian() else "utf-16-le"
        for encoded in dict.fromkeys((text.encode("utf-8"), text.encode(utf16))):
            hits.update(find_bytes(self._context, encoded, None, limit, self._monitor()))
        return sorted(hits, key=lambda address: (isinstance(address, str), address))[:limit]

    def comments(self, ref: Ref) -> dict[str, str]:
        """Comments at ``ref`` by kind (eol, pre, post, plate, repeatable, and function at an entry)."""
        from ghidra.program.model.listing import CommentType

        program = self._context.program
        address = to_address(program, ref)
        listing = program.getListing()
        found: dict[str, str] = {}
        for kind, constant in _COMMENT_KINDS.items():
            text = listing.getComment(getattr(CommentType, constant), address)
            if text:
                found[kind] = str(text)
        function = program.getFunctionManager().getFunctionAt(address)
        if function is not None and function.getComment():
            found["function"] = str(function.getComment())
        return found

    def address(self, ref: Ref) -> Address:
        """A Ghidra ``Address`` for ``ref``, for raw API calls that need one."""
        return to_address(self._context.program, ref)

    # ------------------------------------------------------------------ writes

    def rename(self, ref: Ref, name: str) -> None:
        """Rename an explicit symbol or named label, or the function or primary label at an address. Create a label if absent."""
        from ghidra.program.model.symbol import SourceType

        program = self._context.program
        if isinstance(ref, str):
            ref = _rename_target(program, ref.strip())
        raw = checked_raw(program, ref)
        if is_java(raw, "ghidra.program.model.symbol.Symbol"):
            self._context.write(
                f"rename {raw.getName()} to {name}",
                lambda: checked_raw(program, ref).setName(name, SourceType.USER_DEFINED),
                kind="rename",
            )
            return
        address = to_address(program, ref)
        function = program.getFunctionManager().getFunctionAt(address)

        def apply() -> None:
            # The original reference and the function at its address can
            # disappear independently while we wait for the transaction.
            check_write_address(program, ref, address)
            if function is not None:
                check_write_address(program, function, address)
                function.setName(name, SourceType.USER_DEFINED)
                return
            table = program.getSymbolTable()
            symbol = table.getPrimarySymbol(address)
            if symbol is not None and not symbol.isDynamic():
                symbol.setName(name, SourceType.USER_DEFINED)
            else:
                table.createLabel(address, name, SourceType.USER_DEFINED)

        target = function.getName() if function is not None else address
        self._context.write(f"rename {target} to {name}", apply, kind="rename")

    def set_comment(self, ref: Ref, text: str | None, kind: str = "eol") -> None:
        """Set (or with None clear) a comment at ``ref``; kind is eol, pre, post, plate or repeatable."""
        program = self._context.program
        address = to_address(program, ref)
        comment_type = _comment_type(kind)

        def apply() -> None:
            check_write_address(program, ref, address)
            program.getListing().setComment(address, comment_type, text)

        self._context.write(f"{kind} comment at {address}", apply, kind="comment")

    def patch_bytes(self, ref: Ref, data: bytes) -> None:
        """Overwrite memory at ``ref`` with ``data`` (the program database only, never the file on disk)."""
        program = self._context.program
        address = to_address(program, ref)
        payload = bytes(data)

        def apply() -> None:
            check_write_address(program, ref, address)
            program.getMemory().setBytes(address, payload)

        self._context.write(f"patch {len(payload)} bytes at {address}", apply, kind="patch")

    def write(self, description: str, fn: Callable[[], T]) -> T:
        """Run a synchronous, eager callback in one program's transaction. An exception rolls back its edits."""
        if not callable(fn):
            raise MechaError(
                "BAD_ARGUMENT",
                "db.write needs a function to call, not its result",
                hint="Pass a function or lambda: db.write('rename helpers', lambda: [f.rename(n) for f, n in pairs]).",
            )
        if not isinstance(description, str) or not description.strip():
            raise MechaError("BAD_ARGUMENT", "db.write needs a short description as its first argument")

        def apply() -> T:
            try:
                return _validate_write_result(fn(), self._context.check_cancelled)
            except BaseException as exc:
                # Drop the failed callback's locals before rollback. Implicit
                # finalizers have no permission to start edits.
                traceback.clear_frames(exc.__traceback__)
                raise

        return self._context.write(description.strip(), apply, kind="write")

    def undo(self, steps: int = 1) -> list[str]:
        """Undo the last ``steps`` changes made through this server; returns their names."""
        return self._context.undo(steps)

    def rollback_open_transaction(self) -> list[str]:
        """Discard a transaction left open by an earlier raw ``program.startTransaction``; returns what was open."""
        return self._context.rollback_open_transaction()

    def save(self) -> None:
        """Save the program to the project (in the GUI this also saves the user's unsaved changes)."""
        self._context.save()

    def analyze(self, *, force: bool = False) -> None:
        """Run Ghidra's auto-analysis if the program is not analysed yet (``force`` reruns it)."""
        self._context.analyze(force=force)

    # ------------------------------------------------------------------ optional parts

    @property
    def gui(self) -> Any:
        """The user's Ghidra window: what they are looking at, and navigation (GUI backend only)."""
        gui = getattr(self._context, "gui", None)
        if gui is None:
            raise MechaError(
                NOT_CONFIGURED,
                "db.gui exists only in the GUI backend; this server runs headless",
                hint="The user starts it with: mecha_ghidra --backend gui --project-location <project.gpr>.",
            )
        return gui

    @property
    def shared(self) -> Any:
        """Version control of this program in a shared (Ghidra Server) project."""
        shared = getattr(self._context, "shared", None)
        if shared is None:
            raise MechaError(
                NOT_CONFIGURED,
                "no Ghidra Server connection is configured for this server",
                hint="The user enables it with --ghidra-server-user and --ghidra-server-password-env on a shared project. Tell them; do not try to connect yourself.",
            )
        return shared

    @property
    def bsim(self) -> Any:
        """BSim similarity search against the configured database."""
        bsim = getattr(self._context, "bsim", None)
        if bsim is None:
            raise MechaError(
                NOT_CONFIGURED,
                "no BSim database is configured for this server",
                hint="The user enables it with --bsim-url (and --bsim-password-env). Tell them; do not try to connect yourself.",
            )
        return bsim


__all__ = ["Database"]
