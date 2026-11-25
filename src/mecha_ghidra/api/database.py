"""``db``: the facade model-written code starts from.

Design rules:

* every reference argument takes a name, an int, ``"0x..."``, an Address or a
  model — and a list of them where that saves a loop;
* reads return models that serialize on their own; ``.raw`` reaches Ghidra;
* each write method is one short named transaction ("Mecha: ..."), so it is
  one undo step and, in the GUI, never shares a transaction with the user.
"""

from __future__ import annotations

from typing import Any, Callable, TypeVar

from mecha_ghidra.api.decompiler import Decompiler
from mecha_ghidra.api.functions import Function, Functions, compile_pattern
from mecha_ghidra.api.memory import find_bytes, parse_pattern, read_bytes
from mecha_ghidra.api.models import Data, Instruction, ProgramInfo, Segment, String, Symbol, Xref
from mecha_ghidra.api.refs import Address, Ref, Refs, address_to_int, as_list, is_java, to_address, to_function
from mecha_ghidra.api.strings import StringTable, strings_referenced_by
from mecha_ghidra.api.types import Types, data_model
from mecha_ghidra.api.xrefs import references_from, references_to
from mecha_ghidra.errors import NOT_CONFIGURED, MechaError

T = TypeVar("T")

DEFAULT_DISASSEMBLE_COUNT = 32
MAX_CALLGRAPH_NODES = 2_000
_COMMENT_KINDS = {"eol": "EOL", "pre": "PRE", "post": "POST", "plate": "PLATE", "repeatable": "REPEATABLE"}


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
        for item in items:
            self._context.check_cancelled()
            try:
                raw = to_function(program, item)
                code = self._decompiler.c_code(raw, timeout)
            except MechaError as exc:
                decompiled[str(getattr(item, "name", item))] = f"/* {exc.code}: {exc.message} */"
                continue
            name = str(raw.getName())
            decompiled[name if name not in decompiled else f"{name}@{raw.getEntryPoint()}"] = code
        return decompiled

    def disassemble(self, ref: Ref, count: int | None = None) -> list[Instruction]:
        """A whole function when ``ref`` names one or is its entry; else ``count`` instructions from ``ref``."""
        program = self._context.program
        raw = getattr(ref, "raw", ref)
        function = raw if is_java(raw, "ghidra.program.model.listing.Function") else None
        if function is None and isinstance(ref, str) and ref.strip()[:2].lower() != "0x":
            try:
                function = to_function(program, ref, containing=False)
            except MechaError:
                function = None
        if function is None:
            address = to_address(program, ref)
            function = program.getFunctionManager().getFunctionAt(address) if count is None else None
            if function is None:
                from ghidra.program.model.address import AddressSet

                tail = AddressSet(address, program.getMaxAddress())
                return self._instructions_in(tail, count or DEFAULT_DISASSEMBLE_COUNT)
        return self._instructions_in(function.getBody(), count)

    def callgraph(self, root: Ref, *, depth: int = 2, direction: str = "callees") -> dict[str, list[str]]:
        """``{function: [neighbours]}`` out to ``depth`` levels; direction is 'callees' or 'callers'."""
        if direction not in ("callees", "callers"):
            raise MechaError("BAD_DIRECTION", f"direction must be 'callees' or 'callers', got {direction!r}")
        monitor = self._monitor()
        graph: dict[str, list[str]] = {}
        frontier = [to_function(self._context.program, root)]
        seen = {str(frontier[0].getEntryPoint())}
        for _level in range(max(0, depth)):
            following = []
            for raw in frontier:
                self._context.check_cancelled()
                neighbours = (
                    raw.getCalledFunctions(monitor) if direction == "callees" else raw.getCallingFunctions(monitor)
                )
                ordered = sorted(neighbours, key=lambda item: str(item.getName()))
                graph[str(raw.getName())] = [str(item.getName()) for item in ordered]
                for item in ordered:
                    key = str(item.getEntryPoint())
                    if key not in seen and len(seen) < MAX_CALLGRAPH_NODES:
                        seen.add(key)
                        following.append(item)
            frontier = following
        return graph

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
            with_xrefs.append(
                String(
                    address=string.address,
                    value=string.value,
                    length=string.length,
                    type=string.type,
                    xrefs=references_to(self, string),
                    raw=string.raw,
                )
            )
        return with_xrefs

    def xrefs_to(self, refs: Refs) -> list[Xref]:
        """References to one ref or to each of a list: call sites of a function or import, users of a string or data."""
        items, _single = as_list(refs)
        found: list[Xref] = []
        for item in items:
            found.extend(references_to(self, item))
        return found

    def xrefs_from(self, refs: Refs) -> list[Xref]:
        """References made by a function (its calls and data uses) or by one address; ``function`` names the target."""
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
        """``size`` bytes of memory starting at ``ref``."""
        return read_bytes(self._context.program, ref, size)

    def read_int(self, ref: Ref, size: int = 4, *, signed: bool = False) -> int:
        """An integer of ``size`` bytes at ``ref`` in the program's byte order."""
        order = "big" if self._context.program.getLanguage().isBigEndian() else "little"
        return int.from_bytes(self.bytes(ref, size), order, signed=signed)

    def read_cstring(self, ref: Ref, max_length: int = 1024) -> str:
        """A NUL-terminated string at ``ref`` (UTF-8, undecodable bytes replaced)."""
        program = self._context.program
        address = to_address(program, ref)
        block = program.getMemory().getBlock(address)
        available = max_length if block is None else min(max_length, int(block.getEnd().subtract(address)) + 1)
        raw = self.bytes(address, max(0, available))
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")

    def search_bytes(self, pattern: str | bytes, *, limit: int = 100) -> list[int]:
        """Addresses where a byte pattern occurs; ``??`` matches any byte: ``'48 8b ?? 05'``."""
        values, mask = parse_pattern(pattern)
        return find_bytes(self._context, values, mask, limit, self._monitor())

    def search_text(self, text: str, *, limit: int = 100) -> list[int]:
        """Addresses of ``text`` in raw memory (UTF-8 and UTF-16); finds strings Ghidra did not define, as in Go and Rust."""
        hits: set[int] = set()
        for encoded in dict.fromkeys((text.encode("utf-8"), text.encode("utf-16-le"))):
            hits.update(find_bytes(self._context, encoded, None, limit, self._monitor()))
        return sorted(hits)[:limit]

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
        """Rename the function or label at ``ref``; creates a label where there is none."""
        from ghidra.program.model.symbol import SourceType

        program = self._context.program
        raw = getattr(ref, "raw", ref)
        function = raw if is_java(raw, "ghidra.program.model.listing.Function") else None
        if function is None:
            try:
                function = to_function(program, ref, containing=False)
            except MechaError:
                function = None
        if function is not None:
            Function(self, function).rename(name)
            return
        address = to_address(program, ref)

        def apply() -> None:
            table = program.getSymbolTable()
            symbol = table.getPrimarySymbol(address)
            if symbol is not None and not symbol.isDynamic():
                symbol.setName(name, SourceType.USER_DEFINED)
            else:
                table.createLabel(address, name, SourceType.USER_DEFINED)

        self._context.write(f"rename {address} to {name}", apply, kind="rename")

    def set_comment(self, ref: Ref, text: str | None, kind: str = "eol") -> None:
        """Set (or with None clear) a comment at ``ref``; kind is eol, pre, post, plate or repeatable."""
        program = self._context.program
        address = to_address(program, ref)
        comment_type = _comment_type(kind)
        self._context.write(
            f"{kind} comment at {address}",
            lambda: program.getListing().setComment(address, comment_type, text),
            kind="comment",
        )

    def patch_bytes(self, ref: Ref, data: bytes) -> None:
        """Overwrite memory at ``ref`` with ``data`` (the program database only, never the file on disk)."""
        program = self._context.program
        address = to_address(program, ref)
        payload = bytes(data)
        self._context.write(
            f"patch {len(payload)} bytes at {address}",
            lambda: program.getMemory().setBytes(address, payload),
            kind="patch",
        )

    def write(self, description: str, fn: Callable[[], T]) -> T:
        """Run ``fn()`` in one transaction, rolled back if it raises: group edits or make raw Ghidra API writes."""
        if not callable(fn):
            raise MechaError(
                "BAD_ARGUMENT",
                "db.write needs a function to call, not its result",
                hint="Pass a function or lambda: db.write('rename helpers', lambda: [f.rename(n) for f, n in pairs]).",
            )
        if not isinstance(description, str) or not description.strip():
            raise MechaError("BAD_ARGUMENT", "db.write needs a short description as its first argument")
        return self._context.write(description.strip(), fn, kind="write")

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
