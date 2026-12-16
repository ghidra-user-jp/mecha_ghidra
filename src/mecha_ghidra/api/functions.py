"""``db.functions`` and the ``Function`` model."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from mecha_ghidra.api.models import Instruction, String, Variable, Xref
from mecha_ghidra.api.refs import Ref, address_to_int, check_write_address, checked_raw, to_address, to_function
from mecha_ghidra.errors import MechaError

if TYPE_CHECKING:
    from mecha_ghidra.api.database import Database


def compile_pattern(pattern: str) -> re.Pattern[str]:
    """Case-insensitive regex; text that is not a valid regex is matched literally."""
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return re.compile(re.escape(pattern), re.IGNORECASE)


def count_functions(program: Any) -> int:
    """Functions with a body: Ghidra's own count also includes one entry per imported function."""
    manager = program.getFunctionManager()
    external = sum(1 for _ in manager.getExternalFunctions())
    return int(manager.getFunctionCount()) - external


def _namespace(raw: Any) -> str | None:
    parent = raw.getParentNamespace()
    return None if parent is None or parent.isGlobal() else str(parent.getName(True))


class Function:
    """A function.  Fields are read live from Ghidra, so they stay correct after a rename."""

    FIELDS = ("name", "address", "size", "signature", "namespace", "is_thunk", "is_external")
    __slots__ = ("_db", "_raw")

    def __init__(self, db: Database, raw: Any):
        self._db = db
        self._raw = raw

    @property
    def raw(self) -> Any:
        # A Function can survive the snippet that borrowed its program.
        self._db._context.check_cancelled()
        return checked_raw(self._db._context.program, self._raw)

    # ---- fields
    @property
    def name(self) -> str:
        """The function's name, without its namespace."""
        return str(self.raw.getName())

    @property
    def address(self) -> int | str:
        """Entry point as an int, or Ghidra's text for an address with a space name."""
        return address_to_int(self.raw.getEntryPoint())

    @property
    def size(self) -> int:
        """Number of addresses in the function body."""
        return int(self.raw.getBody().getNumAddresses())

    @property
    def signature(self) -> str:
        """The prototype as C text."""
        return str(self.raw.getPrototypeString(False, False))

    @property
    def namespace(self) -> str | None:
        """Parent namespace or class (``Foo::Bar``), or None in the global namespace."""
        return _namespace(self.raw)

    @property
    def is_thunk(self) -> bool:
        """True for a thunk: a stub that only jumps to another function."""
        return bool(self.raw.isThunk())

    @property
    def is_external(self) -> bool:
        """True for an imported function, which has no body in this program."""
        return bool(self.raw.isExternal())

    # ---- relations
    @property
    def callers(self) -> list[Function]:
        """Functions that call this one (through thunks and import pointers too)."""
        monitor = self._db._monitor()
        return self._db._functions_sorted(self.raw.getCallingFunctions(monitor))

    @property
    def callees(self) -> list[Function]:
        """Functions this one calls.  Imports appear as external functions."""
        monitor = self._db._monitor()
        return self._db._functions_sorted(self.raw.getCalledFunctions(monitor))

    def xrefs_to(self) -> list[Xref]:
        """References to this function: call sites and data references, thunks resolved."""
        return self._db.xrefs_to(self)

    def strings(self) -> list[String]:
        """Strings this function's code refers to, in address order."""
        return self._db._strings_referenced_by(self.raw)

    # ---- code
    def decompile(self, *, timeout: float = 30) -> str:
        """Decompiled C of this function."""
        return self._db._decompiler.c_code(self.raw, timeout)

    def disassemble(self) -> list[Instruction]:
        """Every instruction of the function body."""
        return self._db._instructions_in(self.raw.getBody())

    def variables(self) -> list[Variable]:
        """Parameters and locals as the decompiler names them (param_1, local_10, iVar1...)."""
        high = self._db._high_function(self.raw)
        variables = []
        for symbol in high.getLocalSymbolMap().getSymbols():
            storage = symbol.getStorage()
            variables.append(
                Variable(
                    name=str(symbol.getName()),
                    type=str(symbol.getDataType().getDisplayName()),
                    kind="param" if symbol.isParameter() else "local",
                    storage="" if storage is None else str(storage),
                    raw=symbol,
                )
            )
        variables.sort(key=lambda variable: (variable.kind != "param", variable.name))
        return variables

    def high_function(self) -> Any:
        """Ghidra's ``HighFunction`` (the decompiler's syntax tree) for pcode-level work."""
        return self._db._high_function(self.raw)

    # ---- writes
    def rename(self, name: str) -> None:
        """Rename the function (one undoable step)."""
        from ghidra.program.model.symbol import SourceType

        old = self.name
        self._db._context.write(
            f"rename {old} to {name}", lambda: self.raw.setName(name, SourceType.USER_DEFINED), kind="rename"
        )

    def set_signature(self, c_prototype: str) -> None:
        """Apply a C prototype such as ``int parse(char *buf, int len)``; the name in it also renames."""
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd, FunctionRenameOption
        from ghidra.app.util.parser import FunctionSignatureParser
        from ghidra.program.model.data import DataTypeConflictHandler
        from ghidra.program.model.symbol import SourceType

        program = self._db._context.program
        parser = FunctionSignatureParser(program.getDataTypeManager(), None)
        raw = self.raw
        try:
            definition = parser.parse(raw.getSignature(), c_prototype.strip().rstrip(";"))
        except Exception as exc:
            raise MechaError(
                "BAD_SIGNATURE",
                f"could not parse {c_prototype!r}: {getattr(exc, 'getMessage', lambda: None)() or exc}",
                hint="Use one C prototype with known types, e.g. 'int f(char *s, int n)'. Define new types first with db.types.parse_c(...).",
            ) from exc

        def apply() -> None:
            # The short constructor only renames a function that still has its default name.
            command = ApplyFunctionSignatureCmd(
                self.raw.getEntryPoint(),
                definition,
                SourceType.USER_DEFINED,
                False,
                False,
                DataTypeConflictHandler.DEFAULT_HANDLER,
                FunctionRenameOption.RENAME,
            )
            if not command.applyTo(program):
                raise MechaError("BAD_SIGNATURE", str(command.getStatusMsg()))

        self._db._context.write(f"set signature of {self.name}", apply, kind="signature")

    def set_comment(self, text: str | None) -> None:
        """Set (or with None clear) the function's header comment, shown above its decompilation."""
        self._db._context.write(f"comment on {self.name}", lambda: self.raw.setComment(text), kind="comment")

    def rename_variable(self, old: str, new: str) -> None:
        """Rename a parameter or local, using the name the decompiler shows."""
        self._update_variable(old, new_name=new, c_type=None)

    def set_variable_type(self, name: str, c_type: str) -> None:
        """Change the type of a parameter or local, e.g. ``'char *'`` or a struct name."""
        self._update_variable(name, new_name=None, c_type=c_type)

    def _update_variable(self, name: str, *, new_name: str | None, c_type: str | None) -> None:
        from ghidra.program.model.pcode import HighFunctionDBUtil
        from ghidra.program.model.symbol import SourceType

        context = self._db._context
        program = context.program
        # Decompile before the transaction: a write section must stay short (and, in the GUI, runs on Swing).
        seen = int(program.getModificationNumber())
        high = self._db._high_function(self.raw)
        symbol = next((s for s in high.getLocalSymbolMap().getSymbols() if str(s.getName()) == name), None)
        if symbol is None:
            names = sorted(str(s.getName()) for s in high.getLocalSymbolMap().getSymbols())
            raise MechaError(
                "VARIABLE_NOT_FOUND",
                f"{self.name} has no variable named {name!r}",
                hint="Variables: " + ", ".join(names[:40]) + ".",
            )
        data_type = None if c_type is None else self._db.types._parse_type(c_type)

        def apply() -> None:
            checked_raw(program, self._raw)
            if int(program.getModificationNumber()) != seen:
                raise MechaError(
                    "PROGRAM_CHANGED",
                    "the program changed between decompiling and writing; nothing was written",
                    hint="Call the method again.",
                )
            HighFunctionDBUtil.updateDBVariable(symbol, new_name, data_type, SourceType.USER_DEFINED)

        what = f"rename variable {name} to {new_name}" if new_name else f"retype variable {name} to {c_type}"
        context.write(f"{what} in {self.name}", apply, kind="variable")

    # ---- plumbing
    def to_wire(self) -> dict[str, Any]:
        # Validate once for this conversion. A later call must see edits and Undo.
        raw = self.raw
        address = address_to_int(raw.getEntryPoint())
        wire: dict[str, Any] = {
            "name": str(raw.getName()),
            "address": hex(address) if isinstance(address, int) else address,
            "size": int(raw.getBody().getNumAddresses()),
            "signature": str(raw.getPrototypeString(False, False)),
        }
        namespace = _namespace(raw)
        if namespace:
            wire["namespace"] = namespace
        if raw.isThunk():
            wire["is_thunk"] = True
        if raw.isExternal():
            wire["is_external"] = True
        return wire

    def __repr__(self) -> str:
        address = self.address
        return f"Function({self.name!r}, {hex(address) if isinstance(address, int) else address})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Function) and self.raw.equals(other.raw)

    def __hash__(self) -> int:
        # Match Java equals() even when the program's image base moves.
        return int(self.raw.hashCode())


class Functions:
    """All functions with a body in this program: ``len()``, iteration, ``in`` and ``[ref]``."""

    def __init__(self, db: Database):
        self._db = db

    def __len__(self) -> int:
        return count_functions(self._db._context.program)

    def __iter__(self) -> Iterator[Function]:
        context = self._db._context
        for raw in context.program.getFunctionManager().getFunctions(True):
            context.check_cancelled()
            yield Function(self._db, raw)

    def __getitem__(self, ref: Ref) -> Function:
        return Function(self._db, to_function(self._db._context.program, ref))

    def __contains__(self, ref: Ref) -> bool:
        try:
            to_function(self._db._context.program, ref, containing=False)
        except MechaError:
            return False
        return True

    def find(self, pattern: str, *, limit: int | None = None) -> list[Function]:
        """Functions whose name matches ``pattern`` (case-insensitive substring or regex)."""
        if limit is not None and limit <= 0:
            return []
        regex = compile_pattern(pattern)
        found: list[Function] = []
        context = self._db._context
        program = context.program
        # The manager yields live functions. Only re-resolve identities that
        # will escape the scan. Later model access still validates each use.
        for raw in program.getFunctionManager().getFunctions(True):
            context.check_cancelled()
            if regex.search(str(raw.getName())):
                found.append(Function(self._db, checked_raw(program, raw)))
                if limit is not None and len(found) >= limit:
                    break
        return found

    def containing(self, ref: Ref) -> Function | None:
        """The function whose body contains ``ref``, or None."""
        program = self._db._context.program
        raw = program.getFunctionManager().getFunctionContaining(to_address(program, ref))
        return None if raw is None else Function(self._db, raw)

    def create(self, ref: Ref, name: str | None = None) -> Function:
        """Define a function at ``ref`` (disassembling there first if needed)."""
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.app.cmd.function import CreateFunctionCmd
        from ghidra.program.model.symbol import SourceType

        context = self._db._context
        program = context.program
        address = to_address(program, ref)

        def create() -> Any:
            check_write_address(program, ref, address)
            manager = program.getFunctionManager()
            if manager.getFunctionAt(address) is not None:
                raise MechaError(
                    "CREATE_FUNCTION_FAILED",
                    f"a function already exists at {address}",
                    hint="Use db.function(ref) to retrieve it or db.function(ref).rename(name) to rename it.",
                )
            if program.getListing().getInstructionAt(address) is None:
                DisassembleCommand(address, None, True).applyTo(program, self._db._monitor())
            command = CreateFunctionCmd(address)
            # The command can report success without returning a function.
            function = manager.getFunctionAt(address) if command.applyTo(program, self._db._monitor()) else None
            if function is None:
                raise MechaError(
                    "CREATE_FUNCTION_FAILED",
                    f"could not create a function at {address}: {command.getStatusMsg()}",
                    hint="The address must hold code that is not already inside another function.",
                )
            if name:
                function.setName(name, SourceType.USER_DEFINED)
            return function

        return Function(self._db, context.write(f"create function at {address}", create, kind="create_function"))

    def __repr__(self) -> str:
        return f"<{len(self)} functions>"


__all__ = ["Function", "Functions", "compile_pattern", "count_functions"]
