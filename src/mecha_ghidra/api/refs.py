"""Resolve a ``Ref`` — a name, an int, ``"0x401000"``, an Address or a model — to Ghidra objects.

Models guess argument forms; accepting every reasonable one removes a whole
class of retries.  Failures say what was looked for and offer near matches.
"""

from __future__ import annotations

import re
from itertools import chain
from typing import Any

from mecha_ghidra.api.models import String, Symbol, Xref
from mecha_ghidra.errors import MechaError

# Aliases used only in annotations, so the API digest can print them by name.
Ref = Any  # a function or symbol name | int | "0x401000" | Address | a db model
Refs = Any  # one Ref or a list of Refs
Address = Any  # ghidra.program.model.address.Address

_HEX = re.compile(r"^(0[xX])?[0-9a-fA-F]+[hH]?$")
MAX_SUGGESTIONS = 6


def is_java(value: Any, class_path: str) -> bool:
    """``isinstance`` against a Java class, without importing it at module load."""
    import jpype

    return isinstance(value, jpype.JClass(class_path))


def address_to_int(address: Any) -> int | str:
    """Use offsets only where Ghidra can display the address without a space name."""
    space = address.getAddressSpace()
    # DefaultAddressFactory turns on showSpaceName for *all* physical spaces
    # of a multi-space language. CODE:0020 and EXTMEM:0020 must stay distinct.
    # PyGhidra exposes showSpaceName as a write-only property. The address
    # text itself carries the qualifier whenever this flag is set.
    text = str(address)
    if not address.isMemoryAddress() or space.isOverlaySpace() or ":" in text:
        return text
    # getOffset() counts bytes, while getSize() counts bits in the word
    # address. Only undo Java's signed long representation.
    return int(address.getOffset()) & ((1 << 64) - 1)


def _stale() -> MechaError:
    return MechaError(
        "STALE_REFERENCE",
        "the referenced object was deleted, moved or replaced",
        hint="Fetch a fresh model from the current program and check its address before editing.",
    )


def string_component(data: Any) -> tuple[str, int] | None:
    """The member's path and byte offset relative to its enclosing data item."""
    # Ordinary top-level strings have no component path. Avoid crossing the
    # Java boundary for each of them during a scan.
    if type(data).__name__ == "ghidra.program.database.code.DataDB":
        return None
    path = data.getComponentPathName()
    return None if path is None else (str(path), int(data.getRootOffset()))


def _live_unit(raw: Any, component: tuple[str, int] | None) -> Any:
    # Components can report their old address and still be valid after their
    # parent was replaced. Refresh from the root down, including after a rebase.
    root = raw if component is None else raw.getRoot()
    root.getAddress()
    if not root.isValid():
        raise _stale()
    if component is None:
        return root
    current = root.getComponent(raw.getComponentPath())
    if current is None or string_component(current) != component:
        raise _stale()
    return current


def checked_raw(program: Any, ref: Any) -> Any:
    """Reject objects owned by another program or invalidated by an edit or Undo."""
    raw = getattr(ref, "raw", ref)
    owner = ref._program if isinstance(ref, Xref) else None
    get_program = getattr(raw, "getProgram", None)
    if owner is None and not callable(get_program) and callable(getattr(raw, "getFromAddress", None)):
        raise MechaError(
            "BAD_REFERENCE",
            "cannot verify which program owns this reference",
            hint="Pass the Xref model, or explicitly select getFromAddress() or getToAddress().",
        )
    if (owner is not None and owner != program) or (callable(get_program) and get_program() != program):
        raise MechaError(
            "PROGRAM_MISMATCH",
            "the reference belongs to a different program",
            hint="Use its own db, or look up the intended address or name in the target program.",
        )
    if isinstance(ref, String) and raw is not None:
        raw = _live_unit(raw, ref._component)
        if raw.getLength() != ref.length or str(raw.getDataType().getName()) != ref.type:
            raise _stale()
        return raw
    if isinstance(ref, Xref) and owner is not None:
        # A ReferenceDB keeps its original addresses even after relocation
        # or deletion. Resolve its exact operand again, including at write time.
        if ref._image_base != program.getImageBase():
            raise _stale()
        current = program.getReferenceManager().getReference(
            raw.getFromAddress(), raw.getToAddress(), raw.getOperandIndex()
        )
        if current is None or current.getReferenceType() != raw.getReferenceType():
            raise _stale()
    # Undo can reuse an ID. A deleted Java proxy may then return the name or
    # address of a different object even though getProgram() still matches.
    if callable(get_program):
        if is_java(raw, "ghidra.program.model.listing.Function"):
            if raw.isDeleted() or program.getFunctionManager().getFunctionAt(raw.getEntryPoint()) != raw:
                raise _stale()
        elif is_java(raw, "ghidra.program.model.symbol.Symbol"):
            if raw.isDeleted() or (isinstance(ref, Symbol) and address_to_int(raw.getAddress()) != ref.address):
                raise _stale()
        elif is_java(raw, "ghidra.program.model.listing.CodeUnit") and callable(getattr(raw, "isValid", None)):
            component = string_component(raw) if is_java(raw, "ghidra.program.model.listing.Data") else None
            return _live_unit(raw, component)
    return raw


def as_list(refs: Any) -> tuple[list[Any], bool]:
    """``(items, was_single)``: lets one method take a single Ref or a list of them."""
    if isinstance(refs, (list, tuple, set, frozenset)):
        return list(refs), False
    return [refs], True


def _default_space_address(program: Any, offset: int) -> Any:
    space = program.getAddressFactory().getDefaultAddressSpace()
    try:
        # JPype accepts a signed Java long. Preserve the bit pattern of a
        # valid unsigned 64-bit offset without truncating oversized inputs.
        if (1 << 63) <= offset < (1 << 64) and int(space.getSize()) == 64:
            return space.getAddress(offset - (1 << 64))
        return space.getAddress(offset)
    except Exception as exc:
        raise MechaError(
            "BAD_ADDRESS",
            f"{hex(offset)} is not a valid address in this program",
            hint=f"Addresses run from {program.getMinAddress()} to {program.getMaxAddress()}.",
        ) from exc


def named_symbol(program: Any, name: str) -> Any | None:
    """Resolve one addressable symbol, considering all scopes for an unqualified name."""
    from ghidra.program.model.symbol import SymbolType

    if "::" in name:
        from ghidra.app.util import NamespaceUtils

        symbols = NamespaceUtils.getSymbols(name, program)
    else:
        # getSymbols(name) omits a generated name (e.g. FUN_00000000)
        # when a stored name matches. The global lookup still includes it.
        table = program.getSymbolTable()
        symbols = chain(table.getSymbols(name), table.getGlobalSymbols(name))
    found = {}
    for symbol in symbols:
        if symbol.getSymbolType() in (SymbolType.LABEL, SymbolType.FUNCTION):
            found[int(symbol.getID())] = symbol
            if len(found) >= MAX_SUGGESTIONS:
                break
    if len(found) > 1:
        choices = [{"name": str(s.getName(True)), "address": str(s.getAddress())} for s in found.values()]
        raise MechaError(
            "AMBIGUOUS_SYMBOL",
            f"more than one symbol is named {name!r}",
            hint="Use a fully qualified name or pass the intended Symbol from db.symbols().",
            details={"candidates": choices},
        )
    return next(iter(found.values()), None)


def suggest_symbols(program: Any, name: str) -> list[str]:
    """Up to a few existing symbol names that contain ``name`` (case-insensitive)."""
    core = name.strip().strip("*")
    if len(core) < 2:
        return []
    names: list[str] = []
    iterator = program.getSymbolTable().getSymbolIterator(f"*{core}*", False)
    while iterator.hasNext() and len(names) < MAX_SUGGESTIONS:
        candidate = str(iterator.next().getName())
        if candidate not in names:
            names.append(candidate)
    return names


def _symbol_not_found(program: Any, name: str) -> MechaError:
    near = suggest_symbols(program, name)
    hint = (
        "Similar names: " + ", ".join(near) + "."
        if near
        else "db.functions.find(pattern) and db.symbols(pattern) search by substring or regex."
    )
    return MechaError("SYMBOL_NOT_FOUND", f"no symbol named {name!r}", hint=hint)


def explicit_address(program: Any, text: str) -> Any:
    """Qualified addresses and valid 0x-prefixed offsets take precedence over symbol names."""
    if ":" in text and "::" not in text:
        return program.getAddressFactory().getAddress(text)
    if text[:2].lower() == "0x":
        try:
            return _default_space_address(program, int(text, 16))
        except ValueError:
            pass
    return None


def to_address(program: Any, ref: Any) -> Any:
    """A Ghidra ``Address`` for ``ref``."""
    if ref is None:
        raise MechaError("BAD_REFERENCE", "expected a name, an address or a model, got None")
    if isinstance(ref, bool):
        raise MechaError("BAD_REFERENCE", f"expected a name, an address or a model, got {ref!r}")
    if isinstance(ref, int):
        return _default_space_address(program, int(ref))
    if isinstance(ref, str):
        text = ref.strip()
        parsed = explicit_address(program, text)
        if parsed is not None:
            return parsed
        symbol = named_symbol(program, text)
        if symbol is not None:
            return symbol.getAddress()
        if _HEX.match(text):
            return _default_space_address(program, int(text.rstrip("hH"), 16))
        parsed = program.getAddressFactory().getAddress(text)
        if parsed is not None:
            return parsed
        raise _symbol_not_found(program, text)
    raw = checked_raw(program, ref)
    if is_java(raw, "ghidra.program.model.address.Address"):
        return raw
    for getter in ("getEntryPoint", "getAddress", "getMinAddress", "getFromAddress"):
        method = getattr(raw, getter, None)
        if callable(method):
            return method()
    address = getattr(ref, "address", None)
    if address is not None and not callable(address):
        return to_address(program, address)
    raise MechaError(
        "BAD_REFERENCE",
        f"cannot turn {type(ref).__name__} into an address",
        hint="Pass a symbol or function name, an int, a '0x...' string, an Address or a db model.",
    )


def check_write_address(program: Any, ref: Any, address: Any) -> None:
    """Revalidate after waiting for the transaction (possibly on Swing's thread)."""
    if to_address(program, ref) != address:
        raise _stale()


def to_function(program: Any, ref: Any, *, containing: bool = True) -> Any:
    """The Ghidra ``Function`` named by, at, or (with ``containing``) around ``ref``."""
    raw = checked_raw(program, ref)
    if is_java(raw, "ghidra.program.model.listing.Function"):
        return raw
    try:
        address = to_address(program, ref)
    except MechaError as exc:
        if exc.code == "SYMBOL_NOT_FOUND" and isinstance(ref, str):
            raise MechaError("FUNCTION_NOT_FOUND", f"no function named {ref.strip()!r}", hint=exc.hint) from exc
        raise
    manager = program.getFunctionManager()
    function = manager.getFunctionAt(address)
    if function is None and containing:
        function = manager.getFunctionContaining(address)
    if function is None:
        raise MechaError(
            "FUNCTION_NOT_FOUND",
            f"no function at {address}",
            hint="db.functions.containing(ref) returns None instead of raising; db.functions.create(ref) defines one.",
        )
    return function


__all__ = [
    "Address",
    "Ref",
    "Refs",
    "address_to_int",
    "as_list",
    "check_write_address",
    "checked_raw",
    "explicit_address",
    "is_java",
    "named_symbol",
    "string_component",
    "suggest_symbols",
    "to_address",
    "to_function",
]
