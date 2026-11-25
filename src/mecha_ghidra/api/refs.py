"""Resolve a ``Ref`` — a name, an int, ``"0x401000"``, an Address or a model — to Ghidra objects.

Models guess argument forms; accepting every reasonable one removes a whole
class of retries.  Failures say what was looked for and offer near matches.
"""

from __future__ import annotations

import re
from typing import Any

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
    """Offset of a memory address; Ghidra's text for stack, external and other special spaces."""
    space = address.getAddressSpace()
    if address.isMemoryAddress() and not space.isOverlaySpace():
        return int(address.getOffset()) & ((1 << int(space.getSize())) - 1)
    return str(address)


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


def _symbols_named(program: Any, name: str) -> list[Any]:
    table = program.getSymbolTable()
    found = list(table.getGlobalSymbols(name))
    if not found:
        iterator = table.getSymbols(name)
        while iterator.hasNext() and len(found) < 32:
            found.append(iterator.next())
    if not found and "::" in name:
        from ghidra.app.util import NamespaceUtils

        found = list(NamespaceUtils.getSymbols(name, program))
    return found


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


def _not_found(program: Any, what: str, name: str) -> MechaError:
    near = suggest_symbols(program, name)
    hint = (
        "Similar names: " + ", ".join(near) + "."
        if near
        else "db.functions.find(pattern) and db.symbols(pattern) search by substring or regex."
    )
    return MechaError(f"{what}_NOT_FOUND", f"no {what.lower().replace('_', ' ')} named {name!r}", hint=hint)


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
        if text[:2].lower() == "0x":
            try:
                return _default_space_address(program, int(text, 16))
            except ValueError:
                pass
        symbols = _symbols_named(program, text)
        if symbols:
            primary = [symbol for symbol in symbols if not symbol.isExternal()] or symbols
            return primary[0].getAddress()
        if _HEX.match(text):
            return _default_space_address(program, int(text.rstrip("hH"), 16))
        parsed = program.getAddressFactory().getAddress(text)
        if parsed is not None:
            return parsed
        raise _not_found(program, "SYMBOL", text)
    address = getattr(ref, "address", None)
    if address is not None and not callable(address):
        raw = getattr(ref, "raw", None)
        if isinstance(address, str) and raw is not None:
            return to_address(program, raw)
        return to_address(program, address)
    if is_java(ref, "ghidra.program.model.address.Address"):
        return ref
    for getter in ("getEntryPoint", "getAddress", "getMinAddress", "getFromAddress"):
        method = getattr(ref, getter, None)
        if callable(method):
            return method()
    raise MechaError(
        "BAD_REFERENCE",
        f"cannot turn {type(ref).__name__} into an address",
        hint="Pass a symbol or function name, an int, a '0x...' string, an Address or a db model.",
    )


def _pick_function(candidates: list[Any]) -> Any:
    """Prefer a real body over a thunk over an external entry when a name is shared."""
    return sorted(candidates, key=lambda function: (function.isExternal(), function.isThunk()))[0]


def to_function(program: Any, ref: Any, *, containing: bool = True) -> Any:
    """The Ghidra ``Function`` named by, at, or (with ``containing``) around ``ref``."""
    raw = getattr(ref, "raw", None)
    if raw is not None and is_java(raw, "ghidra.program.model.listing.Function"):
        return raw
    if is_java(ref, "ghidra.program.model.listing.Function"):
        return ref
    manager = program.getFunctionManager()
    if isinstance(ref, str) and ref.strip()[:2].lower() != "0x":
        name = ref.strip()
        listing = program.getListing()
        candidates = list(listing.getGlobalFunctions(name))
        if not candidates:
            for symbol in _symbols_named(program, name):
                function = manager.getFunctionAt(symbol.getAddress())
                if function is None and symbol.isExternal():
                    obj = symbol.getObject()
                    function = obj if is_java(obj, "ghidra.program.model.listing.Function") else None
                if function is not None and function not in candidates:
                    candidates.append(function)
        if candidates:
            return _pick_function(candidates)
        if not _HEX.match(name):
            raise _not_found(program, "FUNCTION", name)
    address = to_address(program, ref)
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
    "is_java",
    "suggest_symbols",
    "to_address",
    "to_function",
]
