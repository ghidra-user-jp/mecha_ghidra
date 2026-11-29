"""Cross references, with the plumbing of imports and thunks resolved.

"Who calls CreateFileW" should be one call.  In Ghidra the answer is spread
over references to the external location, to the import pointer and to thunk
functions; ``references_to`` follows those so the model sees call sites.
"""

from __future__ import annotations

from typing import Any

from mecha_ghidra.api.models import Xref
from mecha_ghidra.api.refs import address_to_int, is_java, to_address, to_function
from mecha_ghidra.errors import MechaError

MAX_SEEDS = 256


def _function_name_at(program: Any, address: Any) -> str | None:
    function = program.getFunctionManager().getFunctionContaining(address)
    return None if function is None else str(function.getName())


def _xref(program: Any, reference: Any) -> Xref:
    source = reference.getFromAddress()
    kind = reference.getReferenceType()
    return Xref(
        from_address=address_to_int(source),
        to_address=address_to_int(reference.getToAddress()),
        type=str(kind),
        function=_function_name_at(program, source),
        is_call=bool(kind.isCall()),
        raw=reference,
    )


def _resolve_target(program: Any, ref: Any) -> tuple[Any | None, Any, Any | None]:
    """``(function, address, range)`` for ``ref``: a function when it names one, else a data range."""
    function = None
    raw = getattr(ref, "raw", ref)
    if is_java(raw, "ghidra.program.model.listing.Function"):
        return raw, raw.getEntryPoint(), None
    if isinstance(ref, str) and ref.strip()[:2].lower() != "0x":
        try:
            function = to_function(program, ref, containing=False)
        except MechaError:
            function = None
        if function is not None:
            return function, function.getEntryPoint(), None
    address = to_address(program, ref)
    function = program.getFunctionManager().getFunctionAt(address)
    if function is not None:
        return function, address, None
    data = program.getListing().getDefinedDataContaining(address)
    if data is not None and int(data.getLength()) > 1:
        from ghidra.program.model.address import AddressSet

        return None, address, AddressSet(data.getMinAddress(), data.getMaxAddress())
    return None, address, None


def references_to(db: Any, ref: Any) -> list[Xref]:
    """Every reference to ``ref``; for a function, through its thunks and import pointer."""
    context = db._context
    program = context.program
    manager = program.getReferenceManager()
    listing = program.getListing()
    functions = program.getFunctionManager()
    function, address, address_range = _resolve_target(program, ref)

    seeds: list[Any] = []
    if address_range is not None:
        iterator = manager.getReferenceDestinationIterator(address_range, True)
        while iterator.hasNext() and len(seeds) < MAX_SEEDS:
            seeds.append(iterator.next())
    else:
        seeds.append(address)
    thunk_entries: set[str] = set()
    if function is not None:
        thunks = function.getFunctionThunkAddresses(True)
        for thunk in thunks or ():
            seeds.append(thunk)
            thunk_entries.add(str(thunk))

    found: dict[tuple[str, str], Xref] = {}
    visited: set[str] = set()
    while seeds:
        context.check_cancelled()
        seed = seeds.pop()
        if str(seed) in visited:
            continue
        visited.add(str(seed))
        for reference in manager.getReferencesTo(seed):
            source = reference.getFromAddress()
            if not source.isMemoryAddress():
                continue
            if function is not None:
                enclosing = functions.getFunctionContaining(source)
                if enclosing is not None and str(enclosing.getEntryPoint()) in thunk_entries:
                    continue  # the thunk's own jump to its target
                pointer_slot = listing.getInstructionContaining(source) is None
                if pointer_slot and (function.isExternal() or str(seed) in thunk_entries) and len(visited) < MAX_SEEDS:
                    seeds.append(source)  # import pointer: report who uses the pointer instead
                    continue
            xref = _xref(program, reference)
            # For a function, one entry per site: the call wins over the read of its import pointer.
            key = (str(source), "" if function is not None else xref.type)
            known = found.get(key)
            if known is None or (xref.is_call and not known.is_call):
                found[key] = xref
    return sorted(found.values(), key=lambda xref: str(xref.raw.getFromAddress()))


def references_from(db: Any, ref: Any) -> list[Xref]:
    """References made by ``ref``: all calls and data references of a function, or those of one address."""
    context = db._context
    program = context.program
    manager = program.getReferenceManager()
    function, address, _ = _resolve_target(program, ref)
    results: list[Xref] = []
    if function is not None and not function.isExternal():
        body = function.getBody()
        sources = manager.getReferenceSourceIterator(body, True)
        while sources.hasNext():
            context.check_cancelled()
            source = sources.next()
            for reference in manager.getReferencesFrom(source):
                kind = reference.getReferenceType()
                target = reference.getToAddress()
                if not (target.isMemoryAddress() or target.isExternalAddress()):
                    continue  # stack and register references
                if kind.isFlow() and not kind.isCall() and target.isMemoryAddress() and body.contains(target):
                    continue  # jumps inside the function are control flow, not cross references
                results.append(_named_target(program, reference))
        return results
    unit = program.getListing().getCodeUnitContaining(address)
    start = address if unit is None else unit.getMinAddress()
    for reference in manager.getReferencesFrom(start):
        results.append(_named_target(program, reference))
    return results


def _named_target(program: Any, reference: Any) -> Xref:
    """An Xref that also names its target: the symbol a reference from here points at."""
    target = reference.getToAddress()
    name = None
    symbol = program.getSymbolTable().getPrimarySymbol(target)
    if symbol is not None:
        name = str(symbol.getName(True))
    kind = reference.getReferenceType()
    source = reference.getFromAddress()
    return Xref(
        from_address=address_to_int(source),
        to_address=address_to_int(target),
        type=str(kind),
        function=_function_name_at(program, source),
        target=name,
        is_call=bool(kind.isCall()),
        raw=reference,
    )


__all__ = ["references_from", "references_to"]
