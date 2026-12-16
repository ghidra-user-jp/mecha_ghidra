"""Cross references, with the plumbing of imports and thunks resolved.

"Who calls CreateFileW" should be one call.  In Ghidra the answer is spread
over references to the external location, to the import pointer and to thunk
functions; ``references_to`` follows those so the model sees call sites.
"""

from __future__ import annotations

from typing import Any

from mecha_ghidra.api.models import String, Xref
from mecha_ghidra.api.refs import address_to_int, checked_raw, to_address

MAX_INDIRECT_SEEDS = 256


def _function_name_at(program: Any, address: Any) -> str | None:
    function = program.getFunctionManager().getFunctionContaining(address)
    return None if function is None else str(function.getName())


def _xref(program: Any, reference: Any, *, target: str | None = None) -> Xref:
    source = reference.getFromAddress()
    kind = reference.getReferenceType()
    return Xref(
        from_address=address_to_int(source),
        to_address=address_to_int(reference.getToAddress()),
        type=str(kind),
        function=_function_name_at(program, source),
        target=target,
        is_call=bool(kind.isCall()),
        raw=reference,
        _program=program,
        _image_base=program.getImageBase(),
    )


def _resolve_target(program: Any, ref: Any) -> tuple[Any | None, Any, tuple[Any, Any] | None]:
    """Resolve a function entry or an address with the bounds of its enclosing data item."""
    # Use the validated component for both address and bounds. A listing
    # lookup for a string inside a structure would include all its siblings.
    data = checked_raw(program, ref) if isinstance(ref, String) and ref.raw is not None else None
    address = data.getAddress() if data is not None else to_address(program, ref)
    function = program.getFunctionManager().getFunctionAt(address)
    if function is not None:
        return function, address, None
    if data is None:
        data = program.getListing().getDefinedDataContaining(address)
    if data is not None and int(data.getLength()) > 1:
        return None, address, (data.getMinAddress(), data.getMaxAddress())
    return None, address, None


def references_to(db: Any, ref: Any, *, seen: Any | None = None) -> list[Xref]:
    """Every reference to ``ref``; for a function, through its thunks and import pointer."""
    context = db._context
    context.check_cancelled()
    program = context.program
    function, address, bounds = _resolve_target(program, ref)
    if seen is not None and bounds is None:
        if seen.contains(address):
            return []
        seen.add(address)

    manager = program.getReferenceManager()
    if function is None:
        # Keep references to distinct elements or operands even at the same source.
        destinations = (address,)
        if bounds is not None:
            from ghidra.program.model.address import AddressSet

            # A component can overlap its parent. Subtract the ranges we
            # already scanned instead of remembering every destination.
            if seen is not None and seen.contains(*bounds):
                return []
            remaining = AddressSet(*bounds)
            if seen is not None:
                if seen.intersects(*bounds):
                    remaining = remaining.subtract(seen)
                seen.add(*bounds)
            destinations = manager.getReferenceDestinationIterator(remaining, True)
        direct: list[Xref] = []
        for destination in destinations:
            context.check_cancelled()
            for reference in manager.getReferencesTo(destination):
                if reference.getFromAddress().isMemoryAddress():
                    direct.append(_xref(program, reference))
        return sorted(direct, key=lambda xref: str(xref.raw.getFromAddress()))

    listing = program.getListing()
    functions = program.getFunctionManager()
    seeds = [address]
    thunk_entries: set[str] = set()
    for thunk in function.getFunctionThunkAddresses(True) or ():
        seeds.append(thunk)
        thunk_entries.add(str(thunk))

    found: dict[str, Xref] = {}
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
            enclosing = functions.getFunctionContaining(source)
            if enclosing is not None and str(enclosing.getEntryPoint()) in thunk_entries:
                continue  # the thunk's own jump to its target
            pointer_slot = listing.getInstructionContaining(source) is None
            if (
                pointer_slot
                and (function.isExternal() or str(seed) in thunk_entries)
                and len(visited) < MAX_INDIRECT_SEEDS
            ):
                seeds.append(source)  # import pointer: report who uses the pointer instead
                continue
            xref = _xref(program, reference)
            # For a function, one entry per site: the call wins over the read of its import pointer.
            site = str(source)
            known = found.get(site)
            if known is None or (xref.is_call and not known.is_call):
                found[site] = xref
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
    # An instruction owns references for its entire encoding. Data elements
    # inside one array or structure can each have their own reference source.
    instruction = program.getListing().getInstructionContaining(address)
    start = address if instruction is None else instruction.getMinAddress()
    for reference in manager.getReferencesFrom(start):
        results.append(_named_target(program, reference))
    return results


def _named_target(program: Any, reference: Any) -> Xref:
    """An Xref that also names its target: the symbol a reference from here points at."""
    table = program.getSymbolTable()
    symbol = table.getSymbol(reference)
    if symbol is None:
        symbol = table.getPrimarySymbol(reference.getToAddress())
    return _xref(program, reference, target=None if symbol is None else str(symbol.getName(True)))


__all__ = ["references_from", "references_to"]
