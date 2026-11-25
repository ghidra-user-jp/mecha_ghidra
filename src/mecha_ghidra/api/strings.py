"""Defined strings, cached per program state, and the strings a function refers to."""

from __future__ import annotations

from typing import Any

from mecha_ghidra.api.functions import compile_pattern
from mecha_ghidra.api.models import String
from mecha_ghidra.api.refs import address_to_int

MAX_VALUE_CHARS = 2_000


def _string_of(data: Any) -> String | None:
    from ghidra.program.model.data import StringDataInstance

    instance = StringDataInstance.getStringDataInstance(data)
    if instance is None or instance == StringDataInstance.NULL_INSTANCE:
        return None
    value = instance.getStringValue()
    if value is None:
        return None
    address = address_to_int(data.getAddress())
    if not isinstance(address, int):
        return None
    return String(
        address=address,
        value=str(value)[:MAX_VALUE_CHARS],
        length=int(data.getLength()),
        type=str(data.getDataType().getName()),
        raw=data,
    )


class StringTable:
    """All defined strings of a program, rebuilt when the program's modification number changes."""

    def __init__(self, context: Any):
        self._context = context
        self._version: int | None = None
        self._strings: list[String] = []

    def all(self) -> list[String]:
        from ghidra.program.util import DefinedStringIterator

        context = self._context
        version = int(context.program.getModificationNumber())
        if version != self._version:
            strings: list[String] = []
            for data in DefinedStringIterator.forProgram(context.program):
                context.check_cancelled()
                string = _string_of(data)
                if string is not None:
                    strings.append(string)
            self._strings = strings
            self._version = version
        return self._strings

    def find(self, pattern: str | None, min_length: int, limit: int | None) -> list[String]:
        regex = compile_pattern(pattern) if pattern else None
        found: list[String] = []
        for string in self.all():
            if len(string.value) < min_length:
                continue
            if regex is not None and not regex.search(string.value):
                continue
            found.append(string)
            if limit is not None and len(found) >= limit:
                break
        return found


def strings_referenced_by(db: Any, function: Any) -> list[String]:
    """Strings referenced from ``function``'s body, following one pointer level."""
    context = db._context
    program = context.program
    manager = program.getReferenceManager()
    listing = program.getListing()
    found: dict[int, String] = {}
    sources = manager.getReferenceSourceIterator(function.getBody(), True)
    while sources.hasNext():
        context.check_cancelled()
        for reference in manager.getReferencesFrom(sources.next()):
            target = reference.getToAddress()
            if not target.isMemoryAddress():
                continue
            data = listing.getDefinedDataContaining(target)
            if data is None:
                continue
            if data.isPointer():
                pointed = data.getValue()
                data = None if pointed is None else listing.getDefinedDataContaining(pointed)
                if data is None:
                    continue
            if not data.hasStringValue():
                continue
            string = _string_of(data)
            if string is not None:
                found.setdefault(string.address, string)
    return [found[address] for address in sorted(found)]


__all__ = ["StringTable", "strings_referenced_by"]
