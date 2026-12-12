"""Defined strings, cached per program state, and the strings a function refers to."""

from __future__ import annotations

from collections.abc import Iterator
from itertools import chain
from typing import Any

from mecha_ghidra.api.functions import compile_pattern
from mecha_ghidra.api.models import String
from mecha_ghidra.api.refs import address_to_int, string_component


def _string_of(data: Any) -> String | None:
    from ghidra.program.model.data import StringDataInstance

    instance = StringDataInstance.getStringDataInstance(data)
    if instance is None or instance == StringDataInstance.NULL_INSTANCE:
        return None
    value = instance.getStringValue()
    if value is None:
        return None
    address = address_to_int(data.getAddress())
    return String(
        address=address,
        value=str(value),
        length=int(data.getLength()),
        type=str(data.getDataType().getName()),
        raw=data,
        _component=string_component(data),
    )


class StringTable:
    """Cache the scanned prefix and resume it while the program has not changed."""

    def __init__(self, context: Any):
        self._context = context
        self.clear()

    def clear(self) -> None:
        self._version: int | None = None
        self._strings: list[String] = []
        self._remaining: Iterator[Any] | None = None

    def _iter(self) -> Iterator[String]:
        from ghidra.program.util import DefinedStringIterator

        program = self._context.program
        version = int(program.getModificationNumber())
        if version != self._version:
            self.clear()
            self._remaining = iter(DefinedStringIterator.forProgram(program))
            self._version = version
        if self._remaining is None:
            return iter(self._strings)
        return chain(self._strings, self._scan())

    def _scan(self) -> Iterator[String]:
        while self._remaining is not None:
            try:
                self._context.check_cancelled()
                data = next(self._remaining, None)
                if data is None:
                    self._remaining = None
                    return
                string = _string_of(data)
                if string is None:
                    continue
                self._strings.append(string)
            except BaseException:
                # A failure between advancing and caching must not skip a string on retry.
                self.clear()
                raise
            yield string

    def all(self) -> list[String]:
        return list(self._iter())

    def find(self, pattern: str | None, min_length: int, limit: int | None) -> list[String]:
        if limit is not None and limit <= 0:
            return []
        regex = compile_pattern(pattern) if pattern else None
        found: list[String] = []
        for string in self._iter():
            if len(string.value) < min_length:
                continue
            if regex is not None and not regex.search(string.value):
                continue
            found.append(string)
            if limit is not None and len(found) >= limit:
                break
        return found


def _strings_at(listing: Any, target: Any) -> Iterator[String]:
    """Visit only components covering the target, keeping character arrays intact."""
    from ghidra.program.model.data import StringDataInstance

    pending = [(listing.getDefinedDataContaining(target), target, True)]
    while pending:
        data, address, follow_pointer = pending.pop()
        if data is None:
            continue
        if StringDataInstance.isString(data):
            string = _string_of(data)
            if string is not None:
                yield string
        elif follow_pointer and data.isPointer():
            pointed = data.getValue()
            if pointed is not None:
                pending.append((listing.getDefinedDataContaining(pointed), pointed, False))
        elif data.getNumComponents() > 0:
            offset = int(address.subtract(data.getMinAddress()))
            for child in data.getComponentsContaining(offset) or ():
                pending.append((child, address, follow_pointer))


def strings_referenced_by(db: Any, function: Any) -> list[String]:
    """Strings referenced from ``function``'s body, following one pointer level."""
    context = db._context
    program = context.program
    manager = program.getReferenceManager()
    listing = program.getListing()
    found: dict[int | str, String] = {}
    sources = manager.getReferenceSourceIterator(function.getBody(), True)
    while sources.hasNext():
        context.check_cancelled()
        for reference in manager.getReferencesFrom(sources.next()):
            target = reference.getToAddress()
            if not target.isMemoryAddress():
                continue
            for string in _strings_at(listing, target):
                found.setdefault(string.address, string)
    return sorted(found.values(), key=lambda string: (isinstance(string.address, str), string.address))


__all__ = ["StringTable", "strings_referenced_by"]
