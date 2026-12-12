"""Plain result types of the ``db`` API.

Every model is a frozen snapshot that serializes to JSON on its own
(``to_wire``). Plain offsets are ints in Python and hex strings in results.
Named spaces keep Ghidra's address text in both.
``raw`` is the Ghidra object behind the model, for anything the API does not
cover.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Any


def hex_address(value: int | str | None) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return hex(value)


class Model:
    """Shared ``to_wire``: every field except ``raw``, addresses as hex, empty values dropped."""

    _address_fields: tuple[str, ...] = ()

    def to_wire(self) -> Any:
        wire: dict[str, Any] = {}
        for item in fields(self):  # type: ignore[arg-type]
            if item.name == "raw" or item.name.startswith("_"):
                continue
            value = getattr(self, item.name)
            if value is None or value is False or (isinstance(value, (list, str)) and not value):
                continue
            wire[item.name] = hex_address(value) if item.name in self._address_fields else value
        return wire


@dataclass(frozen=True)
class ProgramInfo(Model):
    """Facts about the open program."""

    name: str
    path: str
    format: str
    language: str
    compiler: str
    image_base: int | str
    min_address: int | str
    max_address: int | str
    sha256: str | None
    analyzed: bool
    function_count: int
    _address_fields = ("image_base", "min_address", "max_address")

    def to_wire(self) -> Any:
        wire = super().to_wire()
        wire["analyzed"] = self.analyzed
        return wire


@dataclass(frozen=True)
class Segment(Model):
    """A memory block."""

    name: str
    start: int | str
    end: int | str
    size: int
    perms: str
    initialized: bool = True
    raw: Any = field(default=None, repr=False, compare=False)
    _address_fields = ("start", "end")


@dataclass(frozen=True)
class Symbol(Model):
    """A named location.  ``library`` is set for imports."""

    name: str
    address: int | str
    kind: str
    namespace: str | None = None
    library: str | None = None
    raw: Any = field(default=None, repr=False, compare=False)
    _address_fields = ("address",)


@dataclass(frozen=True)
class Xref(Model):
    """A reference.  ``function`` contains ``from_address``; ``target`` names what ``to_address`` is (xrefs_from)."""

    from_address: int | str
    to_address: int | str
    type: str
    function: str | None = None
    target: str | None = None
    is_call: bool = False
    raw: Any = field(default=None, repr=False, compare=False)
    # Reference has no public getProgram(). Keep the open instance, since
    # the database ID can survive closing and reopening the same project file.
    _program: Any = field(default=None, repr=False, compare=False)
    # A rebase can move an identical reference into the old source address.
    _image_base: Any = field(default=None, repr=False, compare=False)
    _address_fields = ("from_address", "to_address")


@dataclass(frozen=True)
class String(Model):
    """A defined string.  ``xrefs`` is filled only when asked for."""

    address: int | str
    value: str
    length: int
    type: str = "string"
    xrefs: list[Xref] | None = None
    raw: Any = field(default=None, repr=False, compare=False)
    # A structure edit can reuse a component index for a different field.
    _component: tuple[str, int] | None = field(default=None, repr=False, compare=False)
    _address_fields = ("address",)

    def to_wire(self) -> Any:
        wire = super().to_wire()
        if self.xrefs is not None:
            wire["xrefs"] = [xref.to_wire() for xref in self.xrefs]
        return wire


@dataclass(frozen=True)
class Instruction(Model):
    """One disassembled instruction; serializes as a single text line."""

    address: int | str
    mnemonic: str
    text: str
    bytes: str
    raw: Any = field(default=None, repr=False, compare=False)
    _address_fields = ("address",)

    def to_wire(self) -> Any:
        return f"{hex_address(self.address)}: {self.text}"

    def __str__(self) -> str:
        return self.to_wire()


@dataclass(frozen=True)
class Variable(Model):
    """A parameter or local of a function, as the decompiler names it."""

    name: str
    type: str
    kind: str
    storage: str
    raw: Any = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class DataType(Model):
    """A data type of the program.  ``members`` is set for structures, unions and enums."""

    name: str
    path: str
    size: int
    kind: str
    members: list[dict[str, Any]] | None = None
    raw: Any = field(default=None, repr=False, compare=False)

    def to_wire(self) -> dict[str, Any]:
        wire = super().to_wire()
        if self.members is not None:
            return {"member_count": len(self.members), **wire, "members": self.members}
        return wire


@dataclass(frozen=True)
class Data(Model):
    """A defined data item."""

    address: int | str
    type: str
    value: str
    size: int
    raw: Any = field(default=None, repr=False, compare=False)
    _address_fields = ("address",)


__all__ = [
    "Data",
    "DataType",
    "Instruction",
    "Model",
    "ProgramInfo",
    "Segment",
    "String",
    "Symbol",
    "Variable",
    "Xref",
    "hex_address",
]
