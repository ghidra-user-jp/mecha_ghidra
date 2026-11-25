"""``db.types``: look up, define and apply data types."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mecha_ghidra.api.functions import compile_pattern
from mecha_ghidra.api.models import Data, DataType
from mecha_ghidra.api.refs import Ref, address_to_int, is_java, to_address
from mecha_ghidra.errors import MechaError

if TYPE_CHECKING:
    from mecha_ghidra.api.database import Database

MAX_MEMBERS = 400
DEFAULT_FIND_LIMIT = 200


def _kind(raw: Any) -> str:
    for path, kind in (
        ("ghidra.program.model.data.Structure", "struct"),
        ("ghidra.program.model.data.Union", "union"),
        ("ghidra.program.model.data.Enum", "enum"),
        ("ghidra.program.model.data.TypeDef", "typedef"),
        ("ghidra.program.model.data.Pointer", "pointer"),
        ("ghidra.program.model.data.Array", "array"),
        ("ghidra.program.model.data.FunctionDefinition", "function"),
    ):
        if is_java(raw, path):
            return kind
    return "builtin"


def data_type_model(raw: Any, *, members: bool = True) -> DataType:
    kind = _kind(raw)
    listed: list[dict[str, Any]] | None = None
    if members and kind in ("struct", "union"):
        listed = []
        for component in raw.getDefinedComponents():
            if len(listed) >= MAX_MEMBERS:
                break
            listed.append(
                {
                    "offset": int(component.getOffset()),
                    "name": None if component.getFieldName() is None else str(component.getFieldName()),
                    "type": str(component.getDataType().getDisplayName()),
                    "size": int(component.getLength()),
                }
            )
    elif members and kind == "enum":
        listed = [{"name": str(name), "value": int(raw.getValue(name))} for name in list(raw.getNames())[:MAX_MEMBERS]]
    return DataType(
        name=str(raw.getName()),
        path=str(raw.getPathName()),
        size=int(raw.getLength()),
        kind=kind,
        members=listed,
        raw=raw,
    )


def data_model(raw: Any) -> Data:
    address = address_to_int(raw.getAddress())
    return Data(
        address=address,
        type=str(raw.getDataType().getDisplayName()),
        value=str(raw.getDefaultValueRepresentation()),
        size=int(raw.getLength()),
        raw=raw,
    )


class Types:
    """The program's data types."""

    def __init__(self, db: Database):
        self._db = db

    def _manager(self) -> Any:
        return self._db._context.program.getDataTypeManager()

    def _parse_type(self, c_type: str) -> Any:
        from ghidra.util.data import DataTypeParser

        manager = self._manager()
        parser = DataTypeParser(manager, manager, None, DataTypeParser.AllowedDataTypes.ALL)
        try:
            return parser.parse(c_type.strip())
        except Exception as exc:
            near = (
                [model.name for model in self.find(c_type.strip(" *[]0123456789"), limit=5)] if c_type.strip() else []
            )
            hint = (
                "Similar types: " + ", ".join(near) + "."
                if near
                else "Define it first with db.types.parse_c('struct ... { ... };')."
            )
            raise MechaError(
                "TYPE_NOT_FOUND",
                f"unknown data type {c_type!r}: {getattr(exc, 'getMessage', lambda: None)() or exc}",
                hint=hint,
            ) from exc

    def get(self, name: str) -> DataType | None:
        """The type called ``name`` (a plain name, a ``/category/path`` or C text like ``char *``), or None."""
        manager = self._manager()
        raw = manager.getDataType(name) if name.startswith("/") else None
        if raw is None:
            from java.util import ArrayList

            matches = ArrayList()
            manager.findDataTypes(name, matches)
            raw = matches.get(0) if matches.size() else None
        if raw is None:
            try:
                raw = self._parse_type(name)
            except MechaError:
                return None
        return data_type_model(raw)

    def find(self, pattern: str, *, limit: int | None = None) -> list[DataType]:
        """Types whose name matches ``pattern`` (case-insensitive substring or regex), without members."""
        regex = compile_pattern(pattern)
        limit = DEFAULT_FIND_LIMIT if limit is None else limit
        found: list[DataType] = []
        iterator = self._manager().getAllDataTypes()
        while iterator.hasNext() and len(found) < limit:
            self._db._context.check_cancelled()
            raw = iterator.next()
            if regex.search(str(raw.getName())):
                found.append(data_type_model(raw, members=False))
        return found

    def parse_c(self, declaration: str) -> list[DataType]:
        """Define types from C source (structs, unions, enums, typedefs); returns the new types."""
        from ghidra.app.util.cparser.C import CParser

        manager = self._manager()

        def define() -> list[DataType]:
            parser = CParser(manager, True, None)
            try:
                parser.parse(declaration)
            except Exception as exc:
                raise MechaError(
                    "BAD_C_DECLARATION",
                    f"could not parse the declaration: {getattr(exc, 'getMessage', lambda: None)() or exc}",
                    hint="Pass complete declarations ending in ';' and use types Ghidra knows (uint, ulonglong, byte...) or ones defined earlier.",
                ) from exc
            defined: dict[str, DataType] = {}
            for group in (parser.getComposites(), parser.getEnums(), parser.getTypes()):
                for raw in group.values():
                    model = data_type_model(raw)
                    defined.setdefault(model.path, model)
            return list(defined.values())

        return self._db._context.write("define C types", define, kind="types")

    def apply(self, ref: Ref, c_type: str) -> Data:
        """Lay ``c_type`` over the bytes at ``ref``, replacing whatever data was defined there."""
        from ghidra.program.model.data import DataUtilities

        program = self._db._context.program
        address = to_address(program, ref)
        data_type = self._parse_type(c_type)

        def create() -> Data:
            mode = DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA
            return data_model(DataUtilities.createData(program, address, data_type, -1, mode))

        return self._db._context.write(f"apply {c_type} at {address}", create, kind="data_type")

    def __repr__(self) -> str:
        return "<db.types>"


__all__ = ["Types", "data_model", "data_type_model"]
