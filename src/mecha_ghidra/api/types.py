"""``db.types``: look up, define and apply data types."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mecha_ghidra.api.functions import compile_pattern
from mecha_ghidra.api.models import Data, DataType
from mecha_ghidra.api.refs import Ref, address_to_int, check_write_address, is_java, to_address
from mecha_ghidra.errors import MechaError

if TYPE_CHECKING:
    from mecha_ghidra.api.database import Database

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
            listed.append(
                {
                    "offset": int(component.getOffset()),
                    "name": None if component.getFieldName() is None else str(component.getFieldName()),
                    "type": str(component.getDataType().getDisplayName()),
                    "size": int(component.getLength()),
                }
            )
    elif members and kind == "enum":
        listed = [{"name": str(name), "value": int(raw.getValue(name))} for name in raw.getNames()]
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


def _base_name(text: str) -> str:
    """Ignore pointer and array modifiers inside C++ template arguments."""
    depth = 0
    for index, char in enumerate(text):
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
        elif depth == 0 and char in "*[{":
            return text[:index].rstrip()
    return text


def _exact_type(manager: Any, name: str) -> Any:
    from java.util import ArrayList

    # Ghidra groups T, T.conflict and T.conflict1 in the same search results.
    matches = ArrayList()
    manager.findDataTypes(name, matches)
    exact = [raw for raw in matches if str(raw.getName()) == name]
    if len(exact) > 1:
        paths = sorted(str(raw.getPathName()) for raw in exact)
        raise MechaError(
            "AMBIGUOUS_TYPE",
            f"multiple data types named {name!r}",
            hint="Use a full type path such as " + paths[0] + ".",
            details={"candidates": paths},
        )
    return exact[0] if exact else None


class Types:
    """The program's data types."""

    def __init__(self, db: Database):
        self._db = db

    def _manager(self) -> Any:
        return self._db._context.program.getDataTypeManager()

    def _parse_type(self, c_type: str) -> Any:
        from ghidra.program.database.data import DataTypeUtilities
        from ghidra.program.model.data import CategoryPath
        from ghidra.util.data import DataTypeParser

        manager = self._manager()
        # Only let the parser search the built-in archive. Searching the program
        # through the parser would reintroduce conflict-insensitive matching.
        parser = DataTypeParser(None, manager, None, DataTypeParser.AllowedDataTypes.ALL)
        try:
            text = c_type.strip()
            if text.startswith("/"):
                raw = manager.getDataType(text)
                if raw is not None:
                    return raw
                path = CategoryPath(text)
                text = str(path.getName())
                raw = manager.getDataType(path.getParent(), _base_name(text))
                if raw is None:
                    raise ValueError("no such type in the requested category")
            else:
                base = _base_name(text)
                raw = _exact_type(manager, base)
                if raw is None:
                    primitive = DataTypeUtilities.getCPrimitiveDataType(base)
                    if primitive is None:
                        # A category forces exact lookup for built-ins like byte.
                        return parser.parse(text, CategoryPath.ROOT)
                    raw = primitive.clone(manager)
                    text = str(raw.getName()) + text[len(base) :]
            return raw if text == str(raw.getName()) else parser.parse(text, raw)
        except MechaError:
            raise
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
        """Look up a name, /category/path or C type. Missing types return None, ambiguous names need a path."""
        try:
            raw = self._parse_type(name)
        except MechaError as exc:
            if exc.code == "TYPE_NOT_FOUND":
                return None
            raise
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
            check_write_address(program, ref, address)
            mode = DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA
            return data_model(DataUtilities.createData(program, address, data_type, -1, mode))

        return self._db._context.write(f"apply {c_type} at {address}", create, kind="data_type")

    def __repr__(self) -> str:
        return "<db.types>"


__all__ = ["Types", "data_model", "data_type_model"]
