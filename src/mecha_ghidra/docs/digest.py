"""The API digest: a compact, ``.pyi``-like summary of ``db`` embedded in the ``execute`` tool description.

Generated from the real classes so it cannot drift from the code.  The point
is to spend about 2K tokens once (cached by the client) instead of a search
call per task, and to stop models from guessing attribute names: in the
experiment guessed names caused most failed code-execution calls.
"""

from __future__ import annotations

import dataclasses
import inspect
from typing import Any

from mecha_ghidra.api import Database, Function, Functions, Types, models

# Extra words for lines whose signature alone is not enough.
NOTES: dict[str, str] = {
    "Database.info": "name, path, format, language, compiler, image_base, sha256, analyzed, function_count",
    "Database.segments": "name, start, end, size, perms",
    "Database.decompile": "one ref -> C text; a list -> {name: C text}",
    "Database.disassemble": "a whole function, or count instructions from an address",
    "Database.strings": "pattern: case-insensitive substring or regex",
    "Database.xrefs_to": "call sites of a function or import; users of a string or data",
    "Database.xrefs_from": "calls and data uses made by a function or address",
    "Database.callgraph": "'callees' or 'callers', duplicate names use name@address",
    "Database.read_int": "requires the full width, use db.bytes for partial reads",
    "Database.search_bytes": "'48 8b ?? 05'",
    "Database.search_text": "raw memory, UTF-8 and UTF-16: finds Go/Rust strings",
    "Database.set_comment": "kind: eol, pre, post, plate, repeatable",
    "Database.write": "one program, rolls back if fn raises. No decompile, iterator or async result",
    "Database.undo": "undoes steps made through db only",
    "Database.rollback_open_transaction": "recovers from a raw startTransaction that was never ended",
    "Database.save": "writes the program to the project",
    "Database.analyze": "headless backend only",
    "Function.variables": "decompiler names: param_1, local_10, iVar1",
    "Function.high_function": "Ghidra HighFunction: pcode ops, varnodes, call arguments",
    "Function.set_signature": "'int f(char *s, int n)' also renames the function to f",
    "Types.parse_c": "defines structs, unions, enums, typedefs from C source",
    "Types.apply": "lays a type over the bytes at ref",
    "Gui.context": "what the user looks at: tool, program, address, function, selection, open dialogs",
    "Gui.show": "moves the user's listing to ref",
    "Shared.status": "versioned, checked_out, exclusive, version, latest_version, unsaved, can_add / can_checkout / can_checkin / can_update",
    "Shared.add": "shares a private file as version 1. Check checked_out afterwards",
    "Shared.checkout": "needed before edits can be saved; exclusive=True avoids merges, which headless Ghidra cannot do",
    "Shared.checkin": "commits a saved version. Check checked_out after requesting release",
    "Shared.update": "follows the latest version on the server",
    "Shared.undo_checkout": "discards the changes since the checkout; keep=True leaves them as '<name>.keep'",
    "Bsim.url": "without the password",
    "Bsim.status": "reachable, database, description, executables",
    "Bsim.query": "[{function, address, matches: [{executable, function, address, similarity, confidence, architecture, url}]}]; refs=None: every function",
}

_HEADER = """\
# Names in every execute call: db (below), program / currentProgram (Ghidra Program), flat (FlatProgramAPI),
#   monitor (this call's TaskMonitor), programs (db of other open programs, by name), search(query), _ (previous result).
#   Variables, imports and functions you define persist between calls. `from ghidra... import ...` works.
# Result: the value of the last expression (or of a variable named `result`); print() output is returned too.
# Ref = function or symbol name | int | "0x401000" | Address | Function | Symbol | String | Data | Instruction | Xref.
# An Xref uses its source address. For a Segment, pass db.segments[0].start. Refs = one Ref or a list of them.
# Model addresses are ints (hex in results) or qualified strings like EXTMEM:0020. model.raw is the Ghidra object.
# Use functions and symbols with their own program's db. Pass a Symbol to rename that exact label.
# Writes: each db write method is one undoable step ("Mecha: ..."). Raw Ghidra API writes must run inside
#   db.write("description", fn). Group many edits in one db.write (undo history holds 50 steps).{write_note}
# Large results are cut to fit; the full value stays in `_` for the next call (e.g. `_[100:200]`).
# Anything not listed here: search("what you need") covers this API, recipes and the whole Ghidra API."""

_MODEL_ORDER = ("Segment", "Symbol", "Xref", "String", "Instruction", "Variable", "DataType", "Data")


def _annotation(text: Any) -> str:
    if text is inspect.Signature.empty or text is None:
        return ""
    value = text if isinstance(text, str) else getattr(text, "__name__", str(text))
    return value.replace("Refs", "Ref | list[Ref]") if value == "Refs" else value


def _signature(function: Any) -> str:
    signature = inspect.signature(function)
    parts: list[str] = []
    keyword_marker = False
    for parameter in signature.parameters.values():
        if parameter.name == "self":
            parts.append("self")
            continue
        if parameter.kind is inspect.Parameter.KEYWORD_ONLY and not keyword_marker:
            parts.append("*")
            keyword_marker = True
        text = parameter.name
        annotation = _annotation(parameter.annotation)
        if annotation:
            text += f": {annotation}"
        if parameter.default is not inspect.Parameter.empty:
            text += f" = {parameter.default!r}" if annotation else f"={parameter.default!r}"
        parts.append(text)
    returns = _annotation(signature.return_annotation)
    return f"({', '.join(parts)})" + (f" -> {returns}" if returns else "")


def public_members(cls: type) -> list[tuple[str, str, Any]]:
    """``(name, kind, object)`` of a class's documented surface, in definition order."""
    members: list[tuple[str, str, Any]] = []
    for name in getattr(cls, "__annotations__", {}):
        if not name.startswith("_"):
            members.append((name, "attribute", cls.__annotations__[name]))
    for name, value in vars(cls).items():
        if name.startswith("_") or name in ("to_wire", "FIELDS", "raw", "dispose"):
            continue
        if isinstance(value, property):
            members.append((name, "property", value))
        elif inspect.isfunction(value):
            members.append((name, "method", value))
    return members


def _class_block(cls: type, title: str, comment: str) -> list[str]:
    lines = [f"class {title}:" + (f"  # {comment}" if comment else "")]
    for name, kind, value in public_members(cls):
        note = NOTES.get(f"{cls.__name__}.{name}")
        suffix = f"  # {note}" if note else ""
        if kind == "attribute":
            lines.append(f"    {name}: {_annotation(value)}{suffix}")
        elif kind == "property":
            returns = _annotation(inspect.signature(value.fget).return_annotation)
            if returns == "Any":
                continue  # db.gui / db.shared / db.bsim get their own block when configured
            lines.append(f"    {name}: {returns}{suffix}")
        else:
            lines.append(f"    def {name}{_signature(value)}{suffix}")
    return lines


def _model_lines() -> list[str]:
    lines = []
    for name in _MODEL_ORDER:
        model = getattr(models, name)
        names = [f.name for f in dataclasses.fields(model) if f.name != "raw" and not f.name.startswith("_")]
        lines.append(f"# {name}: {', '.join(names)}")
    return lines


def _optional(module: str, name: str) -> type | None:
    try:
        return getattr(__import__(f"mecha_ghidra.api.{module}", fromlist=[name]), name)
    except Exception:
        return None


def optional_classes(features: dict[str, bool] | None) -> list[tuple[type, str, str]]:
    """``(class, access path, comment)`` for the parts of the API that depend on the configuration."""
    features = features or {}
    found = []
    for flag, module, name, path, comment in (
        ("gui", "gui", "Gui", "db.gui", "the user's Ghidra window (this server runs inside the Ghidra GUI)"),
        ("shared", "shared", "Shared", "db.shared", "version control of this program in the Ghidra Server project"),
        ("bsim", "bsim", "Bsim", "db.bsim", "function similarity search in the configured BSim database"),
    ):
        cls = _optional(module, name) if features.get(flag) else None
        if cls is not None:
            found.append((cls, path, comment))
    return found


def build_digest(features: dict[str, bool] | None = None) -> str:
    """The digest text for a server with the given features (see ``Settings.features``)."""
    features = features or {}
    write_note = ""
    if features.get("write") is False:
        write_note = "\n#   THIS SERVER IS READ-ONLY: write methods, db.write and db.save raise READ_ONLY."
    elif features.get("gui"):
        write_note = (
            "\n#   The user sees every write at once in Ghidra and can undo it. db.save() also saves the user's "
            "own unsaved changes: save only when asked."
        )
    lines = [_HEADER.format(write_note=write_note)]
    lines.extend(_class_block(Database, "Database", "this is `db`"))
    lines.extend(
        _class_block(Functions, "Functions", "db.functions: len(), iteration, `in`, [ref]; functions with a body")
    )
    lines.extend(
        _class_block(Function, "Function", "from db.function(ref), db.functions[ref], iteration; fields are live")
    )
    lines.extend(_class_block(Types, "Types", "db.types"))
    for cls, path, comment in optional_classes(features):
        lines.extend(_class_block(cls, cls.__name__, f"{path}: {comment}"))
    lines.extend(_model_lines())
    return "\n".join(lines)


__all__ = ["NOTES", "build_digest", "optional_classes", "public_members"]
