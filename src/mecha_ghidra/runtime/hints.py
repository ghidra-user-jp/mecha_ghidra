"""Turn an exception from model-written code into a way to fix it.

In the experiment more than half of the IDA arm's failed ``execute_python``
calls were guessed attribute names.  A hint that names the right attribute (or
lists the few that exist) usually saves the follow-up search call.
"""

from __future__ import annotations

import builtins
import dataclasses
import difflib
import re
from typing import Any

# Words models use interchangeably; each group maps to whatever name really exists.
_SYNONYM_GROUPS = (
    ("address", "addr", "ea", "start", "entry", "entry_point", "entrypoint", "offset", "start_ea", "min_address"),
    ("function", "func", "fn", "fun", "routine"),
    ("functions", "funcs", "fns", "routines"),
    ("name", "label", "symbol_name"),
    ("comment", "cmt", "comments"),
    ("instruction", "insn", "instr", "inst"),
    ("instructions", "insns", "instrs", "disasm", "disassembly", "disassemble"),
    ("decompile", "pseudocode", "decomp", "decompiled", "c_code", "decompile_function"),
    ("xrefs_to", "xrefs", "refs_to", "references_to", "get_xrefs_to", "crefs_to", "callers_of"),
    ("xrefs_from", "refs_from", "references_from", "get_xrefs_from"),
    ("callers", "calling_functions", "called_by", "get_callers"),
    ("callees", "called_functions", "calls", "get_callees"),
    ("size", "length", "len", "byte_size"),
    ("value", "text", "string", "str", "content", "contents"),
    ("strings", "get_strings", "defined_strings"),
    ("segments", "sections", "memory_blocks", "blocks"),
    ("imports", "imported", "import_table"),
    ("exports", "exported", "export_table"),
    ("bytes", "read", "read_bytes", "get_bytes", "read_memory"),
    ("signature", "prototype", "proto", "type_signature"),
    ("rename", "set_name", "setname"),
    ("variables", "locals", "local_variables", "vars", "lvars", "parameters", "params"),
    ("types", "data_types", "datatypes", "structs", "structures"),
    ("search_bytes", "find_bytes", "find_binary", "search_binary"),
    ("search_text", "find_text", "find_string"),
    ("info", "metadata", "meta", "program_info"),
    ("namespace", "parent", "class_name"),
)
_SYNONYMS: dict[str, tuple[str, ...]] = {word: group for group in _SYNONYM_GROUPS for word in group}

_FLAT_HINT = "FlatProgramAPI helpers live on `flat` (flat.{name}(...)); GhidraScript fields other than currentProgram are not defined."
_IDA_HINT = (
    "This server drives Ghidra, not IDA: IDAPython modules do not exist here. "
    "Use `db` (see the execute tool description) or search('...') for the Ghidra equivalent."
)
_NO_TRANSACTION_HINT = (
    "Ghidra rejects writes outside a transaction. Use a db write method (db.rename, f.set_comment, "
    "f.set_signature, db.types.apply, ...) or wrap raw Ghidra API writes: db.write('what this does', lambda: ...)."
)
_RETURN_HINT = (
    "Top-level `return` is not allowed. End the code with an expression (its value is the result) "
    "or assign `result = ...`."
)
_GHIDRA_SCRIPT_FIELDS = {
    "currentAddress",
    "currentLocation",
    "currentSelection",
    "currentHighlight",
    "state",
    "askString",
    "askInt",
    "askYesNo",
    "askAddress",
    "askFile",
    "println",
    "printf",
    "popup",
}


def _public_names(obj: Any) -> list[str]:
    try:
        return [name for name in dir(obj) if not name.startswith("_")]
    except Exception:
        return []


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in rest)


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


def suggest_names(name: str, candidates: list[str], limit: int = 3) -> list[str]:
    """Candidates that most likely stand for ``name``: synonyms first, then spelling."""
    pool = list(dict.fromkeys(candidates))
    lowered = {candidate.lower(): candidate for candidate in pool}
    found: list[str] = []

    def add(candidate: str | None) -> None:
        if candidate and candidate not in found and candidate != name:
            found.append(candidate)

    for variant in (name, _snake(name), _camel(name)):
        add(lowered.get(variant.lower()))
        for prefix in ("get", "is", "get_"):
            add(lowered.get((prefix + variant).lower()))
        stripped = re.sub(r"^(get_?|is_?)", "", variant, flags=re.IGNORECASE)
        add(lowered.get(stripped.lower()))
        add(lowered.get(_snake(stripped)))
    for word in _SYNONYMS.get(_snake(name), ()):
        add(lowered.get(word))
        add(lowered.get(_camel(word).lower()))
        add(lowered.get(("get" + word.replace("_", "")).lower()))
    for close in difflib.get_close_matches(name, pool, n=limit, cutoff=0.7):
        add(close)
    return found[:limit]


def _describe_fields(obj: Any) -> str | None:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        fields = [field.name for field in dataclasses.fields(obj) if not field.name.startswith("_")]
        methods = [
            name for name in _public_names(obj) if name not in fields and callable(getattr(type(obj), name, None))
        ]
        text = f"{type(obj).__name__} fields: {', '.join(fields)}"
        if methods:
            text += f"; methods: {', '.join(methods)}"
        return text
    return None


def _is_java(obj: Any) -> bool:
    return type(obj).__module__.startswith(("java", "ghidra", "db", "docking", "generic", "utility", "jpype"))


def _attribute_hints(exc: AttributeError) -> list[str]:
    name = getattr(exc, "name", None)
    obj = getattr(exc, "obj", None)
    hints: list[str] = []
    if name is None:
        return hints
    if obj is None:
        hints.append(
            "A lookup returned None (nothing found). Check for None first; db.function(ref) and "
            "db.functions[ref] raise a descriptive error instead of returning None."
        )
        return hints
    suggestions = suggest_names(name, _public_names(obj))
    if suggestions:
        hints.append("Did you mean: " + ", ".join(f".{suggestion}" for suggestion in suggestions) + "?")
    described = _describe_fields(obj)
    if described:
        hints.append(described)
    elif _is_java(obj):
        if not suggestions:
            hints.append(
                f"{type(obj).__name__} is a Ghidra/Java object: its methods are camelCase. "
                f"search('{type(obj).__name__.rsplit('.', 1)[-1]}') lists them."
            )
    elif not suggestions:
        hints.append(f"search('{name}') looks the name up in the db API and the Ghidra API.")
    return hints


def _name_hints(exc: NameError, namespace: dict[str, Any] | None) -> list[str]:
    name = getattr(exc, "name", None)
    if not name:
        match = re.search(r"name '([^']+)'", str(exc))
        name = match.group(1) if match else None
    if not name:
        return []
    if name in ("idaapi", "idc", "idautils", "ida_funcs", "ida_bytes", "ida_hexrays", "ida_domain") or name.startswith(
        "ida_"
    ):
        return [_IDA_HINT]
    namespace = namespace or {}
    flat = namespace.get("flat")
    if name in _GHIDRA_SCRIPT_FIELDS:
        return [
            _FLAT_HINT.format(name=name) if flat is not None and hasattr(flat, name) else _FLAT_HINT.format(name="…")
        ]
    if flat is not None:
        try:
            if hasattr(flat, name):
                return [_FLAT_HINT.format(name=name)]
        except Exception:
            pass
    candidates = [key for key in namespace if not key.startswith("_")] + dir(builtins)
    suggestions = suggest_names(name, candidates)
    db = namespace.get("db")
    if db is not None:
        on_db = suggest_names(name, _public_names(db), limit=2)
        if name in _public_names(db):
            return [f"`{name}` is an attribute of db: use db.{name}."]
        suggestions += [f"db.{candidate}" for candidate in on_db if f"db.{candidate}" not in suggestions]
    if suggestions:
        return ["Did you mean: " + ", ".join(suggestions[:4]) + "?"]
    return ["Names persist between execute calls only after they were assigned in a call that did not fail before it."]


def _exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in chain and len(chain) < 8:
        chain.append(current)
        java_cause = None
        get_cause = getattr(current, "getCause", None)
        if callable(get_cause):
            try:
                java_cause = get_cause()
            except Exception:
                java_cause = None
        current = java_cause or current.__cause__ or current.__context__
    return chain


def hints_for(exc: BaseException, namespace: dict[str, Any] | None = None) -> list[str]:
    """Hints for ``exc``, most specific first.  Never raises."""
    try:
        return _hints_for(exc, namespace)
    except Exception:
        return []


def _hints_for(exc: BaseException, namespace: dict[str, Any] | None) -> list[str]:
    hints: list[str] = []
    own_hint = getattr(exc, "hint", None)
    if isinstance(own_hint, str) and own_hint:
        hints.append(own_hint)
    text = str(exc)
    names = " ".join(type(link).__name__ for link in _exception_chain(exc))
    chain_text = " ".join(str(link) for link in _exception_chain(exc))

    if isinstance(exc, SyntaxError):
        message = exc.msg or ""
        if "'return' outside function" in message:
            hints.append(_RETURN_HINT)
        elif "'await' outside" in message or "asynchronous" in message:
            hints.append("`await` is not supported: the code runs synchronously on the program's thread.")
        elif "```" in (exc.text or ""):
            hints.append("Send plain Python source without Markdown code fences.")
    elif isinstance(exc, AttributeError):
        hints.extend(_attribute_hints(exc))
    elif isinstance(exc, NameError):
        hints.extend(_name_hints(exc, namespace))
    elif isinstance(exc, ModuleNotFoundError):
        module = exc.name or ""
        if module.startswith("ida") or module in ("idc", "idautils"):
            hints.append(_IDA_HINT)
        elif module.split(".")[0] in ("ghidra", "java", "docking", "generic", "db"):
            hints.append(f"No such Java package or class. search('{module.rsplit('.', 1)[-1]}') finds where it lives.")
        else:
            hints.append(
                f"'{module}' is not installed in the server's Python. The standard library, jpype and the "
                "whole Ghidra API (from ghidra... import ...) are available."
            )
    elif isinstance(exc, TypeError) and "No matching overloads" in text:
        hints.append(
            "A Java method was called with argument types it has no overload for. Ghidra methods take Address "
            "objects, not ints or strings: convert with db.address(x). Python lists are not Java arrays or "
            "collections; search('<method name>') shows the exact parameter types."
        )

    if "NoTransactionException" in names or "Transaction has not been started" in chain_text:
        hints.append(_NO_TRANSACTION_HINT)
    if "while transaction is open" in chain_text or "due to active transaction" in chain_text:
        hints.append(
            "A transaction is still open on the program, probably one started with program.startTransaction() "
            "and never ended. End it with program.endTransaction(id, True), or use db.write(...) instead."
        )
    if (
        "ConcurrentModificationException" in names
        or "has been deleted" in chain_text
        or "Object is stale" in chain_text
    ):
        hints.append(
            "That object no longer matches the database (after an undo, a rollback or a change made while "
            "iterating). Fetch it again, and collect items into a list before modifying them."
        )
    if "ClosedException" in names:
        hints.append("The program was closed. Call list_programs, then open_program again.")
    return list(dict.fromkeys(hints))


__all__ = ["hints_for", "suggest_names"]
