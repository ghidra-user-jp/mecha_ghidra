"""The ``search`` tool: one index over the ``db`` API, recipes, notes and the Ghidra javadoc.

Tiers, best first:

1. the curated API and recipes (task-phrased, executed by the test-suite);
2. Ghidra's javadoc (8,853 class JSON files inside ``docs/GhidraAPI_javadoc.zip``),
   ranked with package priors because raw BM25 over it returns GUI and
   database-implementation classes for plain questions;
3. live reflection for an exact class name the javadoc JSON lacks.

Pure-Python BM25: about 1.3 s to read and index the javadoc, a few ms per
query, so there is no on-disk cache.  "to" and "from" are not stop words —
dropping "to" ranks ``getReferencesFrom`` above ``getReferencesTo``.
"""

from __future__ import annotations

import inspect
import json
import math
import re
import threading
import zipfile
from array import array
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from mecha_ghidra.api import Database, Function, Functions, Types, models
from mecha_ghidra.docs.digest import _signature, optional_classes, public_members
from mecha_ghidra.docs.notes import NOTES as CONCEPT_NOTES

JAVADOC_ZIP = "docs/GhidraAPI_javadoc.zip"
DEFAULT_LIMIT = 8
MAX_LIMIT = 30
MAX_DETAIL_METHODS = 120
_STOP_WORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "of",
        "in",
        "on",
        "at",
        "is",
        "are",
        "be",
        "for",
        "with",
        "and",
        "or",
        "how",
        "do",
        "i",
        "can",
        "what",
        "which",
        "that",
        "this",
        "it",
        "by",
        "as",
    ]
)
_TOKEN = re.compile(r"[A-Za-z][a-z]+|[A-Z]+(?![a-z])|[0-9]+")
_WORD = re.compile(r"[A-Za-z0-9_]+")

# Javadoc packages a reverse engineer asks about, and the ones that only add noise.
_PACKAGE_PRIORS = (
    ("ghidra.program.model.listing", 1.5),
    ("ghidra.program.model.symbol", 1.5),
    ("ghidra.program.model.address", 1.4),
    ("ghidra.program.model.mem", 1.4),
    ("ghidra.program.model.data", 1.3),
    ("ghidra.program.model.pcode", 1.3),
    ("ghidra.program.model", 1.2),
    ("ghidra.program.flatapi", 1.5),
    ("ghidra.app.decompiler", 1.5),
    ("ghidra.app.cmd", 1.2),
    ("ghidra.util.task", 1.1),
    ("ghidra.program.util", 1.1),
    ("ghidra.framework.model", 1.0),
    ("ghidra.app.util", 0.9),
    ("ghidra.program.database", 0.45),
    ("ghidra.app.plugin", 0.4),
    ("ghidra.trace", 0.3),
    ("ghidra.app.util.bin.format", 0.4),
    ("ghidra.features", 0.5),
    ("ghidra.dbg", 0.3),
    ("ghidra.debug", 0.4),
    ("docking", 0.25),
    ("generic", 0.5),
    ("help", 0.2),
    ("resources", 0.3),
    ("db", 0.5),
    ("agent", 0.2),
    ("sarif", 0.2),
)


# Words people use for a task that the docstring of the matching db method does not contain.
_API_KEYWORDS = {
    "db.info": "program metadata architecture processor hash md5 sha256 file format image base",
    "db.segments": "sections memory map blocks permissions",
    "db.entry_points": "entry point main start exported functions",
    "db.function": "get function by name address lookup find function at",
    "db.decompile": "pseudocode c code decompiler source batch many functions",
    "db.disassemble": "assembly instructions disasm listing opcodes",
    "db.callgraph": "call graph call tree callers callees hierarchy",
    "db.strings": "string literals text list strings search strings",
    "db.xrefs_to": "cross references xrefs address who calls or uses callers references to",
    "db.xrefs_from": "cross references xrefs outgoing calls references from callees",
    "db.symbols": "labels names symbol table search symbol",
    "db.imports": "imported functions api dll library import table",
    "db.exports": "exported functions export table",
    "db.data_at": "data item variable global value at address",
    "db.bytes": "read memory bytes dump hex",
    "db.read_int": "read integer dword qword word pointer value memory",
    "db.read_cstring": "read string memory null terminated",
    "db.search_bytes": "find byte pattern signature hex wildcard mask opcode search memory",
    "db.search_text": "find text raw memory go rust string missing",
    "db.comments": "get comment read comment",
    "db.address": "convert address toAddr object",
    "db.rename": "rename function label symbol set name",
    "db.set_comment": "add comment annotate note write comment",
    "db.patch_bytes": "patch modify write bytes memory",
    "db.write": "transaction raw ghidra api write group edits atomic",
    "db.undo": "undo revert rollback change",
    "db.save": "save program persist project",
    "db.analyze": "auto analysis analyze run analyzers",
    "db.functions.find": "search functions by name pattern regex list functions",
    "db.functions.containing": "function containing address which function",
    "db.functions.create": "create define function at address",
    "Function.callers": "who calls this function calling functions",
    "Function.callees": "called functions what does it call",
    "Function.strings": "strings used by function referenced strings",
    "Function.variables": "local variables parameters arguments",
    "Function.high_function": "pcode high function syntax tree varnode decompiler internals",
    "Function.rename": "rename function set name",
    "Function.set_signature": "prototype signature return type parameters set function type",
    "Function.set_comment": "function comment header plate annotate",
    "Function.rename_variable": "rename local variable parameter",
    "Function.set_variable_type": "retype variable change type parameter local",
    "db.types.get": "data type lookup struct definition members fields",
    "db.types.find": "search data types structs enums",
    "db.types.parse_c": "create struct structure union enum typedef define type c header",
    "db.types.apply": "apply data type struct at address set data type create data",
}
CURATED_MIN_COVERAGE = 0.6


def tokenize(text: str) -> list[str]:
    """Lower-case words, with camelCase and snake_case identifiers also split into their parts."""
    tokens: list[str] = []
    for word in _WORD.findall(text):
        parts = [part.lower() for chunk in word.split("_") for part in _TOKEN.findall(chunk)]
        whole = word.lower().replace("_", "")
        if len(parts) > 1 and whole:
            tokens.append(whole)
        tokens.extend(parts)
    normalized = []
    for token in tokens:
        if token in _STOP_WORDS:
            continue
        plural = len(token) > 3 and token.endswith("s") and not token.endswith("ss")
        normalized.append(token[:-1] if plural else token)
    return normalized


@dataclass
class Entry:
    name: str
    kind: str  # api | recipe | note | class | method
    summary: str
    signature: str = ""
    detail: str = ""
    weight: float = 1.0
    source: tuple[str, str] | None = field(default=None, repr=False)  # (zip member, method name)
    keywords: str = ""
    parents: tuple[str, ...] = ()

    @property
    def lookup_id(self) -> str:
        if self.kind == "method":
            return f"{self.detail}.{self.name.rsplit('.', 1)[-1]}"
        return self.name

    def hit(self) -> dict[str, Any]:
        hit = {"name": self.name, "kind": self.kind, "summary": self.summary}
        if self.source:
            hit["id"] = self.lookup_id
            if self.kind == "method":
                hit["declared_by"] = self.detail
        if self.signature:
            hit["signature"] = self.signature
        return hit


class Bm25:
    """BM25 with a name field that counts three times as much as the text field."""

    K1 = 1.4
    B = 0.6
    NAME_WEIGHT = 3.0

    def __init__(self) -> None:
        self._postings: dict[str, tuple[array, array]] = {}
        self._pending: dict[str, list[tuple[int, float]]] = {}
        self._lengths: list[float] = []
        self._average = 1.0

    def add(self, name: str, text: str) -> int:
        doc = len(self._lengths)
        frequencies: dict[str, float] = {}
        for token in tokenize(name):
            frequencies[token] = frequencies.get(token, 0.0) + self.NAME_WEIGHT
        for token in tokenize(text):
            frequencies[token] = frequencies.get(token, 0.0) + 1.0
        for token, frequency in frequencies.items():
            self._pending.setdefault(token, []).append((doc, frequency))
        self._lengths.append(sum(frequencies.values()) or 1.0)
        return doc

    def finish(self) -> None:
        for token, postings in self._pending.items():
            docs, frequencies = self._postings.get(token, (array("I"), array("f")))
            docs.extend(doc for doc, _ in postings)
            frequencies.extend(frequency for _, frequency in postings)
            self._postings[token] = (docs, frequencies)
        self._pending = {}
        self._average = sum(self._lengths) / max(1, len(self._lengths))

    def scores(self, query: str) -> dict[int, float]:
        total = len(self._lengths)
        scores: dict[int, float] = {}
        for token in dict.fromkeys(tokenize(query)):
            posting = self._postings.get(token)
            if posting is None:
                continue
            docs, frequencies = posting
            idf = math.log(1.0 + (total - len(docs) + 0.5) / (len(docs) + 0.5))
            for doc, frequency in zip(docs, frequencies):
                norm = self.K1 * (1.0 - self.B + self.B * self._lengths[doc] / self._average)
                scores[doc] = scores.get(doc, 0.0) + idf * frequency * (self.K1 + 1.0) / (frequency + norm)
        return scores


# --------------------------------------------------------------------------- curated entries


def _first_sentence(text: str | None) -> str:
    cleaned = re.sub(r"<[^>]+>", "", inspect.cleandoc(text or "")).strip()
    first = re.split(r"(?<=[.!?])\s|\n\n", cleaned, maxsplit=1)[0]
    return " ".join(first.split())[:240]


def api_entries(features: dict[str, bool] | None = None) -> list[Entry]:
    entries: list[Entry] = []
    classes: list[tuple[type, str]] = [
        (Database, "db"),
        (Functions, "db.functions"),
        (Function, "Function"),
        (Types, "db.types"),
    ]
    classes.extend((cls, path) for cls, path, _comment in optional_classes(features))
    for cls, path in classes:
        for name, kind, value in public_members(cls):
            if kind == "attribute":
                continue
            target = value.fget if kind == "property" else value
            doc = inspect.cleandoc(target.__doc__ or "")
            if kind == "property":
                returns = inspect.signature(target).return_annotation
                signature = f"{path}.{name}: {returns}"
            else:
                signature = f"{path}.{name}{_signature(target).replace('(self, ', '(').replace('(self)', '()')}"
            entries.append(
                Entry(
                    name=f"{path}.{name}",
                    kind="api",
                    summary=_first_sentence(doc),
                    signature=signature,
                    detail=f"{signature}\n\n{doc}",
                    weight=2.2,
                    keywords=_API_KEYWORDS.get(f"{path}.{name}", ""),
                )
            )
    for name in ("ProgramInfo", "Segment", "Symbol", "Xref", "String", "Instruction", "Variable", "DataType", "Data"):
        model = getattr(models, name)
        names = [item for item in model.__dataclass_fields__ if item != "raw" and not item.startswith("_")]
        doc = inspect.cleandoc(model.__doc__ or "")
        entries.append(
            Entry(
                name=name,
                kind="api",
                summary=_first_sentence(doc),
                signature=f"{name}({', '.join(names)})",
                detail=f"{name} fields: {', '.join(names)}; .raw is the Ghidra object.\n\n{doc}",
                weight=1.6,
            )
        )
    return entries


def recipe_sources() -> dict[str, str]:
    """``{name: source}`` of every recipe shipped in ``mecha_ghidra/docs/recipes``."""
    found: dict[str, str] = {}
    root = resources.files("mecha_ghidra.docs") / "recipes"
    for item in sorted(root.iterdir(), key=lambda entry: entry.name):
        if item.name.endswith(".py") and not item.name.startswith("_"):
            found[item.name[:-3]] = item.read_text(encoding="utf-8")
    return found


def split_recipe(source: str) -> tuple[str, str, str]:
    """``(title, notes, code)``: the docstring's first line, its remaining lines, the code."""
    match = re.match(r'\s*"""(.*?)"""\s*', source, re.DOTALL)
    if not match:
        return "", "", source.strip()
    doc = inspect.cleandoc(match.group(1))
    title, _, notes = doc.partition("\n")
    return title.strip(), notes.strip(), source[match.end() :].strip()


def recipe_requirements(notes: str) -> set[str]:
    """Features a recipe needs, from a ``Requires: gui, write`` line in its docstring."""
    match = re.search(r"^Requires:\s*(.+)$", notes, re.MULTILINE)
    return {item.strip() for item in match.group(1).split(",")} if match else set()


def recipe_entries(features: dict[str, bool] | None = None) -> list[Entry]:
    features = features or {}
    entries = []
    for name, source in recipe_sources().items():
        title, notes, code = split_recipe(source)
        needs = recipe_requirements(notes) - {"write"}
        if any(not features.get(need) for need in needs):
            continue
        entries.append(
            Entry(
                name=f"recipe:{name}",
                kind="recipe",
                summary=title,
                detail=f"# {title}\n" + (f"# {notes}\n" if notes else "") + code,
                weight=2.0,
            )
        )
    return entries


def note_entries() -> list[Entry]:
    return [
        Entry(name=name, kind="note", summary=_first_sentence(text), detail=text, weight=1.8)
        for name, text in CONCEPT_NOTES.items()
    ]


# --------------------------------------------------------------------------- javadoc


def _package_prior(package: str, class_name: str) -> float:
    prior = 0.8
    for prefix, weight in _PACKAGE_PRIORS:
        if package == prefix or package.startswith(prefix + "."):
            prior = weight
            break
    if class_name.endswith(("DB", "Impl", "Stub", "Adapter", "Dummy")) or "Test" in class_name:
        prior *= 0.6
    if class_name.endswith(("Action", "Plugin", "Provider", "Dialog", "Panel", "Listener", "Handler", "Model")):
        prior *= 0.6
    return prior


def _java_signature(method: dict[str, Any]) -> str:
    params = ", ".join(f"{param['type_short']} {param['name']}" for param in method.get("params", ()))
    returns = method.get("return", {}).get("type_short", "void")
    static = "static " if method.get("static") else ""
    return f"{static}{returns} {method['name']}({params})"


def javadoc_entries(zip_path: Path) -> list[Entry]:
    entries: list[Entry] = []
    with zipfile.ZipFile(zip_path) as archive:
        for member in archive.namelist():
            if not member.endswith(".json") or not member.startswith("api/"):
                continue
            try:
                data = json.loads(archive.read(member))
            except (ValueError, KeyError):
                continue
            path = member[4:-5]
            package, _, _simple = path.rpartition("/")
            package = package.replace("/", ".")
            class_name = str(data.get("name") or _simple)
            if data.get("access") not in (None, "public"):
                continue
            prior = _package_prior(package, class_name)
            qualified = f"{package}.{class_name}" if package else class_name
            grouped: dict[str, list[dict[str, Any]]] = {}
            for method in data.get("methods", ()):
                if method.get("access") == "public" and method.get("name") != "<init>":
                    grouped.setdefault(method["name"], []).append(method)
            entries.append(
                Entry(
                    name=qualified,
                    kind="class",
                    summary=_first_sentence(data.get("comment")) or f"class in {package}",
                    detail=" ".join(grouped),
                    weight=prior,
                    source=(member, ""),
                    parents=tuple(
                        str(parent).split("<", 1)[0]
                        for parent in [data.get("extends"), *(data.get("implements") or ())]
                        if parent
                    ),
                )
            )
            for method_name, overloads in grouped.items():
                first = overloads[0]
                signature = _java_signature(first) + (
                    f"  (+{len(overloads) - 1} overloads)" if len(overloads) > 1 else ""
                )
                entries.append(
                    Entry(
                        name=f"{class_name}.{method_name}",
                        kind="method",
                        summary=_first_sentence(first.get("comment")),
                        signature=signature,
                        detail=qualified,
                        weight=prior,
                        source=(member, method_name),
                    )
                )
    return entries


@lru_cache(maxsize=128)
def _javadoc_detail(zip_path: Path, _version: tuple[int, int, int], member: str, method_name: str) -> str:
    """Cache the rendered text, leaving no archive handle open between requests."""
    with zipfile.ZipFile(zip_path) as archive:
        data = json.loads(archive.read(member))
    qualified = member[4:-5].replace("/", ".")
    if method_name:
        lines = [f"{qualified}.{method_name}"]
        for method in data.get("methods", ()):
            if method.get("name") != method_name or method.get("access") != "public":
                continue
            lines.append("")
            lines.append(_java_signature(method))
            doc = inspect.cleandoc(re.sub(r"<[^>]+>", "", method.get("javadoc") or method.get("comment") or ""))
            if doc:
                lines.append(doc)
        return "\n".join(lines)
    lines = [f"class {qualified}"]
    if data.get("extends") and data["extends"] != "java.lang.Object":
        lines.append(f"extends {data['extends']}")
    if data.get("implements"):
        lines.append("implements " + ", ".join(data["implements"]))
    comment = inspect.cleandoc(re.sub(r"<[^>]+>", "", data.get("comment") or ""))
    if comment:
        lines += ["", comment[:1500]]
    lines += ["", f"from {qualified.rpartition('.')[0]} import {data.get('name')}", "", "Public methods:"]
    shown = 0
    for method in data.get("methods", ()):
        if method.get("access") != "public" or method.get("name") == "<init>":
            continue
        if shown >= MAX_DETAIL_METHODS:
            lines.append("  ... more; search('Class.method') for one of them")
            break
        lines.append("  " + _java_signature(method))
        shown += 1
    constants = [
        item["name"] for item in data.get("fields", ()) if item.get("static") and item.get("access") == "public"
    ]
    if constants:
        lines += ["", "Constants: " + ", ".join(constants[:60])]
    return "\n".join(lines)


def _reflect(class_name: str) -> str | None:
    """Method list of a class by its fully qualified name, straight from the running JVM."""
    import sys

    jpype = sys.modules.get("jpype")
    if jpype is None or not jpype.isJVMStarted() or "." not in class_name:
        return None
    try:
        java_class = jpype.JClass(class_name).class_
    except Exception:
        return None
    lines = [f"class {class_name}  (from the running JVM; no javadoc available)", "", "Public methods:"]
    seen: set[str] = set()
    for method in java_class.getMethods():
        params = ", ".join(str(param.getSimpleName()) for param in method.getParameterTypes())
        text = f"  {method.getReturnType().getSimpleName()} {method.getName()}({params})"
        if text not in seen and str(method.getDeclaringClass().getName()) != "java.lang.Object":
            seen.add(text)
            lines.append(text)
        if len(seen) >= MAX_DETAIL_METHODS:
            break
    return "\n".join(lines)


# --------------------------------------------------------------------------- the index


class SearchIndex:
    def __init__(self, features: dict[str, bool] | None = None, ghidra_path: Path | None = None):
        self.features = features or {}
        self._zip = None if ghidra_path is None else Path(ghidra_path) / JAVADOC_ZIP
        self._lock = threading.Lock()
        self._curated = api_entries(self.features) + recipe_entries(self.features) + note_entries()
        self._curated_index = self._build(self._curated)
        self._curated_tokens = [
            set(tokenize(f"{entry.name} {entry.summary} {entry.detail} {entry.keywords}")) for entry in self._curated
        ]
        self._javadoc: list[Entry] = []
        self._javadoc_index: Bm25 | None = None
        self.javadoc_state = "unavailable" if self._zip is None or not self._zip.is_file() else "pending"
        self._by_name: dict[str, list[Entry]] = {}
        self._register(self._curated)

    @staticmethod
    def _build(entries: list[Entry]) -> Bm25:
        index = Bm25()
        for entry in entries:
            index.add(entry.name, f"{entry.summary} {entry.detail} {entry.keywords}")
        index.finish()
        return index

    def _register(self, entries: list[Entry]) -> None:
        for entry in entries:
            keys = {entry.name.lower(), entry.name.rsplit(".", 1)[-1].lower()}
            if entry.kind == "recipe":
                keys.add(entry.name.split(":", 1)[1].lower())
            if entry.kind == "method":
                keys.discard(entry.name.rsplit(".", 1)[-1].lower())  # bare method names are too ambiguous
                keys.add(f"{entry.detail}.{entry.name.rsplit('.', 1)[-1]}".lower())
            for key in keys:
                self._by_name.setdefault(key, []).append(entry)

    def build_javadoc(self) -> None:
        """Read and index the javadoc (about a second); safe to run on a background thread."""
        if self.javadoc_state != "pending" or self._zip is None:
            return
        self.javadoc_state = "indexing"
        try:
            entries = javadoc_entries(self._zip)
            index = self._build(entries)
        except Exception as exc:
            self.javadoc_state = f"failed: {type(exc).__name__}: {exc}"
            return
        with self._lock:
            self._javadoc, self._javadoc_index = entries, index
            self._register(entries)
            self.javadoc_state = "ready"

    def build_javadoc_async(self) -> threading.Thread:
        thread = threading.Thread(target=self.build_javadoc, name="mecha-index", daemon=True)
        thread.start()
        return thread

    # ---- queries

    def _exact(self, query: str, scope: str) -> Entry | None:
        spelling = query.strip().strip("`").rstrip("()")
        key = spelling.lower()
        candidates = self._by_name.get(key, [])
        if not candidates and scope in ("all", "ghidra") and "." in key:
            receiver, method = key.rsplit(".", 1)
            classes = [entry for entry in self._by_name.get(receiver, ()) if entry.kind == "class"]
            seen = set()
            while classes and not candidates:
                parents = {parent.lower() for entry in classes for parent in entry.parents} - seen
                seen.update(parents)
                candidates = [
                    entry
                    for parent in sorted(parents)
                    for entry in self._by_name.get(f"{parent}.{method}", ())
                    if entry.kind == "method"
                ]
                classes = [
                    entry for parent in parents for entry in self._by_name.get(parent, ()) if entry.kind == "class"
                ]
        if scope == "api":
            candidates = [entry for entry in candidates if entry.kind in ("api", "note")]
        elif scope == "recipes":
            candidates = [entry for entry in candidates if entry.kind == "recipe"]
        elif scope == "ghidra":
            candidates = [entry for entry in candidates if entry.kind in ("class", "method")]
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda entry: (entry.lookup_id == spelling, entry.kind in ("api", "note", "recipe"), entry.weight),
        )

    def detail(self, entry: Entry) -> str:
        if entry.source is not None and self._zip is not None:
            try:
                stat = self._zip.stat()
                version = (stat.st_ino, stat.st_size, stat.st_mtime_ns)
                return _javadoc_detail(self._zip, version, *entry.source)
            except Exception:
                return f"{entry.name}: {entry.summary}"
        return entry.detail

    def _curated_hits(self, query: str, scope: str) -> list[Entry]:
        """Curated entries that cover most of the query's words, best first."""
        wanted = set(tokenize(query))
        if not wanted:
            return []
        ranked: list[tuple[float, float, Entry]] = []
        for doc, score in self._curated_index.scores(query).items():
            entry = self._curated[doc]
            if scope == "api" and entry.kind == "recipe":
                continue
            if scope == "recipes" and entry.kind != "recipe":
                continue
            coverage = len(wanted & self._curated_tokens[doc]) / len(wanted)
            if coverage >= CURATED_MIN_COVERAGE:
                ranked.append((coverage, score * entry.weight, entry))
        ranked.sort(key=lambda item: (-item[0], -item[1]))
        return [entry for _coverage, _score, entry in ranked]

    def _javadoc_hits(self, query: str) -> list[Entry]:
        if self._javadoc_index is None:
            return []
        ranked = [(score * self._javadoc[doc].weight, doc) for doc, score in self._javadoc_index.scores(query).items()]
        ranked.sort(key=lambda item: -item[0])
        return [self._javadoc[doc] for _score, doc in ranked[: MAX_LIMIT * 2]]

    def _ranked(self, query: str, scope: str, limit: int) -> list[Entry]:
        """Curated hits first (at most about two thirds of the page), then the Ghidra API."""
        curated = self._curated_hits(query, scope) if scope in ("all", "api", "recipes") else []
        javadoc = self._javadoc_hits(query) if scope in ("all", "ghidra") else []
        if not javadoc:
            return curated[:limit]
        reserved = min(len(curated), max(1, limit * 2 // 3))
        return curated[:reserved] + javadoc[: limit - reserved]

    def search(self, query: str, scope: str = "all", limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
        """Hits for ``query``; an exact name also returns its full ``detail``."""
        scope = scope if scope in ("all", "api", "recipes", "ghidra") else "all"
        limit = max(1, min(MAX_LIMIT, int(limit)))
        result: dict[str, Any] = {"status": "ok", "query": query}
        exact = self._exact(query, scope)
        if exact is not None:
            result["detail"] = {"name": exact.name, "kind": exact.kind, "text": self.detail(exact)}
            if exact.source:
                result["detail"]["id"] = exact.lookup_id
                if exact.kind == "method":
                    result["detail"]["declared_by"] = exact.detail
        elif re.fullmatch(r"[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)+", query.strip()):
            reflected = _reflect(query.strip())
            if reflected:
                result["detail"] = {"name": query.strip(), "kind": "class", "text": reflected}
        hits = [entry.hit() for entry in self._ranked(query, scope, limit + 1) if entry is not exact][:limit]
        result["results"] = hits
        if self.javadoc_state != "ready" and scope in ("all", "ghidra"):
            result["ghidra_api"] = (
                "The Ghidra javadoc is still being indexed; search again in a moment for Ghidra classes."
                if self.javadoc_state in ("pending", "indexing")
                else f"The Ghidra javadoc is not searchable here ({self.javadoc_state}); db API, recipes and notes are."
            )
        if not hits and "detail" not in result:
            result["hint"] = "Try fewer or different words, or an exact name such as 'db.strings' or 'DecompInterface'."
        elif hits:
            result["hint"] = "Pass a result's id (or name if it has no id) to get its full text."
        return result


__all__ = ["Bm25", "Entry", "SearchIndex", "recipe_requirements", "recipe_sources", "split_recipe", "tokenize"]
