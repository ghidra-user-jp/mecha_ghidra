"""The API digest, the recipes and the search index (no JVM, no Ghidra installation)."""

from __future__ import annotations

import ast
import inspect
import json
import zipfile

import pytest

from mecha_ghidra.api import Database, Function, Functions, Types
from mecha_ghidra.docs.digest import NOTES, build_digest, public_members
from mecha_ghidra.docs.index import SearchIndex, recipe_requirements, recipe_sources, split_recipe, tokenize

DIGEST_BUDGET_CHARS = 8_000


def test_digest_fits_its_budget_and_names_the_whole_api():
    digest = build_digest({"write": True})
    assert len(digest) <= DIGEST_BUDGET_CHARS, len(digest)
    for cls in (Database, Functions, Function, Types):
        for name, kind, _value in public_members(cls):
            if kind == "property" and name in ("gui", "shared", "bsim"):
                continue
            assert f" {name}" in digest, f"{cls.__name__}.{name} is missing from the digest"


def test_digest_distinguishes_addressable_models_from_segment_bounds():
    digest = build_digest()
    refs = next(line for line in digest.splitlines() if line.startswith("# Ref ="))
    assert "any model" not in refs and "Segment" not in refs
    for model in ("Function", "Symbol", "String", "Data", "Instruction", "Xref"):
        assert model in refs
    assert "db.segments[0].start" in digest


def test_every_public_member_is_documented():
    for cls in (Database, Functions, Function, Types):
        for name, kind, value in public_members(cls):
            if kind == "attribute":
                continue
            target = value.fget if kind == "property" else value
            assert inspect.getdoc(target), f"{cls.__name__}.{name} has no docstring"


def test_digest_notes_refer_to_real_members():
    known = {
        f"{cls.__name__}.{name}"
        for cls in (Database, Functions, Function, Types)
        for name, _k, _v in public_members(cls)
    }
    optional = {key for key in NOTES if key.split(".")[0] in ("Gui", "Shared", "Bsim")}
    assert set(NOTES) - optional <= known


def test_digest_reflects_the_configuration():
    assert "READ-ONLY" in build_digest({"write": False})
    assert "READ-ONLY" not in build_digest({"write": True})
    plain = build_digest({"write": True})
    assert "class Gui" not in plain and "class Shared" not in plain and "class Bsim" not in plain


def test_recipes_are_valid_python_with_a_title():
    sources = recipe_sources()
    assert len(sources) >= 25
    for name, source in sources.items():
        title, notes, code = split_recipe(source)
        assert title, name
        tree = ast.parse(code)
        assert isinstance(tree.body[-1], ast.Expr), f"recipe {name} must end with an expression"
        assert recipe_requirements(notes) <= {"write", "gui", "shared", "bsim"}


def test_tokenizer_splits_identifiers_and_keeps_to_and_from():
    assert tokenize("getReferencesTo") == ["getreferencesto", "get", "reference", "to"]
    assert "from" in tokenize("xrefs_from")
    assert tokenize("the strings of a function") == ["string", "function"]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("decompile function", "db.decompile"),
        ("rename function", "db.rename"),
        ("who calls import", "recipe:callers_of_imports"),
        ("strings used by function", "Function.strings"),
        ("references to address", "db.xrefs_to"),
        ("set comment", "db.set_comment"),
        ("create struct", "db.types.parse_c"),
        ("run auto analysis", "db.analyze"),
        ("byte pattern search", "db.search_bytes"),
        ("go strings missing", "recipe:search_raw_text"),
        ("call arguments", "recipe:call_arguments"),
        ("read memory", "db.bytes"),
        ("undo change", "db.undo"),
    ],
)
def test_task_queries_find_the_curated_entry(query, expected):
    index = SearchIndex({"write": True})
    names = [hit["name"] for hit in index.search(query, limit=8)["results"]]
    assert expected in names, names


def test_exact_names_return_full_text():
    index = SearchIndex({"write": True})
    detail = index.search("db.strings")["detail"]
    assert detail["kind"] == "api" and "min_length" in detail["text"]
    recipe = index.search("recipe:callers_of_imports")["detail"]
    assert "db.xrefs_to" in recipe["text"]
    assert index.search("callers_of_imports")["detail"]["name"] == "recipe:callers_of_imports"
    assert "USER_DEFINED" in index.search("SourceType")["detail"]["text"]
    xref = index.search("Xref")["detail"]["text"]
    assert "from_address" in xref and "_program" not in xref
    assert "_program" not in next(line for line in build_digest().splitlines() if line.startswith("# Xref:"))


def test_scope_and_feature_filters():
    index = SearchIndex({"write": True})
    assert all(hit["kind"] == "recipe" for hit in index.search("decompile", scope="recipes")["results"])
    assert all(hit["kind"] != "recipe" for hit in index.search("decompile", scope="api")["results"])
    assert not any("gui" in hit["name"] for hit in index.search("current address user cursor")["results"])
    with_gui = SearchIndex({"write": True, "gui": True})
    assert any(
        hit["name"].startswith("recipe:gui") for hit in with_gui.search("current address user cursor")["results"]
    )


def test_without_javadoc_search_says_so():
    index = SearchIndex({"write": True})
    assert index.javadoc_state == "unavailable"
    assert "not searchable" in index.search("DecompInterface")["ghidra_api"]
    assert "hint" in index.search("zzzzqqqq nothing matches")


def test_javadoc_tier(tmp_path):
    install = tmp_path / "ghidra"
    (install / "docs").mkdir(parents=True)
    listing = {
        "name": "Listing",
        "comment": "This interface provides all the methods needed to create, delete and access code units.",
        "access": "public",
        "extends": "java.lang.Object",
        "implements": [],
        "fields": [],
        "methods": [
            {
                "name": "getCodeUnitAt",
                "comment": "Get the code unit that starts at the given address.",
                "javadoc": "Get the code unit that starts at the given address.\n@param addr the address",
                "static": False,
                "access": "public",
                "params": [{"name": "addr", "type_short": "Address", "type_long": "x.Address", "comment": ""}],
                "return": {"type_short": "CodeUnit", "type_long": "x.CodeUnit", "comment": ""},
                "throws": [],
            },
            {
                "name": "hidden",
                "comment": "",
                "javadoc": "",
                "static": False,
                "access": "private",
                "params": [],
                "return": {"type_short": "void", "type_long": "void", "comment": ""},
                "throws": [],
            },
        ],
    }
    noise = dict(listing, name="CodeUnitPanelAction", comment="GUI action for code unit panels.")
    with zipfile.ZipFile(install / "docs" / "GhidraAPI_javadoc.zip", "w") as archive:
        archive.writestr("api/ghidra/program/model/listing/Listing.json", json.dumps(listing))
        archive.writestr("api/docking/action/CodeUnitPanelAction.json", json.dumps(noise))
        archive.writestr("api/index.html", "<html></html>")
    index = SearchIndex({"write": True}, install)
    assert index.javadoc_state == "pending"
    index.build_javadoc()
    assert index.javadoc_state == "ready"
    hits = [hit["name"] for hit in index.search("get code unit at address", scope="ghidra")["results"]]
    assert hits[0] == "Listing.getCodeUnitAt"
    assert "hidden" not in " ".join(hits)
    detail = index.search("Listing.getCodeUnitAt")["detail"]
    assert "CodeUnit getCodeUnitAt(Address addr)" in detail["text"] and "@param addr" in detail["text"]
    class_detail = index.search("Listing")["detail"]
    assert "from ghidra.program.model.listing import Listing" in class_detail["text"]
    assert index.search("ghidra.program.model.listing.Listing")["detail"]["name"].endswith("Listing")


def test_inherited_search_and_same_named_methods_have_stable_ids(tmp_path):
    (tmp_path / "docs").mkdir()
    method = {"name": "work", "access": "public", "params": []}
    with zipfile.ZipFile(tmp_path / "docs/GhidraAPI_javadoc.zip", "w") as archive:
        for package, name, methods, parents in [
            ("one", "Base", [method], []),
            ("two", "Base", [method], []),
            ("one", "Middle", [], ["one.Base"]),
            ("one", "Child", [], ["one.Middle"]),
            ("one", "Base.Work", [], []),
        ]:
            archive.writestr(
                f"api/{package}/{name}.json", json.dumps({"name": name, "implements": parents, "methods": methods})
            )
    index = SearchIndex(ghidra_path=tmp_path)
    index.build_javadoc()
    detail = index.search("Child.work", scope="ghidra")["detail"]
    assert detail["id"] == "one.Base.work" and detail["declared_by"] == "one.Base"
    hits = index.search("work", scope="ghidra")["results"]
    ids = {hit["id"] for hit in hits if hit["kind"] == "method"}
    assert ids == {"one.Base.work", "two.Base.work"}
    for lookup_id in ids:
        assert index.search(lookup_id)["detail"]["text"].splitlines()[0] == lookup_id
    assert index.search("one.Base.Work")["detail"]["kind"] == "class"
    assert index.search("one.Base.work")["detail"]["kind"] == "method"
