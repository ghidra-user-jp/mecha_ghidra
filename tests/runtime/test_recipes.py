"""Every recipe the search index serves must run as shipped."""

from __future__ import annotations

import pytest

from mecha_ghidra.docs.index import recipe_requirements, recipe_sources, split_recipe
from tests.runtime.test_session_integrity import execute, open_session

RECIPES = {name: split_recipe(source) for name, source in recipe_sources().items()}
RUNNABLE = [name for name, (_title, notes, _code) in RECIPES.items() if not recipe_requirements(notes) - {"write"}]


@pytest.mark.parametrize("name", RUNNABLE)
def test_recipe_runs(name, run):
    _title, notes, code = RECIPES[name]
    result = run(code, timeout=120)
    try:
        assert result["status"] == "ok", f"{name}: {result.get('error')}"
        assert result["result"] not in (None, [], {}), f"{name} returned nothing"
    finally:
        if "write" in recipe_requirements(notes):
            run(
                "while program.canUndo() and str(program.getUndoName()).startswith('Mecha: ') and str(program.getUndoName()) != 'Mecha: auto analysis':\n    db.undo()"
            )


def test_import_recipes_distinguish_same_named_functions_in_two_libraries(ghidra, tmp_path):
    binary = tmp_path / "imports.bin"
    # Calls at 0 and 5 target the two import thunks at 16 and 32.
    binary.write_bytes(bytes.fromhex("e8 0b000000 e8 16000000") + b"\xc3" * 32)
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        addresses = execute(
            session,
            """
            from ghidra.program.model.symbol import RefType, SourceType
            def prepare():
                db.functions.create(0, "caller")
                external = program.getExternalManager()
                refs = program.getReferenceManager()
                for lib, site, thunk in (("lib1", 0, 16), ("lib2", 5, 32)):
                    loc = external.addExtFunction(lib, "SharedName", None, SourceType.USER_DEFINED)
                    db.functions.create(thunk).raw.setThunkedFunction(loc.getFunction())
                    refs.addExternalReference(db.address(site), -1, loc, SourceType.USER_DEFINED, RefType.UNCONDITIONAL_CALL)
            db.write("two imports", prepare)
            [s.address for s in db.imports()]
            """,
        )
        first, second = (f"SharedName@{address}" for address in addresses)
        assert execute(session, RECIPES["imports_by_library"][2]) == {"lib1": {first: 1}, "lib2": {second: 1}}
        assert execute(session, RECIPES["callers_of_imports"][2]) == {
            f"lib1::{first}": [["caller", "0x0"]],
            f"lib2::{second}": [["caller", "0x5"]],
        }
        arguments = execute(session, RECIPES["call_arguments"][2])
        assert arguments["target"] == f"lib1::{first}"
        assert [site["at"] for site in arguments["calls"]] == ["0x0"]
    finally:
        ghidra.workspace.close(session.key, False)


@pytest.mark.parametrize(
    ("language", "pointer", "offset"),
    [("x86:LE:32:default", b"\x40\0\0\0", 64), ("CP1600:BE:16:default", b"\x80\0", 65536)],
)
def test_table_recipe_resolves_pointers_in_addressable_units(ghidra, tmp_path, language, pointer, offset):
    binary = tmp_path / f"pointers-{offset}.bin"
    binary.write_bytes(pointer.ljust(offset, b"\0") + b"ABCD")
    session = open_session(ghidra.workspace, binary, language=language, loader="BinaryLoader")
    try:
        execute(
            session,
            f"""
            from ghidra.program.model.address import AddressSet
            from ghidra.program.model.symbol import SourceType
            dest = db.address({offset})
            def define():
                program.getFunctionManager().createFunction("target", dest, AddressSet(dest, dest.add(1)), SourceType.USER_DEFINED)
            db.write("define table target", define)
            """,
        )
        rows = execute(session, RECIPES["read_table"][2])
        assert rows[0]["function"] == "target"
        assert rows[1]["function"] is None
    finally:
        ghidra.workspace.close(session.key, False)


@pytest.mark.parametrize(
    ("language", "encoding"), [("x86:LE:32:default", "utf-16-le"), ("CP1600:BE:16:default", "utf-16-be")]
)
def test_raw_text_recipe_decodes_each_match_before_finding_its_terminator(ghidra, tmp_path, language, encoding):
    binary = tmp_path / f"raw-text-{encoding}.bin"
    narrow = "Hello café\0tail".encode()
    wide = "Hello 世界\0tail".encode(encoding)
    binary.write_bytes(narrow.ljust(64, b"\0") + wide.ljust(64, b"\0"))
    session = open_session(ghidra.workspace, binary, language=language, loader="BinaryLoader")
    try:
        matches = execute(session, RECIPES["search_raw_text"][2])
        assert [(hit["address"], hit["context"]) for hit in matches] == [("0x0", "Hello café"), ("0x40", "Hello 世界")]
    finally:
        ghidra.workspace.close(session.key, False)


def test_data_references_recipe_handles_no_strings_and_limits_member_uses(ghidra, tmp_path):
    binary = tmp_path / "data-references.bin"
    binary.write_bytes(b"\xc3" * 16 + b"Firsttt\0Secondd\0")
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        recipe = RECIPES["data_references"][2]
        empty = execute(session, recipe)
        assert empty["target"] is None and empty["users"] == {} and empty["hint"]
        execute(
            session,
            """
            from ghidra.program.model.symbol import RefType, SourceType
            def prepare():
                db.functions.create(0, "use_first")
                db.functions.create(5, "use_second")
                db.types.parse_c("struct pair { char a[8]; char b[8]; };")
                db.types.apply(16, "pair")
                db.rename(16, "my_global")
                manager = program.getReferenceManager()
                for src, dst in ((0, 17), (5, 24)):
                    manager.addMemoryReference(db.address(src), db.address(dst), RefType.DATA, SourceType.USER_DEFINED, 0)
            db.write("two members", prepare)
            """,
        )
        member = execute(session, recipe)
        assert member["target"] == "0x10" and member["data"]["value"] == "Firsttt"
        assert set(member["users"]) == {"use_first"}
        by_address, by_label = execute(session, 'data_references(16), data_references("my_global")')
        assert by_address == by_label
        assert set(by_address["users"]) == {"use_first", "use_second"}
    finally:
        ghidra.workspace.close(session.key, False)


def test_optional_recipes_need_their_feature():
    optional = set(RECIPES) - set(RUNNABLE)
    # shared_checkin runs in test_shared.py, the BSim ones in test_bsim.py.
    assert optional == {"gui_current_location", "gui_show", "shared_checkin", "bsim_similar", "bsim_register"}
