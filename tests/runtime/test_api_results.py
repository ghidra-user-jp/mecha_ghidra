"""Read and edit results at the boundaries of Ghidra's memory and symbol APIs."""

from unittest.mock import Mock

from mecha_ghidra.api import functions
from tests.runtime.test_session_integrity import execute, open_session


def test_function_wire_checks_each_reference_once_per_conversion(ghidra, tmp_path, monkeypatch):
    binary = tmp_path / "wire-function.bin"
    binary.write_bytes(b"\xc3" + bytes(63))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        signature = execute(session, 'fn = db.functions.create(0, "before")\nfn.signature')
        checked = Mock(wraps=functions.checked_raw)
        monkeypatch.setattr(functions, "checked_raw", checked)
        expected = {"name": "before", "address": "0x0", "size": 1, "signature": signature}
        assert execute(session, "fn.to_wire()") == expected
        assert checked.call_count == 1

        execute(session, 'db.write("move", lambda: program.setImageBase(db.address(16), True))')
        checked.reset_mock()
        assert execute(session, "fn.to_wire()") == {**expected, "address": "0x10"}
        assert checked.call_count == 1

        result = execute(
            session,
            """
            from mecha_ghidra.errors import MechaError
            db.undo(2)
            db.functions.create(0, "replacement")
            def convert_old_function():
                try:
                    return fn.to_wire()
                except MechaError as exc:
                    return exc.code
            convert_old_function()
            """,
        )
        assert result == "STALE_REFERENCE"
    finally:
        ghidra.workspace.close(session.key, False)


def test_function_wire_preserves_import_namespace_and_address(value, monkeypatch):
    address, signature = value("""
        imported_fn = db.function("GetModuleHandleA")
        (imported_fn.address, imported_fn.signature)
    """)
    checked = Mock(wraps=functions.checked_raw)
    monkeypatch.setattr(functions, "checked_raw", checked)
    result = value("imported_fn")
    assert result == {
        "name": "GetModuleHandleA",
        "address": address,
        "size": 0,
        "signature": signature,
        "namespace": "KERNEL32.DLL",
        "is_external": True,
    }
    assert checked.call_count == 1


def test_integer_read_requires_the_entire_width_even_across_blocks(value, run):
    value("""
        import jpype
        def adjacent_blocks():
            memory = program.getMemory()
            memory.createInitializedBlock("left", db.address(0x600000), 2, jpype.JByte(1), monitor, False)
            memory.createInitializedBlock("right", db.address(0x600002), 2, jpype.JByte(-1), monitor, False)
        db.write("adjacent memory blocks", adjacent_blocks)
    """)
    try:
        assert value("db.read_int(0x600000, 4)") == 0xFFFF0101
        assert value("db.bytes(0x600003, 4)") == "ff"
        assert run("db.read_int(0x600003, 4, signed=True)")["error"]["type"] == "MEMORY_UNREADABLE"
    finally:
        value("db.undo()")


def test_cstring_spans_adjacent_initialized_blocks(value):
    value("""
        import jpype
        def adjacent_text():
            memory = program.getMemory()
            memory.createInitializedBlock("left", db.address(0x600000), 2, jpype.JByte(65), monitor, False)
            memory.createInitializedBlock("right", db.address(0x600002), 4, jpype.JByte(0), monitor, False)
            db.patch_bytes(0x600002, b"BC\\0D")
        db.write("adjacent text", adjacent_text)
    """)
    try:
        assert value("db.read_cstring(0x600000)") == "AABC"
        assert value("db.read_cstring(0x600000, 3)") == "AAB"
        assert value("db.read_cstring(0x600005)") == "D"
    finally:
        value("db.undo()")


def test_disassembly_and_utf16_respect_language_and_space(ghidra, tmp_path):
    binary = tmp_path / "big-endian.bin"
    binary.write_bytes(bytes(129))
    session = open_session(ghidra.workspace, binary, language="8051:BE:16:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            import jpype
            def seed_spaces():
                external = db.address("EXTMEM:0020")
                program.getMemory().createInitializedBlock("ext", external, 32, jpype.JByte(0), monitor, False)
                db.patch_bytes(external, "Hello".encode("utf-16-be"))
                flat.disassemble(db.address("CODE:0020"))
            db.write("seed spaces", seed_spaces)
            ([insn.address for insn in db.disassemble("CODE:0020", count=3)], db.search_text("Hello"))
            """,
        )
        assert result == [["CODE:0020", "CODE:0021", "CODE:0022"], ["EXTMEM:0020"]]
    finally:
        ghidra.workspace.close(session.key, False)


def test_batch_decompilation_keeps_same_name_success_and_errors(ghidra, tmp_path, value):
    binary = tmp_path / "decompile.bin"
    binary.write_bytes(b"\xc3" + bytes(34))
    other = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        execute(other, "db.functions.create(0, 'FUN_00401040')")
        result = value(f"""
            local_fn = db.function(0x401040)
            foreign_fn = programs[{other.key!r}].function(0)
            assert local_fn.name == foreign_fn.name
            code = db.decompile(local_fn)
            items = db.decompile([local_fn, foreign_fn, local_fn, foreign_fn, local_fn])
            assert items[local_fn.name] == code
            ["ok" if v == code else v.split(":")[0] for v in items.values()]
        """)
        assert result == ["ok", "/* PROGRAM_MISMATCH", "ok", "/* PROGRAM_MISMATCH", "ok"]
    finally:
        ghidra.workspace.close(other.key, False)


def test_rename_secondary_label_by_name_leaves_primary_untouched(value):
    value("""
        from ghidra.program.model.symbol import SourceType
        def add_secondary_labels():
            table = program.getSymbolTable()
            db.function(0x401040).rename("primary_func")
            table.createLabel(db.address(0x401040), "alt_function", SourceType.USER_DEFINED)
            table.createLabel(db.address(0x401041), "main_test", SourceType.USER_DEFINED)
            table.createLabel(db.address(0x401041), "alt_test", SourceType.USER_DEFINED)
            table.createLabel(db.address(0x401041), "0xalias", SourceType.USER_DEFINED)
        db.write("add secondary labels", add_secondary_labels)
    """)
    try:
        value("""
            def rename_labels():
                db.rename("alt_test", "new_label")
                db.rename("alt_function", "new_alias")
                db.rename("0xalias", "extra_alias")
            db.write("rename labels", rename_labels)
        """)
        try:
            assert value("""
                table = program.getSymbolTable()
                (db.function(0x401040).name, str(table.getPrimarySymbol(db.address(0x401041)).getName()),
                 db.address("new_alias"), db.address("new_label"), db.address("extra_alias"))
            """) == ["primary_func", "main_test", "0x401040", "0x401041", "0x401041"]
        finally:
            value("db.undo()")
    finally:
        value("db.undo()")


def test_rename_ambiguous_labels_requires_an_explicit_symbol(value, run):
    value("""
        from ghidra.program.model.symbol import SourceType
        def add_matching_labels():
            table = program.getSymbolTable()
            for i in range(2):
                scope = table.createNameSpace(None, f"scope{i}", SourceType.USER_DEFINED)
                table.createLabel(db.address(0x401041 + i), "duplicate_label", scope, SourceType.USER_DEFINED)
        db.write("ambiguous labels", add_matching_labels)
    """)
    try:
        failed = run("db.rename('duplicate_label', 'wrong')")
        assert failed["error"]["type"] == "AMBIGUOUS_SYMBOL"
        assert value("len(db.symbols('^duplicate_label$'))") == 2
    finally:
        value("db.undo()")


def test_zero_limit_returns_no_results(value):
    assert value("db.strings(limit=0), db.functions.find('.', limit=0), db.symbols(limit=0)") == [[], [], []]


def test_signature_renames_a_previously_named_function(value):
    value("sig_target = db.function(0x401040)\nsig_target.rename('old_name')")
    try:
        value("sig_target.set_signature('int newer_name(int x)')")
        try:
            assert value("sig_target.signature") == "int newer_name(int x)"
        finally:
            value("db.undo()")
        assert value("sig_target.name") == "old_name"
    finally:
        value("db.undo()")


def test_all_destinations_in_a_large_array_are_visited(value):
    value("""
        import jpype
        from ghidra.program.model.symbol import RefType, SourceType
        def array_references():
            start = db.address(0x600000)
            program.getMemory().createInitializedBlock("array", start, 1024, jpype.JByte(0), monitor, False)
            db.types.apply(start, "byte[257]")
            refs = program.getReferenceManager()
            for i in range(257):
                refs.addMemoryReference(start.add(512 + i), start.add(i), RefType.DATA, SourceType.USER_DEFINED, 0)
        db.write("array references", array_references)
    """)
    try:
        assert value("sorted(x.to_address for x in db.xrefs_to(0x600000))") == list(range(0x600000, 0x600101))
    finally:
        value("db.undo()")


def test_type_conflict_suffix_must_match_before_replacing_data(ghidra, tmp_path):
    binary = tmp_path / "type-conflict.bin"
    binary.write_bytes(bytes(96))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            from mecha_ghidra.errors import MechaError
            db.types.parse_c("struct DemoX { int a; };")
            db.types.apply(0, "char")
            def try_apply(name):
                try:
                    db.types.apply(0, name)
                except MechaError as exc:
                    return exc.code
            missing = ["DemoX.conflict", "/DemoX.conflict", "DemoX.conflict1[2]", "DemoX.conflict *", "int.conflict",
                       "byte.conflict", "/other/DemoX"]
            ([db.types.get(t) is None for t in missing], [try_apply(t) for t in missing],
             db.data_at(0).type, db.data_at(0).size)
            """,
        )
        assert result == [[True] * 7, ["TYPE_NOT_FOUND"] * 7, "char", 1]
        result = execute(
            session,
            """
            from ghidra.program.model.data import DataTypeConflictHandler, DWordDataType, StructureDataType
            def add_conflict():
                other = StructureDataType("DemoX", 0)
                other.add(DWordDataType.dataType, "low", None)
                other.add(DWordDataType.dataType, "high", None)
                program.getDataTypeManager().addDataType(other, DataTypeConflictHandler.DEFAULT_HANDLER)
            db.write("add conflicting type", add_conflict)
            names = ["DemoX", "DemoX.conflict", "/DemoX.conflict", "DemoX.conflict[2]", "DemoX.conflict *"]
            sizes = [(db.types.get(t).size, db.types.apply(i * 16, t).size) for i, t in enumerate(names)]
            (sizes, str(db.data_at(64).raw.getDataType().getDataType().getPathName()))
            """,
        )
        assert result == [[[4, 4], [8, 8], [8, 8], [16, 16], [4, 4]], "/DemoX.conflict"]
    finally:
        ghidra.workspace.close(session.key, False)


def test_type_short_name_requires_a_unique_category(ghidra, tmp_path):
    binary = tmp_path / "type-paths.bin"
    binary.write_bytes(bytes(97))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler, StructureDataType
            from mecha_ghidra.errors import MechaError
            def add_types():
                for path, size in (("/left", 4), ("/right", 8)):
                    raw = StructureDataType(CategoryPath(path), "Entry", size)
                    program.getDataTypeManager().addDataType(raw, DataTypeConflictHandler.DEFAULT_HANDLER)
            db.write("add same name under two categories", add_types)
            db.types.apply(0, "char")
            db.types.apply(32, "/left/Entry *")
            def try_type(fn):
                try:
                    fn()
                except MechaError as exc:
                    return exc.code, exc.details.get("candidates")
            (try_type(lambda: db.types.get("Entry")), try_type(lambda: db.types.apply(0, "Entry")),
             try_type(lambda: db.types.apply(0, "Entry *")), db.data_at(0).type,
             db.types.get("/left/Entry").size, db.types.apply(16, "/right/Entry[2]").size,
             db.types.get("unsigned long long").size, db.types.get("byte[4]").size)
            """,
        )
        ambiguous = ["AMBIGUOUS_TYPE", ["/left/Entry", "/right/Entry"]]
        assert result == [ambiguous, ambiguous, ambiguous, "char", 4, 16, 8, 4]
    finally:
        ghidra.workspace.close(session.key, False)
