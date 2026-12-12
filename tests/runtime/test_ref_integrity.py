"""Program ownership, address spaces and exact symbol selection against Ghidra."""

from tests.runtime.test_session_integrity import execute, open_session


def test_references_from_another_program_do_not_hit_the_cache_or_mutate_either(ghidra, tmp_path):
    first, second = tmp_path / "first.bin", tmp_path / "second.bin"
    first.write_bytes(b"\xc3" + bytes(31))
    second.write_bytes(b"\xc3" + bytes(32))
    options = {"loader": "BinaryLoader", "language": "x86:LE:32:default"}
    workspace = ghidra.workspace
    a = open_session(workspace, first, **options)
    b = open_session(workspace, second, **options)
    try:
        execute(b, "db.functions.create(0, 'other_name')")
        result = execute(
            a,
            f"""
            from mecha_ghidra.errors import MechaError
            own = db.functions.create(0, "own_name")
            cached = db.decompile(own)
            other = programs[{b.key!r}]
            f = other.function(0)
            sym = other.symbols("^other_name$")[0]
            before = (own.signature, f.signature)
            errors = []
            def reject(action):
                try:
                    action()
                except MechaError as exc:
                    errors.append(exc.code)
                else:
                    raise AssertionError("accepted a foreign program's reference")
            for ref in (f, f.raw, sym, sym.raw):
                reject(lambda: db.function(ref).set_signature("void wrong(void)"))
                reject(lambda: db.rename(ref, "wrong"))
                reject(lambda: db.set_comment(ref, "wrong"))
                reject(lambda: db.decompile(ref))
                reject(lambda: db.disassemble(ref))
                reject(lambda: db.xrefs_to(ref))
            (sorted(set(errors)), before == (own.signature, f.signature), own.name, f.name,
             db.comments(0), other.comments(0), cached == db.decompile(own))
            """,
        )
        assert result == [["PROGRAM_MISMATCH"], True, "own_name", "other_name", {}, {}, True]
    finally:
        workspace.close(a.key, False)
        workspace.close(b.key, False)


def test_xref_requires_the_original_open_program_or_an_explicit_address(ghidra, tmp_path):
    first, second = tmp_path / "xref_a.bin", tmp_path / "xref_b.bin"
    first.write_bytes(bytes(120))
    second.write_bytes(bytes(121))
    options = {"loader": "BinaryLoader", "language": "x86:LE:32:default"}
    workspace = ghidra.workspace
    a = open_session(workspace, first, **options)
    b = open_session(workspace, second, **options)
    try:
        execute(
            b,
            """
            from ghidra.program.model.symbol import RefType, SourceType
            def prepare():
                refs = program.getReferenceManager()
                refs.addMemoryReference(db.address(4), db.address(10), RefType.DATA, SourceType.USER_DEFINED, 0)
            db.write("reference", prepare)
            """,
        )
        result = execute(
            a,
            f"""
            from mecha_ghidra.errors import MechaError
            other = programs[{b.key!r}]
            outgoing = other.xrefs_from(4)[0]
            incoming = other.xrefs_to(10)[0]
            def error(target, ref):
                try:
                    target.set_comment(ref, "wrong")
                except MechaError as exc:
                    return exc.code
                raise AssertionError("accepted an unchecked reference")
            errors = [(error(db, x), error(db, x.raw), error(other, x.raw)) for x in (incoming, outgoing)]
            (errors, db.comments(4), other.comments(4), incoming)
            """,
        )
        assert result == [
            [["PROGRAM_MISMATCH", "BAD_REFERENCE", "BAD_REFERENCE"]] * 2,
            {},
            {},
            {"from_address": "0x4", "to_address": "0xa", "type": "DATA"},
        ]
        assert execute(
            a,
            """
            other.set_comment(incoming, "source")
            db.set_comment(outgoing.raw.getToAddress(), "explicit")
            (other.comments(outgoing), db.comments(10), db.comments(4))
            """,
        ) == [{"eol": "source"}, {"eol": "explicit"}, {}]
        workspace.close(b.key, True)
        b = open_session(workspace, b.key)
        assert execute(
            a,
            f"""
            reopened = programs[{b.key!r}]
            (error(reopened, outgoing), reopened.comments(reopened.xrefs_from(4)[0]))
            """,
        ) == ["PROGRAM_MISMATCH", {"eol": "source"}]
    finally:
        workspace.close(a.key, False)
        workspace.close(b.key, False)


def test_xrefs_to_scans_each_data_range_once_and_keeps_distinct_operands(ghidra, tmp_path):
    binary = tmp_path / "xref_ranges.bin"
    binary.write_bytes(bytes(1024))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            from ghidra.program.model.symbol import RefType, SourceType
            from types import SimpleNamespace
            from unittest.mock import Mock
            from mecha_ghidra.api import Database
            def prepare():
                db.types.apply(0, "byte[256]")
                db.types.apply(300, "byte[4]")
                refs = program.getReferenceManager()
                def add(src, dst, op):
                    refs.addMemoryReference(db.address(src), db.address(dst), RefType.DATA, SourceType.USER_DEFINED, op)
                for i in range(256):
                    add(512 + i, i, 0)
                for dst, op in ((1, 1), (1, 2), (2, 2), (302, 0), (400, 0), (400, 1)):
                    add(800, dst, op)
            db.write("array references", prepare)
            observed = Mock(wraps=program)
            manager = Mock(wraps=program.getReferenceManager())
            observed.getReferenceManager.return_value = manager
            counted = Database(SimpleNamespace(program=observed, check_cancelled=lambda: None))
            xs = counted.xrefs_to([110, *range(256), 301, 300, 400, 400])
            (manager.getReferenceDestinationIterator.call_count, manager.getReferencesTo.call_count,
             len(xs), sorted((x.to_address, x.raw.getOperandIndex()) for x in xs if x.from_address == 800),
             len(db.xrefs_to(110)))
            """,
        )
        assert result == [2, 258, 262, [[1, 1], [1, 2], [2, 2], [302, 0], [400, 0], [400, 1]], 259]
    finally:
        ghidra.workspace.close(session.key, False)


def test_word_addressed_memory_keeps_high_byte_offsets(ghidra, tmp_path):
    binary = tmp_path / "word.bin"
    binary.write_bytes(bytes(65536) + b"ABCD" + bytes(16))
    session = open_session(ghidra.workspace, binary, language="CP1600:BE:16:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            addr = db.address(0x10000)
            hits = db.search_bytes(b"ABCD")
            db.set_comment(hits[0], "hit")
            (addr, hits, db.info.max_address, db.bytes(hits[0], 4), db.comments(0), db.comments(addr))
            """,
        )
        assert result == ["0x10000", [65536], 65555, "41424344", {}, {"eol": "hit"}]
    finally:
        ghidra.workspace.close(session.key, False)


def test_named_memory_spaces_round_trip_through_models_and_writes(ghidra, tmp_path):
    binary = tmp_path / "spaces.bin"
    binary.write_bytes(bytes(128))
    session = open_session(ghidra.workspace, binary, language="8051:BE:16:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            import jpype
            from ghidra.program.model.symbol import SourceType
            external = db.address("EXTMEM:0020")
            def prepare():
                program.getMemory().createInitializedBlock("ext", external, 32, jpype.JByte(0), monitor, False)
                program.getSymbolTable().createLabel(external, "external_test", SourceType.USER_DEFINED)
            db.write("create external memory", prepare)
            sym = db.symbols("^external_test$")[0]
            db.set_comment(sym, "only external")
            db.patch_bytes(sym, b"Named")
            db.write("define external text", lambda: flat.createAsciiString(external))
            data = db.data_at(external)
            text = db.strings("^Named$")[0]
            (sym.address, sym.raw.getAddress(), db.address(sym), db.address(sym.address),
             db.address(data), db.address(text), db.address(0x20), db.comments(external),
             db.comments(0x20), db.bytes(0x20, 5), db.search_text("Named"))
            """,
        )
        assert result == ["EXTMEM:0020"] * 6 + [
            "CODE:0020",
            {"eol": "only external"},
            {},
            "0000000000",
            ["EXTMEM:0020"],
        ]
    finally:
        ghidra.workspace.close(session.key, False)


def test_rename_an_explicit_secondary_symbol_and_the_primary_by_address(ghidra, tmp_path):
    binary = tmp_path / "labels.bin"
    binary.write_bytes(bytes(64))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            from ghidra.program.model.symbol import SourceType
            table = program.getSymbolTable()
            addr = db.address(0x20)
            def labels():
                table.createLabel(addr, "primary_test", SourceType.USER_DEFINED)
                table.createLabel(addr, "alt_test", SourceType.USER_DEFINED)
            db.write("labels", labels)
            alt = db.symbols("^alt_test$")[0]
            db.rename(alt, "secondary_new")
            first = (str(table.getPrimarySymbol(addr).getName()), str(alt.raw.getName()))
            db.rename(alt.raw, "secondary_again")
            db.rename(0x20, "primary_new")
            (first, str(table.getPrimarySymbol(addr).getName()), str(alt.raw.getName()))
            """,
        )
        assert result == [["primary_test", "secondary_new"], "primary_new", "secondary_again"]
    finally:
        ghidra.workspace.close(session.key, False)
