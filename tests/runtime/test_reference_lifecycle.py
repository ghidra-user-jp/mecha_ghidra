"""Address identity, symbol selection and exact reference sources in a disposable program."""

import pytest

from tests.runtime.test_session_integrity import execute, open_session


@pytest.fixture
def probe(ghidra, tmp_path):
    binary = tmp_path / "references.bin"
    # Single-instruction functions, a multi-byte instruction and a run of 40 instructions.
    body = bytes(range(0x40, 0x50)) * 2 + b"\x90" * 7 + b"\xc3"
    binary.write_bytes(b"\xc3" * 32 + b"\xb8\x01\x00\x00\x00\xc3" + body + bytes(100))
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        execute(
            session,
            """
            from ghidra.program.model.symbol import RefType, SourceType
            from mecha_ghidra.errors import MechaError
            table = program.getSymbolTable()
            manager = program.getReferenceManager()
            def error(fn):
                try:
                    fn()
                except MechaError as exc:
                    return exc.code
                return "accepted"
            """,
        )
        yield lambda code: execute(session, code)
    finally:
        ghidra.workspace.close(session.key, False)


def test_replaced_data_and_instructions_reject_edits_even_at_the_same_address(probe):
    result = probe("""
        first = db.types.apply(48, "uint")
        db.types.apply(48, "char[4]")
        db.types.apply(64, "uint")
        second = db.data_at(64)
        db.undo()
        db.types.apply(64, "byte")
        db.functions.create(0, "old")
        ins = db.disassemble(0)[0]
        db.undo()
        db.types.apply(0, "byte")
        [(error(lambda: db.set_comment(ref, "wrong")), db.comments(model.address))
         for model in (first, second, ins) for ref in (model, model.raw)]
    """)
    assert result == [["STALE_REFERENCE", {}]] * 6


def test_raw_components_follow_the_root_and_reject_a_replaced_parent(probe):
    result = probe(r"""
        db.patch_bytes(64, b"Firsttt\0Secondd\0")
        db.types.parse_c("struct row { char name[8]; };")
        data = db.types.apply(64, "row[2]")
        member = data.raw.getComponent(1).getComponent(0)
        string = db.strings("Secondd")[0].raw
        db.write("move", lambda: program.setImageBase(db.address(16), True))
        db.set_comment(member, "moved")
        moved = [db.comments(i) for i in (72, 88)]
        db.types.apply(80, "char[16]")
        before = db.comments(88)
        errors = [(error(lambda: db.address(ref)), error(lambda: db.set_comment(ref, "wrong")))
                  for ref in (member, string)]
        (moved, errors, db.comments(88) == before)
    """)
    assert result == [[{}, {"eol": "moved"}], [["STALE_REFERENCE"] * 2] * 2, True]


def test_data_and_instruction_revalidate_after_rebase_and_while_waiting(probe):
    result = probe("""
        from unittest.mock import patch
        db.functions.create(0, "first")
        ins = db.disassemble(0)[0]
        data = db.types.apply(64, "uint")
        db.write("move", lambda: program.setImageBase(db.address(16), True))
        db.set_comment(ins, "function")
        db.set_comment(data, "data")
        moved = [db.comments(i) for i in (16, 80)]
        write = db._context.write
        def delayed(description, fn, *, kind):
            with patch.object(db._context, "write", write):
                db.types.apply(80, "byte")
            return write(description, fn, kind=kind)
        with patch.object(db._context, "write", delayed):
            reason = error(lambda: db.set_comment(data, "wrong"))
        (moved, reason, db.comments(80).get("eol"))
    """)
    assert result[:2] == [[{"eol": "function"}, {"eol": "data"}], "STALE_REFERENCE"]
    assert result[2] != "wrong"


def test_function_miss_suggests_once_and_find_only_validates_matches(probe):
    result = probe("""
        from unittest.mock import patch
        from mecha_ghidra.api import functions, refs
        for i in range(4):
            db.functions.create(i, "sample_%d" % i)
        with patch.object(refs, "suggest_symbols", wraps=refs.suggest_symbols) as suggest:
            try:
                db.function("sample_")
            except MechaError as exc:
                miss = (exc.code, "sample_0" in exc.hint, suggest.call_count)
        with patch.object(functions, "checked_raw", wraps=functions.checked_raw) as validate:
            matches = db.functions.find("SAMPLE_[23]", limit=1)
            checks = validate.call_count
        matches[0].rename("renamed")
        (miss, checks, [f.name for f in matches], [f.address for f in db.functions.find("sample")])
    """)
    assert result == [["FUNCTION_NOT_FOUND", True, 1], 1, ["renamed"], [0, 1, 3]]


def test_undo_before_symbol_id_reuse_cannot_redirect_an_edit(probe):
    result = probe("""
        db.rename(133, "before")
        old = db.symbols("^before$")[0]
        old_raw = old.raw
        db.undo()
        db.rename(136, "replacement")
        errors = [error(action) for ref in (old, old_raw) for action in (
            lambda: db.address(ref),
            lambda: db.set_comment(ref, "wrong"),
            lambda: db.patch_bytes(ref, b"A"),
            lambda: db.rename(ref, "wrong_name"),
        )]
        (old.address, old_raw.isDeleted(), errors, db.comments(133), db.comments(136),
         db.bytes(133, 4), db.address("replacement"))
    """)
    assert result == [133, True, ["STALE_REFERENCE"] * 8, {}, {}, "00000000", "0x88"]


def test_undo_before_function_recreation_invalidates_the_old_function(probe):
    result = probe("""
        old = db.functions.create(12, "before")
        raw = old.raw
        db.undo()
        replacement = db.functions.create(12, "after")
        signature = replacement.signature
        code = replacement.decompile()
        errors = [error(action) for action in (
            lambda: old.set_signature("int wrong(int x)"),
            lambda: old.rename("wrong"),
            lambda: old.set_comment("wrong"),
            lambda: old.decompile(),
            lambda: db.function(raw),
            lambda: db.decompile(raw),
        )]
        batch = list(db.decompile([replacement, old, replacement]).values())
        (raw.isDeleted(), errors, replacement.signature == signature, db.comments(12),
         batch[0] == batch[2] == code, "STALE_REFERENCE" in batch[1])
    """)
    assert result == [True, ["STALE_REFERENCE"] * 6, True, {}, True, True]


def test_duplicate_creation_neither_returns_an_empty_model_nor_renames_the_function(probe):
    result = probe("""
        first = db.functions.create(32, "original")
        errors = [error(lambda: db.functions.create(32, name)) for name in (None, "unexpected")]
        (errors, first.name, db.function(32).name, first.size)
    """)
    assert result == [["CREATE_FUNCTION_FAILED"] * 2, "original", "original", 6]


def test_function_keys_survive_a_rebase(probe):
    result = probe("""
        original = db.functions.create(0, "original")
        members = {original}
        lookup = {original: "found"}
        before = hash(original)
        db.write("move", lambda: program.setImageBase(db.address(16), True))
        current = db.function(16)
        (original.address, current == original, before == hash(original) == hash(current),
         original in members, current in members, lookup.get(original), lookup.get(current))
    """)
    assert result == [16, True, True, True, True, "found", "found"]


@pytest.mark.parametrize("same_site_after_move", [False, True])
def test_rebase_invalidates_xref_even_when_another_reference_moves_into_its_place(probe, same_site_after_move):
    result = probe(f"""
        def prepare():
            for src in ([48, 64] if {same_site_after_move} else [64]):
                manager.addMemoryReference(db.address(src), db.address(src + 16), RefType.DATA,
                                           SourceType.USER_DEFINED, 0)
        db.write("references", prepare)
        old = db.xrefs_from(64)[0]
        db.write("move", lambda: program.setImageBase(db.address(16), True))
        errors = [error(action) for action in (
            lambda: db.address(old), lambda: db.set_comment(old, "wrong"), lambda: db.patch_bytes(old, b"A"),
        )]
        current = db.xrefs_from(80)[0]
        db.set_comment(current, "correct")
        (errors, current.to_address, db.comments(64), db.comments(80))
    """)
    assert result == [["STALE_REFERENCE"] * 3, 96, {}, {"eol": "correct"}]


def test_xref_is_revalidated_at_write_time_by_operand(probe):
    result = probe("""
        from unittest.mock import patch
        def prepare():
            for idx in (0, 1):
                manager.addMemoryReference(db.address(64), db.address(80), RefType.DATA, SourceType.USER_DEFINED, idx)
        db.write("references", prepare)
        old, valid = sorted(db.xrefs_to(80), key=lambda x: x.raw.getOperandIndex())
        write = db._context.write
        def delayed(description, fn, *, kind):
            write("remove one operand", lambda: manager.delete(old.raw))
            return write(description, fn, kind=kind)
        with patch.object(db._context, "write", delayed):
            reason = error(lambda: db.set_comment(old, "wrong"))
        (reason, db.comments(64), db.address(valid))
    """)
    assert result == ["STALE_REFERENCE", {}, "0x40"]


def test_rename_at_function_entry_revalidates_the_original_xref(probe):
    result = probe("""
        from unittest.mock import patch
        function = db.functions.create(0, "original")
        def prepare():
            for dest in (64, 80):
                manager.addMemoryReference(db.address(0), db.address(dest), RefType.DATA, SourceType.USER_DEFINED, 0)
        db.write("references", prepare)
        old, valid = db.xrefs_to(64)[0], db.xrefs_to(80)[0]
        write = db._context.write
        def delayed(description, fn, *, kind):
            write("remove reference", lambda: manager.delete(old.raw))
            return write(description, fn, kind=kind)
        with patch.object(db._context, "write", delayed):
            reason = error(lambda: db.rename(old, "wrong"))
        after_rejection = function.name
        db.rename(valid, "correct")
        (reason, after_rejection, function.name)
    """)
    assert result == ["STALE_REFERENCE", "original", "correct"]


@pytest.mark.parametrize("edit", ["rename_variable('original', 'overwrite')", "set_variable_type('original', 'char')"])
def test_variable_updates_reject_edits_during_decompilation(probe, edit):
    result = probe(f"""
        from unittest.mock import patch
        f = db.functions.create(0, "first")
        f.set_signature("int first(int original)")
        high_function = db._high_function
        def high_with_other_edit(raw):
            high = high_function(raw)
            db.write("other rename", lambda: raw.getParameter(0).setName("concurrent", SourceType.USER_DEFINED))
            return high
        with patch.object(db, "_high_function", high_with_other_edit):
            reason = error(lambda: f.{edit})
        (reason, f.signature)
    """)
    assert result == ["PROGRAM_CHANGED", "int first(int concurrent)"]


def test_model_is_revalidated_inside_the_write_callback(probe):
    result = probe("""
        from unittest.mock import patch
        db.rename(133, "before")
        old = db.symbols("^before$")[0]
        write = db._context.write
        def delayed(description, fn, *, kind):
            db.undo()
            write("new label", lambda: table.createLabel(db.address(136), "new", SourceType.USER_DEFINED))
            return write(description, fn, kind=kind)
        with patch.object(db._context, "write", delayed):
            reason = error(lambda: db.set_comment(old, "wrong"))
        (reason, db.comments(133), db.comments(136))
    """)
    assert result == ["STALE_REFERENCE", {}, {}]


def test_address_with_a_space_qualifier_wins_over_a_label(probe):
    result = probe("""
        name = "ram:00000000"
        def prepare():
            db.functions.create(0, "first")
            db.functions.create(5, "second")
            table.createLabel(db.address(5), name, SourceType.USER_DEFINED)
            for dest in (0, 5):
                manager.addMemoryReference(db.address(90 + dest), db.address(dest), RefType.DATA,
                                           SourceType.USER_DEFINED, 0)
        db.write("qualified name", prepare)
        db.function(name).set_comment("first only")
        db.rename(name, "renamed")
        (db.address(name), db.function(name).address, db.function(0).name, db.function(5).name,
         db.comments(0)["function"], db.comments(5), [insn.address for insn in db.disassemble(name)],
         [x.to_address for x in db.xrefs_to(name)])
    """)
    assert result == ["0x0", 0, "renamed", "second", "first only", {}, [0], [0]]


def test_ambiguous_names_require_a_qualified_name_or_explicit_model(probe):
    result = probe("""
        def prepare():
            scope = table.createNameSpace(None, "local", SourceType.USER_DEFINED)
            table.createLabel(db.address(100), "duplicate", SourceType.USER_DEFINED)
            table.createLabel(db.address(105), "duplicate", scope, SourceType.USER_DEFINED)
            db.functions.create(0, "same")
            db.functions.create(5, "same")
        db.write("scopes", prepare)
        errors = [error(action) for action in (
            lambda: db.rename("duplicate", "wrong"),
            lambda: db.set_comment("duplicate", "wrong"),
            lambda: db.function("same").set_comment("wrong"),
            lambda: db.rename("same", "wrong"),
            lambda: db.patch_bytes("same", b"A"),
        )]
        try:
            db.address("duplicate")
        except MechaError as exc:
            choices = sorted(c["name"] for c in exc.details["candidates"])
        else:
            choices = []
        db.rename("local::duplicate", "renamed")
        db.rename(next(s for s in db.symbols("^same$") if s.address == 5), "second")
        (errors, choices, db.address("duplicate"), db.address("local::renamed"),
         db.function(0).name, db.function(5).name, db.comments(0), db.comments(100))
    """)
    assert result == [
        ["AMBIGUOUS_SYMBOL"] * 5,
        ["duplicate", "local::duplicate"],
        "0x64",
        "0x69",
        "same",
        "second",
        {},
        {},
    ]


def test_stored_name_cannot_hide_an_identical_generated_name(probe):
    result = probe("""
        first = db.functions.create(0)
        name = first.name
        second = db.functions.create(5, name)
        errors = [error(action) for action in (
            lambda: db.function(name),
            lambda: db.set_comment(name, "wrong"),
            lambda: db.rename(name, "wrong"),
        )]
        try:
            db.address(name)
        except MechaError as exc:
            choices = sorted(c["address"] for c in exc.details["candidates"])
        else:
            choices = []
        db.rename(second, "second")
        (errors, choices, db.address(name), db.address("second"), db.comments(0), db.comments(5))
    """)
    assert result == [["AMBIGUOUS_SYMBOL"] * 3, ["00000000", "00000005"], "0x0", "0x5", {}, {}]


def test_replaced_string_cannot_supply_old_bounds_or_an_edit_target(probe):
    result = probe(r"""
        db.patch_bytes(32, b"Firsttt\0")
        db.types.apply(32, "char[8]")
        old = db.strings()[0]
        db.types.apply(32, "uint")
        def references():
            for index, dest in enumerate((32, 34, 36, 38)):
                manager.addMemoryReference(db.address(80 + index), db.address(dest), RefType.DATA,
                                           SourceType.USER_DEFINED, 0)
        db.write("references", references)
        errors = [error(action) for action in (
            lambda: db.xrefs_to(old), lambda: db.set_comment(old, "wrong"), lambda: db.patch_bytes(old, b"X"),
        )]
        (errors, [x.to_address for x in db.xrefs_to(db.data_at(32))], db.comments(32), db.bytes(32, 8))
    """)
    assert result == [["STALE_REFERENCE"] * 3, [32, 34], {}, "4669727374747400"]


def test_string_component_tracks_a_rebase_and_rejects_replacement_while_waiting(probe):
    result = probe(r"""
        from unittest.mock import patch
        def prepare():
            db.patch_bytes(16, b"Firsttt\0Secondd\0")
            db.types.parse_c("struct row { char name[8]; };")
            db.types.apply(16, "row[2]")
            for dest in (17, 25):
                manager.addMemoryReference(db.address(64 + dest), db.address(dest), RefType.DATA,
                                           SourceType.USER_DEFINED, 0)
        db.write("two strings", prepare)
        first, second = db.strings(xrefs=True)
        db.write("move", lambda: program.setImageBase(db.address(16), True))
        targets = [[x.to_address for x in db.xrefs_to(s)] for s in (second, first)]
        db.set_comment(second, "moved")
        comments = [db.comments(addr) for addr in (24, 32, 40)]
        write = db._context.write
        def delayed(description, fn, *, kind):
            with patch.object(db._context, "write", write):
                db.types.apply(32, "char[8]")
            return write(description, fn, kind=kind)
        with patch.object(db._context, "write", delayed):
            reason = error(lambda: db.set_comment(first, "wrong"))
        (targets, comments, reason, error(lambda: db.xrefs_to(second)), db.comments(32),
         [x.to_address for x in db.xrefs_to(db.strings()[0])])
    """)
    assert result == [[[41], [33]], [{}, {}, {"eol": "moved"}], "STALE_REFERENCE", "STALE_REFERENCE", {}, [33]]


def test_struct_edit_cannot_redirect_a_string_to_a_new_field_at_the_same_index(probe):
    result = probe(r"""
        db.patch_bytes(16, b"Firsttt\0Secondd\0")
        db.types.parse_c("struct pair { char a[8]; char b[8]; };")
        db.types.apply(16, "pair")
        first, second = db.strings(xrefs=True)
        db.types.parse_c("struct pair { char a[8]; char inserted[8]; char b[8]; };")
        db.set_comment(first, "still here")
        reason = error(lambda: db.set_comment(second, "wrong"))
        (reason, error(lambda: db.xrefs_to(second)), db.comments(16), db.comments(24),
         db.address(db.strings("Secondd")[0]))
    """)
    assert result == ["STALE_REFERENCE", "STALE_REFERENCE", {"eol": "still here"}, {}, "0x18"]


def test_string_references_use_the_component_bounds_inside_a_structure(probe):
    result = probe(r"""
        def prepare():
            db.patch_bytes(16, b"Firsttt\0Secondd\0")
            db.types.parse_c("struct pair { char a[8]; char b[8]; };")
            db.types.apply(16, "pair")
            manager.addMemoryReference(db.address(70), db.address(17), RefType.DATA, SourceType.USER_DEFINED, 0)
        db.write("two strings", prepare)
        texts = db.strings(xrefs=True)
        [(s.address, [x.to_address for x in s.xrefs], [x.to_address for x in db.xrefs_to(s)]) for s in texts]
    """)
    assert result == [[16, [17], [17]], [24, [], []]]


def test_overlapping_data_and_string_targets_keep_each_operand_once(probe):
    result = probe(r"""
        def prepare():
            db.patch_bytes(16, b"Firsttt\0Secondd\0")
            db.types.parse_c("struct pair { char a[8]; char b[8]; };")
            db.types.apply(16, "pair")
            for source, dest, operand in ((70, 17, 0), (70, 17, 1), (71, 25, 0)):
                manager.addMemoryReference(db.address(source), db.address(dest), RefType.DATA, SourceType.USER_DEFINED, operand)
        db.write("references", prepare)
        a, b = db.strings()
        def refs(items):
            return sorted((x.from_address, x.to_address, x.raw.getOperandIndex()) for x in db.xrefs_to(items))
        [refs(items) for items in ([16, a, b], [a, 16], [b, a, 16], [b, 16, a])]
    """)
    assert result == [[[70, 17, 0], [70, 17, 1], [71, 25, 0]]] * 4


def test_function_and_string_references_agree_on_the_referenced_component(probe):
    result = probe(r"""
        def prepare():
            db.functions.create(0, "use_first")
            db.functions.create(5, "use_second")
            db.patch_bytes(16, b"Firsttt\0Secondd\0")
            db.types.parse_c("struct pair { char a[8]; char b[8]; };")
            db.types.apply(16, "pair")
            for source, dest in ((0, 17), (5, 24)):
                manager.addMemoryReference(db.address(source), db.address(dest), RefType.DATA, SourceType.USER_DEFINED, 0)
        db.write("two members", prepare)
        ([(s.address, [x.function for x in s.xrefs]) for s in db.strings(xrefs=True)],
         [[(s.address, s.value) for s in db.function(i).strings()] for i in (0, 5)])
    """)
    assert result == [[[16, ["use_first"]], [24, ["use_second"]]], [[[16, "Firsttt"]], [[24, "Secondd"]]]]


def test_function_follows_a_pointer_to_an_array_member_string(probe):
    result = probe(r"""
        def prepare():
            db.functions.create(0, "use_pointer")
            db.patch_bytes(16, b"Firsttt\0Secondd\0")
            db.types.parse_c("struct row { char name[8]; };")
            db.types.apply(16, "row[2]")
            db.patch_bytes(100, (25).to_bytes(4, "little"))
            db.types.apply(100, "char *")
            manager.addMemoryReference(db.address(0), db.address(100), RefType.DATA, SourceType.USER_DEFINED, 0)
        db.write("pointer to member", prepare)
        [(s.address, s.value) for s in db.function(0).strings()]
    """)
    assert result == [[24, "Secondd"]]


def test_xrefs_preserve_data_offsets_instruction_boundaries_and_associations(probe):
    result = probe("""
        def prepare():
            db.types.apply(125, "byte[8]")
            flat.disassemble(db.address(32))
            table.createLabel(db.address(90), "primary", SourceType.USER_DEFINED)
            secondary = table.createLabel(db.address(90), "secondary", SourceType.USER_DEFINED)
            for src, dest in ((125, 88), (129, 89), (32, 90)):
                ref = manager.addMemoryReference(db.address(src), db.address(dest), RefType.DATA,
                                                 SourceType.USER_DEFINED, 0)
                if dest == 90:
                    manager.setAssociation(secondary, ref)
        db.write("sources", prepare)
        incoming = db.xrefs_to(89)[0]
        def pairs(ref):
            return [(x.from_address, x.to_address) for x in db.xrefs_from(ref)]
        (pairs(129), pairs(incoming), pairs(128), pairs(125), pairs(34),
         db.xrefs_from(34)[0].target, str(table.getPrimarySymbol(db.address(90)).getName()))
    """)
    assert result == [[[129, 89]], [[129, 89]], [], [[125, 88]], [[32, 90]], "secondary", "primary"]


def test_disassembly_counts_and_invalid_batch_entries(probe):
    result = probe("""
        named = db.functions.create(38, "named")
        first = db.functions.create(0, "first")
        last = db.functions.create(5, "last")
        counts = [[len(db.disassemble(ref, count=count)) for count in (0, -1, 2, None)]
                  for ref in ("named", named, 38, 39)]
        entries = list(db.decompile([first, 1 << 16384, last]).values())
        (counts, entries[0] == first.decompile(), "BAD_ADDRESS" in entries[1], entries[2] == last.decompile())
    """)
    assert result == [[[0, 0, 2, 40]] * 3 + [[0, 0, 2, 32]], True, True, True]
