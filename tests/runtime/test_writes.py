"""The write model against a real program: one undo step per write, atomic db.write, leak guard."""

from __future__ import annotations

import pytest

from tests.runtime.test_session_integrity import open_session

WINDOW = "FUN_00401040"


@pytest.fixture(autouse=True)
def clean(run):
    yield
    run("db.rollback_open_transaction()")
    run(
        "while program.canUndo() and str(program.getUndoName()).startswith('Mecha: ') and str(program.getUndoName()) != 'Mecha: auto analysis':\n    db.undo()"
    )


@pytest.fixture
def other_program(ghidra, tmp_path):
    binary = tmp_path / "write-boundary.bin"
    binary.write_bytes(b"another program for grouped edits")
    other = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        yield other.key
    finally:
        ghidra.workspace.close(other.key, False)


def test_each_write_is_one_named_undo_step(run, value):
    result = run(
        f"f = db.function('{WINDOW}')\n"
        "f.rename('create_main_window')\n"
        "f.set_comment('creates the main window')\n"
        "db.set_comment(f, 'checked', kind='eol')\n"
        "(f.name, db.comments(f), str(program.getUndoName()))"
    )
    assert result["status"] == "ok", result.get("error")
    name, comments, top = result["result"]
    assert (
        name == "create_main_window"
        and comments["eol"] == "checked"
        and comments["function"] == "creates the main window"
    )
    assert top == "Mecha: eol comment at 00401040"
    assert result["changes"] == [
        {"kind": "rename", "count": 1, "example": f"rename {WINDOW} to create_main_window"},
        {"kind": "comment", "count": 2, "example": "comment on create_main_window"},
    ]
    assert result["modified"] is True and result["unsaved"] is True
    undone = value("db.undo(3)")
    assert undone == [
        "eol comment at 00401040",
        "comment on create_main_window",
        f"rename {WINDOW} to create_main_window",
    ]
    assert value("f.name, db.comments(f)") == [WINDOW, {}]


def test_raw_write_outside_db_write_fails_with_a_hint(run, value):
    code = "from ghidra.program.model.symbol import SourceType\nf = db.function(0x401040)\nf.raw.setName('raw_name', SourceType.USER_DEFINED)"
    error = run(code)["error"]
    assert error["type"] == "db.NoTransactionException"
    assert "db.write" in error["hints"][0] and error["java"]["class"] == "db.NoTransactionException"
    assert value("f.name") == WINDOW
    done = run("db.write('raw rename', lambda: f.raw.setName('raw_name', SourceType.USER_DEFINED))\nf.name")
    assert done["result"] == "raw_name" and done["changes"] == [{"kind": "write", "count": 1, "example": "raw rename"}]
    assert value("str(program.getUndoName())") == "Mecha: raw rename"
    assert value("db.undo(), f.name") == [["raw rename"], WINDOW]


def test_db_write_is_atomic(run, value):
    failed = run(
        "f = db.function(0x401040)\n"
        "def edits():\n"
        "    f.rename('half_done')\n"
        "    db.set_comment(f, 'half done')\n"
        "    raise ValueError('stop')\n"
        "db.write('grouped edits', edits)"
    )
    assert failed["status"] == "error" and failed["error"]["type"] == "ValueError"
    assert "changes" not in failed and failed["modified"] is False
    assert value("f.name, db.comments(f)") == [WINDOW, {}]
    grouped = run(
        "def edits():\n    f.rename('all_done')\n    db.set_comment(f, 'done')\ndb.write('grouped edits', edits)\nf.name"
    )
    assert grouped["result"] == "all_done"
    assert grouped["changes"] == [{"kind": "write", "count": 1, "example": "grouped edits"}]
    assert value("db.undo(), f.name") == [["grouped edits"], WINDOW]


@pytest.mark.parametrize(
    "callback", ["batch", "edit_then_return_generator", "edit_then_return_rows", "started_rows", "wrapped", "custom"]
)
def test_generator_cannot_escape_a_write(run, value, callback):
    before = value("str(program.getUndoName()), program.getAllUndoNames().size()")
    result = run(f"""
        def batch():
            db.set_comment(0x401040, "deferred edit")
            yield 1
            raise ValueError("failed inside batch")

        def edit_then_return_generator():
            db.set_comment(0x401040, "eager edit")
            return batch()

        def edit_then_return_rows():
            db.set_comment(0x401041, "eager edit")
            return {{"rows": [batch()]}}

        def row(address):
            try:
                yield 1
            finally:
                db.set_comment(address, "generator cleanup")

        def started_rows():
            rows = [row(0x401040), row(0x401041)]
            for r in rows:
                next(r)
            return {{"rows": rows}}

        def wrapped():
            db.set_comment(0x401040, "batch")
            g = row(0x401041)
            next(g)
            return map(str, g)

        class Deferred:
            def to_wire(self):
                yield from batch()

        def custom():
            db.set_comment(0x401041, "batch")
            return Deferred()

        db.write("batch", {callback})
    """)
    assert result["status"] == "error" and result["error"]["type"] == "BAD_ARGUMENT", result
    assert "changes" not in result and not result["modified"]
    assert value("db.comments(0x401040), db.comments(0x401041)") == [{}, {}]
    assert value("str(program.getUndoName()), program.getAllUndoNames().size()") == before


def test_custom_iteration_cannot_repeat_edits_after_db_write(run, value):
    before = value("str(program.getUndoName()), program.getAllUndoNames().size()")
    result = run("""
        class Rows(list):
            def __iter__(self):
                for n in super().__iter__():
                    text = db.comments(0x401040).get("eol", "")
                    db.set_comment(0x401040, text + str(n))
                    yield n
        def batch():
            db.set_comment(0x401041, "first")
            return Rows([1, 2])
        db.write("batch", batch)
    """)
    assert result["status"] == "error" and result["error"]["type"] == "BAD_ARGUMENT", result
    assert "changes" not in result and not result["modified"]
    assert value("db.comments(0x401040), db.comments(0x401041)") == [{}, {}]
    assert value("str(program.getUndoName()), program.getAllUndoNames().size()") == before

    # Explicitly collect the values in the callback. All edits belong to one undo step.
    collected = run("db.write('collect', lambda: list(batch()))")
    assert collected["result"] == [1, 2]
    assert collected["changes"] == [{"kind": "write", "count": 1, "example": "collect"}]
    assert value("db.comments(0x401040), db.comments(0x401041)") == [{"eol": "12"}, {"eol": "first"}]
    assert value("db.undo(), db.comments(0x401040), db.comments(0x401041)") == [["collect"], {}, {}]


def test_cancelled_write_scan_closes_seen_rows_and_blocks_late_edits(run, value, session, monkeypatch):
    from mecha_ghidra.errors import ExecutionInterrupted

    before = value("str(program.getUndoName()), program.getAllUndoNames().size()")
    check = session.check_cancelled

    def cancel_during_scan():
        check()
        if session.namespace.get("cancel_scan"):
            raise ExecutionInterrupted("cancelled")

    with monkeypatch.context() as patch:
        patch.setattr(session, "check_cancelled", cancel_during_scan)
        result = run("""
            from mecha_ghidra.errors import MechaError
            held, closed, blocked = [], [], []
            cancel_scan = False
            class Marker:
                @property
                def to_wire(self):
                    global cancel_scan
                    cancel_scan = True
            def row(name):
                try:
                    yield 1
                finally:
                    closed.append(name)
                    if name == "late":
                        try:
                            db.set_comment(0x401041, "late")
                        except MechaError as exc:
                            blocked.append(exc.code)
            def batch():
                db.set_comment(0x401040, "early")
                held.extend([row("early"), row("late")])
                for it in held:
                    next(it)
                return [held[0], Marker(), *([None] * 4096), held[1]]
            db.write("batch", batch)
        """)
    assert result["status"] == "cancelled" and not result["modified"] and "changes" not in result, result
    assert value("closed") == ["early"]
    later = run("import gc\nheld.clear()\ngc.collect()\nclosed, blocked")
    assert later["result"] == [["early", "late"], ["WRITE_SECTION"]] and not later["modified"]
    assert value("db.comments(0x401040), db.comments(0x401041)") == [{}, {}]
    assert value("str(program.getUndoName()), program.getAllUndoNames().size()") == before


def test_iterator_cleanup_is_recorded_in_the_original_job(run, value, monkeypatch):
    from mecha_ghidra.runtime import serialize

    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    original = run("""
        def rows():
            try:
                yield from range(10)
            finally:
                db.set_comment(0x401041, "cleanup")
        result = map(str, rows())
    """)
    assert original["modified"] and original["changes"][0]["kind"] == "comment", original
    later = run("40 + 2")
    assert later["result"] == 42 and not later["modified"]
    assert value("db.comments(0x401041)") == {"eol": "cleanup"}


@pytest.mark.parametrize("nested", [False, True])
def test_collection_during_result_cleanup_cannot_commit_a_previous_write(run, value, monkeypatch, nested):
    from mecha_ghidra.runtime import serialize

    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    original = run(f"""
        import gc
        from itertools import chain
        from mecha_ghidra.errors import MechaError
        pending, errors = [], []
        def stale():
            try:
                yield 1
            finally:
                try:
                    if {nested}:
                        try:
                            tag = {{}}["last"]
                        except KeyError:
                            db.set_comment(0x401041, "stale")
                    else:
                        db.set_comment(0x401041, "stale")
                except MechaError as exc:
                    errors.append(exc.code)
        def batch():
            g = stale()
            next(g)
            cycle = [chain(map(str, g))]
            cycle.append(cycle)
            pending.append(cycle)
            return cycle
        db.write("batch", batch)
    """)
    assert original["error"]["type"] == "BAD_ARGUMENT" and not original["modified"]
    later = run("""
        def current():
            try:
                yield from range(10)
            finally:
                pending.clear()
                gc.collect()
        current()
    """)
    assert later["result"] == [0, 1] and not later["modified"] and "changes" not in later
    assert value("errors, db.comments(0x401041)") == [["WRITE_SECTION"], {}]


def test_error_details_cannot_commit_a_comment_after_rollback(run, value):
    result = run("""
        from mecha_ghidra.errors import MechaError
        def change():
            db.set_comment(0x401040, "original")
            rows = (db.set_comment(0x401041, "delayed") for _ in [1])
            raise MechaError("TEST", "example", details={"rows": rows})
        db.write("group", change)
    """)
    assert result["error"]["type"] == "TEST" and result["error"]["message"] == "example"
    assert not result["modified"] and "changes" not in result
    assert value("db.comments(0x401040), db.comments(0x401041)") == [{}, {}]


def test_grouped_edits_cannot_commit_on_another_program(run, value, other_program):
    result = run(f"""
        def edit_both():
            db.set_comment(0x401040, "first")
            programs[{other_program!r}].set_comment(0, "second")
            raise ValueError("should not reach this point")
        db.write("edit both", edit_both)
    """)
    assert result["status"] == "error" and result["error"]["type"] == "WRITE_SECTION", result
    assert "changes" not in result and not result["modified"]
    assert value(f"db.comments(0x401040), programs[{other_program!r}].comments(0)") == [{}, {}]


def test_borrowed_write_cannot_decompile_the_callers_program(run, value, other_program):
    result = run(f"""
        other_db = programs[{other_program!r}]
        def edit_then_decompile():
            other_db.set_comment(0, "rolled back")
            return db.decompile(0x401040)
        other_db.write("edit another program", edit_then_decompile)
    """)
    assert result["status"] == "error" and result["error"]["type"] == "WRITE_SECTION", result
    assert "Decompile first" in result["error"]["hints"][0]
    assert "changes" not in result and value("other_db.comments(0)") == {}


def test_no_op_write_adds_no_undo_step(run, value):
    before = value("str(program.getUndoName()), program.getAllUndoNames().size()")
    result = run("db.write('nothing', lambda: None)")
    assert "changes" not in result and result["modified"] is False
    assert value("str(program.getUndoName()), program.getAllUndoNames().size()") == before


def test_aborted_child_transaction_cannot_report_a_successful_write(run, value):
    result = run(
        "def edits():\n"
        "    db.set_comment(0x401040, 'rolled back')\n"
        "    child = program.startTransaction('cancelled child')\n"
        "    program.endTransaction(child, False)\n"
        "    return 'success'\n"
        "db.write('group', edits)"
    )
    assert result["status"] == "error" and result["error"]["type"] == "TRANSACTION_NOT_COMMITTED"
    assert result["error"]["details"]["status"] == "ABORTED"
    assert "changes" not in result and "open_transaction" not in result
    assert value("db.comments(0x401040)") == {}


def test_unclosed_child_transaction_cannot_report_a_successful_write(run, value):
    result = run("db.write('group', lambda: program.startTransaction('leaked child'))")
    assert result["status"] == "error" and result["error"]["type"] == "TRANSACTION_NOT_COMMITTED"
    assert result["error"]["details"]["status"] == "NOT_DONE"
    assert result["open_transaction"]["open_subtransactions"] == ["leaked child"]
    assert value("db.rollback_open_transaction()") == ["leaked child"]


def test_committed_steps_survive_a_later_exception(run, value):
    result = run("f = db.function(0x401040)\nf.rename('kept_name')\nraise RuntimeError('after the write')")
    assert result["status"] == "error"
    assert result["changes"] == [{"kind": "rename", "count": 1, "example": f"rename {WINDOW} to kept_name"}]
    assert value("f.name") == "kept_name"


def test_leaked_transaction_is_reported_and_blocks_writes(run, value):
    leaked = run("tid = program.startTransaction('left open by the model')\n'started'")
    assert leaked["open_transaction"]["description"] == "left open by the model"
    assert "endTransaction" in leaked["open_transaction"]["hint"]
    blocked = run("db.function(0x401040).rename('blocked')")
    assert blocked["error"]["type"] == "OPEN_TRANSACTION"
    assert "rollback_open_transaction" in blocked["error"]["hints"][0]
    assert run("db.undo()")["error"]["type"] == "OPEN_TRANSACTION"
    ended = run("program.endTransaction(tid, True)\n'ended'")
    assert "open_transaction" not in ended
    assert run("db.function(0x401040).rename('unblocked')\ndb.undo()")["status"] == "ok"


def test_a_lost_transaction_can_be_rolled_back(run, value):
    # Reach IDs above 4095 in a fresh JVM and leave a gap between the two lost IDs.
    outer = value(
        "for _i in range(1550):\n"
        "    program.endTransaction(program.startTransaction('advance id'), True)\n"
        "outer = program.startTransaction('outer, id lost')\n"
        "program.endTransaction(program.startTransaction('finished child'), True)\n"
        "program.startTransaction('inner, id lost')\n"
        "db.function(0x401040).raw.setComment('raw change')\n"
        "int(outer)"
    )
    assert outer > 4095
    assert run("1")["open_transaction"]["open_subtransactions"] == ["outer, id lost", "inner, id lost"]
    recovered = run("db.rollback_open_transaction()")
    assert recovered["result"] == ["outer, id lost", "inner, id lost"]
    assert "open_transaction" not in recovered
    assert value("db.comments(0x401040), db.rollback_open_transaction()") == [{}, []]
    assert run("db.function(0x401040).rename('works_again')\ndb.undo()")["status"] == "ok"


def test_undo_refuses_steps_it_did_not_make(run, value):
    run(
        "tid = program.startTransaction('my own transaction')\ndb.function(0x401040).raw.setComment('raw')\nprogram.endTransaction(tid, True)"
    )
    refused = run("db.undo()")["error"]
    assert refused["type"] == "UNDO_REFUSED" and "my own transaction" in refused["message"]
    assert value("program.undo()\ndb.comments(0x401040)") == {}


def test_decompile_is_refused_inside_a_write(run):
    for code in ("db.write('x', lambda: db.decompile(0x401040))", "db.write('x', db.function(0x401040).decompile)"):
        error = run(code)["error"]
        assert error["type"] == "WRITE_SECTION" and "Decompile first" in error["hints"][0]


def test_signature_variables_types_labels_and_patches(run, value):
    result = run(
        "f = db.function(0x401040)\n"
        "f.set_signature('int create_window(void *instance, int show)')\n"
        "f.rename_variable('instance', 'app')\n"
        "f.set_variable_type('app', 'char *')\n"
        "db.types.parse_c('struct mecha_point { int x; int y; };')\n"
        "applied = db.types.apply(0x40f068, 'mecha_point')\n"
        "db.rename(0x40f064, 'g_instance')\n"
        "db.patch_bytes(0x40f000, b'AB')\n"
        "created = db.functions.create(0x401044) if False else None\n"
        "(f.signature, [(v.name, v.type) for v in f.variables()][:2], applied, db.bytes(0x40f000, 2), [s.name for s in db.symbols('g_instance')], db.types.get('mecha_point').members)"
    )
    assert result["status"] == "ok", result.get("error")
    signature, variables, applied, patched, symbols, members = result["result"]
    assert signature == "int create_window(char * app, int show)"
    assert variables == [["app", "char *"], ["show", "int"]]
    assert applied == {"address": "0x40f068", "type": "mecha_point", "size": 8}
    assert patched == "4142" and symbols == ["g_instance"]
    assert [m["name"] for m in members] == ["x", "y"]
    kinds = {change["kind"] for change in result["changes"]}
    assert kinds == {"signature", "variable", "types", "data_type", "rename", "patch"}
    undone = value("db.undo(20)")
    assert len(undone) == 7
    assert value("f.name, f.signature") == [WINDOW, "undefined4 FUN_00401040(HINSTANCE param_1, int param_2)"]


def test_bad_inputs_to_writers(run):
    assert run("db.function(0x401040).set_signature('this is not C')")["error"]["type"] == "BAD_SIGNATURE"
    assert run("db.function(0x401040).rename_variable('no_such_var', 'x')")["error"]["type"] == "VARIABLE_NOT_FOUND"
    assert run("db.types.parse_c('struct broken {')")["error"]["type"] == "BAD_C_DECLARATION"
    assert run("db.types.apply(0x40f068, 'no_such_type')")["error"]["type"] == "TYPE_NOT_FOUND"
    assert run("db.set_comment(0x401040, 'x', kind='sideways')")["error"]["type"] == "BAD_COMMENT_KIND"


def test_save_persists_and_clears_unsaved(run, value):
    changed = run("db.set_comment(0x401040, 'to be saved', kind='pre')")
    assert changed["unsaved"] is True
    saved = run("db.save()\nprogram.isChanged()")
    assert saved["result"] is False and saved["unsaved"] is False
    run("db.set_comment(0x401040, None, kind='pre')\ndb.save()")
    assert value("db.comments(0x401040)") == {}
