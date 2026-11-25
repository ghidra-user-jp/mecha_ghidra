"""The write model against a real program: one undo step per write, atomic db.write, leak guard."""

from __future__ import annotations

import pytest

WINDOW = "FUN_00401040"


@pytest.fixture(autouse=True)
def clean(run):
    yield
    run("db.rollback_open_transaction()")
    run(
        "while program.canUndo() and str(program.getUndoName()).startswith('Mecha: ') and str(program.getUndoName()) != 'Mecha: auto analysis':\n    db.undo()"
    )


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


def test_no_op_write_adds_no_undo_step(run, value):
    before = value("str(program.getUndoName()), program.getAllUndoNames().size()")
    result = run("db.write('nothing', lambda: None)")
    assert "changes" not in result and result["modified"] is False
    assert value("str(program.getUndoName()), program.getAllUndoNames().size()") == before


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
    run(
        "program.startTransaction('outer, id lost')\nprogram.startTransaction('inner, id lost')\ndb.function(0x401040).raw.setComment('raw change')"
    )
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
