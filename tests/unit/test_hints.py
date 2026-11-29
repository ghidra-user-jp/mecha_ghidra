"""Hints that turn a failed call into a corrected one."""

from __future__ import annotations

import ast

import pytest

from mecha_ghidra.api import Database
from mecha_ghidra.api.models import String
from mecha_ghidra.runtime.hints import hints_for, suggest_names
from mecha_ghidra.runtime.interrupt import guard_handlers


def raised(code: str, namespace: dict | None = None) -> BaseException:
    try:
        exec(code, namespace if namespace is not None else {})
    except BaseException as exc:
        return exc
    raise AssertionError("code did not raise")


@pytest.mark.parametrize(
    ("wrong", "right"),
    [("ea", "address"), ("addr", "address"), ("func", "function"), ("len", "length"), ("text", "value")],
)
def test_synonyms_on_models(wrong, right):
    candidates = ["address", "value", "length", "type", "function"]
    assert right in suggest_names(wrong, candidates)


def test_attribute_error_on_a_model_lists_its_fields():
    string = String(address=1, value="x", length=2)
    hints = hints_for(raised("s.ea", {"s": string}))
    assert "Did you mean: .address?" in hints[0]
    assert any("String fields: address, value, length" in hint for hint in hints)


def test_attribute_error_on_db_suggests_the_real_method():
    db = Database.__new__(Database)
    hints = hints_for(raised("db.get_strings()", {"db": db}))
    assert ".strings" in hints[0]
    hints = hints_for(raised("db.decompile_function", {"db": db}))
    assert ".decompile" in hints[0]


def test_none_attribute_points_at_the_lookup():
    assert "returned None" in hints_for(raised("x = None\nx.name"))[0]


def test_name_errors():
    class Flat:
        def getFunctionAt(self, address):  # noqa: N802
            return None

    namespace = {"flat": Flat(), "db": Database.__new__(Database), "counter": 1}
    assert "flat.getFunctionAt" in hints_for(raised("getFunctionAt(1)", namespace), namespace)[0]
    assert "GhidraScript" in hints_for(raised("currentAddress", namespace), namespace)[0]
    assert "counter" in hints_for(raised("countr", namespace), namespace)[0]
    assert "db.strings" in hints_for(raised("strings()", namespace), namespace)[0]
    assert "IDA" in hints_for(raised("idaapi.get_func(1)", namespace), namespace)[0]


def test_module_errors():
    assert "IDA" in hints_for(raised("import ida_funcs"))[0]
    assert "not installed" in hints_for(raised("import capstone_not_here"))[0]


def test_syntax_errors():
    try:
        ast.parse("return 1")
    except SyntaxError as exc:
        assert "expression" in hints_for(exc)[0]
    try:
        ast.parse("await x")
    except SyntaxError as exc:
        assert hints_for(exc) == [] or "await" in hints_for(exc)[0]


def test_no_transaction_and_overload_hints():
    class NoTransactionException(Exception):
        pass

    assert "db.write" in hints_for(NoTransactionException("Transaction has not been started"))[0]
    assert "db.address" in hints_for(TypeError("No matching overloads found for getFunctionAt(int)"))[0]
    assert "transaction is still open" in hints_for(RuntimeError("Can not undo while transaction is open: x"))[0]


def test_own_hint_comes_first_and_hints_never_raise():
    from mecha_ghidra.errors import MechaError

    assert hints_for(MechaError("X", "y", hint="use this"))[0] == "use this"

    class Hostile(AttributeError):
        @property
        def obj(self):
            raise RuntimeError("boom")

    assert hints_for(Hostile("x")) == []


def test_guard_makes_base_exception_handlers_reraise_the_interrupt():
    from mecha_ghidra.errors import ExecutionInterrupted
    from mecha_ghidra.runtime.interrupt import INTERRUPT_GLOBAL

    source = (
        "caught = []\n"
        "for kind in (ValueError('v'), marker('timeout')):\n"
        "    try:\n"
        "        try:\n"
        "            raise kind\n"
        "        except:\n"
        "            caught.append('bare')\n"
        "    except BaseException as outer:\n"
        "        caught.append('outer')\n"
    )
    tree = guard_handlers(ast.parse(source))
    namespace = {INTERRUPT_GLOBAL: ExecutionInterrupted, "marker": ExecutionInterrupted}
    with pytest.raises(ExecutionInterrupted):
        exec(compile(tree, "<execute#t>", "exec"), namespace)
    assert namespace["caught"] == ["bare"]  # the ValueError was handled normally, the interrupt was not


def test_guard_leaves_ordinary_handlers_alone():
    tree = guard_handlers(
        ast.parse("try:\n    pass\nexcept (ValueError, KeyError) as e:\n    pass\nexcept Exception:\n    pass\n")
    )
    handlers = [node for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)]
    assert all(not isinstance(handler.body[0], ast.If) for handler in handlers)
