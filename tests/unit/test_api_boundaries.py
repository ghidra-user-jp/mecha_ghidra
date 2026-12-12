"""Validation of eager write results and incremental string scans."""

import sys
from types import SimpleNamespace

import pytest

from mecha_ghidra.api import strings
from mecha_ghidra.api.models import String
from mecha_ghidra.errors import ExecutionInterrupted


@pytest.mark.parametrize(
    "result",
    [
        "{'rows': [iter(())]}",
        "{(iter(()),): 'key'}",
        "frozenset({iter(())})",
        "Header(value=iter(()))",
        "(*cycle, {'pending': deferred()})",
        "[async_rows()]",
    ],
)
def test_nested_deferred_result_rolls_back_before_serializing(run, backend, result):
    response = run(f"""
        from dataclasses import make_dataclass
        Header = make_dataclass('Header', ['value'])
        async def deferred():
            return 0
        async def async_rows():
            yield 0
        cycle = []
        cycle.append(cycle)
        db.write("nested", lambda: {result})
    """)
    assert response["error"]["type"] == "BAD_ARGUMENT"
    assert backend.transactions == [("rolled_back", "Mecha: nested")]


def test_eager_write_result_can_have_shared_and_cyclic_containers(run):
    response = run("""
        rows = []
        rows.append(rows)
        original = [rows, rows]
        db.write("eager", lambda: original) is original
    """)
    assert response["result"] is True


def test_cleanup_failure_does_not_let_another_generator_edit_after_rollback(run, backend):
    response = run("""
        def row(name, fail):
            try:
                yield name
            finally:
                db.write(name, lambda: 1)
                if fail:
                    raise ValueError('cleanup failure')
        def start_rows():
            rows = [row('first', True), row('second', False)]
            for item in rows:
                next(item)
            return {'rows': rows}
        db.write('outer', start_rows)
    """)
    assert response["error"]["type"] == "ValueError"
    assert response["error"]["message"] == "cleanup failure"
    assert backend.transactions == [("rolled_back", "Mecha: outer")]


def test_string_scan_stops_resumes_and_invalidates_after_a_change(monkeypatch):
    program = SimpleNamespace(version=0, getModificationNumber=lambda: program.version)
    scanned = []

    def scan(current):
        for index, value in enumerate(("ab", "first", "second", "third")):
            scanned.append((current.version, index))
            yield String(index, value, len(value))

    module = SimpleNamespace(DefinedStringIterator=SimpleNamespace(forProgram=scan))
    monkeypatch.setitem(sys.modules, "ghidra.program.util", module)
    monkeypatch.setattr(strings, "_string_of", lambda row: row)
    table = strings.StringTable(SimpleNamespace(program=program, check_cancelled=lambda: None))
    assert table.find(None, 4, 0) == []
    assert not scanned
    assert [s.value for s in table.find(None, 4, 1)] == ["first"]
    assert [s.value for s in table.find("first", 0, 1)] == ["first"]
    assert scanned == [(0, 0), (0, 1)]
    assert [s.value for s in table.find("sec", 0, 1)] == ["second"]
    assert scanned == [(0, 0), (0, 1), (0, 2)]
    assert len(table.all()) == len(table.find(None, 0, None)) == 4
    assert scanned == [(0, i) for i in range(4)]

    program.version += 1
    assert [s.value for s in table.find(None, 0, 1)] == ["ab"]
    assert scanned[-1] == (1, 0)

    def interrupt(_data):
        raise ExecutionInterrupted("cancelled")

    with monkeypatch.context() as patch:
        patch.setattr(strings, "_string_of", interrupt)
        with pytest.raises(ExecutionInterrupted):
            table.find(None, 0, 2)
    assert [s.value for s in table.find(None, 0, 2)] == ["ab", "first"]
    assert scanned[-2:] == [(1, 0), (1, 1)]


@pytest.mark.parametrize("wrapped", ["map(str, items)", "{'data': [zip(items, [0])]}"])
def test_implicit_iterator_cleanup_stays_in_failed_write(run, backend, wrapped):
    response = run(f"""
        def values():
            try:
                yield 1
            finally:
                print("cleanup")
                db.write("escaped", lambda: 1)

        def batch():
            items = values()
            next(items)
            return {wrapped}

        try:
            db.write("batch", batch)
        except Exception as error:
            # Even a saved traceback must not keep the iterator alive.
            saved = error
            raise
    """)
    assert response["error"]["type"] == "BAD_ARGUMENT"
    assert response["stdout"] == "cleanup\n"
    assert not response["modified"]
    assert run("del saved\n40 + 2")["modified"] is False
    assert backend.transactions == [("rolled_back", "Mecha: batch")]


@pytest.mark.parametrize(("base", "args"), [("object", ""), ("String", "123, 'example', 7")])
def test_custom_conversion_cannot_defer_edits_beyond_a_transaction(run, backend, base, args):
    response = run(f"""
        from mecha_ghidra.api.models import String
        class Rows({base}):
            def to_wire(self):
                db.write("escaped", lambda: None)
                yield 1
                raise ValueError("too late")
        db.write("batch", lambda: {{"rows": [Rows({args})]}})
    """)
    assert response["error"]["type"] == "BAD_ARGUMENT"
    assert not response["modified"]
    assert backend.transactions == [("rolled_back", "Mecha: batch")]
    eager = run("""
        from mecha_ghidra.api.models import String
        db.write("eager", lambda: String(123, 'example', 7))
    """)
    assert eager["result"]["value"] == "example"


def test_generator_held_by_a_failed_callback_frame_is_released_before_rollback(run, backend):
    response = run("""
        from mecha_ghidra.errors import MechaError
        def work():
            try:
                yield 1
            finally:
                try:
                    db.write("cleanup", lambda: 1)
                except MechaError as exc:
                    print("closed", exc.code)
        def fail():
            g = work()
            next(g)
            raise ValueError("rollback")
        db.write("batch", fail)
    """)
    assert response["error"]["type"] == "ValueError" and response["stdout"] == "closed WRITE_SECTION\n"
    assert not response["modified"] and backend.transactions == [("rolled_back", "Mecha: batch")]


@pytest.mark.parametrize("wrapper", ["map(str, g)", "chain(map(str, g))"])
def test_late_generator_finalization_cannot_write_into_another_execution(run, backend, monkeypatch, wrapper):
    from mecha_ghidra.runtime import serialize

    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    response = run(f"""
        import gc
        from itertools import chain
        from mecha_ghidra.errors import MechaError
        pending = []
        cleanup_errors = []
        def work():
            try:
                yield 1
            finally:
                try:
                    db.write("escaped", lambda: 1)
                except MechaError as exc:
                    cleanup_errors.append(exc.code)
        def cyclic():
            g = work()
            next(g)
            cycle = [{wrapper}]
            cycle.append(cycle)
            pending.append(cycle)
            return cycle
        db.write("cycle", cyclic)
    """)
    assert response["error"]["type"] == "BAD_ARGUMENT"
    later = run("""
        def other():
            try:
                yield from range(10)
            finally:
                pending.clear()
                gc.collect()
        other()
    """)
    assert later["result"] == [0, 1]
    assert not later["modified"] and backend.transactions == [("rolled_back", "Mecha: cycle")]
    # map is closed in the failed write. The opaque chain instead releases its
    # generator during the next generator's close, without inheriting its access.
    assert run("cleanup_errors")["result"] == (["WRITE_SECTION"] if wrapper.startswith("chain") else [])
