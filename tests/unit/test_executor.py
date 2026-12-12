"""Result rule, namespace, output capture, errors, timeouts and the write bookkeeping."""

from __future__ import annotations

import threading
import time

import pytest

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime import serialize
from mecha_ghidra.runtime.interrupt import make_interrupter


def test_trailing_expression_is_the_result(run):
    result = run("x = 20\nx + 22")
    assert result["status"] == "ok"
    assert result["result"] == 42
    assert result["result_type"] == "int"


def test_single_expression_and_result_variable(run):
    assert run("'only'")["result"] == "only"
    assert run("result = [1, 2]")["result"] == [1, 2]


def test_stale_result_variable_is_not_returned(run):
    run("result = 'old'")
    later = run("y = 1")
    assert later["result"] is None
    assert "note" in later  # tells the model to end with an expression


def test_namespace_persists_between_calls(run):
    run("import math\ncounter = 1\ndef double(n):\n    return n * 2")
    result = run("counter += 1\n(counter, double(counter), math.floor(2.5))")
    assert result["result"] == [2, 4, 2]


def test_underscore_keeps_the_full_previous_result(run):
    first = run("list(range(5000))", max_output_chars=300)
    assert first["truncated"]["total_items"] == 5000
    assert first["truncated"]["shown_items"] < 5000
    assert run("len(_), _[4990:4993]")["result"] == [5000, [4990, 4991, 4992]]


def test_runtime_names_are_rebound_every_call(run, session):
    run("db = None\nprogram = 1")
    result = run("db is not None and program is not None and monitor is not None and callable(search)")
    assert result["result"] is True
    assert run("list(programs)")["result"] == [session.key]


def test_stdout_and_stderr_are_captured_per_call(run):
    result = run("import sys\nprint('to stdout')\nprint('to stderr', file=sys.stderr)\n7")
    assert result["stdout"] == "to stdout\n"
    assert result["stderr"] == "to stderr\n"
    assert result["result"] == 7
    assert "stdout" not in run("1")


def test_large_output_keeps_head_and_tail(run):
    result = run("for i in range(5000):\n    print('line', i)")
    assert "line 0\n" in result["stdout"]
    assert "line 4999" in result["stdout"]
    assert "characters omitted" in result["stdout"]


def test_exception_reports_only_user_frames_with_source_lines(run):
    result = run("def inner():\n    return {}['missing']\ninner()")
    assert result["status"] == "error"
    error = result["error"]
    assert error["type"] == "KeyError"
    assert "<execute#" in error["traceback"]
    assert "return {}['missing']" in error["traceback"]
    assert "mecha_ghidra" not in error["traceback"]


def test_variables_assigned_before_a_failure_are_kept(run):
    run("kept = 5\nraise ValueError('boom')")
    assert run("kept")["result"] == 5


def test_syntax_error_with_return_hint(run):
    result = run("return 5")
    assert result["status"] == "error"
    assert result["error"]["type"] == "SyntaxError"
    assert any("expression" in hint for hint in result["error"]["hints"])


def test_empty_code(run):
    assert run("   \n")["error"]["type"] == "EMPTY_CODE"


def test_indented_code_is_dedented(run):
    assert run("    a = 2\n    a * 3")["result"] == 6


def test_system_exit_does_not_kill_the_server(run):
    result = run("import sys\nsys.exit(3)")
    assert result["status"] == "error"
    assert result["error"]["type"] == "SystemExit"
    assert run("'still here'")["result"] == "still here"


def test_mecha_error_from_the_api_keeps_code_and_hint(run):
    result = run(
        "from mecha_ghidra.errors import MechaError\nraise MechaError('SOME_CODE', 'what happened', hint='do this')"
    )
    assert result["error"]["type"] == "SOME_CODE"
    assert result["error"]["hints"] == ["do this"]


def test_timeout_stops_a_python_loop_and_keeps_state(run):
    started = time.monotonic()
    result = run("n = 0\nwhile True:\n    n += 1", timeout=0.5)
    assert result["status"] == "timeout"
    assert time.monotonic() - started < 5
    assert run("n > 0")["result"] is True


def test_timeout_reaches_one_line_loops(run):
    assert run("x = [i for i in range(10**12)]", timeout=0.5)["status"] == "timeout"


def test_bare_except_cannot_swallow_the_interrupt(run):
    code = "hits = 0\nwhile True:\n    try:\n        while True:\n            pass\n    except:\n        hits += 1\n"
    assert run(code, timeout=0.5)["status"] == "timeout"
    code = (
        "while True:\n    try:\n        while True:\n            pass\n    except BaseException as e:\n        pass\n"
    )
    assert run(code, timeout=0.5)["status"] == "timeout"


def test_cancel_through_the_job(session, workspace):
    job = workspace.jobs.create("execute", session.key)
    assert session.submit(job, session.execute("while True:\n    pass", timeout=30, max_output_chars=1000), wait=5)
    time.sleep(0.3)
    assert job.cancel("cancelled") is True
    assert job.done.wait(10)
    assert job.result["status"] == "cancelled"
    assert job.status == "cancelled"


def test_an_interrupt_that_outlasts_its_call_does_not_stop_the_next_one(run, backend, monkeypatch):
    """Cancelling the monitor runs its listeners (the decompiler's ends its process), so the interrupt can
    still be under way when the call it stopped has ended: what it arms then must not hit the next call."""
    from tests.fakes import FakeMonitor

    class SlowToCancel(FakeMonitor):
        def cancel(self):
            super().cancel()
            time.sleep(0.4)

    monkeypatch.setattr(backend, "new_monitor", SlowToCancel)
    assert run("monitor.wait(10)", timeout=0.2)["status"] == "timeout"  # ends as soon as the monitor is cancelled
    after = run("import time\ntime.sleep(0.6)\nx = 20\nx + 22")
    assert after["status"] == "ok" and after["result"] == 42, after


def test_settrace_strategy_also_interrupts(session, run, monkeypatch):
    session.interrupter = make_interrupter(prefer="settrace")
    assert session.interrupter.strategy == "settrace"
    assert run("while True:\n    pass", timeout=0.5)["status"] == "timeout"
    assert run("1 + 1")["result"] == 2


def test_generators_are_drained_and_kept(run):
    result = run("(i * i for i in range(4))")
    assert result["result"] == [0, 1, 4, 9]
    assert run("_")["result"] == [0, 1, 4, 9]


@pytest.mark.parametrize("expression", ["batch()", "{'rows': [batch()]}"])
def test_iteration_failure_is_an_execution_error(run, expression):
    result = run(
        "def batch():\n"
        "    db.write('first', lambda: None)\n"
        "    yield 1\n"
        "    raise ValueError('late failure')\n" + expression
    )
    assert result["status"] == "error", result
    assert result["error"]["type"] == "ValueError" and "late failure" in result["error"]["traceback"]
    assert result["modified"] and result["unsaved"] and result["changes"][0]["count"] == 1


@pytest.mark.parametrize("source", ["values()", "map(int, delegated())"])
def test_generator_cleanup_is_captured_before_edit_state_is_read(run, monkeypatch, source):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    result = run(f"""
        def values():
            try:
                yield from range(10)
            finally:
                print('closed')
                db.write('cleanup', lambda: None)
        def delegated():
            yield from values()
        {{'rows': {source}}}
    """)
    assert result["status"] == "ok" and result["result"] == {"rows": [0, 1]}
    assert result["stdout"] == "closed\n"
    assert result["modified"] and result["unsaved"] and result["changes"][0]["example"] == "cleanup"
    assert run("program.changed")["result"]


@pytest.mark.parametrize(
    "expression",
    [
        "values()",
        "result = map(str, values())",
        "{'rows': enumerate(zip(filter(lambda _: True, values()), range(10)))}",
        "result = map(str, values()); next(result)",
    ],
)
def test_cleanup_failure_at_iteration_limit_is_not_suppressed(run, monkeypatch, expression):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    assert run("42")["result"] == 42
    result = run(f"""
        def values():
            try:
                yield from range(10)
            finally:
                raise ValueError('failed to close')
        {expression}
    """)
    assert result["status"] == "error" and result["error"]["message"] == "failed to close"
    assert run("_")["result"] == 42


@pytest.mark.parametrize(
    "body",
    [
        "result = map(str, rows())\nnext(result)\nfail()",
        "map(lambda n: fail(), rows())",
    ],
)
def test_result_cleanup_cannot_replace_the_original_failure(run, body):
    from mecha_ghidra.server.envelope import render_execution

    result = run(
        "from mecha_ghidra.errors import MechaError\n"
        "def rows():\n"
        "    try: yield 1\n"
        "    finally: raise RuntimeError('failed to close')\n"
        "def fail():\n"
        "    raise MechaError('SAVE_REFUSED', 'actual failure', hint='keep this hint')\n" + body
    )
    error = result["error"]
    assert result["status"] == "error" and error["type"] == "SAVE_REFUSED"
    assert error["message"] == "actual failure" and "raise MechaError" in error["traceback"]
    assert "keep this hint" in error["hints"]
    rendered = render_execution(result)
    assert "SAVE_REFUSED" in rendered and "RuntimeError: failed to close" in rendered


def test_formatting_a_secondary_cleanup_error_cannot_edit_the_program(run):
    result = run("""
        class Broken(RuntimeError):
            def __str__(self):
                db.write("unexpected", lambda: None)
                return "unexpected edit"
        def rows():
            try: yield 1
            finally: raise Broken()
        result = rows()
        next(result)
        raise ValueError('original')
    """)
    assert result["error"]["message"] == "original" and not result["modified"]
    assert "could not format exception" in result["error"]["hints"][-1]


@pytest.mark.parametrize("managed", [False, True])
def test_nested_handler_in_generator_cleanup_preserves_only_the_current_close(run, monkeypatch, managed):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    first = run("""
        from mecha_ghidra.errors import MechaError
        errors = []
        def rows():
            try:
                yield from range(10)
            finally:
                try:
                    tag = {}["last"]
                except KeyError:
                    try:
                        raise RuntimeError("missing tag") from None
                    except RuntimeError:
                        try:
                            db.write("cleanup", lambda: None)
                        except MechaError as exc:
                            errors.append(exc.code)
        cursor = rows()
        next(cursor)
    """)
    assert first["status"] == "ok"
    result = run("cursor" if managed else "cursor = None\n42")
    assert result["status"] == "ok" and result["modified"] is managed
    assert run("errors")["result"] == ([] if managed else ["WRITE_SECTION"])


def test_iterator_cleanup_does_not_call_custom_reduction_hooks(run, monkeypatch):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    result = run("""
        class Rows(map):
            def __reduce__(self):
                raise AssertionError('unexpected reduction')
        list_source = Rows(str, range(10))
        map(int, list_source)
    """)
    assert result["result"] == [0, 1]


def test_error_formatting_cannot_start_an_edit(run):
    result = run("""
        from mecha_ghidra.errors import MechaError
        class Problem(Exception):
            def __str__(self):
                try:
                    db.write("format", lambda: None)
                except MechaError as exc:
                    print(exc.code)
                return "error"
        raise Problem()
    """)
    assert result["error"]["message"] == "error" and set(result["stdout"].splitlines()) == {"WRITE_SECTION"}
    assert not result["modified"] and "changes" not in result


def test_error_details_cannot_start_an_edit_after_rollback(run, backend):
    result = run("""
        from mecha_ghidra.errors import MechaError
        def change():
            db.write('first', lambda: None)
            raise MechaError('TEST', 'example', details={'rows': (db.write('delayed', lambda: None) for _ in [1])})
        db.write('group', change)
    """)
    assert result["error"]["type"] == "TEST" and result["error"]["message"] == "example"
    assert "details" not in result["error"] and "hints" in result["error"]
    assert not result["modified"] and "changes" not in result
    assert backend.transactions == [("rolled_back", "Mecha: group")]
    assert run("db.write('next', lambda: None)")["modified"]


def test_unprintable_error_keeps_its_type_and_edit_state(run):
    result = run("""
        class Problem(Exception):
            def __str__(self):
                raise ValueError("formatting failed")
        db.write("first", lambda: None)
        raise Problem()
    """)
    assert result["status"] == "error" and result["error"]["type"] == "Problem"
    assert result["modified"] and result["changes"][0]["example"] == "first"


def test_nested_iterator_prefix_survives_display_truncation(run):
    result = run("{'rows': iter(range(200))}", max_output_chars=256)
    assert len(result["result"]["rows"]) < 200
    assert run("len(_['rows']), _['rows'][-1]")["result"] == [200, 199]


def test_conversion_failure_keeps_edits_and_stdout(run):
    result = run("""
        print("starting")
        db.write("edit", lambda: None)
        {"data": {1: "integer", "1": "string"}}
    """)
    assert result["status"] == "error", result
    assert result["error"]["type"] == "RESULT_KEY_COLLISION"
    assert result["modified"] and result["unsaved"] and result["changes"][0]["example"] == "edit"
    assert result["stdout"] == "starting\n"


@pytest.mark.parametrize("bits", [1024, 16_384])
def test_large_integer_is_bounded_without_losing_the_result_or_state(run, bits):
    result = run(f"print('ok')\ndb.write('edit', lambda: None)\n1 << {bits}", max_output_chars=256)
    assert result["status"] == "ok" and result["result_type"] == "int", result
    assert result["stdout"] == "ok\n" and result["modified"] and result["unsaved"]
    assert result["truncated"] and len(serialize.json_text(result["result"])) <= 256
    assert result["result"].startswith("0x")
    assert run("_.bit_length()")["result"] == bits + 1


def test_unknown_objects_never_fail_serialization(run):
    result = run("class Odd:\n    pass\n[Odd(), {1, 2}, b'ab', (1, 2), {3: 'k'}, float('nan'), object]")
    assert result["status"] == "ok"
    values = result["result"]
    assert "Odd" in values[0]
    assert values[1:5] == [[1, 2], "6162", [1, 2], {"3": "k"}]
    assert values[5] == "nan"


def test_stray_threads_are_reported(run):
    from mecha_ghidra.server.envelope import render_execution

    result = run(
        "import threading, time\nthreading.Thread(target=time.sleep, args=(1.0,), name='left-behind').start()\n1"
    )
    assert result["stray_threads"] == ["left-behind"]
    assert "new threads still running: left-behind" in render_execution(result)


def test_concurrent_execution_does_not_claim_another_programs_threads(run, workspace, session):
    from mecha_ghidra.runtime.backend import OpenSpec

    assert workspace.start_open(OpenSpec("/other")).done.wait(5)
    other = workspace.resolve("/other")
    entered, resume, stop = threading.Event(), threading.Event(), threading.Event()
    other.namespace.update(entered=entered, resume=resume)
    workers = []
    session.namespace.update(stop=stop, workers=workers)
    job = workspace.jobs.create("execute", other.key)
    wait = other.execute("entered.set()\nresume.wait(5)\n42", timeout=10, max_output_chars=100)
    assert other.submit(job, wait, wait=1)
    try:
        assert entered.wait(5)
        result = run("""
            import threading
            def wait_here():
                stop.wait(5)
            worker = threading.Thread(target=stop.wait, args=(5,), name='our-worker')
            worker.start()
            workers.append(threading.Thread(target=wait_here, name='our-target'))
            workers[0].start()
            workers.append(threading.Thread(target=stop.wait, args=(5,), name='unattributed'))
            workers[1].start()
        """)
        resume.set()
        assert job.done.wait(5) and job.result["result"] == 42
        assert result["stray_threads"] == ["our-target", "our-worker"]
        assert not job.result.get("stray_threads")
    finally:
        resume.set()
        stop.set()
        if "worker" in session.namespace:
            session.namespace["worker"].join(5)
        for thread in workers:
            thread.join(5)


def test_write_goes_through_one_named_transaction(run, backend):
    result = run("db.write('tag things', lambda: 'done')")
    assert result["result"] == "done"
    assert backend.transactions == [("committed", "Mecha: tag things")]
    assert result["changes"] == [{"kind": "write", "count": 1, "example": "tag things"}]
    assert result["modified"] is True and result["unsaved"] is True


def test_write_rolls_back_when_the_function_raises(run, backend):
    result = run("def bad():\n    raise ValueError('no')\ndb.write('will fail', bad)")
    assert result["status"] == "error"
    assert backend.transactions == [("rolled_back", "Mecha: will fail")]
    assert "changes" not in result


def test_nested_writes_join_the_outer_transaction(run, backend, session):
    run(
        "def both():\n    db.write('inner one', lambda: 1)\n    db.write('inner two', lambda: 2)\ndb.write('outer', both)"
    )
    assert backend.transactions == [("committed", "Mecha: outer")]


def test_write_refuses_work_deferred_until_result_conversion(run, backend):
    result = run("""
        def batch():
            db.write("escaped", lambda: 1)
            yield 1
            raise ValueError("too late")
        db.write("batch", batch)
    """)
    assert result["status"] == "error" and result["error"]["type"] == "BAD_ARGUMENT"
    assert "changes" not in result and not result["unsaved"]
    assert backend.transactions == [("rolled_back", "Mecha: batch")]
    nested = run("db.write('outer', lambda: db.write('inner', lambda: iter([1])))")
    assert nested["error"]["type"] == "BAD_ARGUMENT"
    assert backend.transactions[-1] == ("rolled_back", "Mecha: outer")
    assert run("async def later(): pass\ndb.write('async', later)")["error"]["type"] == "BAD_ARGUMENT"


@pytest.mark.parametrize(
    ("base", "hook", "data"),
    [
        ("list", "__iter__", "[1, 2]"),
        ("tuple", "__iter__", "[1, 2]"),
        ("set", "__iter__", "[1, 2]"),
        ("frozenset", "__iter__", "[1, 2]"),
        ("list", "__len__", "[1, 2]"),
        ("dict", "items", "{'n': 2}"),
        ("UserDict", "__iter__", "{'n': 2}"),
    ],
)
def test_write_rejects_custom_traversal_before_calling_it(run, backend, base, hook, data):
    response = run(f"""
        from collections import UserDict
        calls = []
        class Rows({base}):
            def {hook}(self):
                calls.append('called')
                db.write('escaped', lambda: None)
                return super().{hook}()
        def batch():
            db.write('first', lambda: None)
            return {{'nested': [Rows({data})]}}
        db.write('batch', batch)
    """)
    assert response["status"] == "error" and response["error"]["type"] == "BAD_ARGUMENT", response
    assert not response["modified"] and "changes" not in response
    assert run("calls")["result"] == []
    assert backend.transactions == [("rolled_back", "Mecha: batch")]


def test_write_allows_eager_container_types_and_inherited_traversal(run, backend):
    response = run("""
        from collections import Counter, OrderedDict, UserDict, defaultdict, namedtuple
        class Rows(list):
            pass
        class Index(dict):
            pass
        Pair = namedtuple('Pair', 'a b')
        rows = Rows([Pair(1, 2), {3}, frozenset({4}), Index(a=5), Counter('aa'),
                     defaultdict(int, b=6), OrderedDict(c=7), UserDict(d=8)])
        returned = db.write('eager', lambda: rows)
        assert returned is rows
        returned
    """)
    assert response["result"] == [[1, 2], [3], [4], {"a": 5}, {"a": 2}, {"b": 6}, {"c": 7}, {"d": 8}]
    assert backend.transactions == [("committed", "Mecha: eager")]


def test_write_rejects_shadowed_items_and_allows_explicit_collection(run, backend):
    response = run("""
        class Index(dict):
            pass
        index = Index(a=1)
        calls = []
        def items():
            calls.append('called')
            db.write('applied', lambda: None)
            return dict.items(index)
        index.items = items
        db.write('implicit', lambda: index)
    """)
    assert response["error"]["type"] == "BAD_ARGUMENT"
    assert run("calls")["result"] == []
    collected = run("db.write('explicit', lambda: dict(index.items()))")
    assert collected["result"] == {"a": 1}
    assert run("calls")["result"] == ["called"]
    assert backend.transactions == [("rolled_back", "Mecha: implicit"), ("committed", "Mecha: explicit")]


def test_write_boundaries_follow_the_callback_even_on_a_borrowed_program(run, session, workspace, backend):
    from mecha_ghidra.runtime.backend import OpenSpec

    assert workspace.start_open(OpenSpec("/other")).done.wait(5)
    assert run("other = programs['/other']")["status"] == "ok"
    for expression in (
        "db.write('outer', lambda: other.write('escaped', lambda: 1))",
        "other.write('outer', lambda: db.write('escaped', lambda: 1))",
        "db.write('outer', other.save)",
        "db.write('outer', other.undo)",
        "db.write('outer', db.rollback_open_transaction)",
        "other.write('outer', lambda: db._decompiler.c_code(None))",
        "db.write('outer', lambda: other._decompiler.results(None))",
    ):
        result = run(expression)
        assert result["error"]["type"] == "WRITE_SECTION", result
        assert backend.transactions[-1] == ("rolled_back", "Mecha: outer")
    assert not backend.undo_stack
    assert run("other.write('group', lambda: other.write('nested', lambda: 7))")["result"] == 7
    assert backend.undo_stack == ["Mecha: group"]
    assert session.program.changed is False


def test_changes_before_a_failure_are_reported(run):
    result = run("db.write('first', lambda: 1)\ndb.write('second', lambda: 2)\nraise RuntimeError('later')")
    assert result["status"] == "error"
    assert result["changes"] == [{"kind": "write", "count": 2, "example": "first"}]


def test_write_needs_a_callable_and_a_description(run):
    assert run("db.write('x', 5)")["error"]["type"] == "BAD_ARGUMENT"
    assert run("db.write('', lambda: 1)")["error"]["type"] == "BAD_ARGUMENT"


def test_leaked_transaction_is_reported_and_blocks_writes(run, backend):
    backend.leaked = {"description": "left open", "id": 7, "open_subtransactions": ["left open"]}
    result = run("1")
    assert result["open_transaction"]["description"] == "left open"
    blocked = run("db.write('x', lambda: 1)")
    assert blocked["error"]["type"] == "OPEN_TRANSACTION"
    assert run("db.rollback_open_transaction()")["result"] == ["left open"]
    assert run("db.write('x', lambda: 1)")["status"] == "ok"


def test_read_only_refuses_writes(backend, workspace, session, run, monkeypatch):
    monkeypatch.setattr(session, "settings", type(session.settings)(read_only=True))
    assert run("db.write('x', lambda: 1)")["error"]["type"] == "READ_ONLY"
    assert run("db.save()")["error"]["type"] == "READ_ONLY"
    assert run("db.undo()")["error"]["type"] == "READ_ONLY"
    assert backend.transactions == []


def test_undo_and_save_delegate_to_the_backend(run, backend, session):
    saved_before = session.handle.program.saved
    run("db.write('one', lambda: 1)")
    assert run("db.undo()")["result"] == ["one"]
    run("db.write('two', lambda: 1)\ndb.save()")
    assert session.handle.program.saved == saved_before + 1


def test_optional_parts_raise_not_configured(run):
    for part in ("gui", "shared", "bsim"):
        error = run(f"db.{part}")["error"]
        assert error["type"] == "NOT_CONFIGURED"
        assert error["hints"]


def test_busy_session_refuses_a_second_job(session, workspace):
    first = workspace.jobs.create("execute", session.key)
    assert session.submit(
        first, session.execute("import time\ntime.sleep(1.0)\n1", timeout=10, max_output_chars=100), wait=1
    )
    second = workspace.jobs.create("execute", session.key)
    assert session.submit(second, session.execute("2", timeout=10, max_output_chars=100), wait=0.1) is False
    assert session.busy_with()["job_id"] == first.id
    assert first.done.wait(10)
    assert session.submit(second, session.execute("2", timeout=10, max_output_chars=100), wait=5)
    assert second.done.wait(10) and second.result["result"] == 2


def test_two_programs_run_at_the_same_time(workspace, session):
    from mecha_ghidra.runtime.backend import OpenSpec

    job = workspace.start_open(OpenSpec(path="/bin/other.exe"))
    assert job.done.wait(10)
    other = workspace.resolve("other.exe")
    barrier = threading.Barrier(2, timeout=5)
    for target in (session, other):
        target.namespace["barrier"] = barrier
    jobs = []
    for target in (session, other):
        item = workspace.jobs.create("execute", target.key)
        assert target.submit(item, target.execute("barrier.wait()\n'met'", timeout=10, max_output_chars=100), wait=1)
        jobs.append(item)
    assert all(item.done.wait(10) for item in jobs)
    assert [item.result["result"] for item in jobs] == ["met", "met"]


def test_resolve_errors_name_the_open_programs(workspace, session):
    with pytest.raises(MechaError) as raised:
        workspace.resolve("nothing-like-this")
    assert raised.value.code == "PROGRAM_NOT_OPEN"
    assert session.key in (raised.value.hint or "")
    assert workspace.resolve("sample.exe") is session
    assert workspace.resolve("SAMPLE.EXE") is session


def test_retained_foreign_db_cannot_join_another_calls_transaction(session, workspace, run):
    from mecha_ghidra.runtime.backend import OpenSpec

    assert workspace.start_open(OpenSpec("/other")).done.wait(5)
    other = workspace.resolve("/other")
    assert run("other = programs['/other']")["status"] == "ok"
    entered, release = threading.Event(), threading.Event()
    other.namespace.update(entered=entered, release=release)
    job = workspace.jobs.create("execute", other.key)
    code = "def group():\n    entered.set()\n    release.wait(5)\n    raise ValueError('rollback')\ndb.write('group', group)"
    assert other.submit(job, other.execute(code, timeout=10, max_output_chars=1000), wait=1)
    assert entered.wait(5)
    try:
        blocked = run("other.write('independent', lambda: 7)")
        assert blocked["error"]["type"] == "BUSY"
    finally:
        release.set()
    assert job.done.wait(5) and job.result["status"] == "error"
    success = run("other.write('independent', lambda: 7)")
    assert success["result"] == 7 and success["modified"]
    assert other.key in success["changes"][0]["example"]
    workspace.close(other.key, False)
    assert run("other.write('stale', lambda: 7)")["error"]["type"] == "PROGRAM_NOT_OPEN"


def test_native_return_after_deadline_keeps_timeout_status(run):
    result = run("__import__('time').sleep(0.2)", timeout=0.05)
    assert result["status"] == "timeout"


def test_tracebacks_keep_sources_across_programs_and_reopens(workspace, session, run):
    from mecha_ghidra.runtime.backend import OpenSpec

    assert run("def original():\n    raise ValueError('source of original')")["status"] == "ok"
    for _ in range(2):
        assert workspace.start_open(OpenSpec("/other")).done.wait(5)
        other = workspace.resolve("/other")
        job = workspace.jobs.create("execute", other.key)
        assert other.submit(job, other.execute("pass\n'foreign source'", timeout=5, max_output_chars=200), wait=1)
        assert job.done.wait(5)
        trace = run("original()")["error"]["traceback"]
        assert "raise ValueError('source of original')" in trace and "foreign source" not in trace
        workspace.close(other.key, False)


def test_cancel_during_native_write_rolls_back(session, workspace, backend):
    entered, release = threading.Event(), threading.Event()
    session.namespace.update(entered=entered, release=release)
    job = workspace.jobs.create("execute", session.key)
    code = "def edit():\n    entered.set()\n    return release.wait(5)\ndb.write('waiting edit', edit)"
    assert session.submit(job, session.execute(code, timeout=10, max_output_chars=500), wait=1)
    assert entered.wait(5)
    try:
        assert job.cancel()
    finally:
        release.set()
    assert job.done.wait(5)
    assert job.result["status"] == "cancelled"
    assert ("rolled_back", "Mecha: waiting edit") in backend.transactions


@pytest.mark.parametrize("shape", ["rows", "mapping", "scalars"])
def test_cancel_during_write_result_validation_stops_the_scan(run, session, backend, monkeypatch, shape):
    from mecha_ghidra.errors import ExecutionInterrupted

    visited = []

    class Marker:
        @property
        def to_wire(self):
            visited.append(self)
            return None

    if shape == "mapping":
        rows = {"first": Marker(), **dict.fromkeys(range(4096)), "last": Marker()}
    else:
        middle = [{"i": i} for i in range(4096)] if shape == "rows" else [None] * 4096
        rows = [Marker(), *middle, Marker()]
    session.namespace["rows"] = rows

    def check_cancelled():
        if visited:
            raise ExecutionInterrupted("cancelled")

    monkeypatch.setattr(session, "check_cancelled", check_cancelled)
    result = run("db.write('batch', lambda: rows)")
    assert result["status"] == "cancelled" and not result["modified"]
    assert len(visited) == 1
    assert backend.transactions == [("rolled_back", "Mecha: batch")]


def test_write_detects_the_deadline_before_the_timer_runs(run, session, backend, monkeypatch):
    from types import SimpleNamespace

    from mecha_ghidra.runtime import session as sessions

    now = time.monotonic()
    monkeypatch.setattr(sessions, "time", SimpleNamespace(monotonic=lambda: now))

    def slow_callback():
        nonlocal now
        now += 60
        return [0] * 4096

    session.namespace["slow_callback"] = slow_callback
    result = run("db.write('late', slow_callback)")
    assert result["status"] == "timeout" and not result["modified"]
    assert backend.transactions == [("rolled_back", "Mecha: late")]
    assert run("db.write('next', lambda: 42)")["result"] == 42


def test_background_db_write_cannot_join_a_managed_transaction(run):
    result = run("""
        from concurrent.futures import ThreadPoolExecutor
        def work():
            try:
                db.write("worker edit", lambda: 1)
            except Exception as error:
                return error.code
        def group():
            with ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(work).result(3)
        db.write("managed edit", group)
    """)
    assert result["result"] == "BUSY"


@pytest.mark.parametrize("end", ["", "42", "raise RuntimeError('stop')"])
def test_reserved_result_cleanup_belongs_to_its_execution(run, monkeypatch, end):
    monkeypatch.setattr(serialize, "MAX_ITERATED_ITEMS", 2)
    response = run(f"""
        def values():
            try:
                yield from range(10)
            finally:
                db.write("cleanup", lambda: 1)
        result = map(str, values())
        next(result)
        {end}
    """)
    assert response["status"] == ("error" if end.startswith("raise") else "ok"), response
    assert response["modified"] and response["changes"][0]["example"] == "cleanup"
    later = run("40+2")
    assert later["result"] == 42 and not later["modified"] and "changes" not in later


def test_bad_error_details_cannot_hide_original_error_or_changes(run):
    result = run("""
        from mecha_ghidra.errors import MechaError
        db.write('edit', lambda: None)
        raise MechaError('OOPS', 'failed', details={1: 'first', '1': 'second'})
    """)
    assert result["error"]["type"] == "OOPS" and result["error"]["message"] == "failed"
    assert result["modified"] and result["changes"][0]["example"] == "edit"
    assert "details" not in result["error"]
